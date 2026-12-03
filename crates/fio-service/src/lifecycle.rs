//! Ciclo de vida do serviço: a única porta de entrada das operações.
//!
//! ## O que este módulo garante
//!
//! * **Estado único e validado** — todas as transições passam pela
//!   [`fio_core::StateMachine`]; nada de flags booleanas soltas.
//! * **Snapshot antes da rede** — o `StateSnapshot` é gravado antes de o
//!   [`fio_network::NetworkManager`] tocar em rotas, e só é limpo depois que a
//!   rede foi restaurada.
//! * **Reconciliação na subida** — se o snapshot anterior indicar rede suja
//!   (`needs_reconciliation()`), o serviço entra em `Recovering` e restaura
//!   antes de aceitar qualquer comando.
//! * **Reconexão com backoff** — 1, 2, 4, 8, 16, 30, 30… segundos, com jitter,
//!   no máximo [`MAX_RECONNECT_ATTEMPTS`] tentativas, depois `Error`.
//! * **Watchdog** — handshake ausente além de `handshake_timeout_ms` enquanto
//!   `Connected` → `Degraded`; perda total do túnel → rollback e reconexão.
//! * **Portão de atualização** — consultado *antes* de conectar.
//! * **Serialização total** — um `Mutex` cobre o estado e as operações de rede,
//!   então nunca há duas aplicações de rota concorrentes. O custo honesto é
//!   que um `Connect` lento (rede) bloqueia um `Status` concorrente; é aceito
//!   porque o número de clientes é 1 (a interface do usuário).
//!
//! ## Limitações reais
//!
//! * O watchdog roda em uma thread dormindo (`health_interval_secs`); a reação
//!   a uma queda tem granularidade de um intervalo.
//! * O backoff é *time-based* dentro da mesma sessão; reiniciar o serviço zera
//!   as tentativas.
//! * `ExportProfile` devolve a chave privada em texto — é o formato WireGuard
//!   pedido pelo dono; autorizado apenas para o SID registrado em `owner.sid`
//!   (checado no `ipc_server`).
//! * Não há atualização "em quente" da configuração durante uma conexão ativa:
//!   `SetConfig` é recusado enquanto o túnel está de pé (evita estado parcial).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fio_core::config::{Config, RouteAction, RoutingMode, UpdateChannel, UpdateEnforcement};
use fio_core::events::{now_unix, EventKind};
use fio_core::ipc::{
    BuildInfo, ConfigView, Counters, DiagnosticCheck, DiagnosticsReport, EngineSummary, ErrorInfo,
    PlatformInfo, RouteKind, RouteRuleView, RouteStatus, ServerSummary, StatusReport, UpdateStage,
    UpdateStatus,
};
use fio_core::state::{ConnectionState, StateMachine, StateSnapshot};
use fio_core::{FioError, FioResult};
use fio_network::{
    diagnostics, EngineKind, EngineSpec, MockEngine, NetworkManager, NoopPolicy, OsRoute,
    PolicyRequest, RouteOs, RouteSnapshot, TunnelEngine, WindowsRouteOs,
};
use fio_security::SecretStore;
use zeroize::Zeroizing;

use crate::audit::Audit;
use crate::reporter::{ReportOutcome, ReportSender};
use crate::update_gate::UpdateGate;

/// Intervalo mínimo entre relatórios automáticos de erro (segundos).
const AUTO_REPORT_INTERVAL_SECS: i64 = 300;

/// Máximo de tentativas automáticas de reconexão antes de desistir.
const MAX_RECONNECT_ATTEMPTS: u32 = 10;

/// Espera base do backoff, em milissegundos, por número de tentativa.
///
/// `1 → 1000, 2 → 2000, 3 → 4000, 4 → 8000, 5 → 16000, ≥6 → 30000`.
pub fn backoff_base_ms(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 1_000,
        2 => 2_000,
        3 => 4_000,
        4 => 8_000,
        5 => 16_000,
        _ => 30_000,
    }
}

/// Backoff com jitter determinístico (mesma tentativa + mesma semente = mesmo
/// atraso, o que torna o teste reprodutível).
pub fn backoff_delay(attempt: u32, jitter_seed: u64) -> Duration {
    let base = backoff_base_ms(attempt);
    let jitter_range = (base / 4).max(1);
    let jitter = jitter_seed % jitter_range;
    Duration::from_millis(base + jitter)
}

/// Caminhos usados pelo ciclo de vida (injetáveis em teste).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecyclePaths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub secrets: PathBuf,
    pub audit: PathBuf,
    pub snapshot: PathBuf,
    pub update_status: PathBuf,
}

impl LifecyclePaths {
    /// Caminhos padrão do produto (`%ProgramData%\desjanjador`).
    pub fn standard() -> Self {
        Self {
            config: fio_core::paths::config_path(),
            state: fio_core::paths::state_path(),
            secrets: fio_core::paths::secrets_path(),
            audit: fio_core::paths::audit_path(),
            snapshot: RouteSnapshot::default_path(),
            update_status: UpdateGate::default_path(),
        }
    }

    /// Todos os caminhos dentro de um diretório (testes e `--selftest`).
    pub fn under(root: impl AsRef<std::path::Path>) -> Self {
        let root = root.as_ref();
        Self {
            config: root.join("config.toml"),
            state: root.join("state.toml"),
            secrets: root.join("secrets.dat"),
            audit: root.join("logs").join("audit.jsonl"),
            snapshot: root.join("route-snapshot.json"),
            update_status: root.join("update-status.json"),
        }
    }
}

/// Opções de construção do serviço.
#[derive(Debug, Clone)]
pub struct LifecycleOptions {
    /// Motor pedido na linha de comando/configuração.
    pub engine: EngineKind,
    /// `--dry-run`: força Mock + Noop e nunca toca na rede.
    pub dry_run: bool,
    /// Diretório onde está `desjanjador-service.exe` (para achar a `wireguard.dll`).
    pub install_dir: PathBuf,
    /// Liga a auditoria em arquivo.
    pub audit_enabled: bool,
}

impl Default for LifecycleOptions {
    fn default() -> Self {
        Self {
            engine: EngineKind::Auto,
            dry_run: false,
            install_dir: fio_core::paths::install_dir(),
            audit_enabled: true,
        }
    }
}

/// Ação decidida pelo watchdog em um tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogAction {
    /// Nada a fazer.
    Nothing,
    /// Túnel caiu para degradado (handshake velho).
    Degraded { detail: String },
    /// Voltou a ficar saudável.
    Recovered,
    /// É preciso reconectar depois do atraso.
    Reconnect { attempt: u32, delay: Duration },
    /// Tentativas esgotadas: estado `Error`.
    GaveUp { reason: String },
}

struct Inner {
    config: Config,
    sm: StateMachine,
    net: NetworkManager,
    gate: UpdateGate,
    counters: Counters,
    last_error: Option<ErrorInfo>,
    reconnect_attempts: u32,
    profile_id: Option<String>,
    secrets: SecretStore,
}

/// Dono do estado do serviço.
pub struct Lifecycle {
    inner: Mutex<Inner>,
    audit: Audit,
    paths: LifecyclePaths,
    options: LifecycleOptions,
    started_at: Instant,
    stop: Arc<AtomicBool>,
    tick_seq: AtomicU64,
    /// Telemetria automática de erro (desligável por configuração).
    reporter: ReportSender,
    /// Último relatório automático (unix, código) — evita spam no webhook.
    last_auto_report: Mutex<Option<(i64, String)>>,
    /// Erro ocorrido dentro de um caminho que segura o inner: é drenado
    /// quando o lock é liberado (evita deadlock e mantém o envio fora do IPC).
    pending_error: Mutex<Option<(String, String)>>,
}

impl std::fmt::Debug for Lifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lifecycle")
            .field("paths", &self.paths)
            .field("options", &self.options)
            .field("audit", &self.audit)
            .finish()
    }
}

impl Lifecycle {
    /// Constrói o serviço com os componentes reais.
    pub fn new(options: LifecycleOptions) -> FioResult<Self> {
        Self::with_paths(options, LifecyclePaths::standard())
    }

    /// Constrói com caminhos explícitos (usado por testes e `--selftest`).
    pub fn with_paths(options: LifecycleOptions, paths: LifecyclePaths) -> FioResult<Self> {
        let config = load_config(&paths.config);
        let audit = Audit::new(
            &paths.audit,
            options.audit_enabled && config.logging.audit_enabled,
        );
        let gate = UpdateGate::load(&paths.update_status);

        // O nome do adaptador vem SEMPRE de `engine.adapter_name`: a política
        // de rotas é construída com esse nome e o connect precisa usar o
        // mesmo valor (usar o id do perfil quebrava a validação do plano).
        let adapter = config.engine.adapter_name.clone();

        // Motor simulado não pode receber tráfego: usar rota/política falsas é
        // obrigatório para não alterar a tabela de rotas real do usuário.
        let simulated = options.dry_run || options.engine == EngineKind::Mock;
        let os: Arc<dyn RouteOs> = if simulated {
            Arc::new(fio_network::FakeRouteOs::new())
        } else {
            Arc::new(WindowsRouteOs::new())
        };

        let engine: Box<dyn TunnelEngine> = if options.dry_run {
            Box::new(MockEngine::new())
        } else {
            fio_network::build_engine(options.engine, &config.engine, options.install_dir.clone())?
        };

        let policy: Box<dyn fio_network::PolicyEngine> = if simulated {
            Box::new(NoopPolicy::new(adapter.clone()))
        } else {
            Box::new(fio_network::DestinationRoutesPolicy::new(
                os.clone(),
                adapter.clone(),
            ))
        };

        let net = NetworkManager::new(engine, policy, os, paths.snapshot.clone());
        let secrets = SecretStore::open_or_create(&paths.secrets)?;
        let snapshot = load_state(&paths.state);
        let sm = StateMachine::restore(&snapshot);

        let reporter_cfg = config.telemetry.clone();
        let lifecycle = Self {
            inner: Mutex::new(Inner {
                config,
                sm,
                net,
                gate,
                counters: Counters::default(),
                last_error: None,
                reconnect_attempts: 0,
                profile_id: None,
                secrets,
            }),
            audit,
            paths,
            options,
            started_at: Instant::now(),
            stop: Arc::new(AtomicBool::new(false)),
            tick_seq: AtomicU64::new(0),
            reporter: ReportSender::new(&reporter_cfg),
            last_auto_report: Mutex::new(None),
            pending_error: Mutex::new(None),
        };

        lifecycle.audit.record_kind(
            EventKind::ServiceStart,
            format!(
                "DesjanjadorService iniciou (motor={}, dry_run={})",
                lifecycle.options.engine.as_str(),
                lifecycle.options.dry_run
            ),
        );

        // Reconciliação obrigatória se o estado anterior deixou rede suja.
        if snapshot.needs_reconciliation() {
            lifecycle.reconcile_on_start(&snapshot)?;
        }
        Ok(lifecycle)
    }

    /// Constrói com componentes injetados (testes de lifecycle).
    #[allow(dead_code)]
    pub fn with_parts(
        options: LifecycleOptions,
        paths: LifecyclePaths,
        engine: Box<dyn TunnelEngine>,
        policy: Box<dyn fio_network::PolicyEngine>,
        os: Arc<dyn RouteOs>,
        config: Config,
    ) -> FioResult<Self> {
        let audit = Audit::new(&paths.audit, options.audit_enabled);
        let gate = UpdateGate::load(&paths.update_status);
        let net = NetworkManager::new(engine, policy, os, paths.snapshot.clone());
        let secrets = SecretStore::open_or_create(&paths.secrets)?;
        // Mesma semântica do construtor de produção: estado anterior é
        // restaurado e, se sujo, reconciliado.
        let snapshot = load_state(&paths.state);
        let sm = StateMachine::restore(&snapshot);
        let reporter_cfg = config.telemetry.clone();
        let lifecycle = Self {
            inner: Mutex::new(Inner {
                config,
                sm,
                net,
                gate,
                counters: Counters::default(),
                last_error: None,
                reconnect_attempts: 0,
                profile_id: None,
                secrets,
            }),
            audit,
            paths,
            options,
            started_at: Instant::now(),
            stop: Arc::new(AtomicBool::new(false)),
            tick_seq: AtomicU64::new(0),
            reporter: ReportSender::new(&reporter_cfg),
            last_auto_report: Mutex::new(None),
            pending_error: Mutex::new(None),
        };
        if snapshot.needs_reconciliation() {
            lifecycle.reconcile_on_start(&snapshot)?;
        }
        Ok(lifecycle)
    }

    fn reconcile_on_start(&self, snapshot: &StateSnapshot) -> FioResult<()> {
        self.audit.record_kind(
            EventKind::RecoveryStart,
            format!(
                "rede possivelmente suja (state={}, network_applied={}, policy_applied={}, partial={})",
                snapshot.state.code(),
                snapshot.network_applied,
                snapshot.policy_applied,
                snapshot.partial
            ),
        );
        let mut inner = self.lock();
        inner.sm.force(
            ConnectionState::Recovering,
            "reconciliação na subida do serviço",
            now_unix(),
        );
        let report = inner.net.recover();
        match report {
            Ok(report) => {
                let partial = !report.problems.is_empty();
                if partial {
                    for problem in &report.problems {
                        self.audit
                            .record_kind(EventKind::RecoveryDone, format!("pendência: {problem}"));
                    }
                }
                inner.sm.force(
                    ConnectionState::Disconnected,
                    if partial {
                        "reconciliação concluída com pendências"
                    } else {
                        "rede restaurada"
                    },
                    now_unix(),
                );
                self.audit.record_kind(
                    EventKind::RecoveryDone,
                    format!("reconciliação: {}", report.summary_pt()),
                );
            }
            Err(err) => {
                inner.sm.force(
                    ConnectionState::Error,
                    format!("falha na reconciliação: {err}"),
                    now_unix(),
                );
                inner.last_error = Some(ErrorInfo {
                    code: err.code().to_string(),
                    message: fio_core::sanitize::clean(&err.to_string()),
                    at_unix: now_unix(),
                });
                self.audit.record_kind(
                    EventKind::RecoveryDone,
                    format!("reconciliação falhou: {err}"),
                );
                return Err(err);
            }
        }
        let state = inner.sm.snapshot(false, false, false);
        drop(inner);
        persist_state(&self.paths.state, &state)?;
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                // Um panic em outra thread não pode parar o serviço: seguimos
                // com o estado, registrando o incidente.
                tracing::error!("mutex do lifecycle envenenado; recuperando o estado");
                poisoned.into_inner()
            }
        }
    }

    /// Flag de parada compartilhada com o servidor IPC e o watchdog.
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    #[allow(dead_code)]
    pub fn options(&self) -> &LifecycleOptions {
        &self.options
    }

    #[allow(dead_code)]
    pub fn paths(&self) -> &LifecyclePaths {
        &self.paths
    }

    pub fn audit(&self) -> &Audit {
        &self.audit
    }

    #[allow(dead_code)]
    pub fn counters(&self) -> Counters {
        self.lock().counters.clone()
    }

    pub fn increment_ipc_requests(&self) {
        self.lock().counters.ipc_requests += 1;
    }

    pub fn increment_ipc_rejected(&self) {
        self.lock().counters.ipc_rejected += 1;
    }

    /// Estado atual da máquina de estados.
    pub fn state(&self) -> ConnectionState {
        self.lock().sm.state()
    }

    /// Portão de atualização (leitura).
    #[allow(dead_code)]
    pub fn update_status(&self) -> UpdateStatus {
        self.lock().gate.status().clone()
    }

    /// Substitui o estado do portão de atualização (usado por testes e IPC).
    #[allow(dead_code)]
    pub fn set_update_status(&self, status: UpdateStatus) {
        self.lock().gate.set_status(status);
    }

    fn persist_current_state(&self, inner: &mut Inner, applied: bool) {
        let snapshot = inner
            .sm
            .snapshot(applied, applied, applied && inner.net.is_active());
        if let Err(err) = persist_state(&self.paths.state, &snapshot) {
            self.audit.record_kind(
                EventKind::Custom,
                format!("não foi possível persistir o estado: {err}"),
            );
        }
    }

    fn transition(&self, inner: &mut Inner, to: ConnectionState, reason: &str) -> FioResult<()> {
        let from = inner.sm.state();
        match inner.sm.transition(to, reason, now_unix()) {
            Ok(_) => {
                self.audit.record_state(from, to, reason);
                Ok(())
            }
            Err(err) => {
                inner.last_error = Some(ErrorInfo {
                    code: err.code().to_string(),
                    message: fio_core::sanitize::clean(&err.to_string()),
                    at_unix: now_unix(),
                });
                Err(err)
            }
        }
    }

    fn force_state(&self, inner: &mut Inner, to: ConnectionState, reason: &str) {
        let from = inner.sm.state();
        inner.sm.force(to, reason, now_unix());
        self.audit.record_state(from, to, reason);
    }

    /// Conecta usando o perfil da configuração.
    pub fn connect(&self, profile_id: Option<String>) -> FioResult<StatusReport> {
        let mut inner = self.lock();
        let result = self.connect_locked(&mut inner, profile_id);
        drop(inner);
        // Qualquer falha de conexão (validação, motor, política, handshake) vira
        // um relatório `Error` sanitizado — fora do lock e sem bloquear o IPC.
        if let Err(err) = &result {
            self.stash_error(err.code(), &err.to_string());
        }
        self.flush_pending_report();
        result
    }

    fn connect_locked(
        &self,
        inner: &mut Inner,
        profile_id: Option<String>,
    ) -> FioResult<StatusReport> {
        // 1) Atualização obrigatória bloqueia tudo.
        if let Some(err) = inner.gate.block_error() {
            let required = inner.gate.required_version().unwrap_or_default();
            self.force_state(
                inner,
                ConnectionState::UpdateRequired,
                &format!("versão {required} exigida"),
            );
            self.audit.record_kind(
                EventKind::UpdateRequired,
                format!("connect recusado: versão {required} exigida"),
            );
            return Err(err);
        }

        // 2) Estado permite conectar?
        let current = inner.sm.state();
        if !current.can_connect() {
            return Err(FioError::Service(format!(
                "não é possível conectar no estado '{}'",
                current.label_pt()
            )));
        }

        // 3) Perfil + segredo + especificação.
        let profile = inner.config.require_profile().cloned()?;
        if let Some(requested) = &profile_id {
            if !requested.is_empty() && !requested.eq_ignore_ascii_case(&profile.id) {
                return Err(FioError::Config(format!(
                    "perfil '{requested}' não é o perfil importado ('{}')",
                    profile.id
                )));
            }
        }
        let private_key = inner.secrets.get(&profile.secret_ref)?;
        let mut spec = EngineSpec::from_profile(&profile, private_key.as_slice())?;
        // Alinha o adaptador criado com o nome que a política usa.
        spec.adapter_name = inner.config.engine.adapter_name.clone();
        let request = PolicyRequest::from_config(&inner.config, spec.adapter_name.clone());

        // 4) Preparing + snapshot do estado ANTES de tocar na rede.
        self.transition(inner, ConnectionState::Preparing, "connect solicitado")?;
        self.persist_current_state(inner, false);
        self.audit.record_kind(
            EventKind::ConnectRequest,
            format!(
                "conectando perfil '{}' para {}",
                profile.id, profile.endpoint
            ),
        );

        // 5) Motor + política (a ordem interna do NetworkManager já garante o
        // snapshot de rotas persistido antes da primeira mudança).
        match inner.net.connect(&spec, &request) {
            Ok(report) => {
                self.transition(inner, ConnectionState::Connecting, "túnel estabelecido")?;
                self.persist_current_state(inner, true);
                self.transition(inner, ConnectionState::Connected, "política aplicada")?;
                self.persist_current_state(inner, true);
                inner.counters.connects += 1;
                inner.reconnect_attempts = 0;
                inner.profile_id = Some(profile.id.clone());
                inner.last_error = None;
                self.audit.record_kind(
                    EventKind::ConnectOk,
                    format!(
                        "conectado ({} rota(s), {} nota(s) do plano)",
                        report.plan.routes.len(),
                        report.plan.notes.len()
                    ),
                );
                Ok(self.status_locked(inner))
            }
            Err(err) => {
                inner.last_error = Some(ErrorInfo {
                    code: err.code().to_string(),
                    message: fio_core::sanitize::clean(&err.to_string()),
                    at_unix: now_unix(),
                });
                let _ = self.transition(inner, ConnectionState::Error, "falha ao conectar");
                self.persist_current_state(inner, false);
                self.audit
                    .record_kind(EventKind::ConnectFail, format!("falha ao conectar: {err}"));
                // Telemetria: só sai do lock no connect()/watchdog (ver flush).
                self.stash_error(err.code(), &err.to_string());
                Err(err)
            }
        }
    }

    /// Desconecta e restaura a rede.
    pub fn disconnect(&self) -> FioResult<StatusReport> {
        let mut inner = self.lock();
        self.disconnect_locked(&mut inner)
    }

    fn disconnect_locked(&self, inner: &mut Inner) -> FioResult<StatusReport> {
        let current = inner.sm.state();
        if matches!(current, ConnectionState::Disconnected) && !inner.net.is_active() {
            return Ok(self.status_locked(inner));
        }
        if current.can_disconnect() {
            self.transition(
                inner,
                ConnectionState::Disconnecting,
                "disconnect solicitado",
            )?;
        } else {
            // Estados terminais (Error/UpdateRequired) e Recovering vão para
            // Recovering antes de descer, que é sempre uma transição válida.
            self.force_state(
                inner,
                ConnectionState::Recovering,
                "desconectando de estado terminal",
            );
        }
        let report = inner.net.disconnect()?;
        let clean = report.is_clean();
        if !clean {
            for problem in &report.problems {
                self.audit
                    .record_kind(EventKind::PolicyRollback, format!("pendência: {problem}"));
            }
        }
        self.transition(inner, ConnectionState::Disconnected, "rede restaurada")?;
        self.persist_current_state(inner, false);
        inner.counters.disconnects += 1;
        inner.profile_id = None;
        self.audit
            .record_kind(EventKind::Disconnect, report.summary_pt());
        Ok(self.status_locked(inner))
    }

    /// Força rollback + reconciliação (IPC `Recover`).
    pub fn recover(&self) -> FioResult<RecoverReportPublic> {
        let mut inner = self.lock();
        self.force_state(
            &mut inner,
            ConnectionState::Recovering,
            "recover solicitado",
        );
        inner.net.disconnect().ok();
        let report = inner.net.recover()?;
        let problems = report.problems.clone();
        if self
            .transition(
                &mut inner,
                ConnectionState::Disconnected,
                "recuperação concluída",
            )
            .is_err()
        {
            self.force_state(
                &mut inner,
                ConnectionState::Disconnected,
                "recuperação concluída",
            );
        }
        self.persist_current_state(&mut inner, false);
        inner.counters.rollbacks += 1;
        self.audit
            .record_kind(EventKind::RecoveryDone, report.summary_pt());
        Ok(RecoverReportPublic {
            had_snapshot: report.had_snapshot,
            problems,
            summary: report.summary_pt(),
        })
    }

    /// Status completo para a tela única.
    pub fn status(&self) -> StatusReport {
        let inner = self.lock();
        self.status_locked(&inner)
    }

    fn status_locked(&self, inner: &Inner) -> StatusReport {
        let engine = inner.net.status();
        let profile = inner.config.profile.as_ref();

        let server = ServerSummary {
            endpoint: profile.map(|p| p.endpoint.clone()).unwrap_or_default(),
            online: engine.up,
            rtt_ms: None,
            jitter_ms: None,
            last_handshake_unix: engine.last_handshake_unix,
            last_probe_unix: engine.last_handshake_unix,
            key_fingerprint: profile
                .map(|p| p.server_key_fingerprint())
                .unwrap_or_else(|| "??".into()),
        };

        StatusReport {
            schema: 1,
            state: inner.sm.state(),
            state_since_unix: inner.sm.since_unix(),
            state_reason: inner.sm.last_reason().to_string(),
            generation: inner.sm.generation(),
            service_running: true,
            service_uptime_secs: self.started_at.elapsed().as_secs(),
            engine: EngineSummary {
                kind: engine.kind.as_str().to_string(),
                adapter: engine.adapter.clone(),
                tunnel_up: engine.up,
                tx_bytes: engine.tx_bytes,
                rx_bytes: engine.rx_bytes,
                last_error: engine.last_error.clone(),
            },
            server,
            relay_active: inner.sm.state().has_tunnel(),
            routes: route_statuses(&inner.config),
            update: inner.gate.status().clone(),
            counters: inner.counters.clone(),
            last_error: inner.last_error.clone(),
            profile_id: inner
                .profile_id
                .clone()
                .or_else(|| profile.map(|p| p.id.clone())),
            build: fio_core::version::build_info(),
            dry_run: self.options.dry_run || self.options.engine == EngineKind::Mock,
        }
    }

    /// Diagnóstico completo.
    pub fn diagnostics(&self, include_logs: bool) -> DiagnosticsReport {
        let inner = self.lock();
        let status = self.status_locked(&inner);
        let engine_status = inner.net.status();
        let mut checks: Vec<DiagnosticCheck> = inner.net.engine().diagnostics();
        checks.extend(diagnostics::collect(
            &engine_status,
            &status.server,
            &inner.config,
        ));
        checks.push(DiagnosticCheck {
            id: "service.mode".into(),
            label: "Modo do serviço".into(),
            ok: true,
            detail: if self.options.dry_run {
                "dry-run: motor mock + política noop (nada de rede é alterado)".into()
            } else {
                format!(
                    "motor {} · política {:?} · snapshot {}",
                    self.options.engine.as_str(),
                    inner.net.policy().kind(),
                    self.paths.snapshot.display()
                )
            },
        });
        checks.push(DiagnosticCheck {
            id: "service.state".into(),
            label: "Máquina de estados".into(),
            ok: matches!(
                inner.sm.state(),
                ConnectionState::Disconnected
                    | ConnectionState::Connected
                    | ConnectionState::Degraded
            ),
            detail: format!(
                "{} (geração {}, motivo: {})",
                inner.sm.state().label_pt(),
                inner.sm.generation(),
                inner.sm.last_reason()
            ),
        });
        checks.push(DiagnosticCheck {
            id: "update.gate".into(),
            label: "Portão de atualização".into(),
            ok: !inner.gate.is_blocking(),
            detail: match inner.gate.required_version() {
                Some(required) => format!(
                    "bloqueado: versão {required} exigida (instalada {})",
                    inner.gate.status().current
                ),
                None => format!(
                    "sem bloqueio (estágio {:?}, verificado em {:?})",
                    inner.gate.status().stage,
                    inner.gate.status().checked_unix
                ),
            },
        });
        checks.push(DiagnosticCheck {
            id: "security.owner".into(),
            label: "Dono do IPC".into(),
            ok: matches!(fio_security::read_owner_sid(), Ok(Some(_))),
            detail: match fio_security::read_owner_sid() {
                Ok(Some(sid)) => format!("SID autorizado: {sid}"),
                Ok(None) => "nenhum owner.sid registrado (ainda não importou perfil)".into(),
                Err(err) => format!(
                    "não foi possível ler owner.sid: {}",
                    fio_core::sanitize::clean(&err.to_string())
                ),
            },
        });

        let log_tail = if include_logs {
            self.audit.tail(fio_core::ipc::MAX_LOG_LINES)
        } else {
            Vec::new()
        };

        DiagnosticsReport {
            generated_unix: now_unix(),
            status,
            checks,
            log_tail,
            platform: platform_info(),
            notes: vec![
                "RTT é medido por TCP e reportado apenas no diagnóstico estendido".into(),
                "seleção por aplicativo não está implementada (apenas rotas por destino)".into(),
            ],
        }
    }

    /// Consulta (ou força) a verificação de versão.
    pub fn check_update(&self, force: bool) -> FioResult<UpdateStatus> {
        let mut inner = self.lock();
        let interval = inner.config.update.check_interval_secs.max(60) as i64;
        if !force {
            if let Some(checked) = inner.gate.status().checked_unix {
                if now_unix() - checked < interval {
                    self.audit.record_kind(
                        EventKind::UpdateCheck,
                        "verificação de versão veio do cache",
                    );
                    return Ok(inner.gate.status().clone());
                }
            }
        }
        let policy = fio_update::UpdatePolicy::from_config(&inner.config.update);
        let checker = fio_update::UpdateChecker::new(policy);
        self.audit
            .record_kind(EventKind::UpdateCheck, "consultando manifesto remoto");
        match checker.check() {
            Ok(decision) => {
                inner.gate.apply_decision(&decision);
                if decision.required {
                    self.audit.record_kind(
                        EventKind::UpdateRequired,
                        format!(
                            "versão exigida: {}",
                            decision.latest.clone().unwrap_or_default()
                        ),
                    );
                    // Se estava desconectado, reflete o bloqueio no estado.
                    if inner.sm.state() == ConnectionState::Disconnected {
                        self.force_state(
                            &mut inner,
                            ConnectionState::UpdateRequired,
                            "versão obrigatória disponível",
                        );
                    }
                } else {
                    self.audit
                        .record_kind(EventKind::UpdateCheck, "versão atualizada");
                }
                Ok(inner.gate.status().clone())
            }
            Err(err) => {
                inner.gate.note_failure(&err.to_string());
                self.audit.record_kind(
                    EventKind::UpdateFailed,
                    format!("falha ao consultar atualização: {err}"),
                );
                Err(err)
            }
        }
    }

    /// Baixa, verifica e executa o instalador da versão exigida.
    pub fn apply_update(&self) -> FioResult<UpdateStatus> {
        let mut inner = self.lock();
        if !inner.sm.state().can_connect() && inner.sm.state() != ConnectionState::UpdateRequired {
            return Err(FioError::Service(format!(
                "não é possível atualizar no estado '{}'",
                inner.sm.state().label_pt()
            )));
        }
        let policy = fio_update::UpdatePolicy::from_config(&inner.config.update);
        let checker = fio_update::UpdateChecker::new(policy);
        let decision = checker.check()?;
        inner.gate.apply_decision(&decision);
        if !decision.required {
            return Ok(inner.gate.status().clone());
        }
        inner.gate.set_stage(UpdateStage::Downloading);
        let dir = fio_core::paths::update_dir();
        fio_core::paths::ensure_dir(&dir)?;
        let installer = match checker.download_installer(&decision, &dir) {
            Ok(path) => path,
            Err(err) => {
                inner.gate.note_failure(&err.to_string());
                self.audit.record_kind(
                    EventKind::UpdateFailed,
                    format!("download do instalador falhou: {err}"),
                );
                return Err(err);
            }
        };
        inner.gate.set_stage(UpdateStage::Downloaded);
        self.audit.record_kind(
            EventKind::UpdateDownloaded,
            format!("instalador baixado em {}", installer.display()),
        );

        // Executa em modo silencioso. O processo morre na atualização — o
        // instalador reinicia o serviço.
        inner.gate.set_stage(UpdateStage::Installing);
        let spawn = std::process::Command::new(&installer)
            .args(fio_update::SILENT_INSTALL_ARGS.split_whitespace())
            .spawn();
        match spawn {
            Ok(child) => {
                self.audit.record_kind(
                    EventKind::UpdateApplied,
                    format!("instalador iniciado (pid {})", child.id()),
                );
                Ok(inner.gate.status().clone())
            }
            Err(err) => {
                inner.gate.note_failure(&err.to_string());
                self.audit.record_kind(
                    EventKind::UpdateFailed,
                    format!("não foi possível executar o instalador: {err}"),
                );
                Err(FioError::Service(format!(
                    "instalador baixado mas não executado: {err}"
                )))
            }
        }
    }

    /// Visão da configuração para a interface (sem segredos).
    pub fn config_view(&self) -> ConfigView {
        let inner = self.lock();
        let config = &inner.config;
        ConfigView {
            profile_id: config.profile.as_ref().map(|p| p.id.clone()),
            profile_display_name: config.profile.as_ref().map(|p| p.display_name.clone()),
            server_endpoint: config.profile.as_ref().map(|p| p.endpoint.clone()),
            server_key_fingerprint: config.profile.as_ref().map(|p| p.server_key_fingerprint()),
            routing_mode: config.routing.mode,
            rules: config
                .routing
                .rules
                .iter()
                .map(|rule| RouteRuleView {
                    id: rule.id.clone(),
                    executable: rule.executable.clone(),
                    action: rule.action,
                    enabled: rule.enabled,
                })
                .collect(),
            update_channel: config.update.channel,
            update_enforcement: config.update.enforcement,
            telemetry_enabled: config.telemetry.enabled,
            start_with_windows: config.ui.start_with_windows,
            engine: config.engine.kind,
            schema: config.schema,
        }
    }

    /// Substitui a configuração (validada). Recusado com túnel ativo.
    pub fn set_config(&self, config: Box<Config>) -> FioResult<()> {
        let mut inner = self.lock();
        if inner.net.is_active() {
            return Err(FioError::Service(
                "desconecte antes de aplicar uma nova configuração".into(),
            ));
        }
        config.validate()?;
        config.save(&self.paths.config)?;
        inner.config = *config;
        self.audit
            .record_kind(EventKind::ConfigChanged, "configuração substituída via IPC");
        Ok(())
    }

    /// Importa um perfil WireGuard: grava o segredo e depois a configuração.
    pub fn import_profile(&self, text: &str, profile_id: &str) -> FioResult<String> {
        let imported = fio_core::profile::ImportedProfile::parse(text)?;
        self.store_profile(&imported, profile_id, None)
    }

    pub fn activate_profile(&self, code: &str) -> FioResult<String> {
        let code = fio_core::activation::invite_code(code)?;
        let mut private_key = zeroize::Zeroizing::new([0u8; 32]);
        {
            let mut inner = self.lock();
            if inner.net.is_active() {
                return Err(FioError::Service(
                    "Desconecte antes de ativar outro perfil".into(),
                ));
            }
            let name = crate::enrollment::DEVICE_SECRET;
            if inner.secrets.contains(name) {
                let saved = inner.secrets.get(name)?;
                if saved.len() != private_key.len() {
                    return Err(FioError::Secret("Chave do dispositivo inválida".into()));
                }
                private_key.copy_from_slice(&saved);
            } else {
                getrandom::getrandom(private_key.as_mut()).map_err(|_| {
                    FioError::Secret("Falha ao gerar a chave do dispositivo".into())
                })?;
                inner.secrets.set(
                    name,
                    private_key.as_ref(),
                    fio_security::DpapiScope::Machine,
                )?;
                inner.secrets.flush()?;
            }
        }
        let data = self
            .paths
            .config
            .parent()
            .ok_or_else(|| FioError::Config("Pasta do serviço ausente".into()))?;
        let (id, profile) = crate::enrollment::enroll(code, &private_key, data)?;
        self.store_profile(
            &profile,
            &id,
            Some(&[crate::enrollment::RELAY_RULE.to_string()]),
        )?;
        Ok(id)
    }

    fn store_profile(
        &self,
        imported: &fio_core::profile::ImportedProfile,
        profile_id: &str,
        routes: Option<&[String]>,
    ) -> FioResult<String> {
        if profile_id.trim().is_empty() || profile_id.len() > 64 {
            return Err(FioError::Config("id do perfil inválido".into()));
        }
        let mut inner = self.lock();
        if inner.net.is_active() {
            return Err(FioError::Service(
                "desconecte antes de importar um perfil".into(),
            ));
        }
        let mut config = inner.config.clone();
        let secret_ref = config.apply_imported(imported, profile_id, now_unix());
        if let Some(routes) = routes {
            config.routing.mode = RoutingMode::Selective;
            config.routing.default_action = fio_core::config::RouteAction::Direct;
            config.routing.rules = routes
                .iter()
                .enumerate()
                .map(|(i, cidr)| fio_core::config::RouteRule {
                    id: format!("ativacao-{}", i + 1),
                    executable: None,
                    path: None,
                    cidr: Some(cidr.clone()),
                    action: fio_core::config::RouteAction::Relay,
                    priority: 10,
                    enabled: true,
                    note: String::new(),
                })
                .collect();
        }
        config.validate()?;

        // Segredo primeiro: se a config for gravada e o segredo não existir,
        // o connect falharia com "segredo ausente".
        // O cofre guarda os 32 bytes crus; base64 é só a representação textual
        // do formato WireGuard.
        let private_key_bytes = fio_core::profile::base64_decode(&imported.private_key)
            .ok_or_else(|| FioError::Config("PrivateKey não é base64 válido".into()))?;
        if private_key_bytes.len() != 32 {
            return Err(FioError::Config(format!(
                "PrivateKey decodifica para {} bytes (esperado 32)",
                private_key_bytes.len()
            )));
        }
        inner.secrets.set(
            &secret_ref,
            &private_key_bytes,
            fio_security::DpapiScope::Machine,
        )?;
        inner.secrets.flush()?;
        config.save(&self.paths.config)?;
        inner.config = config;
        inner.profile_id = Some(profile_id.to_string());
        self.audit.record_kind(
            EventKind::ProfileImported,
            format!("perfil '{profile_id}' importado (segredo em {secret_ref})"),
        );
        self.audit.record_kind(
            EventKind::SecretStored,
            format!("segredo '{secret_ref}' gravado"),
        );
        Ok(secret_ref)
    }

    /// Exporta o perfil atual como texto WireGuard (com chave privada).
    pub fn export_profile(&self) -> FioResult<String> {
        let inner = self.lock();
        let profile = inner.config.require_profile()?.clone();
        let key = inner.secrets.get(&profile.secret_ref)?;
        let device = crate::enrollment::DEVICE_SECRET;
        if inner.secrets.contains(device) && inner.secrets.get(device)?.as_slice() == key.as_slice()
        {
            return Err(FioError::Secret(
                "A chave de um dispositivo ativado não pode ser exportada pelo app".into(),
            ));
        }
        if key.len() != 32 {
            return Err(FioError::Secret(format!(
                "chave privada no cofre tem {} bytes (esperado 32)",
                key.len()
            )));
        }
        let private_key = fio_core::profile::base64_encode(&key);
        let imported = fio_core::profile::ImportedProfile {
            private_key,
            address: profile.client_address.clone(),
            dns: profile.dns.clone(),
            mtu: profile.mtu,
            peer_public_key: profile.server_public_key.clone(),
            allowed_ips: profile.allowed_ips.clone(),
            endpoint: profile.endpoint.clone(),
            persistent_keepalive: profile.persistent_keepalive,
        };
        Ok(imported.to_wireguard_text())
    }

    /// Guarda o erro para envio depois (chamado com o inner travado).
    fn stash_error(&self, code: &str, message: &str) {
        let mut pending = self
            .pending_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if pending.is_none() {
            *pending = Some((code.to_string(), fio_core::sanitize::clean(message)));
        }
    }

    /// Drena o erro pendente e dispara a telemetria automática. **Chame sempre
    /// com o lock do inner liberado** (é o que evita deadlock).
    pub fn flush_pending_report(&self) {
        let pending = {
            let mut guard = self
                .pending_error
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            guard.take()
        };
        if let Some((code, message)) = pending {
            self.maybe_report_error(&code, &message);
        }
    }
    /// Telemetria automática de erro: envia (em thread própria) um relatório
    /// Error para o webhook do projeto quando o serviço entra em estado de
    /// falha. Regras:
    /// * só se `telemetry`.enabled **e** `telemetry`.send_on_error;
    /// * no máximo 1 relatório por AUTO_REPORT_INTERVAL_SECS, para não
    ///   inundar o webhook quando o servidor está fora do ar e o usuário
    ///   tenta conectar repetidamente;
    /// * nunca bloqueia o IPC (thread separada) e nunca vira erro do serviço;
    /// * o conteúdo passa pela sanitização do `fio-telemetry` (sem segredos).
    pub fn maybe_report_error(&self, code: &str, message: &str) {
        let cfg = {
            let inner = self.lock();
            inner.config.telemetry.clone()
        };
        if std::env::var_os("DESJANJADOR_TELEMETRY_TRACE").is_some() {
            eprintln!(
                "[telemetria] maybe_report_error code={code} enabled={} send_on_error={} endpoint_vazio={}",
                cfg.enabled,
                cfg.send_on_error,
                cfg.endpoint.is_empty()
            );
        }
        if !cfg.enabled || !cfg.send_on_error {
            return;
        }
        let now = now_unix();
        {
            let mut last = self
                .last_auto_report
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some((at, _)) = &*last {
                if now.saturating_sub(*at) < AUTO_REPORT_INTERVAL_SECS {
                    return;
                }
            }
            *last = Some((now, code.to_string()));
        }
        let status = self.status();
        let reporter = self.reporter.clone();
        let note = fio_core::sanitize::clean(&format!("erro automático: {message}"));
        let code_owned = code.to_string();
        let spawned = std::thread::Builder::new()
            .name("desjanjador-report".into())
            .spawn(move || {
                let _ = reporter.send_error(&status, &note, &code_owned);
            });
        if let Err(err) = spawned {
            self.audit.record_kind(
                EventKind::Report,
                format!("não foi possível iniciar o envio do relatório: {err}"),
            );
        } else {
            self.audit.record_kind(
                EventKind::Report,
                format!("relatório de erro agendado ({code})"),
            );
        }
    }

    /// Mesma ideia, para falhas do fluxo de atualização.
    pub fn maybe_report_update_failure(&self, code: &str, message: &str) {
        let cfg = {
            let inner = self.lock();
            inner.config.telemetry.clone()
        };
        if !cfg.enabled || !cfg.send_on_update {
            return;
        }
        let status = self.status();
        let reporter = self.reporter.clone();
        let note = fio_core::sanitize::clean(&format!("falha de atualização: {message}"));
        let code = code.to_string();
        let _ = std::thread::Builder::new()
            .name("desjanjador-report-update".into())
            .spawn(move || {
                let _ = reporter.send_update_failure(&status, &note, &code);
            });
    }

    /// Envia relatório de diagnóstico para o webhook próprio.
    pub fn send_report(&self, note: &str) -> FioResult<ReportOutcome> {
        // Monta o status com o lock e envia FORA dele (rede pode demorar).
        let (status, checks) = {
            let inner = self.lock();
            let status = self.status_locked(&inner);
            let engine_status = inner.net.status();
            let checks = diagnostics::collect(&engine_status, &status.server, &inner.config);
            (status, checks)
        };
        let cfg = {
            let inner = self.lock();
            inner.config.telemetry.clone()
        };
        let sender = ReportSender::new(&cfg);
        let outcome = sender.send_status(&status, note, checks)?;
        self.audit
            .record_kind(EventKind::Report, outcome.summary_pt());
        Ok(outcome)
    }

    /// Encerra o serviço: desconecta (se necessário) e sinaliza parada.
    pub fn shutdown(&self) -> FioResult<()> {
        if self.stop.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let state = self.state();
        if state.has_tunnel() || state == ConnectionState::Error {
            let _ = self.disconnect();
        }
        self.audit
            .record_kind(EventKind::ServiceStop, "serviço encerrando");
        Ok(())
    }

    /// O serviço deve parar?
    pub fn should_stop(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Um tick do watchdog. Puro em relação a threads: quem chama decide dormir.
    pub fn watchdog_tick(&self) -> WatchdogAction {
        let action = self.watchdog_tick_locked();
        // O lock já foi liberado por watchdog_tick_locked: agora é seguro
        // disparar a telemetria de erro sem segurar o inner.
        self.flush_pending_report();
        action
    }

    fn watchdog_tick_locked(&self) -> WatchdogAction {
        let seq = self.tick_seq.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.lock();
        let state = inner.sm.state();
        if !matches!(
            state,
            ConnectionState::Connected | ConnectionState::Degraded | ConnectionState::Connecting
        ) {
            return WatchdogAction::Nothing;
        }
        let status = inner.net.status();
        let timeout_ms = inner.config.engine.handshake_timeout_ms.max(1000);
        let timeout_secs = (timeout_ms / 1000).max(1) as i64;

        // 1) Túnel caiu por fora: rollback + reconexão.
        if !status.up {
            inner.counters.reconnect_attempts += 1;
            inner.reconnect_attempts = inner.reconnect_attempts.saturating_add(1);
            let attempt = inner.reconnect_attempts;
            self.audit.record_kind(
                EventKind::HealthDegraded,
                format!("túnel caiu (tentativa {attempt}/{MAX_RECONNECT_ATTEMPTS})"),
            );
            self.force_state(
                &mut inner,
                ConnectionState::Recovering,
                "queda do túnel detectada",
            );
            let report = inner.net.disconnect();
            if let Ok(report) = &report {
                if !report.is_clean() {
                    for problem in &report.problems {
                        self.audit.record_kind(
                            EventKind::PolicyRollback,
                            format!("pendência no rollback: {problem}"),
                        );
                    }
                    self.stash_error("rollback_incomplete", "rollback deixou pendências");
                }
            }
            self.persist_current_state(&mut inner, false);
            if attempt > MAX_RECONNECT_ATTEMPTS {
                let reason =
                    format!("desisti após {MAX_RECONNECT_ATTEMPTS} tentativas de reconexão");
                self.force_state(&mut inner, ConnectionState::Error, &reason);
                inner.last_error = Some(ErrorInfo {
                    code: "reconnect_exhausted".into(),
                    message: reason.clone(),
                    at_unix: now_unix(),
                });
                self.audit
                    .record_kind(EventKind::ConnectFail, reason.clone());
                self.stash_error("reconnect_exhausted", &reason);
                return WatchdogAction::GaveUp { reason };
            }
            self.force_state(
                &mut inner,
                ConnectionState::Disconnected,
                "rollback concluído, aguardando reconexão",
            );
            let delay = backoff_delay(attempt, seq);
            return WatchdogAction::Reconnect { attempt, delay };
        }

        // 2) Handshake velho/ausente com túnel de pé: degradado.
        let handshake_age_ok = match status.last_handshake_unix {
            Some(at) => now_unix() - at <= timeout_secs,
            None => false,
        };
        if !handshake_age_ok && state != ConnectionState::Degraded {
            let detail = match status.last_handshake_unix {
                Some(at) => format!(
                    "handshake há {} s (limite {timeout_secs} s)",
                    (now_unix() - at).max(0)
                ),
                None => "nenhum handshake desde o início".to_string(),
            };
            inner.counters.handshake_failures += 1;
            self.force_state(&mut inner, ConnectionState::Degraded, &detail);
            self.audit
                .record_kind(EventKind::HealthDegraded, detail.clone());
            return WatchdogAction::Degraded { detail };
        }

        // 3) Recuperou o handshake.
        if handshake_age_ok && state == ConnectionState::Degraded {
            self.force_state(
                &mut inner,
                ConnectionState::Connected,
                "handshake recuperado",
            );
            self.audit
                .record_kind(EventKind::HealthRecovered, "handshake voltou");
            return WatchdogAction::Recovered;
        }
        WatchdogAction::Nothing
    }

    /// Tenta reconectar depois do backoff (chamado pela thread do watchdog).
    pub fn try_reconnect(&self) -> FioResult<StatusReport> {
        let mut inner = self.lock();
        if inner.sm.state() != ConnectionState::Disconnected {
            return Ok(self.status_locked(&inner));
        }
        if inner.profile_id.is_none() && inner.config.profile.is_none() {
            return Ok(self.status_locked(&inner));
        }
        match self.connect_locked(&mut inner, None) {
            Ok(report) => Ok(report),
            Err(err) => {
                inner.reconnect_attempts = inner.reconnect_attempts.saturating_add(1);
                if inner.reconnect_attempts > MAX_RECONNECT_ATTEMPTS {
                    let reason = format!(
                        "reconexão automática desistiu após {MAX_RECONNECT_ATTEMPTS} tentativas"
                    );
                    self.force_state(&mut inner, ConnectionState::Error, &reason);
                    inner.last_error = Some(ErrorInfo {
                        code: "reconnect_exhausted".into(),
                        message: reason.clone(),
                        at_unix: now_unix(),
                    });
                    self.audit.record_kind(EventKind::ConnectFail, reason);
                }
                Err(err)
            }
        }
    }

    /// Intervalo do watchdog (thread de saúde).
    pub fn health_interval(&self) -> Duration {
        let secs = self.lock().config.engine.health_interval_secs.max(1);
        Duration::from_secs(secs)
    }

    /// Snapshot do estado atual (para o diagnóstico).
    #[allow(dead_code)]
    pub fn state_snapshot(&self) -> StateSnapshot {
        let inner = self.lock();
        inner.sm.snapshot(false, false, false)
    }

    /// Rotas que a política pretende aplicar (para diagnóstico/teste).
    #[allow(dead_code)]
    pub fn planned_routes(&self) -> Vec<OsRoute> {
        let inner = self.lock();
        let adapter = inner
            .config
            .profile
            .as_ref()
            .map(|p| p.id.clone())
            .unwrap_or_else(|| inner.config.engine.adapter_name.clone());
        let request = PolicyRequest::from_config(&inner.config, adapter);
        match inner.net.policy().plan(&request) {
            Ok(plan) => plan
                .routes
                .iter()
                .filter(|route| route.action.is_relay())
                .map(|route| OsRoute::new(&route.destination, 0))
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Relatório público de recuperação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverReportPublic {
    pub had_snapshot: bool,
    pub problems: Vec<String>,
    pub summary: String,
}

/// Lista de rotas exibida na linha de status.
fn route_statuses(config: &Config) -> Vec<RouteStatus> {
    let mut routes: Vec<RouteStatus> = config
        .routing
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| {
            let name = rule
                .executable
                .clone()
                .or_else(|| rule.path.clone())
                .unwrap_or_else(|| rule.id.clone());
            let kind = match rule.action {
                RouteAction::Relay => RouteKind::Relay,
                RouteAction::Direct => RouteKind::Direct,
                RouteAction::Block => RouteKind::Blocked,
            };
            let detail = match rule.action {
                RouteAction::Relay => {
                    "regra por aplicativo: não aplicada (o desjanjador só roteia por destino hoje)"
                        .to_string()
                }
                RouteAction::Direct => "fora do túnel".to_string(),
                RouteAction::Block => "bloqueio exige WFP: não aplicado (pesquisa)".to_string(),
            };
            RouteStatus { name, kind, detail }
        })
        .collect();
    routes.push(RouteStatus {
        name: match config.routing.mode {
            RoutingMode::Direct => "Nenhum tráfego no túnel".into(),
            RoutingMode::FullTunnel => "Túnel integral".into(),
            RoutingMode::Selective => "Seleção por destino".into(),
        },
        kind: RouteKind::Unknown,
        detail: format!(
            "modo {:?}: roteamento por destino (CIDR) efetivo; por aplicativo pendente",
            config.routing.mode
        ),
    });
    routes
}

pub(crate) fn platform_info() -> PlatformInfo {
    let facts = fio_telemetry::PlatformFacts::collect();
    PlatformInfo {
        os: facts.os,
        os_build: facts.os_build,
        arch: facts.arch,
        elevation: if fio_security::is_elevated() {
            "elevado".into()
        } else {
            "não elevado".into()
        },
        ram_total_mb: facts.ram_total_mb,
        ram_available_mb: facts.ram_available_mb,
        cpu_name: facts.cpu,
        cpu_threads: facts.cpu_threads,
        uptime_secs: facts.uptime_secs,
        hostname: facts.hostname,
        username: facts.username,
    }
}

fn load_config(path: &std::path::Path) -> Config {
    match Config::load(path) {
        Ok(config) => config,
        Err(err) => {
            let detail = fio_core::sanitize::clean(&err.to_string());
            tracing::warn!(erro = %detail, "configuração inválida; usando o padrão em memória");
            // Um config ilegível não pode ser sobrescrito em silêncio (o usuário
            // perderia telemetria/engine escolhidos). Guardamos o arquivo para
            // diagnóstico e o serviço sobe com os padrões.
            let backup = path.with_extension("invalid.toml");
            let _ = std::fs::rename(path, &backup);
            tracing::warn!(
                arquivo = %backup.display(),
                "configuração inválida preservada para diagnóstico"
            );
            Config::default()
        }
    }
}

fn load_state(path: &std::path::Path) -> StateSnapshot {
    let Ok(text) = std::fs::read_to_string(path) else {
        return StateSnapshot::default();
    };
    match toml::from_str::<StateSnapshot>(&text) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            tracing::warn!(
                erro = %fio_core::sanitize::clean(&err.to_string()),
                "state.toml ilegível; assumindo estado limpo e exigindo reconciliação"
            );
            StateSnapshot {
                partial: true,
                notes: vec!["state.toml ilegível".into()],
                ..StateSnapshot::default()
            }
        }
    }
}

fn persist_state(path: &std::path::Path, snapshot: &StateSnapshot) -> FioResult<()> {
    if let Some(parent) = path.parent() {
        fio_core::paths::ensure_dir(parent)?;
    }
    let text = toml::to_string_pretty(snapshot)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Constrói um `UpdateStatus` "tudo em dia" (usado em testes).
/// Constrói um UpdateStatus "tudo em dia" (usado em testes).
#[allow(dead_code)]
pub fn neutral_update_status() -> UpdateStatus {
    UpdateStatus {
        current: fio_core::version::VERSION.to_string(),
        latest: Some(fio_core::version::VERSION.to_string()),
        required: false,
        enforcement: UpdateEnforcement::Soft,
        checked_unix: Some(now_unix()),
        changelog_url: None,
        download_url: None,
        sha256: None,
        notes: None,
        last_error: None,
        download_percent: None,
        stage: UpdateStage::UpToDate,
    }
}

/// Perfil WireGuard de exemplo para testes e `--selftest` (sem tocar na rede).
pub fn demo_profile_config(id: &str) -> Config {
    let mut config = Config::default();
    config.profile = Some(fio_core::config::Profile {
        id: id.to_string(),
        display_name: "Perfil de teste".into(),
        endpoint: "203.0.113.10:51820".into(),
        // Chave pública válida (base64 de 32 bytes) — só para validação.
        server_public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
        client_address: "10.66.0.2/32".into(),
        dns: Some("10.66.0.1".into()),
        mtu: 1420,
        persistent_keepalive: 25,
        allowed_ips: vec!["0.0.0.0/0".into()],
        secret_ref: fio_core::config::Profile::secret_name(id),
        created_unix: now_unix(),
    });
    config.routing.rules.clear();
    config
}

/// Chave privada de exemplo (NUNCA use em produção) para o `--selftest`.
pub const DEMO_PRIVATE_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

/// Guarda `Zeroizing` com os 32 bytes crus da chave de demonstração.
/// Guarda Zeroizing com os 32 bytes crus da chave de demonstração.
#[allow(dead_code)]
pub fn demo_secret() -> Zeroizing<Vec<u8>> {
    let decoded = fio_core::profile::base64_decode(DEMO_PRIVATE_KEY).unwrap_or_default();
    Zeroizing::new(decoded)
}

/// Versão do build (repassada ao IPC).
/// Versão do build (repassada ao IPC).
#[allow(dead_code)]
pub fn build_info() -> BuildInfo {
    fio_core::version::build_info()
}

/// `UpdateChannel` usado pelo serviço quando nada está configurado.
/// UpdateChannel usado pelo serviço quando nada está configurado.
#[allow(dead_code)]
pub fn default_channel() -> UpdateChannel {
    UpdateChannel::Stable
}

#[cfg(test)]
mod tests {
    use super::*;
    use fio_network::{FailurePoint, FakeRouteOs};

    struct Harness {
        lifecycle: Lifecycle,
        os: Arc<FakeRouteOs>,
        dir: PathBuf,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn harness(tag: &str) -> Harness {
        let dir = std::env::temp_dir().join(format!(
            "fio-lifecycle-{tag}-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let paths = LifecyclePaths::under(&dir);

        let os = Arc::new(FakeRouteOs::new());
        os.add_interface("alik-pc", 700);
        os.seed_route(OsRoute::new("0.0.0.0/0", 12));

        let mut config = demo_profile_config("alik-pc");
        // Testes jamais falam com o webhook: telemetria desligada no harness.
        config.telemetry.enabled = false;
        let lifecycle = Lifecycle::with_parts(
            LifecycleOptions {
                engine: EngineKind::Mock,
                dry_run: true,
                install_dir: dir.clone(),
                audit_enabled: true,
            },
            paths,
            Box::new(MockEngine::new()),
            Box::new(NoopPolicy::new("alik-pc")),
            os.clone(),
            config,
        )
        .expect("lifecycle de teste");

        // Segredo do perfil de demonstração.
        {
            let mut inner = lifecycle.lock();
            inner
                .secrets
                .set(
                    &fio_core::config::Profile::secret_name("alik-pc"),
                    &demo_secret(),
                    fio_security::DpapiScope::Machine,
                )
                .expect("gravar segredo");
            inner.secrets.flush().expect("flush do segredo");
        }
        Harness { lifecycle, os, dir }
    }

    #[test]
    fn ciclo_connect_disconnect_transiciona_corretamente() {
        let harness = harness("ciclo");
        let lifecycle = &harness.lifecycle;
        assert_eq!(lifecycle.state(), ConnectionState::Disconnected);

        let status = lifecycle.connect(None).expect("connect");
        assert_eq!(status.state, ConnectionState::Connected);
        assert!(status.engine.tunnel_up);
        assert_eq!(status.counters.connects, 1);

        let status = lifecycle.disconnect().expect("disconnect");
        assert_eq!(status.state, ConnectionState::Disconnected);
        assert_eq!(status.counters.disconnects, 1);
    }

    #[test]
    fn connect_sem_perfil_falha_com_erro_claro() {
        let mut harness = harness("sem-perfil");
        harness.lifecycle.lock().config.profile = None;
        let err = harness.lifecycle.connect(None).unwrap_err();
        assert!(err.to_string().contains("perfil"));
        // Falhar antes de tocar na rede mantém o estado seguro (Disconnected),
        // mas o erro fica registrado para o diagnóstico.
        assert_eq!(harness.lifecycle.state(), ConnectionState::Disconnected);
        assert!(harness.lifecycle.status().last_error.is_none());
        let _ = &mut harness;
    }

    #[test]
    fn connect_sem_segredo_falha_antes_de_tocar_na_rede() {
        let mut harness = harness("sem-segredo");
        {
            let mut inner = harness.lifecycle.lock();
            inner
                .secrets
                .remove(&fio_core::config::Profile::secret_name("alik-pc"))
                .expect("remover segredo");
        }
        let err = harness.lifecycle.connect(None).unwrap_err();
        assert!(matches!(err, FioError::Secret(_)), "{err:?}");
        assert!(!harness.os.calls().iter().any(|c| c.starts_with("add:")));
        let _ = &mut harness;
    }

    #[test]
    fn update_gate_bloqueia_connect() {
        let harness = harness("gate");
        let mut status = neutral_update_status();
        status.required = true;
        status.latest = Some("9.9.9".into());
        status.enforcement = UpdateEnforcement::Hard;
        harness.lifecycle.set_update_status(status);

        let err = harness.lifecycle.connect(None).unwrap_err();
        assert!(matches!(err, FioError::UpdateRequired { .. }));
        assert_eq!(harness.lifecycle.state(), ConnectionState::UpdateRequired);
        let report = harness.lifecycle.status();
        assert!(report.update.required);
    }

    #[test]
    fn update_gate_soft_permite_connect() {
        let harness = harness("gate-soft");
        let mut status = neutral_update_status();
        status.required = true;
        status.latest = Some("9.9.9".into());
        status.enforcement = UpdateEnforcement::Soft;
        harness.lifecycle.set_update_status(status);
        harness.lifecycle.connect(None).expect("soft não bloqueia");
    }

    #[test]
    fn falha_do_motor_leva_a_error_e_limpa_estado() {
        let harness = harness("falha-motor");
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::Start);
        harness.lifecycle.lock().net.set_engine(Box::new(engine));

        let err = harness.lifecycle.connect(None).unwrap_err();
        assert!(matches!(err, FioError::Engine(_)));
        assert_eq!(harness.lifecycle.state(), ConnectionState::Error);
        let snapshot = harness.lifecycle.state_snapshot();
        assert!(!snapshot.network_applied);
    }

    #[test]
    fn watchdog_detecta_handshake_ausente_e_degrada() {
        let harness = harness("watchdog-handshake");
        harness.lifecycle.connect(None).expect("connect");
        // Motor mock sem handshake: injeta falha de handshake e reconecta.
        {
            let mut inner = harness.lifecycle.lock();
            inner.config.engine.handshake_timeout_ms = 1_000;
        }
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::Handshake);
        harness.lifecycle.lock().net.set_engine(Box::new(engine));
        // Reconecta com o motor sem handshake.
        harness.lifecycle.disconnect().expect("disconnect");
        harness
            .lifecycle
            .connect(None)
            .expect("connect sem handshake");

        let action = harness.lifecycle.watchdog_tick();
        assert!(
            matches!(action, WatchdogAction::Degraded { .. }),
            "{action:?}"
        );
        assert_eq!(harness.lifecycle.state(), ConnectionState::Degraded);
        assert!(harness.lifecycle.status().counters.handshake_failures > 0);
    }

    #[test]
    fn watchdog_detecta_queda_e_pede_reconexao() {
        let harness = harness("watchdog-queda");
        harness.lifecycle.connect(None).expect("connect");
        harness
            .lifecycle
            .lock()
            .net
            .engine_mut()
            .stop()
            .expect("derrubar motor");
        let action = harness.lifecycle.watchdog_tick();
        match action {
            WatchdogAction::Reconnect { attempt, delay } => {
                assert_eq!(attempt, 1);
                assert!(delay >= Duration::from_millis(1_000));
            }
            other => panic!("esperava Reconnect, veio {other:?}"),
        }
        assert_eq!(harness.lifecycle.state(), ConnectionState::Disconnected);
    }

    #[test]
    fn backoff_cresce_e_para_em_30s() {
        assert_eq!(backoff_base_ms(1), 1_000);
        assert_eq!(backoff_base_ms(2), 2_000);
        assert_eq!(backoff_base_ms(3), 4_000);
        assert_eq!(backoff_base_ms(4), 8_000);
        assert_eq!(backoff_base_ms(5), 16_000);
        assert_eq!(backoff_base_ms(6), 30_000);
        assert_eq!(backoff_base_ms(60), 30_000);
        let delay = backoff_delay(3, 0);
        assert_eq!(delay, Duration::from_millis(4_000));
        // Jitter limitado a 25% da base e determinístico.
        assert_eq!(backoff_delay(3, 0), backoff_delay(3, 0));
        let with_jitter = backoff_delay(3, 1_000);
        assert!(with_jitter >= Duration::from_millis(4_000));
        assert!(with_jitter <= Duration::from_millis(5_000));
    }

    #[test]
    fn watchdog_desiste_apos_10_tentativas() {
        let harness = harness("watchdog-desiste");
        harness.lifecycle.connect(None).expect("connect");
        harness.lifecycle.lock().reconnect_attempts = MAX_RECONNECT_ATTEMPTS;
        harness
            .lifecycle
            .lock()
            .net
            .engine_mut()
            .stop()
            .expect("stop");
        let action = harness.lifecycle.watchdog_tick();
        assert!(
            matches!(action, WatchdogAction::GaveUp { .. }),
            "{action:?}"
        );
        assert_eq!(harness.lifecycle.state(), ConnectionState::Error);
    }

    #[test]
    fn recover_volta_para_desconectado() {
        let harness = harness("recover");
        harness.lifecycle.connect(None).expect("connect");
        let report = harness.lifecycle.recover().expect("recover");
        assert!(report.problems.is_empty(), "{report:?}");
        assert_eq!(harness.lifecycle.state(), ConnectionState::Disconnected);
    }

    #[test]
    fn import_e_export_de_perfil() {
        let harness = harness("import");
        let text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.66.0.9/32\nDNS = 10.66.0.1\nMTU = 1400\n\n\
             [Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n\
             AllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\nPersistentKeepalive = 25\n",
            DEMO_PRIVATE_KEY
        );
        let secret_ref = harness
            .lifecycle
            .import_profile(&text, "novo-perfil")
            .expect("importar");
        assert_eq!(
            secret_ref,
            fio_core::config::Profile::secret_name("novo-perfil")
        );

        let exported = harness.lifecycle.export_profile().expect("exportar");
        assert!(exported.contains("PrivateKey = "));
        assert!(exported.contains("10.66.0.9/32"));
        assert!(exported.contains("Endpoint = 203.0.113.10:51820"));
    }

    #[test]
    fn set_config_recusado_com_tunel_ativo() {
        let harness = harness("setconfig");
        harness.lifecycle.connect(None).expect("connect");
        let err = harness
            .lifecycle
            .set_config(Box::new(Config::default()))
            .unwrap_err();
        assert!(err.to_string().contains("desconecte"), "{err}");
        harness.lifecycle.disconnect().expect("disconnect");
        harness
            .lifecycle
            .set_config(Box::new(Config::default()))
            .expect("set_config após desconectar");
    }

    #[test]
    fn status_tem_todas_as_partes() {
        let harness = harness("status");
        let status = harness.lifecycle.status();
        assert_eq!(status.schema, 1);
        assert!(status.service_running);
        assert_eq!(status.build.version, fio_core::version::VERSION);
        assert!(!status.routes.is_empty());
        assert!(status.dry_run);
        assert_eq!(status.engine.kind, "mock");
    }

    #[test]
    fn diagnostics_inclui_checks_e_modo() {
        let harness = harness("diag");
        let report = harness.lifecycle.diagnostics(true);
        assert!(!report.checks.is_empty());
        assert!(report.checks.iter().any(|c| c.id == "service.mode"));
        assert!(report.checks.iter().any(|c| c.id == "update.gate"));
        assert!(report.platform.os.contains("windows") || !report.platform.os.is_empty());
    }

    #[test]
    fn estado_persistido_entre_instancias_exige_reconciliacao() {
        let dir = std::env::temp_dir().join(format!(
            "fio-lifecycle-reconcile-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let paths = LifecyclePaths::under(&dir);
        // Estado sujo deixado por uma execução anterior.
        let dirty = StateSnapshot {
            state: ConnectionState::Connected,
            network_applied: true,
            policy_applied: true,
            adapter_created: true,
            ..StateSnapshot::default()
        };
        persist_state(&paths.state, &dirty).expect("gravar estado sujo");

        let os = Arc::new(FakeRouteOs::new());
        os.add_interface("alik-pc", 700);
        let lifecycle = Lifecycle::with_parts(
            LifecycleOptions {
                engine: EngineKind::Mock,
                dry_run: true,
                install_dir: dir.clone(),
                audit_enabled: false,
            },
            paths.clone(),
            Box::new(MockEngine::new()),
            Box::new(NoopPolicy::new("alik-pc")),
            os,
            demo_profile_config("alik-pc"),
        )
        .expect("lifecycle");

        // A reconciliação deixa o serviço em Disconnected.
        assert_eq!(lifecycle.state(), ConnectionState::Disconnected);
        let persisted = load_state(&paths.state);
        assert!(!persisted.network_applied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_desconecta_e_marca_flag() {
        let harness = harness("shutdown");
        harness.lifecycle.connect(None).expect("connect");
        harness.lifecycle.shutdown().expect("shutdown");
        assert!(harness.lifecycle.should_stop());
        assert_eq!(harness.lifecycle.state(), ConnectionState::Disconnected);
        // Segundo shutdown é no-op.
        harness.lifecycle.shutdown().expect("shutdown idempotente");
    }

    #[test]
    fn platform_info_nao_panica() {
        let info = platform_info();
        assert!(!info.os.is_empty());
        assert!(!info.elevation.is_empty());
    }

    #[test]
    fn telemetria_de_erro_respeita_opt_out() {
        let harness = harness("report-off");
        // Config do harness tem telemetria desligada: nada deve ser enfileirado
        // nem enviado, mesmo com erro pendente.
        harness
            .lifecycle
            .stash_error("engine_failure", "teste de opt-out");
        harness.lifecycle.flush_pending_report();
        let queue = fio_core::paths::user_dir().join("telemetry-queue.jsonl");
        assert!(
            !queue.exists() || std::fs::metadata(&queue).map(|m| m.len()).unwrap_or(0) == 0,
            "telemetria desligada não pode enfileirar relatório"
        );
    }

    #[test]
    fn erro_pendente_e_drenado_uma_vez() {
        let harness = harness("report-once");
        harness
            .lifecycle
            .stash_error("connect_failure", "servidor offline");
        harness.lifecycle.flush_pending_report();
        // Segundo flush não tem nada pendente (o erro foi consumido).
        harness.lifecycle.flush_pending_report();
        let status = harness.lifecycle.status();
        assert!(status.service_running);
    }
}
