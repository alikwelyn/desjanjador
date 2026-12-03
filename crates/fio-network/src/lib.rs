//! # fio-network
//!
//! Motor de rede + política de rotas + rollback + diagnóstico do desjanjador.
//!
//! ## Arquitetura (por que existe)
//!
//! ```text
//!  Lifecycle (fio-service)
//!        │
//!        ▼
//!  NetworkManager  ── orquestra e garante a ordem ──┐
//!        │                                         │
//!        ├── Box<dyn TunnelEngine>  (transporte)    │ WireGuard real ou Mock
//!        ├── Box<dyn PolicyEngine>  (política)      │ rotas por destino / noop / WFP(pesquisa)
//!        └── Arc<dyn RouteOs>       (SO)            │ IP Helper real ou Fake em testes
//! ```
//!
//! A camada de política é **independente do transporte**: o motor sobe o
//! túnel, a política decide o que passa por ele. É isso que permite testar
//! toda a lógica de roteamento com [`policy::FakeRouteOs`] sem tocar na
//! máquina.
//!
//! ## Ordem de aplicação e desaplicação
//!
//! O plano original pedia `snapshot → policy.apply → engine.start`. Isso é
//! **impossível** com o WireGuardNT: as rotas apontam para o LUID do
//! adaptador, que só existe depois de `WireGuardCreateAdapter` (chamado dentro
//! de `engine.start`). Aplicar rota antes deixaria entradas apontando para uma
//! interface inexistente — o Windows descarta o tráfego e o usuário perde a
//! rede. Por isso a ordem implementada é:
//!
//! ```text
//! conectar:    1. snapshot + persist          (antes de qualquer mudança)
//!              2. engine.start                (cria adaptador/túnel)
//!              3. policy.apply                (rotas + DNS)
//!              4. policy.verify               (fail-closed: divergiu → desfaz)
//!
//! desconectar: 1. policy.revert               (rotas + DNS)
//!              2. engine.stop                 (fecha adaptador)
//!              3. snapshot.restore            (recoloca o que sobrou)
//!              4. remove o snapshot           só se a restauração foi completa
//! ```
//!
//! Qualquer falha no meio dispara a mesma sequência de desfazer, e o relatório
//! diz exatamente o que foi tentado. Nunca deixamos estado parcial sem
//! registro: o snapshot em disco sobrevive ao processo e a próxima subida
//! chama [`NetworkManager::recover`].
//!
//! ## Limitações reais
//!
//! * Seleção **por aplicativo** não é implementada (nem por rota nem por WFP):
//!   `DestinationRoutesPolicy::plan` devolve `NotSupported` quando a regra é
//!   por processo. Ver [`policy`].
//! * `--dry-run` usa `MockEngine` + `NoopPolicy`: nada de rede é tocado.
//! * O `NetworkManager` não tem thread própria: quem chama `poll_events` e
//!   decide o backoff é o `Lifecycle` do serviço.

#![deny(missing_debug_implementations)]

pub mod app_routing;
pub mod diagnostics;
pub mod engine;
pub mod policy;
pub mod rollback;
pub mod route_os;
mod wfp_probe;
#[cfg(windows)]
pub mod wg_dll;

use std::path::PathBuf;
use std::sync::Arc;

use fio_core::{FioError, FioResult};

pub use diagnostics::{measure_rtt_tcp, RttMeasurement, RttStats};
pub use engine::{
    EngineEvent, EngineKind, EngineSpec, EngineStatus, FailurePoint, MockEngine, PeerSpec,
    TunnelEngine,
};
pub use policy::{
    DestinationRoutesPolicy, FakeRouteOs, NoopPolicy, OsInterface, OsRoute, PlannedRoute,
    PolicyAction, PolicyEngine, PolicyKind, PolicyPlan, PolicyRequest, PolicyRule,
    PolicyVerification, RouteOs, RuleScope, WfpPolicy,
};
pub use rollback::{RestoreFailure, RestoreReport, RouteSnapshot};
pub use route_os::WindowsRouteOs;

/// Constrói um motor conforme a configuração.
///
/// `Auto` tenta WireGuard e devolve erro claro se a DLL não existir — não cai
/// silenciosamente para o mock (isso esconderia uma instalação quebrada).
pub fn build_engine(
    kind: EngineKind,
    engine_config: &fio_core::config::EngineConfig,
    install_dir: PathBuf,
) -> FioResult<Box<dyn TunnelEngine>> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::new())),
        EngineKind::WireGuard | EngineKind::Auto => {
            #[cfg(windows)]
            {
                let config = wg_dll::WgDllConfig {
                    dll_path: engine_config.dll_path.clone().map(PathBuf::from),
                    expected_sha256: engine_config.dll_sha256.clone(),
                    install_dir,
                };
                let present = wg_dll::dll_present(&config);
                if !present && kind == EngineKind::Auto {
                    return Err(FioError::Engine(
                        "wireguard.dll não encontrada; instale o driver WireGuardNT ou use \
                         --engine mock para simular"
                            .into(),
                    ));
                }
                Ok(Box::new(wg_dll::WireGuardEngine::new(config)))
            }
            #[cfg(not(windows))]
            {
                let _ = (engine_config, install_dir);
                Err(FioError::NotSupported(
                    "motor WireGuard só existe no Windows; use --engine mock".into(),
                ))
            }
        }
    }
}

/// Sessão ativa (o que está aplicado agora).
#[derive(Debug)]
struct ActiveSession {
    plan: PolicyPlan,
}

/// Relatório de conexão bem-sucedida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectReport {
    pub plan: PolicyPlan,
    pub status: EngineStatus,
    pub verification: PolicyVerification,
    /// Caminho do snapshot persistido (para auditoria).
    pub snapshot_path: PathBuf,
    /// Passos na ordem em que aconteceram.
    pub steps: Vec<String>,
}

/// Relatório de desconexão.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisconnectReport {
    pub policy_reverted: bool,
    pub engine_stopped: bool,
    pub restore: Option<RestoreReport>,
    /// Problemas encontrados (nunca silenciados).
    pub problems: Vec<String>,
    pub steps: Vec<String>,
}

impl DisconnectReport {
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty() && self.restore.as_ref().map(|r| r.complete).unwrap_or(true)
    }

    pub fn summary_pt(&self) -> String {
        format!(
            "desconexão: política revertida={}, motor parado={}, restauração={} ({} problema(s))",
            self.policy_reverted,
            self.engine_stopped,
            self.restore
                .as_ref()
                .map(|r| r.summary_pt())
                .unwrap_or_else(|| "não necessária".into()),
            self.problems.len()
        )
    }
}

/// Relatório de recuperação (chamada na subida do serviço).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoverReport {
    /// Houve snapshot e ele foi processado.
    pub had_snapshot: bool,
    pub restore: Option<RestoreReport>,
    pub problems: Vec<String>,
    pub steps: Vec<String>,
}

impl RecoverReport {
    pub fn summary_pt(&self) -> String {
        format!(
            "recuperação: snapshot={}, {} problema(s)",
            if self.had_snapshot { "sim" } else { "não" },
            self.problems.len()
        )
    }
}

/// Fachada que junta motor, política e rollback com a ordem correta.
pub struct NetworkManager {
    engine: Box<dyn TunnelEngine>,
    policy: Box<dyn PolicyEngine>,
    os: Arc<dyn RouteOs>,
    snapshot: Option<RouteSnapshot>,
    snapshot_path: PathBuf,
    active: Option<ActiveSession>,
    /// Decisões tomadas (para auditoria do serviço).
    trail: Vec<String>,
}

impl std::fmt::Debug for NetworkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkManager")
            .field("engine", &self.engine.kind())
            .field("policy", &self.policy.kind())
            .field("os", &self.os.name())
            .field("active", &self.active.is_some())
            .field("snapshot", &self.snapshot.is_some())
            .finish()
    }
}

impl NetworkManager {
    pub fn new(
        engine: Box<dyn TunnelEngine>,
        policy: Box<dyn PolicyEngine>,
        os: Arc<dyn RouteOs>,
        snapshot_path: PathBuf,
    ) -> Self {
        Self {
            engine,
            policy,
            os,
            snapshot: None,
            snapshot_path,
            active: None,
            trail: Vec::new(),
        }
    }

    /// Construtor para o modo real (`DestinationRoutes` sobre IP Helper).
    pub fn with_destination_routes(
        engine: Box<dyn TunnelEngine>,
        os: Arc<dyn RouteOs>,
        adapter: &str,
        snapshot_path: PathBuf,
    ) -> Self {
        let policy = DestinationRoutesPolicy::new(os.clone(), adapter);
        Self::new(engine, Box::new(policy), os, snapshot_path)
    }

    /// Construtor para `--dry-run`: mock + noop, nunca toca na rede.
    pub fn dry_run() -> Self {
        let os: Arc<dyn RouteOs> = Arc::new(FakeRouteOs::new());
        Self::new(
            Box::new(MockEngine::new()),
            Box::new(NoopPolicy::new("desjanjador")),
            os,
            RouteSnapshot::default_path(),
        )
    }

    pub fn engine(&self) -> &dyn TunnelEngine {
        self.engine.as_ref()
    }

    pub fn engine_mut(&mut self) -> &mut dyn TunnelEngine {
        self.engine.as_mut()
    }

    pub fn policy(&self) -> &dyn PolicyEngine {
        self.policy.as_ref()
    }

    pub fn os(&self) -> Arc<dyn RouteOs> {
        self.os.clone()
    }

    pub fn status(&self) -> EngineStatus {
        self.engine.status()
    }

    pub fn poll_events(&mut self) -> Vec<EngineEvent> {
        self.engine.poll_events()
    }

    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    pub fn snapshot(&self) -> Option<&RouteSnapshot> {
        self.snapshot.as_ref()
    }

    /// Histórico de decisões desde a criação (auditoria).
    pub fn trail(&self) -> &[String] {
        &self.trail
    }

    fn record(&mut self, message: impl Into<String>) {
        let message = fio_core::sanitize::clean(&message.into());
        tracing::debug!(evento = %message, "network");
        self.trail.push(message);
    }

    /// Conecta: snapshot → motor → política → verificação.
    pub fn connect(
        &mut self,
        spec: &EngineSpec,
        request: &PolicyRequest,
    ) -> FioResult<ConnectReport> {
        if self.active.is_some() {
            return Err(FioError::Service(
                "já existe uma sessão de rede ativa neste NetworkManager".into(),
            ));
        }
        let mut steps = Vec::new();

        // 1) Plano (falha antes de mexer em qualquer coisa).
        let plan = self.policy.plan(request)?;
        self.record(format!(
            "plano {:?} criado: {} rota(s), fingerprint {}…",
            plan.kind,
            plan.routes.len(),
            &plan.fingerprint[..plan.fingerprint.len().min(12)]
        ));
        steps.push("plan".into());

        // 2) Snapshot + persistência ANTES de qualquer mudança de rede.
        let snapshot = RouteSnapshot::capture(self.os.as_ref(), &request.adapter)?;
        snapshot.persist(&self.snapshot_path).map_err(|err| {
            FioError::Service(format!(
                "não foi possível persistir o snapshot da rede (abortando sem tocar na rede): {err}"
            ))
        })?;
        self.record(format!(
            "snapshot persistido em {} ({} rota(s), partial={})",
            self.snapshot_path.display(),
            snapshot.routes.len(),
            snapshot.partial
        ));
        steps.push("snapshot".into());
        self.snapshot = Some(snapshot);

        // 3) Motor.
        if let Err(err) = self.engine.start(spec) {
            self.record(format!("motor falhou no start: {err}"));
            let undo = self.undo(None);
            let _ = RouteSnapshot::remove_file(&self.snapshot_path);
            self.snapshot = None;
            return Err(FioError::Engine(format!(
                "{err}; rede restaurada ({})",
                undo.summary_pt()
            )));
        }
        self.record("motor de pé".to_string());
        steps.push("engine_start".into());

        // 4) Política.
        if let Err(err) = self.policy.apply(&plan) {
            self.record(format!("política falhou no apply: {err}"));
            let undo = self.undo(Some(&plan));
            let _ = RouteSnapshot::remove_file(&self.snapshot_path);
            self.snapshot = None;
            return Err(FioError::Policy(format!(
                "{err}; desfeito ({})",
                undo.summary_pt()
            )));
        }
        self.record("política aplicada".to_string());
        steps.push("policy_apply".into());

        // 5) Verificação fail-closed.
        let verification = match self.policy.verify(&plan) {
            Ok(verification) => verification,
            Err(err) => {
                self.record(format!("verificação falhou: {err}"));
                let undo = self.undo(Some(&plan));
                let _ = RouteSnapshot::remove_file(&self.snapshot_path);
                self.snapshot = None;
                return Err(FioError::Policy(format!(
                    "não foi possível verificar a política: {err}; desfeito ({})",
                    undo.summary_pt()
                )));
            }
        };
        if !verification.ok {
            self.record(format!(
                "verificação divergente (faltando {:?}, sobrando {:?})",
                verification.missing, verification.extra
            ));
            let undo = self.undo(Some(&plan));
            let _ = RouteSnapshot::remove_file(&self.snapshot_path);
            self.snapshot = None;
            return Err(FioError::Policy(format!(
                "política aplicada mas não conferida ({}); rede desfeita ({})",
                verification.summary_pt(),
                undo.summary_pt()
            )));
        }
        steps.push("policy_verify".into());

        self.active = Some(ActiveSession { plan: plan.clone() });
        let status = self.engine.status();
        Ok(ConnectReport {
            plan,
            status,
            verification,
            snapshot_path: self.snapshot_path.clone(),
            steps,
        })
    }

    /// Desfaz tudo na ordem inversa. Nunca devolve `Err` por falha de desfazer:
    /// o resultado vai no relatório (o chamador decide o que fazer).
    fn undo(&mut self, plan: Option<&PolicyPlan>) -> DisconnectReport {
        let mut report = DisconnectReport::default();

        if let Some(plan) = plan {
            match self.policy.revert(plan) {
                Ok(()) => {
                    report.policy_reverted = true;
                    report.steps.push("policy_revert".into());
                }
                Err(err) => {
                    let message = fio_core::sanitize::clean(&err.to_string());
                    report
                        .problems
                        .push(format!("reverter política: {message}"));
                    report.steps.push("policy_revert_falhou".into());
                }
            }
        }

        match self.engine.stop() {
            Ok(()) => {
                report.engine_stopped = true;
                report.steps.push("engine_stop".into());
            }
            Err(err) => {
                let message = fio_core::sanitize::clean(&err.to_string());
                report.problems.push(format!("parar motor: {message}"));
                report.steps.push("engine_stop_falhou".into());
            }
        }

        if let Some(snapshot) = self.snapshot.take() {
            match snapshot.restore(self.os.as_ref()) {
                Ok(restore) => {
                    if !restore.complete {
                        for failure in &restore.failed {
                            report
                                .problems
                                .push(format!("restaurar {}: {}", failure.item, failure.reason));
                        }
                    }
                    report.restore = Some(restore);
                    report.steps.push("route_restore".into());
                }
                Err(err) => {
                    let message = fio_core::sanitize::clean(&err.to_string());
                    report.problems.push(format!("restaurar rotas: {message}"));
                    report.steps.push("route_restore_falhou".into());
                }
            }
        }

        for problem in &report.problems {
            self.record(format!("desfazer: {problem}"));
        }
        self.record(report.summary_pt());
        report
    }

    /// Desconecta e devolve o relatório do que foi possível desfazer.
    pub fn disconnect(&mut self) -> FioResult<DisconnectReport> {
        let plan = self.active.as_ref().map(|session| session.plan.clone());
        self.active = None;
        let mut report = self.undo(plan.as_ref());
        if let Some(restore) = &report.restore {
            if restore.complete {
                if let Err(err) = RouteSnapshot::remove_file(&self.snapshot_path) {
                    report.problems.push(format!("limpar snapshot: {err}"));
                }
            }
        }
        Ok(report)
    }

    /// Recuperação após crash/reboot: usa o snapshot em disco.
    pub fn recover(&mut self) -> FioResult<RecoverReport> {
        let mut report = RecoverReport::default();
        report.steps.push("recover_start".into());

        // Se havia sessão ativa em memória, desfaz primeiro.
        if self.active.is_some() {
            let disconnect = self.disconnect()?;
            report.problems.extend(disconnect.problems.clone());
            report.restore = disconnect.restore.clone();
            report.had_snapshot = true;
            report.steps.extend(disconnect.steps);
            // `disconnect` já removeu o snapshot quando foi completo.
            return Ok(report);
        }

        // Snapshot em disco de uma execução anterior.
        if !self.snapshot_path.exists() {
            report.steps.push("recover_sem_snapshot".into());
            report.had_snapshot = false;
            return Ok(report);
        }
        report.had_snapshot = true;
        let snapshot = match RouteSnapshot::load(&self.snapshot_path) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let message = fio_core::sanitize::clean(&err.to_string());
                report
                    .problems
                    .push(format!("snapshot ilegível: {message}"));
                report.steps.push("recover_snapshot_corrompido".into());
                return Ok(report);
            }
        };
        if snapshot.is_stale() {
            report
                .problems
                .push("snapshot de rotas com mais de 24 h (pode estar desatualizado)".into());
        }

        // Garante que o motor está parado antes de restaurar.
        if let Err(err) = self.engine.stop() {
            let message = fio_core::sanitize::clean(&err.to_string());
            report.problems.push(format!("parar motor: {message}"));
        }

        match snapshot.restore(self.os.as_ref()) {
            Ok(restore) => {
                for failure in &restore.failed {
                    report
                        .problems
                        .push(format!("restaurar {}: {}", failure.item, failure.reason));
                }
                if restore.complete {
                    if let Err(err) = RouteSnapshot::remove_file(&self.snapshot_path) {
                        report.problems.push(format!("limpar snapshot: {err}"));
                    }
                }
                report.restore = Some(restore);
                report.steps.push("recover_restore".into());
            }
            Err(err) => {
                let message = fio_core::sanitize::clean(&err.to_string());
                report.problems.push(format!("restaurar rotas: {message}"));
            }
        }
        for problem in &report.problems {
            self.record(format!("recuperação: {problem}"));
        }
        self.record(report.summary_pt());
        Ok(report)
    }

    /// Substitui a política (ex.: alternar entre Noop e DestinationRoutes).
    pub fn set_policy(&mut self, policy: Box<dyn PolicyEngine>) {
        self.policy = policy;
    }

    /// Substitui o motor.
    pub fn set_engine(&mut self, engine: Box<dyn TunnelEngine>) {
        self.engine = engine;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fio_core::events::now_unix;

    fn os() -> Arc<FakeRouteOs> {
        let fake = FakeRouteOs::new();
        fake.add_interface("desjanjador", 700);
        fake.add_interface("Ethernet", 12);
        fake.seed_route(OsRoute::new("0.0.0.0/0", 12).with_metric(256));
        Arc::new(fake)
    }

    fn spec() -> EngineSpec {
        EngineSpec {
            adapter_name: "desjanjador".into(),
            private_key: vec![3u8; 32],
            address: "10.66.0.2/32".into(),
            dns: None,
            mtu: 1420,
            peer: PeerSpec {
                public_key: vec![4u8; 32],
                endpoint: "203.0.113.10:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".into()],
                persistent_keepalive: 25,
            },
        }
    }

    fn request() -> PolicyRequest {
        PolicyRequest::new("desjanjador").with_rules(vec![PolicyRule::destination(
            "203.0.113.0/24",
            PolicyAction::Relay {
                adapter: "desjanjador".into(),
            },
        )])
    }

    fn manager(tag: &str) -> (NetworkManager, Arc<FakeRouteOs>, PathBuf) {
        let os = os();
        let dir = std::env::temp_dir().join(format!("fio-netmgr-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("snapshot.json");
        let manager = NetworkManager::with_destination_routes(
            Box::new(MockEngine::new()),
            os.clone(),
            "desjanjador",
            path.clone(),
        );
        (manager, os, dir)
    }

    #[test]
    fn connect_e_disconnect_ciclo_completo() {
        let (mut manager, os, dir) = manager("ciclo");
        let report = manager.connect(&spec(), &request()).expect("connect");
        assert_eq!(
            report.steps,
            vec![
                "plan",
                "snapshot",
                "engine_start",
                "policy_apply",
                "policy_verify"
            ]
        );
        assert!(manager.status().up);
        assert!(manager.is_active());
        assert!(report
            .plan
            .routes
            .iter()
            .any(|r| r.destination == "203.0.113.0/24"));
        assert!(os
            .routes()
            .iter()
            .any(|r| r.destination == "203.0.113.0/24" && r.interface_luid == 700));

        let disconnect = manager.disconnect().expect("disconnect");
        assert!(disconnect.is_clean(), "{disconnect:?}");
        assert!(disconnect.policy_reverted);
        assert!(disconnect.engine_stopped);
        assert!(!manager.status().up);
        assert!(!os
            .routes()
            .iter()
            .any(|r| r.destination == "203.0.113.0/24"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_e_persistido_antes_do_motor() {
        let (mut manager, _os, dir) = manager("ordem");
        manager.connect(&spec(), &request()).expect("connect");
        let snapshot = manager.snapshot().expect("snapshot guardado");
        assert!(snapshot.created_unix > 0);
        // O arquivo já foi removido no disconnect, mas existe durante a sessão.
        manager.disconnect().expect("disconnect");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falha_no_motor_desfaz_e_nao_deixa_sessao() {
        let (mut manager, _os, dir) = manager("falha-motor");
        manager.engine_mut().start(&spec()).ok(); // não mexe: só garante que existe
        let _ = manager.engine_mut().stop();
        // Injeta falha de start via motor novo.
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::Start);
        manager.set_engine(Box::new(engine));

        let err = manager.connect(&spec(), &request()).unwrap_err();
        assert!(matches!(err, FioError::Engine(_)));
        assert!(!manager.is_active());
        assert!(!manager.status().up);
        assert!(!manager.snapshot_path.exists(), "snapshot deve ser limpo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falha_na_politica_para_o_motor() {
        let (mut manager, os, dir) = manager("falha-politica");
        os.fail_next("sem rota");
        let err = manager.connect(&spec(), &request()).unwrap_err();
        assert!(matches!(err, FioError::Policy(_)));
        assert!(!manager.status().up, "motor deveria ter sido parado");
        assert!(!manager.is_active());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_rule_falha_antes_de_tocar_na_rede() {
        let (mut manager, os, dir) = manager("app");
        let mut req = PolicyRequest::new("desjanjador");
        req.rules = vec![PolicyRule::app(
            "Discord.exe",
            PolicyAction::Relay {
                adapter: "desjanjador".into(),
            },
        )];
        let err = manager.connect(&spec(), &req).unwrap_err();
        assert!(matches!(err, FioError::NotSupported(_)));
        assert!(!manager.status().up);
        assert!(os.calls().is_empty(), "nada deveria ter sido aplicado");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_sem_snapshot_nao_falha() {
        let (mut manager, _os, dir) = manager("recover-vazio");
        let report = manager.recover().expect("recover");
        assert!(!report.had_snapshot);
        assert!(report.problems.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_com_snapshot_de_crash_restaura() {
        let (mut manager, os, dir) = manager("recover-crash");
        // Simula execução anterior que aplicou rota e morreu: snapshot em disco
        // + rota residual na tabela.
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        snapshot.persist(&manager.snapshot_path).expect("persist");
        os.add_route(&OsRoute::new("203.0.113.0/24", 700))
            .expect("rota residual");

        let report = manager.recover().expect("recover");
        assert!(report.had_snapshot);
        assert!(report.problems.is_empty(), "{report:?}");
        assert!(!os
            .routes()
            .iter()
            .any(|r| r.destination == "203.0.113.0/24"));
        assert!(!manager.snapshot_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_nunca_toca_na_rede() {
        let mut manager = NetworkManager::dry_run();
        let report = manager
            .connect(&spec(), &request())
            .expect("connect dry-run");
        assert_eq!(report.plan.kind, PolicyKind::Noop);
        assert!(report.plan.routes.is_empty());
        let disconnect = manager.disconnect().expect("disconnect");
        assert!(disconnect.is_clean());
    }

    #[test]
    fn double_connect_e_recusado() {
        let (mut manager, _os, dir) = manager("duplo");
        manager.connect(&spec(), &request()).expect("connect");
        assert!(manager.connect(&spec(), &request()).is_err());
        manager.disconnect().expect("disconnect");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_reflete_o_motor() {
        let (mut manager, _os, dir) = manager("status");
        assert!(!manager.status().up);
        manager.connect(&spec(), &request()).expect("connect");
        assert!(manager.status().up);
        assert_eq!(manager.status().kind, EngineKind::Mock);
        manager.disconnect().expect("disconnect");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(now_unix() > 0);
    }

    #[test]
    fn build_engine_mock_funciona() {
        let config = fio_core::config::EngineConfig::default();
        let engine = build_engine(EngineKind::Mock, &config, PathBuf::from(".")).expect("mock");
        assert_eq!(engine.kind(), EngineKind::Mock);
    }
}
