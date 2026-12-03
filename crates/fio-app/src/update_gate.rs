//! Portão de atualização: decide se o aplicativo pode ser usado e conduz o
//! download/instalação do pacote exigido.
//!
//! Regras do dono do projeto (implementadas aqui):
//! 1. Ao abrir e a cada 6 h o aplicativo consulta o manifesto (`fio_update`).
//! 2. Se a decisão for bloqueante (`UpdateDecision::blocking`), a tela mostra
//!    o banner de atualização obrigatória e **Conectar fica desabilitado**.
//! 3. Sem rede, vale o `UpdateCache`: se a última decisão conhecida exigia
//!    atualização, continua bloqueado; se nunca houve checagem, o usuário
//!    **não** é travado (só aparece um aviso discreto).
//! 4. Falha de download/verificação mantém o bloqueio e permite tentar de novo.

use std::path::PathBuf;
use std::sync::Arc;

use fio_core::config::UpdateConfig;
use fio_core::ipc::{UpdateStage, UpdateStatus};
use fio_update::{UpdateCache, UpdateChecker, UpdateDecision, UpdatePolicy};

/// Fase do processo de atualização mostrada na faixa superior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Nada em andamento.
    Idle,
    /// Consultando o manifesto.
    Checking,
    /// Baixando o instalador.
    Downloading,
    /// Conferindo o SHA-256 do instalador.
    Verifying,
    /// Executando o instalador silencioso.
    Installing,
    /// Última tentativa falhou.
    Failed,
}

impl Stage {
    /// Texto de progresso exibido no banner (pt-BR).
    pub fn label_pt(self) -> Option<&'static str> {
        match self {
            Stage::Idle => None,
            Stage::Checking => Some("verificando atualização…"),
            Stage::Downloading => Some("baixando…"),
            Stage::Verifying => Some("verificando SHA-256…"),
            Stage::Installing => Some("instalando…"),
            Stage::Failed => None,
        }
    }

    /// Fase "em andamento" (para desabilitar botões e não pedir status).
    pub fn is_busy(self) -> bool {
        matches!(
            self,
            Stage::Checking | Stage::Downloading | Stage::Verifying | Stage::Installing
        )
    }
}

/// Eventos produzidos pelos trabalhos em segundo plano de atualização.
#[derive(Debug, Clone)]
pub enum UpdateEvent {
    /// Uma consulta começou.
    Checking,
    /// Consulta bem-sucedida.
    Decision(Box<UpdateDecision>),
    /// Consulta falhou (rede/manifesto) — mensagem já sanitizada.
    CheckFailed(String),
    /// Mudança de fase durante a instalação.
    Stage(Stage),
    /// Instalador iniciado; a interface deve encerrar.
    InstallerLaunched,
    /// Falha de download/verificação/execução.
    InstallFailed(String),
}

/// Estado do portão de atualização.
#[derive(Debug, Clone)]
pub struct UpdateGate {
    /// Status serializado no formato do protocolo (mostrado na UI/diagnóstico).
    pub status: UpdateStatus,
    /// Última decisão conhecida (rede ou cache).
    pub decision: Option<UpdateDecision>,
    /// Bloqueia o uso até atualizar?
    pub blocking: bool,
    /// Fase atual.
    pub stage: Stage,
    /// Erro sanitizado da última tentativa.
    pub error: Option<String>,
    /// O aplicativo já conseguiu consultar o manifesto alguma vez?
    pub ever_checked: bool,
    /// Instalação em andamento (thread de download ativa).
    pub installing: bool,
    last_check_unix: Option<i64>,
}

impl Default for UpdateGate {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateGate {
    /// Portão vazio: sem decisão, sem bloqueio.
    pub fn new() -> Self {
        Self {
            status: UpdateStatus {
                current: fio_core::version::VERSION.to_string(),
                ..UpdateStatus::default()
            },
            decision: None,
            blocking: false,
            stage: Stage::Idle,
            error: None,
            ever_checked: false,
            installing: false,
            last_check_unix: None,
        }
    }

    /// Reconstrói o portão a partir do cache local, antes da primeira consulta.
    pub fn from_cache(cache: &UpdateCache) -> Self {
        let mut gate = Self::new();
        if let Some(decision) = cache.cached_decision().cloned() {
            gate.ever_checked = true;
            gate.last_check_unix = Some(decision.checked_unix);
            let stage = if decision.required {
                UpdateStage::Required
            } else {
                UpdateStage::UpToDate
            };
            gate.status = decision.to_status(stage);
            gate.blocking = decision.blocking();
            gate.decision = Some(decision);
        }
        if let Some(error) = cache.last_error.clone() {
            gate.error = Some(error);
        }
        gate
    }

    /// Aplica uma decisão vinda do manifesto.
    pub fn apply_decision(&mut self, decision: UpdateDecision) {
        self.ever_checked = true;
        self.last_check_unix = Some(decision.checked_unix);
        let stage = if decision.required {
            UpdateStage::Required
        } else {
            UpdateStage::UpToDate
        };
        self.status = decision.to_status(stage);
        self.blocking = decision.blocking();
        self.decision = Some(decision);
        self.error = None;
        if self.stage != Stage::Installing {
            self.stage = Stage::Idle;
        }
        self.installing = false;
    }

    /// Absorve o status de atualização que veio do serviço.
    ///
    /// Só serve para **endurecer** o bloqueio: o serviço nunca libera o que a
    /// checagem do próprio aplicativo decidiu bloquear.
    pub fn apply_service_status(&mut self, status: &UpdateStatus) {
        if status.required && status.enforcement == fio_core::config::UpdateEnforcement::Hard {
            self.blocking = true;
            self.ever_checked = true;
            self.status.required = true;
            if self.status.latest.is_none() {
                self.status.latest = status.latest.clone();
            }
            if self.status.notes.is_none() {
                self.status.notes = status.notes.clone();
            }
            if self.status.changelog_url.is_none() {
                self.status.changelog_url = status.changelog_url.clone();
            }
            if self.status.download_url.is_none() {
                self.status.download_url = status.download_url.clone();
            }
        }
    }

    /// Marca o início de uma consulta.
    pub fn note_check_started(&mut self) {
        self.stage = Stage::Checking;
        self.error = None;
        self.status.stage = UpdateStage::Checking;
    }

    /// Consulta falhou: mantém o bloqueio anterior, registra o motivo.
    pub fn note_check_failed(&mut self, message: impl Into<String>) {
        let message = fio_core::sanitize::clean(&message.into());
        self.error = Some(message);
        self.stage = Stage::Failed;
        if !self.blocking {
            self.status.stage = UpdateStage::Unknown;
            self.status.last_error = self.error.clone();
        } else {
            self.status.stage = UpdateStage::Required;
            self.status.last_error = self.error.clone();
        }
    }

    /// Instalação começou (download).
    pub fn begin_install(&mut self) {
        self.installing = true;
        self.stage = Stage::Downloading;
        self.error = None;
        self.status.download_percent = None;
        self.status.stage = UpdateStage::Downloading;
    }

    /// Mudança de fase durante o download/instalação.
    pub fn set_stage(&mut self, stage: Stage) {
        self.stage = stage;
        self.status.stage = match stage {
            Stage::Idle => UpdateStage::Unknown,
            Stage::Checking => UpdateStage::Checking,
            Stage::Downloading => UpdateStage::Downloading,
            Stage::Verifying => UpdateStage::Downloaded,
            Stage::Installing => UpdateStage::Installing,
            Stage::Failed => UpdateStage::Failed,
        };
    }

    /// Download/instalação falhou: continua bloqueado e permite nova tentativa.
    pub fn fail_install(&mut self, message: impl Into<String>) {
        let message = fio_core::sanitize::clean(&message.into());
        self.error = Some(message);
        self.stage = Stage::Failed;
        self.installing = false;
        self.status.stage = UpdateStage::Failed;
        self.status.last_error = self.error.clone();
        self.status.download_percent = None;
    }

    /// O instalador foi disparado; a interface vai fechar.
    pub fn installer_launched(&mut self) {
        self.stage = Stage::Installing;
        self.installing = false;
        self.status.stage = UpdateStage::Installing;
    }

    /// O usuário pode conectar agora?
    pub fn can_connect(&self) -> bool {
        !self.blocking && !self.installing
    }

    /// Já é hora de consultar o manifesto de novo?
    pub fn should_recheck(&self, now_unix: i64, interval_secs: u64) -> bool {
        match self.last_check_unix {
            None => true,
            Some(last) => {
                let interval = interval_secs.max(300) as i64;
                now_unix.saturating_sub(last) >= interval
            }
        }
    }

    /// Texto de progresso atual, se houver.
    pub fn stage_text(&self) -> Option<String> {
        self.stage.label_pt().map(|s| s.to_string())
    }

    /// Motivo legível da exigência de atualização.
    pub fn reason(&self) -> String {
        if let Some(decision) = &self.decision {
            if !decision.reason.is_empty() {
                return decision.reason.clone();
            }
        }
        "É necessário instalar a versão mais recente para continuar".to_string()
    }

    /// Versão exigida (se conhecida).
    pub fn required_version(&self) -> Option<String> {
        self.status
            .latest
            .clone()
            .or_else(|| self.decision.as_ref().and_then(|d| d.latest.clone()))
    }
}

/// De onde vem o caminho do cache de atualização.
fn cache_path() -> PathBuf {
    fio_core::paths::update_cache_path()
}

fn update_dir() -> PathBuf {
    fio_core::paths::update_dir()
}

/// Consulta o manifesto em segundo plano e relata o resultado pelo `sink`.
pub fn spawn_check<F>(cfg: UpdateConfig, sink: F)
where
    F: Fn(UpdateEvent) + Send + Sync + 'static,
{
    let sink: Arc<dyn Fn(UpdateEvent) + Send + Sync> = Arc::new(sink);
    sink(UpdateEvent::Checking);
    let worker_sink = Arc::clone(&sink);
    std::thread::Builder::new()
        .name("fio-update-check".into())
        .spawn(move || {
            let policy = UpdatePolicy::from_config(&cfg);
            let checker = UpdateChecker::new(policy);
            let path = cache_path();
            match checker.check() {
                Ok(decision) => {
                    let mut cache = UpdateCache::load(&path);
                    cache.record(Some(decision.clone()), None);
                    if let Err(err) = cache.save(&path) {
                        tracing::debug!(
                            "não foi possível gravar o cache de atualização: {}",
                            fio_core::sanitize::clean(&err.to_string())
                        );
                    }
                    worker_sink(UpdateEvent::Decision(Box::new(decision)));
                }
                Err(err) => {
                    let message = fio_core::sanitize::clean(&err.to_string());
                    let mut cache = UpdateCache::load(&path);
                    cache.record(None, Some(message.clone()));
                    if let Err(save_err) = cache.save(&path) {
                        tracing::debug!(
                            "não foi possível gravar o cache de atualização: {}",
                            fio_core::sanitize::clean(&save_err.to_string())
                        );
                    }
                    worker_sink(UpdateEvent::CheckFailed(message));
                }
            }
        })
        .map(|_| ())
        .unwrap_or_else(|err| {
            sink(UpdateEvent::CheckFailed(format!(
                "não foi possível iniciar a consulta de atualização: {}",
                fio_core::sanitize::clean(&err.to_string())
            )))
        });
}

/// Baixa, confere o SHA-256 e dispara o instalador silencioso.
pub fn spawn_install<F>(cfg: UpdateConfig, decision: UpdateDecision, sink: F)
where
    F: Fn(UpdateEvent) + Send + Sync + 'static,
{
    let sink: Arc<dyn Fn(UpdateEvent) + Send + Sync> = Arc::new(sink);
    let worker_sink = Arc::clone(&sink);
    std::thread::Builder::new()
        .name("fio-update-install".into())
        .spawn(move || {
            worker_sink(UpdateEvent::Stage(Stage::Downloading));
            let policy = UpdatePolicy::from_config(&cfg);
            let checker = UpdateChecker::new(policy);
            let path = match checker.download_installer(&decision, &update_dir()) {
                Ok(path) => path,
                Err(err) => {
                    worker_sink(UpdateEvent::InstallFailed(fio_core::sanitize::clean(
                        &err.to_string(),
                    )));
                    return;
                }
            };

            // A verificação do SHA-256 acontece dentro de `download_installer`;
            // a fase é sinalizada para o usuário ver o que está acontecendo.
            worker_sink(UpdateEvent::Stage(Stage::Verifying));
            std::thread::sleep(std::time::Duration::from_millis(120));
            worker_sink(UpdateEvent::Stage(Stage::Installing));

            let args: Vec<&str> = fio_update::SILENT_INSTALL_ARGS.split_whitespace().collect();
            match std::process::Command::new(&path).args(&args).spawn() {
                Ok(_child) => worker_sink(UpdateEvent::InstallerLaunched),
                Err(err) => worker_sink(UpdateEvent::InstallFailed(format!(
                    "não foi possível executar o instalador: {}",
                    fio_core::sanitize::clean(&err.to_string())
                ))),
            }
        })
        .map(|_| ())
        .unwrap_or_else(|err| {
            sink(UpdateEvent::InstallFailed(format!(
                "não foi possível iniciar o download: {}",
                fio_core::sanitize::clean(&err.to_string())
            )))
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use fio_core::config::UpdateEnforcement;

    fn blocking_decision() -> UpdateDecision {
        UpdateDecision {
            current: "0.1.0".into(),
            latest: Some("0.2.0".into()),
            required: true,
            recommended: false,
            reason: "nova versão disponível: 0.2.0".into(),
            manifest: None,
            asset: None,
            enforcement: UpdateEnforcement::Hard,
            checked_unix: fio_core::events::now_unix(),
        }
    }

    fn soft_decision() -> UpdateDecision {
        UpdateDecision {
            enforcement: UpdateEnforcement::Soft,
            ..blocking_decision()
        }
    }

    #[test]
    fn decisao_bloqueante_bloqueia_conexao() {
        let mut gate = UpdateGate::new();
        assert!(gate.can_connect());
        gate.apply_decision(blocking_decision());
        assert!(gate.blocking);
        assert!(!gate.can_connect());
        assert_eq!(gate.required_version().as_deref(), Some("0.2.0"));
        assert!(gate.reason().contains("0.2.0"));
    }

    #[test]
    fn decisao_soft_nao_bloqueia() {
        let mut gate = UpdateGate::new();
        gate.apply_decision(soft_decision());
        assert!(!gate.blocking);
        assert!(gate.can_connect());
    }

    #[test]
    fn falha_de_rede_mantem_bloqueio_do_cache() {
        let mut cache = UpdateCache::default();
        cache.record(Some(blocking_decision()), None);
        let mut gate = UpdateGate::from_cache(&cache);
        assert!(gate.blocking);

        gate.note_check_failed("sem rede");
        assert!(gate.blocking, "cache bloqueante não pode ser liberado");
        assert!(!gate.can_connect());
        assert_eq!(gate.error.as_deref(), Some("sem rede"));
    }

    #[test]
    fn sem_checagem_anterior_nao_trava_usuario() {
        let cache = UpdateCache::default();
        let mut gate = UpdateGate::from_cache(&cache);
        assert!(!gate.blocking);
        gate.note_check_failed("sem rede");
        assert!(!gate.blocking);
        assert!(gate.can_connect());
        assert!(!gate.ever_checked);
    }

    #[test]
    fn fase_mostra_progresso_textual() {
        let mut gate = UpdateGate::new();
        gate.apply_decision(blocking_decision());
        gate.begin_install();
        assert_eq!(gate.stage_text().as_deref(), Some("baixando…"));
        gate.set_stage(Stage::Verifying);
        assert_eq!(gate.stage_text().as_deref(), Some("verificando SHA-256…"));
        gate.set_stage(Stage::Installing);
        assert_eq!(gate.stage_text().as_deref(), Some("instalando…"));
        gate.fail_install("HTTP 404");
        assert_eq!(gate.stage, Stage::Failed);
        assert!(gate.blocking, "falha mantém o bloqueio");
        assert_eq!(gate.error.as_deref(), Some("HTTP 404"));
    }

    #[test]
    fn status_do_servico_so_endurece() {
        let mut gate = UpdateGate::new();
        let mut status = UpdateStatus::default();
        status.required = true;
        status.latest = Some("0.3.0".into());
        gate.apply_service_status(&status);
        assert!(gate.blocking);

        let mut up_to_date = UpdateStatus::default();
        up_to_date.required = false;
        gate.apply_service_status(&up_to_date);
        assert!(gate.blocking, "serviço não pode liberar o bloqueio");
    }

    #[test]
    fn recheca_no_intervalo() {
        let mut gate = UpdateGate::new();
        assert!(gate.should_recheck(1000, 21_600));
        gate.apply_decision(blocking_decision());
        let now = gate.status.checked_unix.unwrap_or(0);
        assert!(!gate.should_recheck(now + 10, 21_600));
        assert!(gate.should_recheck(now + 21_601, 21_600));
    }
}
