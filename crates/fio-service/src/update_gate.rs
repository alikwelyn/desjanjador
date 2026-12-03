//! Portão de atualização (`UpdateGate`) — **arquivo fino e isolado**.
//!
//! Regra do produto: se existe versão nova obrigatória e o `enforcement` é
//! `Hard`, o serviço recusa `Connect` com
//! [`fio_core::FioError::UpdateRequired`] (que o IPC converte em
//! `IpcError::update_required`) e o estado vira
//! [`fio_core::ConnectionState::UpdateRequired`].
//!
//! ## Por que este módulo é "fino"
//!
//! A consulta de versão é responsabilidade do crate `fio-update`, que está
//! sendo implementado em paralelo. Aqui guardamos apenas o **resultado** no
//! tipo de contrato [`fio_core::ipc::UpdateStatus`] e o cache local em
//! `update-status.json`. A conversão de/para `fio_update::UpdateDecision`
//! acontece em um único ponto ([`UpdateGate::apply_decision`] e
//! [`UpdateGate::to_decision_status`]), de modo que mudanças no `fio-update`
//! exigem editar só este arquivo.
//!
//! ## Limitações reais
//!
//! * O `UpdateGate` **não** faz rede. Quem chama `UpdateChecker::check()`
//!   (IPC `UpdateCheck`) alimenta o portão com a decisão.
//! * Sem cache válido, o portão assume "não bloqueia". É uma escolha
//!   deliberada: um serviço offline não pode impedir o uso por falta de
//!   resposta do GitHub — quem garante o bloqueio é o app ao ver o manifesto.
//! * O cache não é assinado: um atacante com escrita em `%ProgramData%` pode
//!   forjar um bloqueio (DoS local). Ele já teria o controle da máquina.

use std::path::{Path, PathBuf};

use fio_core::config::UpdateEnforcement;
use fio_core::ipc::{UpdateStage, UpdateStatus};
use fio_core::{FioError, FioResult};

/// Nome do arquivo de cache do estado de atualização.
pub const UPDATE_STATUS_FILE: &str = "update-status.json";

/// Portão de atualização do serviço.
#[derive(Debug, Clone)]
pub struct UpdateGate {
    status: UpdateStatus,
    path: PathBuf,
}

impl UpdateGate {
    /// Caminho padrão do cache.
    pub fn default_path() -> PathBuf {
        fio_core::paths::program_data_dir().join(UPDATE_STATUS_FILE)
    }

    /// Portão em memória (usado em testes).
    #[allow(dead_code)]
    pub fn in_memory(status: UpdateStatus) -> Self {
        Self {
            status,
            path: PathBuf::new(),
        }
    }

    /// Carrega do disco; cache ausente/corrompido = estado neutro (não bloqueia).
    pub fn load(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        let status = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<UpdateStatus>(&bytes).ok())
            .unwrap_or_else(neutral_status);
        Self { status, path }
    }

    /// Carrega do caminho padrão.
    #[allow(dead_code)]
    pub fn load_default() -> Self {
        Self::load(Self::default_path())
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Estado atual (contrato IPC).
    pub fn status(&self) -> &UpdateStatus {
        &self.status
    }

    /// Versão efetivamente exigida, quando há bloqueio.
    pub fn required_version(&self) -> Option<String> {
        if !self.status.required {
            return None;
        }
        self.status
            .latest
            .clone()
            .filter(|latest| latest != &self.status.current)
    }

    /// O uso está bloqueado agora?
    pub fn is_blocking(&self) -> bool {
        self.status.required
            && self.status.enforcement == UpdateEnforcement::Hard
            && self.required_version().is_some()
    }

    /// Erro a devolver em `Connect` quando bloqueado.
    pub fn block_error(&self) -> Option<FioError> {
        if !self.is_blocking() {
            return None;
        }
        Some(FioError::UpdateRequired {
            current: self.status.current.clone(),
            required: self.required_version().unwrap_or_default(),
        })
    }

    /// Atualiza o estado e persiste (best effort).
    pub fn set_status(&mut self, status: UpdateStatus) {
        self.status = status;
        if let Err(err) = self.persist() {
            tracing::warn!(
                erro = %fio_core::sanitize::clean(&err.to_string()),
                "não foi possível gravar o cache de atualização"
            );
        }
    }

    /// Aplica uma decisão vinda do `fio-update`.
    ///
    /// Este é o **único** ponto que traduz `UpdateDecision` → contrato.
    pub fn apply_decision(&mut self, decision: &fio_update::UpdateDecision) {
        let stage = if decision.required {
            UpdateStage::Required
        } else {
            UpdateStage::UpToDate
        };
        let mut status = decision.to_status(stage);
        status.current = decision.current.clone();
        status.last_error = None;
        self.set_status(status);
    }

    /// Registra falha de verificação sem perder o último estado bom.
    pub fn note_failure(&mut self, error: &str) {
        let mut status = self.status.clone();
        status.last_error = Some(fio_core::sanitize::clean(error));
        status.stage = UpdateStage::Failed;
        self.status = status;
        if let Err(err) = self.persist() {
            tracing::warn!(
                erro = %fio_core::sanitize::clean(&err.to_string()),
                "não foi possível gravar o cache de atualização (falha registrada)"
            );
        }
    }

    /// Marca que existe download em andamento/baixado.
    pub fn set_stage(&mut self, stage: UpdateStage) {
        let mut status = self.status.clone();
        status.stage = stage;
        self.status = status;
    }

    /// Grava o cache em disco de forma atômica.
    pub fn persist(&self) -> FioResult<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            fio_core::paths::ensure_dir(parent)?;
        }
        let json = serde_json::to_vec_pretty(&self.status)?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Recarrega do disco (usado quando o app atualiza o cache).
    #[allow(dead_code)]
    pub fn reload(&mut self) {
        *self = Self::load(self.path.clone());
    }
}

fn neutral_status() -> UpdateStatus {
    UpdateStatus {
        current: fio_core::version::VERSION.to_string(),
        latest: None,
        required: false,
        enforcement: UpdateEnforcement::Hard,
        checked_unix: None,
        changelog_url: None,
        download_url: None,
        sha256: None,
        notes: None,
        last_error: None,
        download_percent: None,
        stage: UpdateStage::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn required_status(required: bool, enforcement: UpdateEnforcement) -> UpdateStatus {
        UpdateStatus {
            current: "0.1.0".into(),
            latest: Some("0.2.0".into()),
            required,
            enforcement,
            checked_unix: Some(fio_core::events::now_unix()),
            stage: UpdateStage::Required,
            ..neutral_status()
        }
    }

    #[test]
    fn sem_cache_nao_bloqueia() {
        let dir = std::env::temp_dir().join(format!("fio-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let gate = UpdateGate::load(dir.join("update-status.json"));
        assert!(!gate.is_blocking());
        assert!(gate.block_error().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn required_hard_bloqueia_com_erro_update_required() {
        let gate = UpdateGate::in_memory(required_status(true, UpdateEnforcement::Hard));
        assert!(gate.is_blocking());
        let err = gate.block_error().expect("deveria bloquear");
        assert!(matches!(err, FioError::UpdateRequired { .. }));
        assert_eq!(err.code(), "update_required");
        assert!(err.to_string().contains("0.2.0"));
    }

    #[test]
    fn required_soft_nao_bloqueia() {
        let gate = UpdateGate::in_memory(required_status(true, UpdateEnforcement::Soft));
        assert!(!gate.is_blocking());
        assert!(gate.block_error().is_none());
    }

    #[test]
    fn atualizado_nao_bloqueia() {
        let gate = UpdateGate::in_memory(required_status(false, UpdateEnforcement::Hard));
        assert!(!gate.is_blocking());
    }

    #[test]
    fn persiste_e_recarrega() {
        let dir = std::env::temp_dir().join(format!("fio-gate-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("update-status.json");
        let mut gate = UpdateGate::load(&path);
        gate.set_status(required_status(true, UpdateEnforcement::Hard));
        assert!(path.exists());

        let loaded = UpdateGate::load(&path);
        assert!(loaded.is_blocking());
        assert_eq!(loaded.required_version().as_deref(), Some("0.2.0"));

        // Cache corrompido volta ao neutro sem panic.
        std::fs::write(&path, b"{lixo").expect("gravar lixo");
        let broken = UpdateGate::load(&path);
        assert!(!broken.is_blocking());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falha_registrada_nao_apaga_bloqueio() {
        let mut gate = UpdateGate::in_memory(required_status(true, UpdateEnforcement::Hard));
        gate.note_failure("timeout no manifesto");
        assert!(gate.is_blocking(), "bloqueio anterior continua valendo");
        assert!(gate.status().last_error.is_some());
    }

    #[test]
    fn required_version_ausente_nao_bloqueia() {
        let mut status = required_status(true, UpdateEnforcement::Hard);
        status.latest = Some("0.1.0".into());
        let gate = UpdateGate::in_memory(status);
        assert!(!gate.is_blocking());
        assert_eq!(gate.required_version(), None);
    }
}
