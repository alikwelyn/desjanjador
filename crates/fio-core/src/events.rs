//! Eventos de auditoria (JSONL) e log rotativo.
//!
//! O log de auditoria é a fonte de verdade pós-incidente: toda transição de
//! estado, alteração de rota, falha de engine e decisão de atualização passa
//! por aqui, já sanitizada.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errors::FioResult;
use crate::sanitize;
use crate::state::ConnectionState;

/// Tipo do evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ServiceStart,
    ServiceStop,
    StateChange,
    ConnectRequest,
    ConnectOk,
    ConnectFail,
    Disconnect,
    EngineInit,
    EngineFail,
    PolicyApply,
    PolicyRollback,
    HealthDegraded,
    HealthRecovered,
    UpdateCheck,
    UpdateRequired,
    UpdateDownloaded,
    UpdateApplied,
    UpdateFailed,
    IpcAccepted,
    IpcRejected,
    ConfigChanged,
    ProfileImported,
    SecretStored,
    RecoveryStart,
    RecoveryDone,
    Diagnostics,
    Report,
    Custom,
}

impl EventKind {
    pub fn code(self) -> &'static str {
        match self {
            EventKind::ServiceStart => "service_start",
            EventKind::ServiceStop => "service_stop",
            EventKind::StateChange => "state_change",
            EventKind::ConnectRequest => "connect_request",
            EventKind::ConnectOk => "connect_ok",
            EventKind::ConnectFail => "connect_fail",
            EventKind::Disconnect => "disconnect",
            EventKind::EngineInit => "engine_init",
            EventKind::EngineFail => "engine_fail",
            EventKind::PolicyApply => "policy_apply",
            EventKind::PolicyRollback => "policy_rollback",
            EventKind::HealthDegraded => "health_degraded",
            EventKind::HealthRecovered => "health_recovered",
            EventKind::UpdateCheck => "update_check",
            EventKind::UpdateRequired => "update_required",
            EventKind::UpdateDownloaded => "update_downloaded",
            EventKind::UpdateApplied => "update_applied",
            EventKind::UpdateFailed => "update_failed",
            EventKind::IpcAccepted => "ipc_accepted",
            EventKind::IpcRejected => "ipc_rejected",
            EventKind::ConfigChanged => "config_changed",
            EventKind::ProfileImported => "profile_imported",
            EventKind::SecretStored => "secret_stored",
            EventKind::RecoveryStart => "recovery_start",
            EventKind::RecoveryDone => "recovery_done",
            EventKind::Diagnostics => "diagnostics",
            EventKind::Report => "report",
            EventKind::Custom => "custom",
        }
    }
}

/// Evento de auditoria sanitizado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub at_unix: i64,
    pub kind: EventKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ConnectionState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data: BTreeMap<String, String>,
}

impl AuditEvent {
    pub fn new(kind: EventKind, message: impl Into<String>) -> Self {
        Self {
            seq: 0,
            at_unix: now_unix(),
            kind,
            message: sanitize::clean(&message.into()),
            state: None,
            data: BTreeMap::new(),
        }
    }

    pub fn with_state(mut self, state: ConnectionState) -> Self {
        self.state = Some(state);
        self
    }

    pub fn with(mut self, key: &str, value: impl Into<String>) -> Self {
        self.data
            .insert(key.to_string(), sanitize::clean(&value.into()));
        self
    }

    /// Uma linha JSON (sem `\n` interno).
    pub fn to_jsonl(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                r#"{{"seq":{},"at_unix":{},"kind":"custom","message":"evento não serializável"}}"#,
                self.seq, self.at_unix
            )
        })
    }
}

/// Hora atual em segundos Unix.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Escritor JSONL com rotação por tamanho.
#[derive(Debug)]
pub struct AuditWriter {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    seq: u64,
}

impl AuditWriter {
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, max_files: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes,
            max_files: max_files.max(1),
            seq: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acrescenta o evento, rotacionando se necessário.
    pub fn append(&mut self, mut event: AuditEvent) -> FioResult<()> {
        if let Some(parent) = self.path.parent() {
            crate::paths::ensure_dir(parent)?;
        }
        if self.should_rotate() {
            self.rotate()?;
        }
        self.seq += 1;
        event.seq = self.seq;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(event.to_jsonl().as_bytes())?;
        file.write_all(b"\n")?;
        Ok(())
    }

    fn should_rotate(&self) -> bool {
        std::fs::metadata(&self.path)
            .map(|m| m.len() >= self.max_bytes)
            .unwrap_or(false)
    }

    fn rotate(&mut self) -> FioResult<()> {
        for i in (1..self.max_files).rev() {
            let from = with_index(&self.path, i);
            let to = with_index(&self.path, i + 1);
            if from.exists() {
                let _ = std::fs::rename(&from, &to);
            }
        }
        if self.path.exists() {
            let _ = std::fs::rename(&self.path, with_index(&self.path, 1));
        }
        Ok(())
    }
}

fn with_index(path: &Path, index: usize) -> PathBuf {
    let mut p = path.to_path_buf();
    let ext = format!(
        "{}.{}",
        path.extension().and_then(|e| e.to_str()).unwrap_or("log"),
        index
    );
    p.set_extension(ext);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evento_sanitiza_mensagem() {
        let ev = AuditEvent::new(
            EventKind::ConnectFail,
            "falha com PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
        );
        let line = ev.to_jsonl();
        assert!(!line.contains("yAnz5TF"));
        assert!(line.contains("state_change") || line.contains("connect_fail"));
    }

    #[test]
    fn writer_grava_jsonl() {
        let dir = std::env::temp_dir().join(format!("fio-audit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let mut w = AuditWriter::new(&path, 1024 * 1024, 3);
        w.append(
            AuditEvent::new(EventKind::ServiceStart, "início")
                .with_state(ConnectionState::Disconnected)
                .with("pid", "1234"),
        )
        .unwrap();
        w.append(AuditEvent::new(EventKind::ConnectOk, "conectado"))
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        let first: AuditEvent = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(first.data.get("pid").map(String::as_str), Some("1234"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotacao_cria_numerados() {
        let dir = std::env::temp_dir().join(format!("fio-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let mut w = AuditWriter::new(&path, 80, 3);
        for i in 0..10 {
            w.append(AuditEvent::new(EventKind::Custom, format!("evento {i}")))
                .unwrap();
        }
        let rotated = dir.join("audit.jsonl.1");
        assert!(rotated.exists(), "deveria ter rotacionado");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
