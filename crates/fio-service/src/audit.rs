//! Auditoria do serviço: um único ponto de escrita do `audit.jsonl`.
//!
//! Toda decisão do `DesjanjadorService` passa por aqui: transições de estado, falhas de
//! motor, rollback, IPC rejeitado, atualização e importação de perfil. Os
//! eventos são [`fio_core::events::AuditEvent`] já sanitizados na construção —
//! nunca colocamos chave, token ou blob no log.
//!
//! ## Limitações reais
//!
//! * A gravação é *best-effort*: se o disco estiver cheio, o serviço registra o
//!   aviso no log de tracing e continua vivo. Perder auditoria não pode
//!   derrubar o túnel (mas também nunca é reportado como sucesso).
//! * Rotação por tamanho (1 MiB × 5 arquivos) herdada do `AuditWriter` do
//!   `fio-core`: não há retenção por data nem compactação.
//! * O arquivo fica em `%ProgramData%\desjanjador\logs\audit.jsonl`; quem for
//!   Administrador/SYSTEM lê tudo — é auditoria local, não prova criptográfica.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use fio_core::events::{AuditEvent, AuditWriter, EventKind};
use fio_core::state::ConnectionState;

/// Tamanho máximo de um arquivo de auditoria antes de rotacionar.
pub const AUDIT_MAX_BYTES: u64 = 1024 * 1024;
/// Quantos arquivos rotacionados manter.
pub const AUDIT_MAX_FILES: usize = 5;

/// Escritor de auditoria compartilhado e serializado.
pub struct Audit {
    inner: Mutex<AuditWriter>,
    enabled: bool,
    count: AtomicU64,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit")
            .field("path", &self.path())
            .field("enabled", &self.enabled)
            .field("count", &self.count())
            .finish()
    }
}

impl Audit {
    /// Auditoria desligada (usada em testes que não querem sujar disco).
    #[allow(dead_code)]
    pub fn disabled() -> Self {
        Self {
            inner: Mutex::new(AuditWriter::new(
                std::env::temp_dir().join("fio-audit-disabled.jsonl"),
                AUDIT_MAX_BYTES,
                1,
            )),
            enabled: false,
            count: AtomicU64::new(0),
        }
    }

    /// Auditoria em um caminho explícito.
    pub fn new(path: impl Into<PathBuf>, enabled: bool) -> Self {
        Self {
            inner: Mutex::new(AuditWriter::new(path, AUDIT_MAX_BYTES, AUDIT_MAX_FILES)),
            enabled,
            count: AtomicU64::new(0),
        }
    }

    /// Auditoria no caminho padrão do serviço.
    #[allow(dead_code)]
    pub fn at_default_path(enabled: bool) -> Self {
        Self::new(fio_core::paths::audit_path(), enabled)
    }

    pub fn path(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|writer| writer.path().to_path_buf())
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Quantos eventos foram gravados desde a criação.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Monta um evento (sem gravar).
    pub fn event(&self, kind: EventKind, message: impl Into<String>) -> AuditEvent {
        AuditEvent::new(kind, message)
    }

    /// Grava o evento. Falha de I/O vira aviso, nunca erro fatal.
    pub fn record(&self, event: AuditEvent) {
        if !self.enabled {
            return;
        }
        let result = match self.inner.lock() {
            Ok(mut writer) => writer.append(event),
            Err(_) => {
                tracing::warn!("mutex da auditoria envenenado; evento perdido");
                return;
            }
        };
        match result {
            Ok(()) => {
                self.count.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                tracing::warn!(
                    erro = %fio_core::sanitize::clean(&err.to_string()),
                    "não foi possível gravar o evento de auditoria"
                );
            }
        }
    }

    /// Atalho: grava um evento de um tipo com mensagem.
    pub fn record_kind(&self, kind: EventKind, message: impl Into<String>) {
        self.record(self.event(kind, message));
    }

    /// Atalho: transição de estado com o estado de destino.
    pub fn record_state(&self, from: ConnectionState, to: ConnectionState, reason: &str) {
        let event = AuditEvent::new(
            EventKind::StateChange,
            format!("{} -> {} ({reason})", from.code(), to.code()),
        )
        .with_state(to);
        self.record(event);
    }

    /// Últimas `max_lines` linhas do arquivo (para diagnóstico).
    pub fn tail(&self, max_lines: usize) -> Vec<String> {
        let path = self.path();
        read_tail(&path, max_lines)
    }
}

/// Lê as últimas `max_lines` linhas de um arquivo, tolerante a falha.
pub fn read_tail(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..]
        .iter()
        .map(|line| fio_core::sanitize::truncate(&fio_core::sanitize::redact(line), 300))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grava_e_conta_eventos() {
        let dir = std::env::temp_dir().join(format!("fio-audit-svc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("audit.jsonl");
        let audit = Audit::new(&path, true);
        audit.record_kind(EventKind::ServiceStart, "início do serviço");
        audit.record_state(
            ConnectionState::Disconnected,
            ConnectionState::Preparing,
            "connect",
        );
        assert_eq!(audit.count(), 2);
        let tail = audit.tail(10);
        assert_eq!(tail.len(), 2);
        assert!(tail[1].contains("preparing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desligada_nao_grava() {
        let audit = Audit::disabled();
        audit.record_kind(EventKind::Custom, "nada");
        assert_eq!(audit.count(), 0);
        assert!(audit.tail(5).is_empty());
    }

    #[test]
    fn segredo_nao_vaza_para_auditoria() {
        let dir = std::env::temp_dir().join(format!("fio-audit-seg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("audit.jsonl");
        let audit = Audit::new(&path, true);
        audit.record_kind(
            EventKind::ConnectFail,
            "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
        );
        let text = std::fs::read_to_string(&path).expect("ler");
        assert!(!text.contains("yAnz5TF"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_de_arquivo_inexistente_e_vazio() {
        assert!(read_tail(Path::new("C:\\nao\\existe.jsonl"), 5).is_empty());
    }
}
