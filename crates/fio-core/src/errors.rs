//! Erros tipados do desjanjador.
//!
//! Nenhuma variante carrega segredos: mensagens passam por [`crate::sanitize`]
//! antes de irem para log, IPC ou relatório.

use crate::state::ConnectionState;

/// Resultado padrão do projeto.
pub type FioResult<T> = std::result::Result<T, FioError>;

/// Erros do desjanjador.
#[derive(Debug, thiserror::Error)]
pub enum FioError {
    #[error("configuração inválida: {0}")]
    Config(String),

    #[error("erro de I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("falha de serialização: {0}")]
    Serialization(String),

    #[error("segredo indisponível ou corrompido: {0}")]
    Secret(String),

    #[error("não autorizado: {0}")]
    NotAuthorized(String),

    #[error("atualização obrigatória: instalada {current}, exigida {required}")]
    UpdateRequired { current: String, required: String },

    #[error("motor de rede: {0}")]
    Engine(String),

    #[error("política de rotas: {0}")]
    Policy(String),

    #[error("falha de IPC: {0}")]
    Ipc(String),

    #[error("falha de rede: {0}")]
    Network(String),

    #[error("falha do serviço: {0}")]
    Service(String),

    #[error("transição de estado inválida: {from:?} -> {to:?}")]
    InvalidTransition {
        from: ConnectionState,
        to: ConnectionState,
    },

    #[error("operação não suportada: {0}")]
    NotSupported(String),

    #[error("tempo esgotado: {0}")]
    Timeout(String),

    #[error("erro interno: {0}")]
    Internal(String),
}

impl FioError {
    /// Código estável para IPC/telemetria (não muda entre versões).
    pub fn code(&self) -> &'static str {
        match self {
            FioError::Config(_) => "config_invalid",
            FioError::Io(_) => "io_error",
            FioError::Serialization(_) => "serialization_error",
            FioError::Secret(_) => "secret_unavailable",
            FioError::NotAuthorized(_) => "not_authorized",
            FioError::UpdateRequired { .. } => "update_required",
            FioError::Engine(_) => "engine_failure",
            FioError::Policy(_) => "policy_failure",
            FioError::Ipc(_) => "ipc_failure",
            FioError::Network(_) => "network_error",
            FioError::Service(_) => "service_failure",
            FioError::InvalidTransition { .. } => "invalid_transition",
            FioError::NotSupported(_) => "not_supported",
            FioError::Timeout(_) => "timeout",
            FioError::Internal(_) => "internal",
        }
    }

    /// Se uma nova tentativa automática faz sentido.
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            FioError::Io(_)
                | FioError::Engine(_)
                | FioError::Ipc(_)
                | FioError::Network(_)
                | FioError::Timeout(_)
                | FioError::Service(_)
        )
    }

    /// Código de saída para a CLI administrativa.
    pub fn exit_code(&self) -> i32 {
        match self {
            FioError::NotAuthorized(_) => 77,
            FioError::UpdateRequired { .. } => 78,
            FioError::Config(_) | FioError::Serialization(_) => 66,
            FioError::NotSupported(_) => 69,
            FioError::Timeout(_) => 124,
            _ => 1,
        }
    }
}

impl From<serde_json::Error> for FioError {
    fn from(e: serde_json::Error) -> Self {
        FioError::Serialization(e.to_string())
    }
}

impl From<toml::de::Error> for FioError {
    fn from(e: toml::de::Error) -> Self {
        FioError::Config(e.to_string())
    }
}

impl From<toml::ser::Error> for FioError {
    fn from(e: toml::ser::Error) -> Self {
        FioError::Serialization(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codigos_sao_estaveis() {
        assert_eq!(FioError::NotSupported("x".into()).code(), "not_supported");
        assert_eq!(FioError::NotAuthorized("x".into()).exit_code(), 77);
        assert!(FioError::Timeout("x".into()).retryable());
        assert!(!FioError::Config("x".into()).retryable());
    }
}
