//! Erros da CLI administrativa.
//!
//! Regra do projeto: nenhuma variante carrega segredo. `Debug` de tipos que
//! contêm chave privada é implementado à mão e redige o campo (ver
//! [`crate::keys::KeyPair`] e [`crate::model::PeerRecord`]).

use fio_core::errors::FioError;

/// Resultado padrão da CLI.
pub type CliResult<T> = std::result::Result<T, CliError>;

/// Erros da linha de comando.
///
/// O `Display` é escrito em pt-BR e pensado para ser lido pelo operador: é o
/// texto que aparece no `stderr` quando o comando falha.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Erro vindo do `fio-core` (I/O, configuração, serialização).
    #[error("{0}")]
    Core(#[from] FioError),

    /// Uso incorreto do comando ou dado informado pelo operador.
    #[error("{0}")]
    Usage(String),

    /// Peer pedido não existe no cadastro.
    #[error("peer '{0}' não encontrado em peers.json (veja `desjanjador-server peer list`)")]
    PeerNotFound(String),

    /// Já existe um peer ativo com o mesmo nome.
    #[error("já existe um peer com o nome '{0}'; escolha outro nome ou revogue o antigo")]
    DuplicatePeer(String),

    /// Operação recusada porque o peer está revogado.
    #[error("o peer '{name}' foi revogado em {when}; reative-o recriando com `peer add` (novo par de chaves)")]
    PeerRevoked { name: String, when: String },

    /// Diretório de configuração ausente ou incompleto.
    #[error(
        "diretório de configuração inválido: {0}; rode `desjanjador-server init --dir <caminho>` primeiro"
    )]
    MissingConfig(String),

    /// Nenhum endereço livre na rede do túnel.
    #[error("rede do túnel esgotada: não há IP livre em {0}; aumente a rede ou revogue peers")]
    NetworkExhausted(String),

    /// Falha ao executar um comando externo (best-effort, em `health`).
    #[error("falha ao executar '{program}': {detail}")]
    External { program: String, detail: String },

    /// Já existe configuração no diretório e `--force` não foi passado.
    #[error("'{0}' já existe; use --force para sobrescrever (isso descarta o server.key atual)")]
    AlreadyInitialized(String),
}

impl CliError {
    /// Código de saída para o shell. Mantém compatibilidade com os códigos
    /// do `fio-core` (66 = config inválida, 77 = não autorizado, etc.).
    pub fn exit_code(&self) -> i32 {
        match self {
            CliError::Core(e) => e.exit_code(),
            CliError::Usage(_) => 2,
            CliError::PeerNotFound(_) => 67,
            CliError::DuplicatePeer(_) => 65,
            CliError::PeerRevoked { .. } => 68,
            CliError::MissingConfig(_) => 66,
            CliError::NetworkExhausted(_) => 65,
            CliError::External { .. } => 1,
            CliError::AlreadyInitialized(_) => 73,
        }
    }

    /// Atalho para erros de uso.
    pub fn usage(message: impl Into<String>) -> Self {
        CliError::Usage(message.into())
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        CliError::Core(FioError::Io(value))
    }
}

impl From<serde_json::Error> for CliError {
    fn from(value: serde_json::Error) -> Self {
        CliError::Core(FioError::Serialization(value.to_string()))
    }
}

impl From<toml::de::Error> for CliError {
    fn from(value: toml::de::Error) -> Self {
        CliError::Core(FioError::Config(value.to_string()))
    }
}

impl From<toml::ser::Error> for CliError {
    fn from(value: toml::ser::Error) -> Self {
        CliError::Core(FioError::Serialization(value.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codigos_de_saida_sao_estaveis() {
        assert_eq!(CliError::usage("x").exit_code(), 2);
        assert_eq!(CliError::PeerNotFound("a".into()).exit_code(), 67);
        assert_eq!(CliError::DuplicatePeer("a".into()).exit_code(), 65);
        assert_eq!(CliError::Core(FioError::Config("x".into())).exit_code(), 66);
    }

    #[test]
    fn mensagens_sao_em_portugues() {
        let e = CliError::DuplicatePeer("Fulano".into());
        assert!(e.to_string().contains("já existe um peer"));
    }
}
