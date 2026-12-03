//! # fio-server-cli
//!
//! Lógica da CLI administrativa `desjanjador-server`, a ferramenta que roda no **bare
//! metal Linux do dono** (produção) e também no Windows (testes/uso local).
//!
//! A crate é dividida em módulos de biblioteca (este arquivo) e um binário
//! fino (`src/main.rs`) que só interpreta argumentos e imprime resultados —
//! assim a lógica toda pode ser exercitada pelos testes de integração.
//!
//! ## Modelo de armazenamento
//!
//! Tudo vive no diretório apontado por `--dir` (produção: `/etc/fio`):
//!
//! | arquivo          | permissão | conteúdo                                        |
//! |------------------|-----------|-------------------------------------------------|
//! | `server.toml`    | 0644      | configuração (endpoint, porta, rede, DNS, MTU)   |
//! | `server.key`     | 0600      | chave privada Curve25519 do servidor (base64)    |
//! | `peers.json`     | 0600      | cadastro de peers, versionado, com histórico     |
//! | `<iface>.conf`   | 0600      | saída do `render` (WireGuard)                    |
//! | `nftables.conf`  | 0644      | saída do `render` (firewall)                     |
//! | `peers.nft`      | 0644      | conjunto de IPs ativos (para incluir no nftables)|
//! | `<iface>.conf.sha256` | 0644 | checksum do `wg0.conf` gerado                    |
//!
//! Não há banco de dados. Toda escrita é atômica (`tmp` + `rename`) e os
//! arquivos com segredo são criados já com `0600` (em Unix).
//!
//! ## O que esta crate **não** faz
//!
//! - Não fala com o app Windows nem com o serviço: é uma ferramenta offline
//!   de provisionamento/auditoria do servidor.
//! - Não guarda telemetria e não faz chamadas de rede de saída (as únicas
//!   execuções externas são comandos locais de diagnóstico em `health`).
//! - Nunca imprime chave privada do servidor em `stdout`.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]
#![warn(rust_2018_idioms)]

pub mod check;
pub mod commands;
pub mod error;
pub mod exec;
pub mod health;
pub mod keys;
pub mod model;
pub mod net;
pub mod profile;
pub mod render;
pub mod store;
pub mod util;

pub use error::{CliError, CliResult};

/// Versão do binário, vinda do `fio-core` (fonte: `Cargo.toml` do workspace).
pub const VERSION: &str = fio_core::version::VERSION;

/// Schema do `server.toml`. Incrementos exigem migração explícita.
pub const SERVER_SCHEMA: u32 = 1;

/// Schema do `peers.json`. Incrementos exigem migração explícita.
pub const PEERS_SCHEMA: u32 = 1;

/// Nome do binário (usado em mensagens de ajuda e nos arquivos gerados).
pub const BIN_NAME: &str = "desjanjador-server";

/// Nome da unit systemd principal criada pelo provisionamento.
pub const WG_SYSTEMD_UNIT: &str = "fio-wg.service";

/// Endpoint de exemplo usado quando `--endpoint` não é informado.
///
/// `203.0.113.10` pertence ao bloco de documentação (RFC 5737, TEST-NET-3):
/// é impossível confundir com um servidor real. Troque pelo IP/domínio do seu
/// bare metal.
pub const PLACEHOLDER_ENDPOINT_HOST: &str = "203.0.113.10";

/// Porta UDP padrão do WireGuard.
pub const DEFAULT_WG_PORT: u16 = 51820;

/// Interface padrão do túnel.
pub const DEFAULT_INTERFACE: &str = "wg0";

/// MTU padrão para WireGuard sobre WAN doméstica/ISP comum.
pub const DEFAULT_MTU: u16 = 1420;

/// Rede padrão do túnel (`10.66.0.0/24` é o padrão do projeto).
pub const DEFAULT_NETWORK: &str = "10.66.0.0/24";

/// DNS padrão entregue aos clientes.
pub const DEFAULT_DNS: &str = "1.1.1.1";

/// Keepalive padrão dos clientes, em segundos.
pub const DEFAULT_KEEPALIVE: u16 = 25;

/// Diretório de configuração padrão do `--dir`.
///
/// Em produção (`Linux`) é `/etc/fio`; no Windows (uso local/testes) é
/// `%ProgramData%\desjanjador\server`. Sempre dá para sobrescrever com `--dir`.
pub const DEFAULT_DIR: &str = if cfg!(windows) {
    "C:\\ProgramData\\desjanjador\\server"
} else {
    "/etc/fio"
};
