//! # fio-core
//!
//! Núcleo compartilhado do desjanjador: modelos, configuração, máquina de estados,
//! eventos de auditoria e o protocolo IPC usado entre a interface (`desjanjador.exe`)
//! e o serviço privilegiado (`desjanjador-service.exe`).
//!
//! Regra de ouro do crate: **zero código de plataforma** e **zero segredos
//! serializados**. Chaves privadas vivem em `fio-security` e nunca entram em
//! `Config` — apenas uma referência (`secret_ref`).

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod activation;
pub mod config;
pub mod errors;
pub mod events;
pub mod ipc;
pub mod paths;
pub mod profile;
pub mod sanitize;
pub mod state;
pub mod version;

pub use config::Config;
pub use errors::{FioError, FioResult};
pub use state::{ConnectionState, StateEvent, StateMachine, StateSnapshot};

/// Nome comercial exibido na interface.
pub const APP_NAME: &str = "desjanjador";
/// Subtítulo fixo da interface.
pub const APP_TAGLINE: &str = "Private Network Relay";
/// Nome interno usado em pastas, registro e serviço.
pub const APP_ID: &str = "desjanjador";

/// Nome do serviço no Windows (Service Control Manager).
pub const SERVICE_NAME: &str = "DesjanjadorService";
/// Nome amigável do serviço.
pub const SERVICE_DISPLAY_NAME: &str = "desjanjador network service";
/// Descrição do serviço.
pub const SERVICE_DESCRIPTION: &str =
    "Gerencia o túnel WireGuard e o roteamento seletivo do desjanjador. Sem telemetria externa.";

/// Nome do Named Pipe de IPC.
pub const PIPE_NAME: &str = r"\\.\pipe\desjanjador-service-v1";
/// Nome sem o prefixo, usado por `CreateNamedPipeW`.
pub const PIPE_NAME_LOCAL: &str = r"desjanjador-service-v1";

/// Versão do formato de configuração em disco. Incrementos exigem migração.
pub const CONFIG_SCHEMA: u32 = 1;
/// Versão do formato do arquivo de estado/reconciliação.
pub const STATE_SCHEMA: u32 = 1;
/// Versão do protocolo IPC (mensagens JSON por linha).
pub const IPC_PROTOCOL: u32 = 1;

/// Chave do registro para inicialização automática.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
