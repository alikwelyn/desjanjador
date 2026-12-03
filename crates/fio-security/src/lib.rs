//! # fio-security
//!
//! Tudo o que no desjanjador toca segredo, ACL ou integridade de binário vive aqui.
//! Nenhum outro crate do workspace chama DPAPI, `SetNamedSecurityInfoW` ou
//! `ConvertStringSecurityDescriptorToSecurityDescriptorW` diretamente.
//!
//! ## Responsabilidades
//!
//! * [`dpapi`] — proteger/desproteger blobs com a DPAPI do Windows
//!   (escopo de usuário e de máquina), com entropia fixa do desjanjador.
//! * [`credentials`] — cofre `secrets.dat`: header `FIOSEC\x01` + JSON com
//!   entradas cifradas em base64. Nunca guarda texto claro, nunca loga valor.
//! * [`permissions`] — identidade do processo (SID), elevação, SDDL do named
//!   pipe, endurecimento de DACL de arquivo/diretório e o `owner.sid` que
//!   autentica o cliente do IPC.
//! * [`integrity`] — SHA-256 em streaming, verificação de DLL e heurística de
//!   "local confiável" (Program Files / System32).
//!
//! ## Limitações reais (não prometa o que não existe)
//!
//! * A DPAPI protege contra leitura por outro usuário/máquina, **não** contra
//!   um processo já rodando como `SYSTEM` nem contra captura de memória do
//!   próprio serviço. Não há TPM/Hello envolvido.
//! * As ACLs são aplicadas via Win32 (`advapi32`); o crate não implementa
//!   herança própria — usa as regras padrão do Windows.
//! * Em sistemas não-Windows os módulos de plataforma compilam mas devolvem
//!   [`fio_core::FioError::NotSupported`]. O produto alvo é Windows 10/11 x64.
//! * `is_trusted_location` é uma heurística de caminho, não uma verificação
//!   de assinatura Authenticode. Não substitui política de instalação.

#![deny(missing_debug_implementations)]

pub mod credentials;
pub mod dpapi;
pub mod integrity;
pub mod permissions;

#[cfg(windows)]
mod win32;

pub use credentials::{SecretMeta, SecretStore};
pub use dpapi::{protect, unprotect, DpapiScope, DEFAULT_ENTROPY};
pub use integrity::{binary_hash, is_trusted_location, sha256_file, verify_file_sha256};
pub use permissions::{
    current_user_name, current_user_sid, harden_dir, harden_file, is_elevated, is_network_path,
    owner_sid_path, pipe_security_descriptor, process_user_sid, read_owner_sid, record_owner_sid,
};

/// Versão do formato de `secrets.dat` (parte do header `FIOSEC\x01`).
pub const SECRETS_FORMAT_VERSION: u8 = 1;

/// Nome do arquivo do cofre.
pub const SECRETS_FILE_NAME: &str = "secrets.dat";

/// Nome do arquivo que guarda o SID do dono da instalação.
pub const OWNER_SID_FILE_NAME: &str = "owner.sid";
