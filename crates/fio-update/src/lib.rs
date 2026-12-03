//! # fio-update
//!
//! Atualização obrigatória do desjanjador.
//!
//! O fluxo decidido com o dono do projeto:
//! 1. O app/serviço consulta um **manifesto JSON** publicado no repositório
//!    (`dist/manifest.json`) e atualizado pelo pipeline de release.
//! 2. Se o manifesto anunciar uma versão **maior** que a instalada, o app
//!    entra em `UpdateRequired` e **bloqueia o uso** (botão Conectar desligado
//!    e o serviço recusa `Connect` com `IpcError::update_required`).
//! 3. O instalador é baixado do GitHub Release, verificado por SHA-256 e
//!    executado; depois da atualização o bloqueio desaparece.
//!
//! Nada aqui depende de Node.js, de auto-updater de framework ou de servidor
//! de terceiros: o "servidor de atualização" é o próprio GitHub Releases.

#![forbid(unsafe_code)]

pub mod cache;
pub mod checker;
pub mod manifest;
pub mod signing;

pub use cache::UpdateCache;
pub use checker::{UpdateChecker, UpdateDecision, UpdatePolicy};
pub use manifest::{Asset, AssetKind, Manifest};
pub use signing::{verify_manifest, SignatureVerdict, MANIFEST_PUBKEY_B64};

/// Argumentos de instalação silenciosa do Inno Setup.
pub const SILENT_INSTALL_ARGS: &str = "/SILENT /SUPPRESSMSGBOXES /NORESTART /NOCANCEL";

/// Nome esperado do instalador publicado no release.
pub const INSTALLER_PREFIX: &str = "Desjanjador-Setup";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixo_do_instalador() {
        assert!(format!("{INSTALLER_PREFIX}-x64.exe").starts_with("Desjanjador-Setup"));
    }
}
