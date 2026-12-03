//! Identidade de build: versão, commit, alvo e perfil.

use crate::ipc::BuildInfo;

/// Versão semântica do crate (fonte: Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Commit git usado no build. `dev` quando compilado fora do repositório.
pub const GIT_SHA: &str = match option_env!("DESJANJADOR_GIT_SHA") {
    Some(s) => s,
    None => "dev",
};

/// Data/hora UTC do build em RFC 3339.
pub const BUILD_DATE: &str = match option_env!("DESJANJADOR_BUILD_DATE") {
    Some(s) => s,
    None => "desconhecida",
};

/// Alvo de compilação (`x86_64-pc-windows-msvc`).
pub const TARGET: &str = match option_env!("DESJANJADOR_TARGET") {
    Some(s) => s,
    None => "unknown",
};

/// Perfil de compilação (`release`, `debug`, `bench-lto`).
pub const PROFILE: &str = match option_env!("DESJANJADOR_PROFILE") {
    Some(s) => s,
    None => "unknown",
};

/// Versão curta exibida na interface: `0.1.0 · 3f2a1c9`.
pub fn short_version() -> String {
    if GIT_SHA == "dev" || GIT_SHA.is_empty() {
        VERSION.to_string()
    } else {
        format!("{VERSION} · {}", &GIT_SHA[..GIT_SHA.len().min(7)])
    }
}

/// Metadados completos do binário atual.
pub fn build_info() -> BuildInfo {
    BuildInfo {
        version: VERSION.to_string(),
        commit: GIT_SHA.to_string(),
        target: TARGET.to_string(),
        profile: PROFILE.to_string(),
        built_at: BUILD_DATE.to_string(),
        protocol: crate::IPC_PROTOCOL,
    }
}

/// Compara a versão instalada com a exigida pelo servidor/manifesto.
///
/// Retorna `true` quando `required` é maior que a versão atual — situação em
/// que o aplicativo deve bloquear o uso até a atualização.
pub fn needs_update(required: &str) -> bool {
    match (
        semver::Version::parse(required),
        semver::Version::parse(VERSION),
    ) {
        (Ok(req), Ok(cur)) => req > cur,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versao_atual_e_semver() {
        semver::Version::parse(VERSION).expect("VERSION precisa ser semver");
    }

    #[test]
    fn compara_versoes() {
        assert!(needs_update("999.0.0"));
        assert!(!needs_update("0.0.1"));
    }
}
