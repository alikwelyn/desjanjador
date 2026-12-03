//! Caminhos de dados do desjanjador.
//!
//! * Configuração/serviço/segredos: `%ProgramData%\desjanjador` (somente
//!   Administradores e SYSTEM escrevem).
//! * Dados do usuário (cache de atualização, logs da UI): `%LOCALAPPDATA%\desjanjador`.
//!
//! Em testes e CI, definir `DESJANJADOR_DATA_DIR` move tudo para uma raiz isolada —
//! nenhum teste toca a instalação real.

use std::path::{Path, PathBuf};

use crate::errors::FioResult;

/// Raiz de dados do sistema (config, estado, segredos, logs do serviço).
pub fn program_data_dir() -> PathBuf {
    if let Some(root) = test_root() {
        return root;
    }
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join(crate::APP_ID);
        }
    }
    PathBuf::from("C:\\ProgramData").join(crate::APP_ID)
}

/// Raiz de dados por usuário (cache de atualização, logs da interface).
pub fn user_dir() -> PathBuf {
    if let Some(root) = test_root() {
        return root.join("user");
    }
    #[cfg(windows)]
    {
        if let Some(la) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(la).join(crate::APP_ID);
        }
    }
    std::env::temp_dir().join(crate::APP_ID)
}

pub fn config_path() -> PathBuf {
    program_data_dir().join("config.toml")
}

pub fn secrets_path() -> PathBuf {
    program_data_dir().join("secrets.dat")
}

pub fn state_path() -> PathBuf {
    program_data_dir().join("state.toml")
}

pub fn audit_path() -> PathBuf {
    log_dir().join("audit.jsonl")
}

pub fn service_log_path() -> PathBuf {
    log_dir().join("fio-service.log")
}

pub fn log_dir() -> PathBuf {
    program_data_dir().join("logs")
}

pub fn update_dir() -> PathBuf {
    user_dir().join("updates")
}

pub fn update_cache_path() -> PathBuf {
    user_dir().join("update-cache.json")
}

pub fn pipe_security_path() -> PathBuf {
    program_data_dir().join("pipe.sddl")
}

pub fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn test_root() -> Option<PathBuf> {
    std::env::var_os("DESJANJADOR_DATA_DIR").map(PathBuf::from)
}

/// Cria o diretório se ainda não existir.
pub fn ensure_dir(dir: &Path) -> FioResult<()> {
    std::fs::create_dir_all(dir)?;
    Ok(())
}

/// Prepara as pastas de execução.
pub fn ensure_layout() -> FioResult<()> {
    ensure_dir(&program_data_dir())?;
    ensure_dir(&log_dir())?;
    ensure_dir(&user_dir())?;
    ensure_dir(&update_dir())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caminhos_ficam_sob_a_raiz() {
        let root = std::env::temp_dir().join("fio-paths-test");
        std::env::set_var("DESJANJADOR_DATA_DIR", &root);
        assert!(config_path().starts_with(&root));
        assert!(audit_path().starts_with(&root));
        assert!(update_dir().starts_with(&root));
        std::env::remove_var("DESJANJADOR_DATA_DIR");
    }
}
