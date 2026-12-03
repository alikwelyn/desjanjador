//! Preferências da interface.
//!
//! A fonte de verdade é o `config.toml` do serviço (`ui.close_to_tray`,
//! `ui.minimize_to_tray`, `ui.start_with_windows`). Quando o arquivo não pode
//! ser lido — instalação ausente, permissão negada, JSON quebrado — a
//! interface cai para um arquivo local em `%LOCALAPPDATA%\desjanjador\ui-prefs.json` e,
//! por último, para os padrões (esconder na bandeja).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use fio_core::config::{Config, UiConfig};

/// Tamanho máximo aceito para um perfil WireGuard colado/importado.
pub const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// De onde as preferências vieram (usado no diagnóstico).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Lidas do `config.toml` do serviço.
    Config,
    /// Lidas do arquivo local da interface.
    Local,
    /// Valores padrão.
    Default,
}

/// Preferências efetivas da interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preferences {
    pub close_to_tray: bool,
    pub minimize_to_tray: bool,
    pub start_with_windows: bool,
    pub source: Source,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            minimize_to_tray: true,
            start_with_windows: false,
            source: Source::Default,
        }
    }
}

impl Preferences {
    /// Converte a seção `ui` da configuração.
    pub fn from_ui(ui: &UiConfig) -> Self {
        Self {
            close_to_tray: ui.close_to_tray,
            minimize_to_tray: ui.minimize_to_tray,
            start_with_windows: ui.start_with_windows,
            source: Source::Config,
        }
    }

    /// Caminho do arquivo local de preferências.
    pub fn local_path() -> PathBuf {
        fio_core::paths::user_dir().join("ui-prefs.json")
    }

    /// Carrega as preferências na ordem config → local → padrões.
    pub fn load() -> Self {
        Self::load_from(&fio_core::paths::config_path(), &Self::local_path())
    }

    /// Variante testável de [`Preferences::load`].
    pub fn load_from(config_path: &Path, local_path: &Path) -> Self {
        if let Ok(config) = Config::load_lenient(config_path) {
            return Self::from_ui(&config.ui);
        }
        if let Some(local) = LocalPrefs::load(local_path) {
            return Self {
                close_to_tray: local.close_to_tray,
                minimize_to_tray: local.minimize_to_tray,
                start_with_windows: local.start_with_windows,
                source: Source::Local,
            };
        }
        Self::default()
    }

    /// Grava o arquivo local (usado quando a configuração não é gravável).
    pub fn save_local(&self) -> Result<(), String> {
        self.save_to(&Self::local_path())
    }

    /// Variante testável de [`Preferences::save_local`].
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let local = LocalPrefs {
            close_to_tray: self.close_to_tray,
            minimize_to_tray: self.minimize_to_tray,
            start_with_windows: self.start_with_windows,
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    format!("não foi possível criar a pasta de preferências: {err}")
                })?;
            }
        }
        let text = serde_json::to_string_pretty(&local)
            .map_err(|err| format!("falha ao serializar preferências: {err}"))?;
        std::fs::write(path, text)
            .map_err(|err| format!("não foi possível gravar as preferências: {err}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalPrefs {
    close_to_tray: bool,
    minimize_to_tray: bool,
    #[serde(default)]
    start_with_windows: bool,
}

impl LocalPrefs {
    fn load(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }
}

/// Lê um perfil WireGuard de um arquivo, com limite de tamanho.
///
/// O conteúdo **nunca** é registrado em log: ele carrega a chave privada e vai
/// direto para o IPC do serviço.
pub fn read_profile_file(path: &Path) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| format!("não foi possível abrir {}: {err}", path.display()))?;
    if metadata.len() as usize > MAX_PROFILE_BYTES {
        return Err(format!(
            "o arquivo {} é grande demais para um perfil (máx. {} KiB)",
            path.display(),
            MAX_PROFILE_BYTES / 1024
        ));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("não foi possível ler {}: {err}", path.display()))?;
    if !text.contains("[Interface]") {
        return Err(
            "o arquivo escolhido não parece um perfil WireGuard (falta [Interface])".to_string(),
        );
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fio-app-settings-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("criar pasta temporária");
        dir
    }

    #[test]
    fn padroes_escondem_na_bandeja() {
        let prefs = Preferences::default();
        assert!(prefs.close_to_tray);
        assert!(prefs.minimize_to_tray);
        assert!(!prefs.start_with_windows);
        assert_eq!(prefs.source, Source::Default);
    }

    #[test]
    fn carrega_do_config_quando_existe() {
        let dir = temp_dir("cfg");
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        config.ui.close_to_tray = false;
        config.ui.minimize_to_tray = false;
        config.save(&config_path).expect("gravar config de teste");
        let prefs = Preferences::load_from(&config_path, &dir.join("ui-prefs.json"));
        assert_eq!(prefs.source, Source::Config);
        assert!(!prefs.close_to_tray);
        assert!(!prefs.minimize_to_tray);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sem_config_usa_arquivo_local() {
        let dir = temp_dir("local");
        let local_path = dir.join("ui-prefs.json");
        let prefs = Preferences {
            close_to_tray: false,
            minimize_to_tray: true,
            start_with_windows: true,
            source: Source::Local,
        };
        prefs.save_to(&local_path).expect("gravar preferências");
        let loaded = Preferences::load_from(&dir.join("nao-existe.toml"), &local_path);
        assert_eq!(loaded.source, Source::Local);
        assert!(!loaded.close_to_tray);
        assert!(loaded.start_with_windows);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arquivo_local_quebrado_volta_ao_padrao() {
        let dir = temp_dir("quebrado");
        let local_path = dir.join("ui-prefs.json");
        std::fs::write(&local_path, b"{ nao e json").expect("gravar lixo");
        let prefs = Preferences::load_from(&dir.join("nao-existe.toml"), &local_path);
        assert_eq!(prefs.source, Source::Default);
        assert!(prefs.close_to_tray);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn perfil_invalido_e_rejeitado() {
        let dir = temp_dir("perfil");
        let path = dir.join("perfil.conf");
        std::fs::write(&path, b"qualquer coisa").expect("gravar");
        let err = read_profile_file(&path).expect_err("deveria recusar");
        assert!(err.contains("WireGuard"), "{err}");

        std::fs::write(&path, b"[Interface]\nPrivateKey = abc\n").expect("gravar");
        let text = read_profile_file(&path).expect("perfil válido");
        assert!(text.contains("[Interface]"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn perfil_grande_demais_e_rejeitado() {
        let dir = temp_dir("grande");
        let path = dir.join("perfil.conf");
        let text = format!("[Interface]\n{}\n", "x".repeat(MAX_PROFILE_BYTES + 10));
        std::fs::write(&path, text).expect("gravar");
        let err = read_profile_file(&path).expect_err("deveria recusar");
        assert!(err.contains("grande demais"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
