//! Cache local do último resultado de verificação.
//!
//! Serve para a interface mostrar "atualização obrigatória" imediatamente na
//! abertura, mesmo antes da primeira consulta de rede (ou quando o servidor de
//! atualização está fora do ar).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use fio_core::errors::FioResult;

use crate::checker::UpdateDecision;

const CACHE_SCHEMA: u32 = 1;

/// Cache persistido em `%LOCALAPPDATA%\desjanjador\update-cache.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateCache {
    pub schema: u32,
    pub last_error: Option<String>,
    pub last_decision: Option<UpdateDecision>,
}

impl Default for UpdateCache {
    fn default() -> Self {
        Self {
            schema: CACHE_SCHEMA,
            last_error: None,
            last_decision: None,
        }
    }
}

impl UpdateCache {
    pub fn path_default() -> PathBuf {
        fio_core::paths::update_cache_path()
    }

    pub fn load(path: impl AsRef<Path>) -> Self {
        let Ok(text) = std::fs::read_to_string(path.as_ref()) else {
            return Self::default();
        };
        match serde_json::from_str::<UpdateCache>(&text) {
            Ok(cache) if cache.schema == CACHE_SCHEMA => cache,
            _ => Self::default(),
        }
    }

    pub fn save(&self, path: impl AsRef<Path>) -> FioResult<()> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = serde_json::to_string_pretty(self)?;
        let tmp = path.as_ref().with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, path.as_ref())?;
        Ok(())
    }

    /// Grava a decisão (ou o erro) mais recente.
    pub fn record(&mut self, decision: Option<UpdateDecision>, error: Option<String>) {
        if let Some(d) = decision {
            self.last_decision = Some(d);
            self.last_error = None;
        }
        if let Some(e) = error {
            self.last_error = Some(fio_core::sanitize::clean(&e));
        }
    }

    /// Decisão em cache, se já houve alguma verificação.
    pub fn cached_decision(&self) -> Option<&UpdateDecision> {
        self.last_decision.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_em_disco() {
        let dir = std::env::temp_dir().join(format!("fio-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("update-cache.json");

        let mut cache = UpdateCache::default();
        cache.record(Some(UpdateDecision::up_to_date("0.1.0")), None);
        cache.save(&path).unwrap();

        let loaded = UpdateCache::load(&path);
        assert_eq!(loaded.cached_decision().unwrap().current, "0.1.0");
        assert!(loaded.last_error.is_none());

        cache.record(None, Some("sem rede".into()));
        cache.save(&path).unwrap();
        let loaded = UpdateCache::load(&path);
        assert_eq!(loaded.last_error.as_deref(), Some("sem rede"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn arquivo_corrompido_volta_ao_padrao() {
        let dir = std::env::temp_dir().join(format!("fio-cache-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("update-cache.json");
        std::fs::write(&path, b"{json quebrado").unwrap();
        let c = UpdateCache::load(&path);
        assert!(c.cached_decision().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
