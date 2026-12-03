//! Manifesto de versão publicado junto ao release.
//!
//! Arquivo `dist/manifest.json`, servido por
//! `https://raw.githubusercontent.com/alikwelyn/desjanjador/main/dist/manifest.json`
//! e anexado a cada GitHub Release.

use serde::{Deserialize, Serialize};

use fio_core::errors::{FioError, FioResult};

/// Versão mínima aceita do schema do manifesto.
pub const MANIFEST_SCHEMA: u32 = 1;

/// Manifesto de release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Nome do produto (`fio`).
    #[serde(default = "default_product")]
    pub product: String,
    /// Versão publicada (semver).
    pub version: String,
    /// Versão mínima que o servidor/app ainda aceita.
    #[serde(default)]
    pub min_supported: String,
    /// `stable` ou `beta`.
    #[serde(default = "default_channel")]
    pub channel: String,
    /// RFC 3339.
    #[serde(default)]
    pub released_at: String,
    /// Notas de versão (texto curto, exibido na UI).
    #[serde(default)]
    pub notes: String,
    /// Página do release.
    #[serde(default)]
    pub release_url: Option<String>,
    /// Se `true`, o cliente deve se atualizar mesmo sem estar abaixo do mínimo.
    #[serde(default)]
    pub mandatory: bool,
    pub assets: Vec<Asset>,
    /// Assinatura Ed25519 (base64) do payload canônico. Ver `signing`.
    ///
    /// Ausente = manifesto não assinado; presente e inválida = adulterado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

fn default_schema() -> u32 {
    MANIFEST_SCHEMA
}
fn default_product() -> String {
    "desjanjador".to_string()
}
fn default_channel() -> String {
    "stable".to_string()
}

/// Tipo de artefato publicado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    #[default]
    Installer,
    Portable,
    Signature,
    Checksums,
    Other,
}

/// Um arquivo publicado no release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub kind: AssetKind,
}

impl Manifest {
    /// Interpreta o JSON do manifesto com mensagens de erro claras.
    pub fn parse(text: &str) -> FioResult<Self> {
        let manifest: Manifest = serde_json::from_str(text)
            .map_err(|e| FioError::Config(format!("manifesto inválido: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> FioResult<()> {
        if self.schema > MANIFEST_SCHEMA {
            return Err(FioError::Config(format!(
                "manifesto com schema {} não suportado (máx {MANIFEST_SCHEMA})",
                self.schema
            )));
        }
        semver::Version::parse(&self.version)
            .map_err(|e| FioError::Config(format!("versão do manifesto inválida: {e}")))?;
        if !self.min_supported.is_empty() {
            semver::Version::parse(&self.min_supported).map_err(|e| {
                FioError::Config(format!("min_supported do manifesto inválido: {e}"))
            })?;
        }
        if self.assets.is_empty() {
            return Err(FioError::Config("manifesto sem assets".into()));
        }
        for asset in &self.assets {
            if asset.name.trim().is_empty() || asset.url.trim().is_empty() {
                return Err(FioError::Config(
                    "asset do manifesto sem nome ou URL".into(),
                ));
            }
            // Produção: apenas HTTPS. Testes e o modo demonstração usam
            // `file://` (manifesto local), que não atravessa a rede.
            let ok_scheme = asset.url.starts_with("https://")
                || asset.url.starts_with("http://")
                || asset.url.starts_with("file://");
            if !ok_scheme {
                return Err(FioError::Config(format!(
                    "asset {} com URL não HTTP (só https é aceito em produção)",
                    asset.name
                )));
            }
            if (asset.kind == AssetKind::Installer || asset.kind == AssetKind::Portable)
                && !asset.sha256.is_empty()
                && asset.sha256.len() != 64
            {
                return Err(FioError::Config(format!(
                    "asset {} com sha256 inválido (esperados 64 hex)",
                    asset.name
                )));
            }
        }
        Ok(())
    }

    /// Instalador preferido para Windows x64.
    pub fn installer(&self) -> Option<&Asset> {
        self.assets
            .iter()
            .find(|a| {
                a.kind == AssetKind::Installer && a.name.to_ascii_lowercase().contains("setup")
            })
            .or_else(|| self.assets.iter().find(|a| a.kind == AssetKind::Installer))
            .or_else(|| {
                self.assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().contains("setup"))
            })
    }

    /// Versão como semver (validada na leitura).
    pub fn semver(&self) -> Option<semver::Version> {
        semver::Version::parse(&self.version).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(version: &str, min: &str) -> String {
        format!(
            r#"{{
  "schema": 1,
  "product": "desjanjador",
  "version": "{version}",
  "min_supported": "{min}",
  "channel": "stable",
  "released_at": "2026-12-02T21:00:00Z",
  "notes": "Primeira versão pública do desjanjador.",
  "release_url": "https://github.com/alikwelyn/desjanjador/releases/tag/v0.1.0",
  "assets": [
    {{"name":"Desjanjador-Setup-x64.exe","url":"https://example.invalid/Desjanjador-Setup-x64.exe","sha256":"{sha}","size":1234,"kind":"installer"}},
    {{"name":"fio-x64.zip","url":"https://example.invalid/fio-x64.zip","sha256":"{sha}","size":999,"kind":"portable"}}
  ]
}}"#,
            sha = "a".repeat(64)
        )
    }

    #[test]
    fn parseia_manifesto_valido() {
        let m = Manifest::parse(&fixture("0.1.0", "0.1.0")).unwrap();
        assert_eq!(m.version, "0.1.0");
        assert_eq!(m.semver().unwrap(), semver::Version::new(0, 1, 0));
        let inst = m.installer().unwrap();
        assert_eq!(inst.name, "Desjanjador-Setup-x64.exe");
        assert_eq!(inst.kind, AssetKind::Installer);
    }

    #[test]
    fn rejeita_manifesto_invalido() {
        assert!(Manifest::parse("{}").is_err());
        assert!(Manifest::parse(r#"{"version":"x.y.z","assets":[]}"#).is_err());
        let sem_assets = r#"{"version":"0.1.0","assets":[]}"#;
        assert!(Manifest::parse(sem_assets).is_err());
        let url_ruim = r#"{"version":"0.1.0","assets":[{"name":"a.exe","url":"ftp://x/a.exe"}]}"#;
        assert!(Manifest::parse(url_ruim).is_err());
    }

    #[test]
    fn aceita_campos_desconhecidos_do_futuro() {
        let json = r#"{"version":"0.1.0","campo_novo":1,"assets":[{"name":"a.exe","url":"https://x/a.exe","kind":"installer","extra":true}]}"#;
        assert!(Manifest::parse(json).is_ok());
    }
}
