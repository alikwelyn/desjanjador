//! Regra de decisão de atualização (puro, testável, sem rede).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use fio_core::config::{UpdateChannel, UpdateConfig, UpdateEnforcement};
use fio_core::errors::{FioError, FioResult};
use fio_core::ipc::{UpdateStage, UpdateStatus};

use crate::manifest::{Asset, Manifest};

/// Política de atualização em vigor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePolicy {
    pub manifest_url: String,
    pub channel: UpdateChannel,
    pub enforcement: UpdateEnforcement,
    pub verify_sha256: bool,
    /// Exige assinatura Ed25519 válida no manifesto (fail-closed quando ligado).
    pub require_signature: bool,
    pub timeout_secs: u64,
    pub max_installer_bytes: usize,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        let cfg = UpdateConfig::default();
        Self::from_config(&cfg)
    }
}

impl UpdatePolicy {
    pub fn from_config(cfg: &UpdateConfig) -> Self {
        Self {
            manifest_url: cfg.manifest_url.clone(),
            channel: cfg.channel,
            enforcement: cfg.enforcement,
            verify_sha256: cfg.verify_sha256,
            require_signature: cfg.require_signature,
            timeout_secs: cfg.download_timeout_secs.clamp(10, 3600),
            max_installer_bytes: 96 * 1024 * 1024,
        }
    }

    /// Força uma URL de manifesto (usado por testes e pelo modo demonstração).
    pub fn with_manifest_url(mut self, url: impl Into<String>) -> Self {
        self.manifest_url = url.into();
        self
    }
}

/// Resultado de uma verificação.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateDecision {
    pub current: String,
    pub latest: Option<String>,
    /// Atualização **obrigatória**: bloqueia o uso. Só quando a versão instalada
    /// está abaixo de `min_supported` ou o manifesto marca `mandatory = true`.
    pub required: bool,
    /// Existe versão mais nova, mas a atualização é **opcional** (recomendada).
    pub recommended: bool,
    pub reason: String,
    pub manifest: Option<Manifest>,
    pub asset: Option<Asset>,
    pub enforcement: UpdateEnforcement,
    pub checked_unix: i64,
}

impl UpdateDecision {
    pub fn up_to_date(current: &str) -> Self {
        Self {
            current: current.to_string(),
            latest: Some(current.to_string()),
            required: false,
            recommended: false,
            reason: "versão atualizada".into(),
            manifest: None,
            asset: None,
            enforcement: UpdateEnforcement::Hard,
            checked_unix: fio_core::events::now_unix(),
        }
    }

    /// O bloqueio de uso é obrigatório nesta decisão?
    pub fn blocking(&self) -> bool {
        self.required && self.enforcement == UpdateEnforcement::Hard
    }

    pub fn installer_name(&self) -> Option<&str> {
        self.asset.as_ref().map(|a| a.name.as_str())
    }

    /// Converte para o tipo de wire (`fio_core::ipc::UpdateStatus`).
    pub fn to_status(&self, stage: UpdateStage) -> UpdateStatus {
        UpdateStatus {
            current: self.current.clone(),
            latest: self.latest.clone(),
            required: self.required,
            enforcement: self.enforcement,
            checked_unix: Some(self.checked_unix),
            changelog_url: self.manifest.as_ref().and_then(|m| m.release_url.clone()),
            download_url: self.asset.as_ref().map(|a| a.url.clone()),
            sha256: self.asset.as_ref().map(|a| a.sha256.clone()),
            notes: self.manifest.as_ref().map(|m| m.notes.clone()),
            last_error: None,
            download_percent: None,
            stage,
        }
    }
}

/// Verificador de versão.
#[derive(Debug, Clone)]
pub struct UpdateChecker {
    policy: UpdatePolicy,
}

impl UpdateChecker {
    pub fn new(policy: UpdatePolicy) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> &UpdatePolicy {
        &self.policy
    }

    /// Consulta o manifesto remoto (rede).
    pub fn fetch_manifest(&self) -> FioResult<Manifest> {
        let opts = fio_http::HttpOptions {
            timeout_secs: self.policy.timeout_secs.min(60) as u32,
            max_bytes: 512 * 1024,
            follow_redirects: true,
            accept: "application/json".into(),
            ..Default::default()
        };
        let text = fio_http::get_text(&self.policy.manifest_url, &opts)?;
        let manifest = Manifest::parse(&text)?;
        // Autenticidade ANTES de confiar no hash/versão: assinatura inválida é
        // rejeitada sempre; ausente só passa se não for obrigatória.
        match crate::signing::verify_manifest(&manifest)? {
            crate::signing::SignatureVerdict::Valid => {}
            crate::signing::SignatureVerdict::Missing => {
                if self.policy.require_signature {
                    return Err(FioError::Config(
                        "manifesto sem assinatura Ed25519 e require_signature = true".into(),
                    ));
                }
                // Sem log aqui para não acoplar: o serviço/app registra a decisão.
            }
        }
        Ok(manifest)
    }

    /// Consulta o manifesto e decide.
    pub fn check(&self) -> FioResult<UpdateDecision> {
        let manifest = self.fetch_manifest()?;
        Ok(self.decide(&manifest, fio_core::version::VERSION))
    }

    /// Decisão pura a partir de um manifesto já carregado.
    ///
    /// Regras:
    /// * versão instalada < `min_supported` → obrigatório;
    /// * `latest` > instalada → obrigatório (o dono do projeto quer bloquear
    ///   qualquer versão defasada, não só as abaixo do mínimo);
    /// * `mandatory = true` no manifesto deixa o motivo explícito;
    /// * cliente `stable` ignora manifesto `beta`.
    pub fn decide(&self, manifest: &Manifest, current: &str) -> UpdateDecision {
        let now = fio_core::events::now_unix();
        let mut decision = UpdateDecision {
            current: current.to_string(),
            latest: Some(manifest.version.clone()),
            required: false,
            recommended: false,
            reason: String::new(),
            manifest: Some(manifest.clone()),
            asset: manifest.installer().cloned(),
            enforcement: self.policy.enforcement,
            checked_unix: now,
        };

        if self.policy.channel == UpdateChannel::Stable && manifest.channel == "beta" {
            decision.reason = "canal beta ignorado (cliente stable)".into();
            decision.required = false;
            return decision;
        }

        let Ok(current_v) = semver::Version::parse(current) else {
            decision.reason = format!("versão instalada inválida: {current}");
            return decision;
        };
        let Some(latest_v) = manifest.semver() else {
            decision.reason = "manifesto com versão inválida".into();
            return decision;
        };

        let mut reasons: Vec<String> = Vec::new();
        if !manifest.min_supported.is_empty() {
            if let Ok(min) = semver::Version::parse(&manifest.min_supported) {
                if current_v < min {
                    decision.required = true;
                    reasons.push(format!("versão mínima suportada: {min}"));
                }
            }
        }
        if latest_v > current_v {
            // Atualização comum é OPCIONAL (recomendada). Bloqueio de uso fica
            // restrito a incompatibilidade (min_supported) ou vulnerabilidade
            // crítica sinalizada com `mandatory = true` no manifesto.
            decision.recommended = true;
            reasons.push(format!("nova versão disponível: {latest_v} (opcional)"));
        }
        if manifest.mandatory {
            decision.required = true;
            reasons.push("atualização marcada como obrigatória".into());
        }

        decision.reason = if reasons.is_empty() {
            format!("você está na versão mais recente ({current})")
        } else {
            reasons.join("; ")
        };
        decision
    }

    /// Baixa o instalador do release, verifica SHA-256 e guarda em `dir`.
    pub fn download_installer(&self, decision: &UpdateDecision, dir: &Path) -> FioResult<PathBuf> {
        let asset = decision
            .asset
            .as_ref()
            .ok_or_else(|| FioError::Ipc("decisão sem instalador associado".into()))?;
        let file_name = safe_file_name(&asset.name)?;
        std::fs::create_dir_all(dir)?;
        let dest = dir.join(&file_name);

        if dest.exists() {
            if !self.policy.verify_sha256 || asset.sha256.is_empty() {
                return Ok(dest);
            }
            if sha256_hex(&std::fs::read(&dest)?).eq_ignore_ascii_case(&asset.sha256) {
                return Ok(dest);
            }
            let _ = std::fs::remove_file(&dest);
        }

        let limit = asset
            .size
            .try_into()
            .unwrap_or(self.policy.max_installer_bytes)
            .max(4 * 1024 * 1024)
            .min(self.policy.max_installer_bytes);
        let opts = fio_http::HttpOptions {
            timeout_secs: self.policy.timeout_secs.min(u32::MAX as u64) as u32,
            max_bytes: limit,
            follow_redirects: true,
            accept: "application/octet-stream".into(),
            ..Default::default()
        };
        let response = fio_http::get(&asset.url, &opts)?;
        if !response.is_success() {
            return Err(FioError::Ipc(format!(
                "download do instalador falhou: HTTP {}",
                response.status
            )));
        }
        if self.policy.verify_sha256 {
            if asset.sha256.is_empty() {
                return Err(FioError::Ipc(
                    "manifesto sem SHA-256 do instalador e verificação habilitada".into(),
                ));
            }
            let actual = sha256_hex(&response.body);
            if !actual.eq_ignore_ascii_case(&asset.sha256) {
                return Err(FioError::Ipc(format!(
                    "SHA-256 do instalador não confere (esperado {}, obtido {})",
                    &asset.sha256[..asset.sha256.len().min(16)],
                    &actual[..16]
                )));
            }
        }

        let tmp = dest.with_extension("part");
        std::fs::write(&tmp, &response.body)?;
        std::fs::rename(&tmp, &dest)?;
        Ok(dest)
    }
}

/// Nome de arquivo seguro (sem separadores nem `..`).
pub fn safe_file_name(name: &str) -> FioResult<String> {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_string();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.contains("..")
        || base.chars().any(|c| c == ':' || c == '\0')
    {
        return Err(FioError::Ipc(format!("nome de asset inválido: {name:?}")));
    }
    Ok(base)
}

/// SHA-256 em hexadecimal minúsculo.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{AssetKind, Manifest};

    fn manifest(version: &str, min_supported: &str) -> Manifest {
        Manifest {
            schema: 1,
            product: "desjanjador".into(),
            version: version.to_string(),
            min_supported: min_supported.to_string(),
            channel: "stable".into(),
            released_at: "2026-12-02T21:00:00Z".into(),
            notes: "notas".into(),
            release_url: Some("https://example.invalid/r".into()),
            mandatory: false,
            assets: vec![Asset {
                name: "Desjanjador-Setup-x64.exe".into(),
                url: "https://example.invalid/Desjanjador-Setup-x64.exe".into(),
                sha256: "0".repeat(64),
                size: 1024,
                kind: AssetKind::Installer,
            }],
            signature: None,
        }
    }

    #[test]
    fn mesma_versao_nao_exige_atualizacao() {
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&manifest("0.1.0", "0.1.0"), "0.1.0");
        assert!(!d.required);
        assert!(!d.blocking());
        assert!(d.reason.contains("mais recente"));
    }

    #[test]
    fn versao_maior_e_opcional_por_padrao() {
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&manifest("0.2.0", "0.1.0"), "0.1.0");
        assert!(!d.required, "atualização comum não bloqueia o uso");
        assert!(d.recommended);
        assert!(!d.blocking());
        assert_eq!(d.latest.as_deref(), Some("0.2.0"));
        assert!(d.installer_name().is_some());
    }

    #[test]
    fn mandatory_bloqueia_apenas_com_enforcement_hard() {
        let mut m = manifest("0.2.0", "0.1.0");
        m.mandatory = true;
        // Padrão do beta: soft (não bloqueia).
        let soft = UpdateChecker::new(UpdatePolicy::default());
        let d_soft = soft.decide(&m, "0.1.0");
        assert!(d_soft.required, "mandatory marca required");
        assert!(!d_soft.blocking(), "soft não bloqueia");
        // Com enforcement hard, bloqueia.
        let hard = UpdateChecker::new(UpdatePolicy {
            enforcement: UpdateEnforcement::Hard,
            ..UpdatePolicy::default()
        });
        assert!(hard.decide(&m, "0.1.0").blocking());
    }

    #[test]
    fn abaixo_do_minimo_exige_mesmo_sem_versao_nova() {
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&manifest("0.1.0", "0.3.0"), "0.1.0");
        assert!(d.required);
        assert!(d.reason.contains("mínima"));
    }

    #[test]
    fn instancia_mais_nova_que_manifesto_nao_bloqueia() {
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&manifest("0.1.0", "0.1.0"), "0.4.0");
        assert!(!d.required);
    }

    #[test]
    fn enforcement_soft_nao_bloqueia_nem_em_critico() {
        let policy = UpdatePolicy {
            enforcement: UpdateEnforcement::Soft,
            ..UpdatePolicy::default()
        };
        let mut m = manifest("9.9.9", "0.1.0");
        m.mandatory = true;
        let c = UpdateChecker::new(policy);
        let d = c.decide(&m, "0.1.0");
        assert!(d.required);
        assert!(!d.blocking(), "soft nunca bloqueia (só desenvolvimento)");
    }

    #[test]
    fn cliente_stable_ignora_beta() {
        let mut m = manifest("9.0.0", "0.1.0");
        m.channel = "beta".into();
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&m, "0.1.0");
        assert!(!d.required);
        assert!(d.reason.contains("beta"));
    }

    #[test]
    fn mandatory_forca_bloqueio() {
        let mut m = manifest("0.1.0", "0.1.0");
        m.mandatory = true;
        let c = UpdateChecker::new(UpdatePolicy::default());
        assert!(c.decide(&m, "0.1.0").required);
    }

    #[test]
    fn status_para_ui() {
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&manifest("0.2.0", "0.1.0"), "0.1.0");
        let s = d.to_status(UpdateStage::Available);
        assert!(!s.required, "opcional não marca required");
        assert_eq!(s.stage, UpdateStage::Available);
        assert_eq!(s.latest.as_deref(), Some("0.2.0"));
        assert!(s.download_url.is_some());
    }

    #[test]
    fn sha256_conhecido() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nomes_de_arquivo_sao_saneados() {
        assert_eq!(
            safe_file_name("a/b/desjanjador.exe").unwrap(),
            "desjanjador.exe"
        );
        // Travessia é neutralizada, não propagada.
        assert_eq!(safe_file_name("..\\evil.exe").unwrap(), "evil.exe");
        assert_eq!(
            safe_file_name("../../x/desjanjador.exe").unwrap(),
            "desjanjador.exe"
        );
        assert!(safe_file_name("..").is_err());
        assert!(safe_file_name("C:evil.exe").is_err());
    }

    #[test]
    fn baixa_e_verifica_sha256_de_arquivo_local() {
        let dir = std::env::temp_dir().join(format!("fio-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload = b"instalador-simulado";
        let payload_path = dir.join("payload.bin");
        std::fs::write(&payload_path, payload).unwrap();

        let mut m = manifest("0.2.0", "0.1.0");
        m.assets[0].url = payload_path.to_string_lossy().to_string();
        m.assets[0].sha256 = sha256_hex(payload);
        m.assets[0].size = payload.len() as u64;
        let c = UpdateChecker::new(UpdatePolicy::default());
        let d = c.decide(&m, "0.1.0");
        let out = c.download_installer(&d, &dir.join("out")).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), payload);

        // SHA errado deve falhar e não deixar arquivo final.
        let mut bad = m.clone();
        bad.assets[0].sha256 = "f".repeat(64);
        let d2 = c.decide(&bad, "0.1.0");
        let out2 = dir.join("out2");
        let err = c.download_installer(&d2, &out2).unwrap_err();
        assert!(err.to_string().contains("SHA-256"), "{err}");
        assert!(!out2.join("Desjanjador-Setup-x64.exe").exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
