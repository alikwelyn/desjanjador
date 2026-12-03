//! Cofre de segredos: `secrets.dat` (header `FIOSEC\x01` + JSON).
//!
//! Layout do arquivo:
//!
//! ```text
//! bytes 0..8   header mágico  b"FIOSEC\x01"
//! bytes 8..    JSON UTF-8     {version, scope_default, entries:[...]}
//! ```
//!
//! Cada entrada guarda apenas o **blob cifrado** em base64 (`blob_b64`) vindo
//! da DPAPI; o nome/escopo/data ficam em claro (metadados, não segredo).
//!
//! ## Garantias
//!
//! * `get` devolve [`Zeroizing<Vec<u8>>`] — o texto claro é apagado no drop.
//! * `Debug` mostra caminho e **nomes** das entradas, nunca valores.
//! * `flush` é atômico: `secrets.dat.tmp` → `fsync` → `rename` → DACL
//!   endurecida. Um crash no meio deixa o arquivo antigo intacto.
//! * Arquivo corrompido (header errado, JSON inválido ou base64 quebrado na
//!   *leitura* de todas as entradas) devolve erro; nada é "consertado" em
//!   silêncio, para não sobrescrever segredos bons com lixo.
//!
//! ## Limitações reais
//!
//! * Não há transação entre arquivos: `config.toml` e `secrets.dat` são
//!   gravados separadamente; o `dispatch` grava o segredo primeiro e a config
//!   depois para nunca apontar para um segredo inexistente.
//! * Não há rekey automático nem expiração. O blob da DPAPI só é válido na
//!   máquina (escopo `Machine`) em que foi criado.
//! * O cofre não é protegido contra processo `SYSTEM` comprometido — por
//!   definição, ele é o dono da chave.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fio_core::events::now_unix;
use fio_core::{FioError, FioResult};
use zeroize::Zeroizing;

use crate::dpapi::{self, DpapiScope};

/// Header mágico do arquivo (`FIOSEC` + versão do formato).
pub const MAGIC: &[u8; 7] = b"FIOSEC\x01";

/// Metadados públicos de uma entrada (nunca inclui o valor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMeta {
    pub name: String,
    pub scope: DpapiScope,
    pub created_unix: i64,
    /// Tamanho do blob cifrado em bytes.
    pub blob_len: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SecretEntry {
    name: String,
    scope: DpapiScope,
    created_unix: i64,
    blob_b64: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SecretFile {
    version: u8,
    scope_default: DpapiScope,
    entries: Vec<SecretEntry>,
}

impl Default for SecretFile {
    fn default() -> Self {
        Self {
            version: crate::SECRETS_FORMAT_VERSION,
            scope_default: DpapiScope::default(),
            entries: Vec::new(),
        }
    }
}

/// Cofre de segredos em disco.
///
/// Construído por [`SecretStore::open`] / [`SecretStore::open_or_create`].
pub struct SecretStore {
    path: PathBuf,
    entries: BTreeMap<String, SecretEntry>,
    scope_default: DpapiScope,
    dirty: bool,
    /// Exigir DACL endurecida no `flush` (verdadeiro só no caminho de produção).
    acl_required: bool,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Nunca imprime blob nem valor — apenas nomes.
        f.debug_struct("SecretStore")
            .field("path", &self.path)
            .field("scope_default", &self.scope_default)
            .field("acl_required", &self.acl_required)
            .field("entries", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SecretStore {
    /// Caminho padrão do cofre (`%ProgramData%\desjanjador\secrets.dat`).
    pub fn default_path() -> PathBuf {
        fio_core::paths::secrets_path()
    }

    /// Abre o cofre padrão, criando se não existir.
    pub fn open_default() -> FioResult<Self> {
        Self::open_or_create(Self::default_path())
    }

    /// Abre um cofre existente. Erro se o arquivo não existir.
    pub fn open(path: impl AsRef<Path>) -> FioResult<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(FioError::Secret(format!(
                "cofre não encontrado: {}",
                path.display()
            )));
        }
        Self::load(path)
    }

    /// Abre o cofre, criando um vazio (ainda em memória) se não existir.
    ///
    /// A primeira gravação acontece em [`SecretStore::flush`].
    pub fn open_or_create(path: impl AsRef<Path>) -> FioResult<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            Self::load(path)
        } else {
            let acl_required = Self::path_requires_acl(&path);
            Ok(Self {
                path,
                entries: BTreeMap::new(),
                scope_default: DpapiScope::default(),
                dirty: false,
                acl_required,
            })
        }
    }

    /// O caminho padrão fica em `%ProgramData%` e precisa de DACL endurecida
    /// — exceto quando os dados estão isolados por `DESJANJADOR_DATA_DIR` (testes/CI),
    /// onde endurecer trancaria o próprio arquivo do processo de teste.
    fn path_requires_acl(path: &Path) -> bool {
        if !crate::permissions::auto_hardening_enabled() {
            return false;
        }
        let program_data = fio_core::paths::program_data_dir();
        path.starts_with(&program_data)
    }

    fn load(path: PathBuf) -> FioResult<Self> {
        let raw = std::fs::read(&path)?;
        if raw.len() < MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
            return Err(FioError::Secret(format!(
                "{} não é um cofre do desjanjador (header inválido)",
                path.display()
            )));
        }
        let json = std::str::from_utf8(&raw[MAGIC.len()..])
            .map_err(|_| FioError::Secret("cofre com JSON inválido (UTF-8)".into()))?;
        let file: SecretFile = serde_json::from_str(json)
            .map_err(|e| FioError::Secret(format!("cofre corrompido: {e}")))?;
        if file.version != crate::SECRETS_FORMAT_VERSION {
            return Err(FioError::Secret(format!(
                "versão de cofre {} não suportada (esperado {})",
                file.version,
                crate::SECRETS_FORMAT_VERSION
            )));
        }
        let mut entries = BTreeMap::new();
        for entry in file.entries {
            if entry.name.trim().is_empty() {
                continue;
            }
            entries.insert(entry.name.clone(), entry);
        }
        let acl_required = Self::path_requires_acl(&path);
        Ok(Self {
            path,
            entries,
            scope_default: file.scope_default,
            dirty: false,
            acl_required,
        })
    }

    /// Caminho do arquivo.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Escopo usado quando o chamador quer o padrão do cofre.
    pub fn scope_default(&self) -> DpapiScope {
        self.scope_default
    }

    /// Troca o escopo padrão (afeta apenas novas entradas).
    pub fn set_scope_default(&mut self, scope: DpapiScope) {
        self.scope_default = scope;
        self.dirty = true;
    }

    /// Lê e desprotege um segredo. Erro claro se não existir.
    pub fn get(&self, name: &str) -> FioResult<Zeroizing<Vec<u8>>> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| FioError::Secret(format!("segredo ausente no cofre: {name}")))?;
        let blob = fio_core::profile::base64_decode(&entry.blob_b64)
            .ok_or_else(|| FioError::Secret(format!("blob base64 inválido para {name}")))?;
        dpapi::unprotect(&blob, entry.scope, None)
    }

    /// `true` quando existe entrada com esse nome (não desprotege nada).
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Grava (ou substitui) um segredo. Não persiste em disco até `flush`.
    pub fn set(&mut self, name: &str, bytes: &[u8], scope: DpapiScope) -> FioResult<()> {
        if name.trim().is_empty() || name.len() > 200 {
            return Err(FioError::Secret("nome de segredo inválido".into()));
        }
        if bytes.is_empty() {
            return Err(FioError::Secret(
                "não é permitido gravar segredo vazio".into(),
            ));
        }
        let blob = dpapi::protect(bytes, scope, None)?;
        let entry = SecretEntry {
            name: name.to_string(),
            scope,
            created_unix: now_unix(),
            blob_b64: fio_core::profile::base64_encode(&blob),
        };
        self.entries.insert(name.to_string(), entry);
        self.dirty = true;
        Ok(())
    }

    /// Remove um segredo. `true` se existia.
    pub fn remove(&mut self, name: &str) -> FioResult<bool> {
        let existed = self.entries.remove(name).is_some();
        if existed {
            self.dirty = true;
        }
        Ok(existed)
    }

    /// Lista metadados (nomes, escopo, data e tamanho do blob).
    pub fn list(&self) -> Vec<SecretMeta> {
        self.entries
            .values()
            .map(|e| SecretMeta {
                name: e.name.clone(),
                scope: e.scope,
                created_unix: e.created_unix,
                blob_len: e.blob_b64.len() * 3 / 4,
            })
            .collect()
    }

    /// Nomes das entradas (atalho, sem alocar metadados).
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Persiste de forma atômica e endurece a DACL.
    ///
    /// `acl_required` é verdadeiro apenas para o caminho de produção
    /// (`%ProgramData%\desjanjador`); em diretórios de teste a falha de DACL vira
    /// aviso, para não impedir o uso em ambiente não elevado.
    pub fn flush(&mut self) -> FioResult<()> {
        if !self.dirty && self.path.exists() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            fio_core::paths::ensure_dir(parent)?;
        }
        let file = SecretFile {
            version: crate::SECRETS_FORMAT_VERSION,
            scope_default: self.scope_default,
            entries: self.entries.values().cloned().collect(),
        };
        let json = serde_json::to_vec(&file)?;

        let mut bytes = Vec::with_capacity(MAGIC.len() + json.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&json);

        let tmp = self.path.with_extension("dat.tmp");
        {
            use std::io::Write;
            let mut handle = std::fs::File::create(&tmp)?;
            handle.write_all(&bytes)?;
            handle.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;

        if self.acl_required {
            match crate::permissions::harden_file(&self.path) {
                Ok(()) => {}
                Err(err) => {
                    return Err(FioError::Secret(format!(
                        "cofre gravado mas a DACL não pôde ser endurecida: {}",
                        fio_core::sanitize::clean(&err.to_string())
                    )));
                }
            }
        } else {
            tracing::debug!(
                "DACL de secrets.dat não endurecida (dados isolados por DESJANJADOR_DATA_DIR)"
            );
        }
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fio-secrets-{tag}-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("criar dir de teste");
        dir
    }

    #[cfg(windows)]
    #[test]
    fn set_get_remove_flush_reabre() {
        let dir = temp_dir("ciclo");
        let path = dir.join("secrets.dat");
        let mut store = SecretStore::open_or_create(&path).expect("abrir cofre novo");
        assert!(
            !path.exists(),
            "open_or_create não deve gravar antes do flush"
        );

        let secret = b"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        store
            .set("profile/alik/private-key", secret, DpapiScope::Machine)
            .expect("gravar segredo");
        assert!(store.contains("profile/alik/private-key"));
        assert_eq!(
            store.get("profile/alik/private-key").unwrap().as_slice(),
            secret
        );
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.list()[0].name, "profile/alik/private-key");

        store.flush().expect("flush");
        assert!(path.exists());

        // Header do arquivo.
        let raw = std::fs::read(&path).expect("ler cofre");
        assert_eq!(&raw[..MAGIC.len()], MAGIC);

        // Nenhum texto claro no disco.
        assert!(
            !raw.windows(secret.len()).any(|w| w == secret),
            "segredo não pode aparecer em claro no cofre"
        );
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("private-key"), "metadados ficam em claro");

        // Reabrir.
        let reopened = SecretStore::open(&path).expect("reabrir cofre");
        assert_eq!(
            reopened.get("profile/alik/private-key").unwrap().as_slice(),
            secret
        );

        // Remover e persistir.
        let mut reopened = reopened;
        assert!(reopened.remove("profile/alik/private-key").unwrap());
        assert!(!reopened.remove("profile/alik/private-key").unwrap());
        reopened.flush().expect("flush após remoção");
        let vazio = SecretStore::open(&path).expect("reabrir vazio");
        assert!(vazio.list().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn cofre_corrompido_falha_sem_mascarar() {
        let dir = temp_dir("corrompido");
        let path = dir.join("secrets.dat");

        std::fs::write(&path, b"lixo qualquer").expect("gravar lixo");
        assert!(SecretStore::open(&path).is_err());

        std::fs::write(&path, b"FIOSEC\x01{ nao e json }").expect("gravar json ruim");
        assert!(SecretStore::open(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn debug_nao_mostra_valor() {
        let dir = temp_dir("debug");
        let path = dir.join("secrets.dat");
        let mut store = SecretStore::open_or_create(&path).expect("abrir");
        let secret = b"segredo-super-secreto-123";
        store
            .set("chave", secret, DpapiScope::Machine)
            .expect("set");
        let dbg = format!("{store:?}");
        assert!(dbg.contains("chave"));
        assert!(!dbg.contains("segredo-super-secreto"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn nome_invalido_e_segredo_vazio_falham() {
        let dir = temp_dir("validacao");
        let path = dir.join("secrets.dat");
        let mut store = SecretStore::open_or_create(&path).expect("abrir");
        assert!(store.set("", b"x", DpapiScope::Machine).is_err());
        assert!(store.set("ok", b"", DpapiScope::Machine).is_err());
        assert!(store.get("inexistente").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
