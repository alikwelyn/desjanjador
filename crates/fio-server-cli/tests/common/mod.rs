//! Utilidades compartilhadas dos testes de integração.
//!
//! Não usamos a crate `tempfile` de propósito: um diretório temporário próprio
//! (abaixo de `std::env::temp_dir()`) mantém a árvore de dependências pequena e
//! deixa explícito o requisito do projeto — **nenhum teste escreve fora de um
//! diretório temporário**.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Diretório temporário próprio, apagado no `Drop`.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Cria `%TEMP%/desjanjador-server-test-<tag>-<pid>-<seq>` (ou `/tmp/...`).
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "desjanjador-server-test-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("criar diretório temporário de teste");
        Self { path }
    }

    /// Caminho do diretório.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Caminho de um arquivo dentro do diretório.
    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Caminho absoluto (canonicalizado) do diretório.
    pub fn canonical(&self) -> PathBuf {
        std::fs::canonicalize(&self.path).expect("canonicalizar diretório temporário")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Melhor esforço: no Windows um arquivo aberto pode impedir a remoção.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Diretório temporário da suíte (usado para provar que nada vaza).
pub fn temp_root() -> PathBuf {
    std::fs::canonicalize(std::env::temp_dir()).expect("temp_dir existe")
}

/// Configuração de `init` usada na maioria dos testes (WAN fixa para não
/// executar `ip route` durante o render).
pub fn init_options(dir: &Path) -> fio_server_cli::commands::InitOptions {
    fio_server_cli::commands::InitOptions {
        dir: dir.to_path_buf(),
        endpoint: Some("203.0.113.10:51820".to_string()),
        network: "10.66.0.0/24".to_string(),
        interface: "wg0".to_string(),
        dns: vec!["1.1.1.1".to_string()],
        port: 51820,
        ssh_port: 22,
        wan: Some("eth0".to_string()),
        force: false,
    }
}

/// Opções de `peer add` com defaults úteis.
pub fn peer_options(dir: &Path, name: &str) -> fio_server_cli::commands::PeerAddOptions {
    fio_server_cli::commands::PeerAddOptions {
        dir: dir.to_path_buf(),
        name: name.to_string(),
        address: None,
        note: String::new(),
        allowed_ips: Vec::new(),
        out: None,
    }
}

/// Opções de `render` gravando no próprio diretório de configuração.
pub fn render_options(dir: &Path) -> fio_server_cli::commands::RenderOptions {
    fio_server_cli::commands::RenderOptions {
        dir: dir.to_path_buf(),
        out_dir: None,
        template_path: None,
    }
}
