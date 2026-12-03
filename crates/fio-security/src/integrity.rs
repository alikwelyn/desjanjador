//! Integridade de arquivos: SHA-256 em streaming e heurística de local
//! confiável.
//!
//! Usado antes de carregar `wireguard.dll` e para o hash no relatório de
//! diagnóstico. O hash é calculado em blocos de 64 KiB: um arquivo de 200 MB
//! nunca é lido inteiro para a memória.
//!
//! ## Limitações reais
//!
//! * [`is_trusted_location`] compara **prefixos de caminho** (`Program Files`,
//!   `Program Files (x86)`, `%SystemRoot%\System32`, `WinSxS`). Não valida
//!   assinatura Authenticode nem ACL do arquivo. Um binário plantado em
//!   `C:\Program Files\...` ainda passa por essa checagem — é justamente por
//!   isso que o motor WireGuard exige `dll_sha256` e recusa hash ausente.
//! * O SHA-256 aqui detecta corrupção e troca de arquivo, não um adversário
//!   que controle o disco: se ele puder trocar a DLL, também pode trocar o
//!   `desjanjador-service.exe`.

use std::io::Read;
use std::path::{Path, PathBuf};

use fio_core::{FioError, FioResult};
use sha2::{Digest, Sha256};

/// Tamanho do bloco de leitura (64 KiB).
const CHUNK: usize = 64 * 1024;

/// Diretórios cujo conteúdo consideramos "instalado" (heurística de caminho).
const TRUSTED_PREFIXES: &[&str] = &[
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows\WinSxS",
];

/// SHA-256 de um arquivo, em hexadecimal minúsculo.
///
/// Streaming: nunca carrega o arquivo inteiro na memória.
pub fn sha256_file(path: impl AsRef<Path>) -> FioResult<String> {
    let path = path.as_ref();
    let mut file = std::fs::File::open(path).map_err(|e| {
        FioError::Io(std::io::Error::new(
            e.kind(),
            format!("não foi possível abrir {} para hash: {e}", path.display()),
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// Hash SHA-256 de um binário (wrapper explícito para o relatório).
///
/// Devolve `None` em vez de erro: o diagnóstico não deve quebrar só porque
/// não conseguiu ler o próprio executável.
pub fn binary_hash(exe: impl AsRef<Path>) -> Option<String> {
    sha256_file(exe).ok()
}

/// Confere o SHA-256 do arquivo, aceitando `sha256:` como prefixo e
/// maiúsculas/minúsculas.
pub fn verify_file_sha256(path: impl AsRef<Path>, expected: &str) -> FioResult<bool> {
    let expected = normalize_hash(expected);
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(FioError::Config(
            "hash SHA-256 esperado inválido (precisa de 64 dígitos hexadecimais)".into(),
        ));
    }
    let actual = sha256_file(path)?;
    Ok(actual == expected)
}

/// Normaliza um hash digitado à mão (`SHA256:ABC…`, espaços, maiúsculas).
pub fn normalize_hash(input: &str) -> String {
    let trimmed = input.trim();
    let without_prefix = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .or_else(|| trimmed.strip_prefix("sha-256:"))
        .unwrap_or(trimmed);
    without_prefix
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// O caminho está sob um diretório de instalação considerado confiável?
///
/// Primeiro tenta canonicalizar; se o arquivo não existe, compara o caminho
/// como veio (permitindo checar candidatos antes do download).
pub fn is_trusted_location(path: impl AsRef<Path>) -> bool {
    let path = path.as_ref();
    let candidates: Vec<PathBuf> = {
        let mut v = Vec::with_capacity(2);
        if let Ok(canonical) = std::fs::canonicalize(path) {
            v.push(canonical);
        }
        v.push(normalize_windows_path(path));
        v
    };
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    for candidate in candidates {
        let text = candidate.to_string_lossy().to_string();
        for prefix in TRUSTED_PREFIXES {
            if text.starts_with(prefix) {
                return true;
            }
        }
        // Diretório de instalação real do serviço, quando diferente.
        if let Some(sysroot) = system_root.to_str() {
            let system32 = format!(r"{sysroot}\System32");
            if text.starts_with(&system32) {
                return true;
            }
        }
    }
    false
}

/// Remove o prefixo `\\?\` que `canonicalize` adiciona no Windows.
fn normalize_windows_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path.to_path_buf(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(TABLE[(byte >> 4) as usize] as char);
        out.push(TABLE[(byte & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, content: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fio-integrity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("criar dir");
        let path = dir.join(name);
        std::fs::write(&path, content).expect("gravar arquivo");
        path
    }

    #[test]
    fn sha256_de_vazio_e_conhecido() {
        let path = temp_file("vazio.bin", b"");
        assert_eq!(
            sha256_file(&path).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn sha256_de_abc_e_conhecido() {
        let path = temp_file("abc.bin", b"abc");
        assert_eq!(
            sha256_file(&path).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn streaming_em_arquivo_maior_que_o_bloco() {
        // 3 blocos + 7 bytes: força múltiplas leituras.
        let content = vec![0xA5u8; CHUNK * 3 + 7];
        let path = temp_file("grande.bin", &content);
        let by_file = sha256_file(&path).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(&content);
        assert_eq!(by_file, hex_lower(&hasher.finalize()));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn verifica_hash_com_prefixo_e_maiusculas() {
        let path = temp_file("verifica.bin", b"abc");
        let upper = "SHA256:BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        assert!(verify_file_sha256(&path, upper).unwrap());
        assert!(!verify_file_sha256(&path, &"0".repeat(64)).unwrap());
        assert!(verify_file_sha256(&path, "curto").is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn hash_inexistente_e_erro_e_binary_hash_absorve() {
        let missing = std::env::temp_dir().join("fio-nao-existe-xyz.bin");
        assert!(sha256_file(&missing).is_err());
        assert!(binary_hash(&missing).is_none());
    }

    #[test]
    fn local_confiavel_conhecido() {
        assert!(is_trusted_location(
            r"C:\Program Files\desjanjador\desjanjador-service.exe"
        ));
        assert!(is_trusted_location(r"C:\Windows\System32\wireguard.dll"));
        assert!(!is_trusted_location(
            r"C:\Users\Public\Downloads\wireguard.dll"
        ));
        assert!(!is_trusted_location(r"D:\jogos\wireguard.dll"));
    }

    #[test]
    fn normalize_hash_limpa_entrada() {
        assert_eq!(normalize_hash(" SHA256: AABB "), "aabb");
        assert_eq!(normalize_hash("aabb"), "aabb");
    }

    #[test]
    fn hash_do_proprio_executavel_de_teste() {
        let exe = std::env::current_exe().expect("exe do teste");
        let hash = binary_hash(&exe).expect("hash do exe");
        assert_eq!(hash.len(), 64);
        assert!(verify_file_sha256(&exe, &hash).unwrap());
    }
}
