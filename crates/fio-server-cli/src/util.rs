//! Utilitários de baixo nível: tempo UTC sem dependências, SHA-256, escrita
//! atômica e permissões de arquivo.
//!
//! Nada aqui executa processo externo nem usa `unsafe`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use fio_core::errors::{FioError, FioResult};
use sha2::{Digest, Sha256};

/// Segundos desde a época Unix (UTC).
///
/// Se o relógio do host estiver antes de 1970 (defeito de RTC), devolve `0`
/// em vez de falhar: o campo é informativo.
pub fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

/// Converte segundos Unix em `AAAA-MM-DDTHH:MM:SSZ` (UTC).
///
/// Implementação própria (algoritmo `civil_from_days` de Howard Hinnant) para
/// não trazer `chrono`/`time` só por causa de formatação.
pub fn iso8601_utc(unix: i64) -> String {
    let unix = unix.max(0);
    let days = unix / 86_400;
    let secs = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Converte dias desde 1970-01-01 em `(ano, mês, dia)` do calendário gregoriano.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Desloca a época para 0000-03-01, que simplifica os cálculos de bissexto.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // dia dentro da era [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], março = 0
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Codifica bytes em hexadecimal minúsculo.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// SHA-256 em hexadecimal minúsculo (usado no checksum do `wg0.conf`).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    to_hex(&hasher.finalize())
}

/// Escreve `contents` em `path` de forma atômica: arquivo temporário no mesmo
/// diretório, `fsync`, `rename`.
///
/// `private = true` faz o arquivo temporário ser criado diretamente com
/// permissão `0600` em Unix (o segredo nunca existe em disco com permissão
/// larga, nem por um instante).
pub fn write_atomic(path: &Path, contents: &str, private: bool) -> FioResult<()> {
    write_atomic_bytes(path, contents.as_bytes(), private)
}

/// Igual a [`write_atomic`], para bytes.
pub fn write_atomic_bytes(path: &Path, contents: &[u8], private: bool) -> FioResult<()> {
    // Em Windows não há bit de permissão POSIX: o ACL do diretório é quem
    // protege o arquivo, então o parâmetro só é usado em Unix.
    #[cfg(not(unix))]
    let _ = private;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;

    let tmp = tmp_path(path);
    // `create_new` garante que não reaproveitamos um temporário de outra
    // execução (ou um symlink plantado por terceiros).
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if private {
            // 0600: só o dono lê/escreve. Vale também para o rename.
            options.mode(0o600);
        }
    }

    let mut file: File = options.open(&tmp)?;
    if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(FioError::Io(e));
    }
    drop(file);

    #[cfg(unix)]
    if private {
        // Reforça o modo: alguns sistemas ignoram o `mode` do `open` sob umask
        // restritivo — aqui queremos exatamente 0600.
        if let Err(e) = set_mode(&tmp, 0o600) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(FioError::Io(e));
    }

    // `fsync` no diretório: garante que o rename sobreviva a queda de energia.
    #[cfg(unix)]
    if let Ok(dir_file) = File::open(dir) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

/// Caminho temporário único para a escrita atômica.
fn tmp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "desjanjador".to_string());
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!(".{name}.{pid}.{seq}.{nanos}.tmp"))
}

/// Aplica permissão `0600` em `path` (Unix). Em Windows é no-op documentado:
/// o ACL herdado do diretório (`%ProgramData%\desjanjador`) é quem protege o arquivo.
pub fn restrict_permissions(path: &Path) -> FioResult<()> {
    #[cfg(unix)]
    {
        set_mode(path, 0o600)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Permissão `0644` em `path` (Unix). Em Windows é no-op.
pub fn public_permissions(path: &Path) -> FioResult<()> {
    #[cfg(unix)]
    {
        set_mode(path, 0o644)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> FioResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Permissão do arquivo (bits de `rwx`), ou `None` em Windows/arquivo ausente.
pub fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Lê um arquivo de texto, com mensagem de erro amigável.
pub fn read_to_string(path: &Path) -> FioResult<String> {
    fs::read_to_string(path).map_err(|e| {
        FioError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", path.display()),
        ))
    })
}

/// Escapa uma string para uso como valor TOML entre aspas duplas.
pub fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapa uma string segundo a RFC 8259 (JSON), para mensagens de erro que
/// viajam em `health --json`. `serde_json` já cuida da serialização normal;
/// isto é para quando montamos JSON à mão.
pub fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_bate_com_datas_conhecidas() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_utc(1_735_689_600), "2025-01-01T00:00:00Z");
        // 2024 é bissexto: 29 de fevereiro precisa existir.
        assert_eq!(iso8601_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn sha256_de_vetor_conhecido() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_minusculo() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xff]), "000fff");
    }

    #[test]
    fn toml_string_escapa_aspas_e_controle() {
        assert_eq!(toml_string("a\"b"), "\"a\\\"b\"");
        assert_eq!(toml_string("a\nb"), "\"a\\nb\"");
        assert_eq!(toml_string("normal"), "\"normal\"");
    }

    #[test]
    fn json_escape_escapa_barra_invertida() {
        assert_eq!(json_escape(r"a\b"), r"a\\b");
        assert_eq!(json_escape("x\ty"), "x\\ty");
    }
}
