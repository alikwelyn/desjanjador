//! Formato dos convites de ativação emitidos pelo servidor.

use crate::{FioError, FioResult};

pub const MAX_CODE_BYTES: usize = 128;

pub fn invite_code(text: &str) -> FioResult<&str> {
    let code = text.trim().trim_start_matches('\u{feff}').trim();
    if let Some(token) = code.strip_prefix("DJ2-") {
        if token.len() == 32
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Ok(code);
        }
    }
    let message = if code.starts_with("DJ1.") {
        "Este código é da versão anterior. Solicite um código DJ2 para este computador."
    } else {
        "Copie a linha inteira do código DJ2. O nome do arquivo não é o código."
    };
    Err(FioError::Config(message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_pasted_code_and_rejects_legacy_or_incomplete_codes() {
        let valid = "DJ2-1234567890abcdefghijklmnopqrstuv";
        assert_eq!(
            invite_code(&format!("\u{feff} {valid}\r\n")).unwrap(),
            valid
        );
        for code in ["DJ2-short", "vps.codigo", "DJ1.old"] {
            assert!(invite_code(code).is_err());
        }
    }
}
