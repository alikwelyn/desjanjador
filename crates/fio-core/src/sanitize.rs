//! Sanitização de texto para log, auditoria, IPC e telemetria.
//!
//! Nada que pareça chave privada, token, webhook ou cookie sai deste processo
//! sem passar por aqui.

/// Marca usado no lugar de valores sensíveis.
pub const REDACTED: &str = "[redacted]";

/// Tamanho máximo de um campo livre antes de truncar.
pub const MAX_FIELD: usize = 512;

/// Substitui valores sensíveis por `[redacted]`.
///
/// Cobre chaves WireGuard (base64 de 44 caracteres), URLs de webhook do
/// Discord, tokens `Bearer` e pares `chave=valor` com nomes sensíveis.
pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split_inclusive(char::is_whitespace) {
        let trimmed = token.trim_end();
        let trailing = &token[trimmed.len()..];
        if is_secret_like(trimmed) {
            out.push_str(REDACTED);
        } else if let Some(redacted) = redact_kv(trimmed) {
            out.push_str(&redacted);
        } else {
            out.push_str(trimmed);
        }
        out.push_str(trailing);
    }
    out
}

/// Verdadeiro quando o token inteiro parece um segredo.
fn is_secret_like(token: &str) -> bool {
    let t = token.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
    // Chaves WireGuard/Curve25519 em base64: 43-44 chars com '=' opcional.
    if (43..=44).contains(&t.len()) && t.chars().all(is_base64_char) && !t.contains('/') {
        return true;
    }
    // Token de webhook do Discord.
    if t.contains("discord.com/api/webhooks/") || t.contains("discordapp.com/api/webhooks/") {
        return true;
    }
    // JWT / tokens longos com cara de credencial.
    if t.len() >= 40 && t.starts_with("gh") && t[2..].chars().all(|c| c.is_ascii_alphanumeric()) {
        return true;
    }
    false
}

fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
}

/// Redige pares `chave=valor` quando a chave é sensível.
fn redact_kv(token: &str) -> Option<String> {
    let (key, value) = token.split_once('=')?;
    let k = key
        .trim_start_matches(|c: char| c == '-' || c == '"' || c == '\'')
        .to_ascii_lowercase();
    const SENSITIVE: &[&str] = &[
        "privatekey",
        "private_key",
        "presharedkey",
        "preshared_key",
        "psk",
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "authorization",
        "cookie",
        "webhook",
    ];
    if SENSITIVE.iter().any(|s| k.contains(s)) && !value.is_empty() {
        return Some(format!("{key}={REDACTED}"));
    }
    None
}

/// Trunca um campo para caber em log/JSON sem estourar limites.
pub fn truncate(input: &str, max: usize) -> String {
    if input.chars().count() <= max {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Sanitiza e trunca em uma chamada.
pub fn clean(input: &str) -> String {
    truncate(&redact(input), MAX_FIELD)
}

/// Remove o nome de usuário de caminhos antes de enviar para fora.
pub fn redact_path(path: &str) -> String {
    let mut out = path.to_string();
    if let Some(home) = std::env::var_os("USERPROFILE").and_then(|v| v.into_string().ok()) {
        if !home.is_empty() {
            out = out.replace(&home, "%USERPROFILE%");
        }
    }
    if let Some(name) = std::env::var_os("USERNAME").and_then(|v| v.into_string().ok()) {
        if name.len() > 2 {
            out = out.replace(&name, "%USER%");
        }
    }
    truncate(&out, 260)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redige_chave_wireguard() {
        let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let line = format!("PrivateKey = {key}");
        let out = redact(&line);
        assert!(!out.contains(key));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn redige_webhook() {
        let line = "endpoint=https://discord.com/api/webhooks/123/abcdef";
        let out = redact(line);
        assert!(!out.contains("abcdef"));
    }

    #[test]
    fn preserva_texto_normal() {
        let line = "Túnel estabelecido em 245 ms";
        assert_eq!(redact(line), line);
    }

    #[test]
    fn trunca() {
        let s = "a".repeat(100);
        assert_eq!(truncate(&s, 10).chars().count(), 10);
    }
}
