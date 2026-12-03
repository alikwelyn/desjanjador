//! Importação de perfis no formato WireGuard (`[Interface]` / `[Peer]`) e
//! validações de chave/endereço compartilhadas pelo cliente e pelo servidor.

use crate::config::Profile;
use crate::errors::{FioError, FioResult};

/// Perfil recém-importado. `private_key` é consumido imediatamente e gravado
/// no cofre DPAPI; nunca é serializado.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportedProfile {
    pub private_key: String,
    pub address: String,
    pub dns: Option<String>,
    pub mtu: u16,
    pub peer_public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: String,
    pub persistent_keepalive: u16,
}

impl std::fmt::Debug for ImportedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedProfile")
            .field("private_key", &"[redacted]")
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("peer_public_key", &self.peer_public_key)
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint", &self.endpoint)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

impl Drop for ImportedProfile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
    }
}

impl ImportedProfile {
    /// Interpreta um arquivo `.conf` do WireGuard.
    pub fn parse(text: &str) -> FioResult<Self> {
        let mut section = String::new();
        let mut private_key = String::new();
        let mut address = String::new();
        let mut dns: Option<String> = None;
        let mut mtu: u16 = 1420;
        let mut peer_public_key = String::new();
        let mut allowed_ips: Vec<String> = Vec::new();
        let mut endpoint = String::new();
        let mut keepalive: u16 = 0;

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim()
                    .to_ascii_lowercase();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim().trim_matches('"');
            match (section.as_str(), key.as_str()) {
                ("interface", "privatekey") => private_key = value.to_string(),
                ("interface", "address") => {
                    address = value.split(',').next().unwrap_or(value).trim().to_string()
                }
                ("interface", "dns") => dns = Some(value.to_string()),
                ("interface", "mtu") => {
                    mtu = value
                        .parse()
                        .map_err(|_| FioError::Config("MTU inválido".into()))?
                }
                ("peer", "publickey") => peer_public_key = value.to_string(),
                ("peer", "allowedips") => {
                    allowed_ips = value
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                }
                ("peer", "endpoint") => endpoint = value.to_string(),
                ("peer", "persistentkeepalive") => {
                    keepalive = value
                        .parse()
                        .map_err(|_| FioError::Config("PersistentKeepalive inválido".into()))?
                }
                _ => {}
            }
        }

        let imported = Self {
            private_key,
            address,
            dns,
            mtu,
            peer_public_key,
            allowed_ips,
            endpoint,
            persistent_keepalive: keepalive,
        };
        imported.validate()?;
        Ok(imported)
    }

    pub fn validate(&self) -> FioResult<()> {
        validate_key(&self.private_key)
            .map_err(|e| FioError::Config(format!("PrivateKey: {e}")))?;
        validate_key(&self.peer_public_key)
            .map_err(|e| FioError::Config(format!("PublicKey: {e}")))?;
        validate_endpoint(&self.endpoint)
            .map_err(|e| FioError::Config(format!("Endpoint: {e}")))?;
        validate_cidr(&self.address).map_err(|e| FioError::Config(format!("Address: {e}")))?;
        if self.allowed_ips.is_empty() {
            return Err(FioError::Config("AllowedIPs vazio".into()));
        }
        for cidr in &self.allowed_ips {
            validate_cidr(cidr).map_err(|e| FioError::Config(format!("AllowedIPs: {e}")))?;
        }
        Ok(())
    }

    /// Converte para o perfil persistido, apontando para o segredo no cofre.
    pub fn to_profile(&self, id: &str, secret_ref: &str, now_unix: i64) -> Profile {
        Profile {
            id: id.to_string(),
            display_name: id.to_string(),
            endpoint: self.endpoint.clone(),
            server_public_key: self.peer_public_key.clone(),
            client_address: self.address.clone(),
            dns: self.dns.clone(),
            mtu: self.mtu,
            persistent_keepalive: self.persistent_keepalive,
            allowed_ips: self.allowed_ips.clone(),
            secret_ref: secret_ref.to_string(),
            created_unix: now_unix,
        }
    }

    /// Exporta de volta para o formato WireGuard (para conferência manual).
    pub fn to_wireguard_text(&self) -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}\n{}\nMTU = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\n{}",
            self.private_key,
            self.address,
            self.dns
                .as_ref()
                .map(|d| format!("DNS = {d}\n"))
                .unwrap_or_default(),
            self.mtu,
            self.peer_public_key,
            self.allowed_ips.join(", "),
            self.endpoint,
            if self.persistent_keepalive > 0 {
                format!("PersistentKeepalive = {}\n", self.persistent_keepalive)
            } else {
                String::new()
            }
        )
    }
}

/// Valida uma chave Curve25519 no formato canônico do WireGuard: base64 de
/// 44 caracteres (32 bytes) com padding `=`.
pub fn validate_key(key: &str) -> std::result::Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("vazia".into());
    }
    if key.len() != 44 || !key.ends_with('=') {
        return Err(format!(
            "esperada chave base64 de 44 caracteres com '=' final (recebidos {})",
            key.len()
        ));
    }
    let decoded = base64_decode(key).ok_or_else(|| "não é base64 válido".to_string())?;
    if decoded.len() != 32 {
        return Err(format!("esperados 32 bytes, recebidos {}", decoded.len()));
    }
    if decoded.iter().all(|b| *b == 0) {
        return Err("chave toda zero".into());
    }
    Ok(())
}

/// Valida `host:porta` (IPv4, IPv6 entre colchetes ou domínio).
pub fn validate_endpoint(endpoint: &str) -> std::result::Result<(), String> {
    let endpoint = endpoint.trim();
    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return Err("use host:porta".into());
    };
    if host.is_empty() {
        return Err("host vazio".into());
    }
    let port: u16 = port.parse().map_err(|_| "porta inválida".to_string())?;
    if port == 0 {
        return Err("porta zero".into());
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.parse::<std::net::Ipv4Addr>().is_err()
        && host.parse::<std::net::Ipv6Addr>().is_err()
        && !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("host inválido".into());
    }
    Ok(())
}

/// Valida `CIDR` (`10.0.0.2/32`, `0.0.0.0/0`).
pub fn validate_cidr(cidr: &str) -> std::result::Result<(), String> {
    let cidr = cidr.trim();
    let Some((addr, prefix)) = cidr.rsplit_once('/') else {
        return Err("falta a máscara (ex.: 10.66.0.2/32)".into());
    };
    let prefix: u8 = prefix.parse().map_err(|_| "máscara inválida".to_string())?;
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        let _ = v4;
        if prefix > 32 {
            return Err("máscara IPv4 > 32".into());
        }
        return Ok(());
    }
    if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        let _ = v6;
        if prefix > 128 {
            return Err("máscara IPv6 > 128".into());
        }
        return Ok(());
    }
    Err("endereço IP inválido".into())
}

/// Codificador base64 padrão (RFC 4648) com padding, sem dependências.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decodificador base64 padrão (RFC 4648) sem dependências.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 3);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = r#"
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
"#;

    #[test]
    fn importa_conf_padrao() {
        let p = ImportedProfile::parse(CONF).unwrap();
        assert_eq!(p.address, "10.66.0.2/32");
        assert_eq!(p.endpoint, "203.0.113.10:51820");
        assert_eq!(p.mtu, 1420);
        assert_eq!(p.allowed_ips.len(), 2);
        assert_eq!(p.persistent_keepalive, 25);
        assert_eq!(p.dns.as_deref(), Some("1.1.1.1"));
    }

    #[test]
    fn conf_incompleto_falha() {
        let text = "[Interface]\nAddress = 10.0.0.1/32\n";
        assert!(ImportedProfile::parse(text).is_err());
    }

    #[test]
    fn chaves_invalidas_falham() {
        assert!(validate_key("abc").is_err());
        assert!(validate_key("").is_err());
        assert!(validate_endpoint("sem-porta").is_err());
        assert!(validate_endpoint("host:0").is_err());
        assert!(validate_endpoint("203.0.113.10:51820").is_ok());
        assert!(validate_cidr("10.0.0.1/32").is_ok());
        assert!(validate_cidr("10.0.0.1").is_err());
        assert!(validate_cidr("10.0.0.1/33").is_err());
    }

    #[test]
    fn debug_nao_vaza_chave() {
        let p = ImportedProfile::parse(CONF).unwrap();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("yAnz5TF"));
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(base64_decode("AAEC").unwrap(), vec![0, 1, 2]);
    }
}
