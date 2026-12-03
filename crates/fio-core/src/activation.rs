//! Credencial individual emitida a partir de um peer autorizado.

use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::profile::{base64_decode, ImportedProfile};
use crate::{FioError, FioResult};

pub const MAX_CODE_BYTES: usize = 8192;
const PREFIX: &str = "DJ1.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    id: String,
    profile: String,
    routes: Vec<String>,
}

#[derive(Debug)]
pub struct Activation {
    pub id: String,
    pub profile: ImportedProfile,
    pub routes: Vec<String>,
}

impl Activation {
    pub fn decode(code: &str) -> FioResult<Self> {
        let invalid = || FioError::Config("Código de ativação inválido".into());
        let code = code.trim();
        if code.len() > MAX_CODE_BYTES {
            return Err(invalid());
        }
        let encoded = code.strip_prefix(PREFIX).ok_or_else(invalid)?;
        let decoded = base64_decode(encoded).ok_or_else(invalid)?;
        let credential: Credential = serde_json::from_slice(&decoded).map_err(|_| invalid())?;
        if credential.id.is_empty()
            || credential.id.len() > 48
            || !credential
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || !(1..=16).contains(&credential.routes.len())
        {
            return Err(invalid());
        }
        let profile = ImportedProfile::parse(&credential.profile).map_err(|_| invalid())?;
        let allowed: Vec<_> = profile
            .allowed_ips
            .iter()
            .filter_map(|s| ipv4_cidr(s))
            .collect();
        for route in &credential.routes {
            let (address, prefix) = ipv4_cidr(route).ok_or_else(invalid)?;
            if prefix == 0
                || !allowed.iter().any(|&(net, bits)| {
                    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                    prefix >= bits && address & mask == net & mask
                })
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            id: credential.id,
            profile,
            routes: credential.routes,
        })
    }
}

fn ipv4_cidr(text: &str) -> Option<(u32, u32)> {
    let (address, prefix) = text.split_once('/')?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    let prefix = prefix.parse::<u32>().ok()?;
    (prefix <= 32).then_some((u32::from(address), prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(route: &str) -> String {
        let key = crate::profile::base64_encode(&[7; 32]);
        let profile = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {key}\nAllowedIPs = 192.0.2.0/24\nEndpoint = 203.0.113.3:51820\n"
        );
        let payload = serde_json::json!({ "id": "pc", "profile": profile, "routes": [route] });
        format!(
            "{PREFIX}{}",
            crate::profile::base64_encode(payload.to_string().as_bytes())
        )
    }

    #[test]
    fn accepts_only_explicit_ipv4_routes_covered_by_the_peer() {
        let decoded = Activation::decode(&code("192.0.2.18/32")).unwrap();
        assert_eq!(decoded.id, "pc");
        assert_eq!(decoded.routes, ["192.0.2.18/32"]);
        for route in [
            "192.0.2.0/23",
            "192.0.3.1/32",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.1/33",
        ] {
            assert!(Activation::decode(&code(route)).is_err(), "{route}");
        }
    }
}
