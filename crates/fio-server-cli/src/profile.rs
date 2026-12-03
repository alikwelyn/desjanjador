//! Perfil individual de cada amigo no formato WireGuard `[Interface]/[Peer]`.
//!
//! O texto gerado aqui é exatamente o que o app do Windows importa: mesma
//! sintaxe do arquivo `.conf` do WireGuard oficial (comentários com `#` são
//! ignorados). A chamada `peer add` salva esse perfil em `<nome>.conf` (opção
//! `--out`) e imprime na tela.
//!
//! **O perfil contém a chave privada do cliente** — é o segredo do amigo, não
//! do servidor. Quem gera o perfil é o dono do servidor, e a entrega deve ser
//! feita por um canal privado (o app importa por arquivo/QR). O `server.key`
//! (chave privada do servidor) nunca aparece em nenhum perfil.

use fio_core::errors::FioResult;

use crate::error::{CliError, CliResult};
use crate::model::{PeerRecord, ServerConfig};

/// Gera o texto do perfil do cliente.
///
/// `client_private_key` é a chave privada recém-gerada (ou guardada) do peer.
pub fn render_client_profile(
    config: &ServerConfig,
    peer: &PeerRecord,
    client_private_key: &str,
    generated_unix: i64,
) -> String {
    let keepalive = if config.wireguard.persistent_keepalive == 0 {
        crate::DEFAULT_KEEPALIVE
    } else {
        config.wireguard.persistent_keepalive
    };
    let allowed_ips = if peer.allowed_ips.is_empty() {
        default_allowed_ips()
    } else {
        peer.allowed_ips.join(", ")
    };
    let dns = config
        .primary_dns()
        .map(|d| format!("DNS = {d}\n"))
        .unwrap_or_default();

    let mut out = String::with_capacity(768);
    out.push_str(
        "# ============================================================================\n",
    );
    out.push_str("# desjanjador — perfil WireGuard individual\n");
    out.push_str(
        "# ============================================================================\n",
    );
    out.push_str(&format!("# Peer:     {} ({})\n", peer.name, peer.address));
    out.push_str(&format!(
        "# Gerado:   {}\n",
        crate::util::iso8601_utc(generated_unix)
    ));
    out.push_str("# Servidor: ");
    out.push_str(&config.server.endpoint);
    out.push('\n');
    out.push_str("#\n");
    out.push_str(
        "# Importe este arquivo no app desjanjador (Windows) ou no cliente WireGuard oficial.\n",
    );
    out.push_str("# ATENÇÃO: este arquivo contém a SUA chave privada. Não compartilhe.\n");
    out.push_str("# Se vazar: peça ao dono do servidor para revogar este peer\n");
    out.push_str("#          (`desjanjador-server peer revoke`) e gerar um novo.\n");
    out.push_str(
        "# ============================================================================\n",
    );
    out.push('\n');
    out.push_str("[Interface]\n");
    out.push_str(&format!("PrivateKey = {client_private_key}\n"));
    out.push_str(&format!("Address = {}\n", peer.address));
    if !dns.is_empty() {
        out.push_str(&dns);
    }
    out.push_str(&format!("MTU = {}\n", config.wireguard.mtu));
    out.push('\n');
    out.push_str("[Peer]\n");
    out.push_str(&format!(
        "PublicKey = {}\n",
        config.server.public_key.trim()
    ));
    out.push_str(&format!("AllowedIPs = {allowed_ips}\n"));
    out.push_str(&format!("Endpoint = {}\n", config.server.endpoint.trim()));
    out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
    out
}

/// `AllowedIPs` padrão do perfil: túnel total (o app desjanjador faz o roteamento
/// seletivo por aplicativo; o perfil em si é full-tunnel).
pub fn default_allowed_ips() -> String {
    "0.0.0.0/0, ::/0".to_string()
}

/// Relê o perfil gerado com o parser do `fio-core` e confere os campos.
///
/// É a prova de que o texto que entregamos ao amigo é um `.conf` válido para o
/// parser do próprio app — usado nos testes e no `check`.
pub fn verify_client_profile(
    text: &str,
    config: &ServerConfig,
    peer: &PeerRecord,
) -> CliResult<fio_core::profile::ImportedProfile> {
    let parsed = fio_core::profile::ImportedProfile::parse(text).map_err(|e| {
        CliError::Core(fio_core::errors::FioError::Config(format!(
            "perfil gerado para '{}' não é válido: {e}",
            peer.name
        )))
    })?;
    if parsed.address != peer.address {
        return Err(CliError::usage(format!(
            "perfil gerado com Address '{}' diferente do cadastro '{}'",
            parsed.address, peer.address
        )));
    }
    if parsed.endpoint != config.server.endpoint.trim() {
        return Err(CliError::usage(format!(
            "perfil gerado com Endpoint '{}' diferente do server.toml '{}'",
            parsed.endpoint, config.server.endpoint
        )));
    }
    if parsed.peer_public_key != config.server.public_key.trim() {
        return Err(CliError::usage(
            "perfil gerado com PublicKey diferente da chave pública do servidor",
        ));
    }
    if parsed.allowed_ips.is_empty() {
        return Err(CliError::usage("perfil gerado sem AllowedIPs"));
    }
    Ok(parsed)
}

/// Nome de arquivo sugerido para um perfil (`Fulano-PC.conf`).
///
/// Substitui caracteres que o Windows não aceita em nome de arquivo.
pub fn suggested_file_name(peer_name: &str) -> String {
    let mut safe: String = peer_name
        .trim()
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 0x20 => '_',
            c => c,
        })
        .collect();
    safe = safe.trim().trim_matches('.').to_string();
    if safe.is_empty() {
        safe = "peer".to_string();
    }
    // Nomes reservados do Windows.
    const RESERVED: [&str; 8] = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "LPT1", "LPT2"];
    if RESERVED.iter().any(|r| safe.eq_ignore_ascii_case(r)) {
        safe = format!("peer_{safe}");
    }
    format!("{safe}.conf")
}

/// Verifica se um texto de perfil tem o cabeçalho esperado (diagnóstico).
pub fn looks_like_profile(text: &str) -> FioResult<()> {
    if !text.contains("[Interface]") || !text.contains("[Peer]") {
        return Err(fio_core::errors::FioError::Config(
            "texto não parece um perfil WireGuard ([Interface]/[Peer] ausentes)".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsSection, FirewallSection, ServerSection, WireguardSection};

    fn config() -> ServerConfig {
        ServerConfig {
            schema: crate::SERVER_SCHEMA,
            created_unix: 1_700_000_000,
            generator: "desjanjador-server teste".into(),
            server: ServerSection {
                endpoint: "203.0.113.10:51820".into(),
                public_key: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into(),
                address: "10.66.0.1/24".into(),
            },
            wireguard: WireguardSection {
                interface: "wg0".into(),
                listen_port: 51820,
                network: "10.66.0.0/24".into(),
                mtu: 1420,
                persistent_keepalive: 25,
                post_up: vec![],
                post_down: vec![],
            },
            dns: DnsSection::default(),
            firewall: FirewallSection::default(),
        }
    }

    fn peer() -> PeerRecord {
        PeerRecord {
            name: "Fulano-PC".into(),
            public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
            private_key: None,
            address: "10.66.0.2/32".into(),
            note: String::new(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            created_unix: 1_700_000_000,
            revoked_unix: None,
        }
    }

    #[test]
    fn perfil_e_importavel_pelo_fio_core() {
        let cfg = config();
        let p = peer();
        let secret = "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/abcd=";
        // Usa uma chave privada real gerada para não depender de constante.
        let pair = crate::keys::generate().expect("gera");
        let text = render_client_profile(&cfg, &p, pair.private_key(), 1_700_000_000);
        let parsed = verify_client_profile(&text, &cfg, &p).expect("perfil válido");
        assert_eq!(parsed.address, "10.66.0.2/32");
        assert_eq!(parsed.endpoint, "203.0.113.10:51820");
        assert_eq!(parsed.mtu, 1420);
        assert_eq!(parsed.persistent_keepalive, 25);
        assert_eq!(parsed.dns.as_deref(), Some("1.1.1.1"));
        assert_eq!(parsed.private_key, pair.private_key());
        assert!(text.contains(&format!("Endpoint = {}", cfg.server.endpoint)));
        // A chave privada do servidor não aparece no perfil.
        assert!(!text.contains(secret));
    }

    #[test]
    fn perfil_inclui_cabecalho_e_aviso() {
        let pair = crate::keys::generate().expect("gera");
        let text = render_client_profile(&config(), &peer(), pair.private_key(), 0);
        assert!(text.contains("# desjanjador — perfil WireGuard individual"));
        assert!(text.contains("ATENÇÃO: este arquivo contém a SUA chave privada"));
        assert!(text.contains("[Interface]"));
        assert!(text.contains("[Peer]"));
        assert!(text.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    }

    #[test]
    fn nome_de_arquivo_seguro() {
        assert_eq!(suggested_file_name("Fulano-PC"), "Fulano-PC.conf");
        assert_eq!(suggested_file_name("a/b:c"), "a_b_c.conf");
        assert_eq!(suggested_file_name("   "), "peer.conf");
        assert_eq!(suggested_file_name("CON"), "peer_CON.conf");
    }

    #[test]
    fn deteccao_de_perfil() {
        assert!(looks_like_profile("[Interface]\n[Peer]\n").is_ok());
        assert!(looks_like_profile("nada aqui").is_err());
    }
}
