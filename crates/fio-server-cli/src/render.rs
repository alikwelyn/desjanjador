//! Geração dos artefatos de configuração do servidor a partir de
//! `server.toml` + `peers.json`:
//!
//! - `<interface>.conf` — configuração WireGuard completa (0600, tem a chave
//!   privada do servidor);
//! - `nftables.conf` — firewall renderizado a partir do template embutido
//!   ([`EMBEDDED_TEMPLATE`], copiado de `server/firewall/nftables.conf.tpl`);
//! - `peers.nft` — lista de IPs ativos, para incluir em outros rulesets;
//! - `<interface>.conf.sha256` — checksum no formato do `sha256sum -c` (para o
//!   operador saber se o arquivo em `/etc/wireguard` está em dia).
//!
//! Todos os arquivos são gravados com escrita atômica. Nada é executado: o
//! `render` só lê configuração e escreve texto.

use std::path::{Path, PathBuf};

use crate::error::{CliError, CliResult};
#[cfg(target_os = "linux")]
use crate::exec;
use crate::model::{PeerRecord, PeersFile, ServerConfig};
use crate::net::Ipv4Net;
use crate::store::StorePaths;
use crate::util::{
    iso8601_utc, public_permissions, restrict_permissions, sha256_hex, write_atomic,
};

/// Template do firewall embutido no binário no momento da compilação.
///
/// A fonte é `server/firewall/nftables.conf.tpl` do repositório; embutir evita
/// que o `render` dependa do repositório estar presente no servidor. Para
/// testar um template diferente, use `render --nft-template <arquivo>`.
pub const EMBEDDED_TEMPLATE: &str = include_str!("../../../server/firewall/nftables.conf.tpl");

/// Marcadores escalares aceitos no template.
pub const SCALAR_PLACEHOLDERS: [&str; 5] = [
    "__IFACE__",
    "__NET__",
    "__WG_PORT__",
    "__SSH_PORT__",
    "__WAN__",
];

/// Marcadores que exigem lógica (lista/linhas), tratados à parte.
pub const LIST_PLACEHOLDERS: [&str; 2] = ["__PEERS__", "__PEER_COUNTERS__"];

/// Valores substituídos no template.
#[derive(Debug, Clone)]
pub struct TemplateParams {
    /// Interface do túnel (`wg0`).
    pub interface: String,
    /// Rede do túnel (`10.66.0.0/24`).
    pub network: String,
    /// Porta UDP do WireGuard.
    pub wg_port: u16,
    /// Porta SSH de administração.
    pub ssh_port: u16,
    /// Interface WAN (`eth0`).
    pub wan: String,
    /// IPs dos peers ativos.
    pub peers: Vec<u32>,
}

/// Resultado de uma renderização (antes de ir para o disco).
#[derive(Debug, Clone)]
pub struct Rendered {
    /// Nome do arquivo de configuração WireGuard (`wg0.conf`).
    pub wg_conf_name: String,
    /// Conteúdo do `<iface>.conf`.
    pub wg_conf: String,
    /// Conteúdo do `nftables.conf`.
    pub nftables: String,
    /// Conteúdo do `peers.nft`.
    pub peers_nft: String,
    /// SHA-256 do `wg0.conf` (hex).
    pub wg_conf_sha256: String,
    /// Avisos gerados durante a renderização.
    pub warnings: Vec<String>,
    /// Peers ativos incluídos.
    pub active_peers: usize,
    /// Peers revogados excluídos.
    pub revoked_peers: usize,
}

impl Rendered {
    /// Conteúdo do arquivo de checksum, no formato aceito por `sha256sum -c`.
    pub fn sha256_file_contents(&self) -> String {
        format!("{}  {}\n", self.wg_conf_sha256, self.wg_conf_name)
    }
}

/// Um arquivo gravado pelo `render`.
#[derive(Debug, Clone)]
pub struct WrittenFile {
    /// Caminho final.
    pub path: PathBuf,
    /// Tamanho em bytes.
    pub bytes: usize,
    /// Se contém segredo (gravado com 0600).
    pub secret: bool,
}

/// Monta os parâmetros do template a partir da configuração e dos peers.
pub fn template_params(
    config: &ServerConfig,
    peers: &PeersFile,
    wan: &str,
) -> CliResult<TemplateParams> {
    let net = config.network().map_err(CliError::Core)?;
    let mut ips = Vec::new();
    for peer in peers.active() {
        ips.push(peer.ip().map_err(CliError::Core)?);
    }
    ips.sort_unstable();
    Ok(TemplateParams {
        interface: config.wireguard.interface.clone(),
        network: net.cidr(),
        wg_port: config.wireguard.listen_port,
        ssh_port: config.firewall.ssh_port,
        wan: wan.to_string(),
        peers: ips,
    })
}

/// Resolve a interface WAN declarada no `server.toml`.
///
/// `auto` consulta a rota default (`ip route show default`) **apenas em
/// Linux**; em qualquer outro caso (ou se o comando não existir) cai em
/// `eth0` com um aviso para o operador corrigir.
pub fn resolve_wan(configured: &str) -> (String, Option<String>) {
    let configured = configured.trim();
    if !configured.is_empty() && !configured.eq_ignore_ascii_case("auto") {
        return (configured.to_string(), None);
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(line) = exec::run("ip", &["route", "show", "default"]) {
            // Ex.: "default via 203.0.113.1 dev eth0 proto static"
            let mut tokens = line.split_whitespace();
            while let Some(token) = tokens.next() {
                if token == "dev" {
                    if let Some(name) = tokens.next() {
                        return (
                            name.to_string(),
                            Some(format!(
                                "interface WAN detectada automaticamente: {name} \
                                 (fixe em [firewall].wan_iface para não depender da rota)"
                            )),
                        );
                    }
                }
            }
        }
    }

    (
        "eth0".to_string(),
        Some(
            "não foi possível detectar a interface WAN; usando 'eth0'. \
             Ajuste [firewall].wan_iface no server.toml (ens3, enp1s0, ...) \
             e rode `render` de novo"
                .to_string(),
        ),
    )
}

/// Gera os três textos (WireGuard, nftables, peers.nft) sem tocar no disco.
pub fn render_texts(
    config: &ServerConfig,
    peers: &PeersFile,
    server_private_key: &str,
    template: &str,
    now_unix: i64,
    wan_override: Option<&str>,
) -> CliResult<Rendered> {
    let mut warnings = Vec::new();

    let (wan, wan_warning) = match wan_override {
        Some(explicit) if !explicit.trim().is_empty() => (explicit.trim().to_string(), None),
        _ => resolve_wan(&config.firewall.wan_iface),
    };
    if let Some(w) = wan_warning {
        warnings.push(w);
    }

    let params = template_params(config, peers, &wan)?;
    let nftables = render_nftables(template, &params)?;
    let peers_nft = render_peers_nft(config, peers, now_unix)?;
    let wg_conf = render_wg_conf(config, peers, server_private_key, now_unix)?;
    let wg_conf_sha256 = sha256_hex(wg_conf.as_bytes());

    let active = peers.active().count();
    let revoked = peers.revoked().count();
    if active == 0 {
        warnings.push(
            "nenhum peer ativo: o wg0.conf não terá blocos [Peer] e o firewall \
             deixará o túnel sem tráfego (esperado antes do primeiro `peer add`)"
                .to_string(),
        );
    }
    if let Some(port) = config.endpoint_port() {
        if port != config.wireguard.listen_port {
            warnings.push(format!(
                "o endpoint usa a porta {port} mas o túnel escuta em {}",
                config.wireguard.listen_port
            ));
        }
    }

    Ok(Rendered {
        wg_conf_name: format!("{}.conf", config.wireguard.interface),
        wg_conf,
        nftables,
        peers_nft,
        wg_conf_sha256,
        warnings,
        active_peers: active,
        revoked_peers: revoked,
    })
}

/// Gera o `wg0.conf` completo.
pub fn render_wg_conf(
    config: &ServerConfig,
    peers: &PeersFile,
    server_private_key: &str,
    now_unix: i64,
) -> CliResult<String> {
    let net: Ipv4Net = config.network().map_err(CliError::Core)?;
    let server_address = config.server.address.trim();
    let iface = config.wireguard.interface.trim();

    let mut out = String::with_capacity(512 + peers.peers.len() * 200);
    out.push_str(
        "# =============================================================================\n",
    );
    out.push_str("# desjanjador — configuração da interface WireGuard do servidor\n");
    out.push_str(
        "# =============================================================================\n",
    );
    out.push_str("# Gerado por `desjanjador-server render` em ");
    out.push_str(&iso8601_utc(now_unix));
    out.push_str(" — NÃO EDITE À MÃO.\n");
    out.push_str("# Fonte: server.toml + peers.json (mesmo diretório).\n");
    out.push_str("#\n");
    out.push_str("# Aplicar:   wg-quick up ");
    out.push_str(iface);
    out.push_str("\n# Parar:     wg-quick down ");
    out.push_str(iface);
    out.push_str("\n# Ou use a unit do projeto: systemctl restart fio-wg.service\n");
    out.push_str("# Instalar:  copie para /etc/wireguard/");
    out.push_str(iface);
    out.push_str(".conf (o wg-quick procura lá).\n");
    out.push_str("#\n");
    out.push_str("# ESTE ARQUIVO CONTÉM A CHAVE PRIVADA DO SERVIDOR: mantenha 0600/root.\n");
    out.push_str(
        "# =============================================================================\n",
    );
    out.push('\n');
    out.push_str("[Interface]\n");

    out.push_str("# Endereço do servidor na rede do túnel.\n");
    out.push_str(&format!("Address = {server_address}\n"));
    out.push_str(&format!("# Porta UDP de escuta (rede {}).\n", net.cidr()));
    out.push_str(&format!("ListenPort = {}\n", config.wireguard.listen_port));
    out.push_str("# Chave privada (server.key). Nunca sai deste servidor.\n");
    out.push_str(&format!("PrivateKey = {server_private_key}\n"));
    out.push_str(&format!("MTU = {}\n", config.wireguard.mtu));

    for command in &config.wireguard.post_up {
        out.push_str(&format!("PostUp = {}\n", command.trim()));
    }
    for command in &config.wireguard.post_down {
        out.push_str(&format!("PostDown = {}\n", command.trim()));
    }

    let active: Vec<&PeerRecord> = peers.active().collect();
    out.push_str(&format!(
        "\n# -----------------------------------------------------------------------------\n\
         # Peers ATIVOS: {}\n\
         # Peers revogados ficam fora deste arquivo (histórico em peers.json).\n\
         # -----------------------------------------------------------------------------\n",
        active.len()
    ));

    for peer in active {
        out.push_str("\n[Peer]\n");
        out.push_str(&format!("# nome: {}\n", peer.name));
        out.push_str(&format!(
            "# endereço: {} | criado em {}\n",
            peer.address,
            iso8601_utc(peer.created_unix)
        ));
        if !peer.note.trim().is_empty() {
            // Uma linha de comentário por linha de nota (o wg ignora `#`).
            for line in peer.note.trim().lines() {
                out.push_str(&format!("# nota: {}\n", line.trim()));
            }
        }
        out.push_str(&format!("PublicKey = {}\n", peer.public_key.trim()));
        out.push_str(&format!("AllowedIPs = {}\n", peer.address.trim()));
    }

    Ok(out)
}

/// Gera o `nftables.conf` substituindo os marcadores do template.
pub fn render_nftables(template: &str, params: &TemplateParams) -> CliResult<String> {
    let mut out = String::with_capacity(template.len() + params.peers.len() * 96);

    // Caso especial: sem peers, `elements = { }` não é sintaxe válida do nft.
    // Trocamos a linha inteira por um comentário (o conjunto fica vazio e
    // nenhuma regra de forward casa — comportamento desejado).
    let template = if params.peers.is_empty() {
        let pattern = "elements = { __PEERS__ }";
        if !template.contains(pattern) {
            return Err(CliError::usage(
                "template do nftables não contém a linha `elements = { __PEERS__ }`; \
                 rode `render --nft-template <template>` com um arquivo compatível",
            ));
        }
        template.replace(
            pattern,
            "# nenhum peer ativo: conjunto vazio (todo tráfego do túnel é descartado)",
        )
    } else {
        template.to_string()
    };

    let peers_joined = params
        .peers
        .iter()
        .map(|ip| crate::net::fmt_ipv4(*ip))
        .collect::<Vec<_>>()
        .join(", ");

    let counters = if params.peers.is_empty() {
        "\t\t# nenhum peer ativo no momento (nada a contar)".to_string()
    } else {
        let mut block = String::from("\t\t# --- contadores por peer (um por amigo ativo) ---\n");
        for ip in &params.peers {
            let name = counter_name(*ip);
            block.push_str(&format!(
                "\t\tiifname \"{}\" ip saddr {} counter name \"{}\"\n",
                params.interface,
                crate::net::fmt_ipv4(*ip),
                name
            ));
        }
        block.trim_end().to_string()
    };

    out.push_str(&template);
    // Substituições de lista primeiro (a de contadores é multilinha).
    out = out.replace("__PEER_COUNTERS__", &counters);
    out = out.replace("__PEERS__", &peers_joined);
    out = out.replace("__IFACE__", &params.interface);
    out = out.replace("__NET__", &params.network);
    out = out.replace("__WG_PORT__", &params.wg_port.to_string());
    out = out.replace("__SSH_PORT__", &params.ssh_port.to_string());
    out = out.replace("__WAN__", &params.wan);

    if let Some(leftover) = find_leftover_placeholder(&out) {
        return Err(CliError::usage(format!(
            "template do nftables deixou o marcador {leftover} sem substituição \
             (o template esperado aceita apenas {})",
            SCALAR_PLACEHOLDERS
                .iter()
                .chain(LIST_PLACEHOLDERS.iter())
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }

    Ok(out)
}

/// Nome do contador de nftables para um peer (`fio_peer_10_66_0_2`).
pub fn counter_name(ip: u32) -> String {
    format!("fio_peer_{}", crate::net::fmt_ipv4(ip).replace('.', "_"))
}

/// Normaliza dois arquivos `.conf` do WireGuard para comparação semântica.
///
/// O cabeçalho gerado tem data e comentários que mudam a cada `render`; para
/// saber se o **conteúdo** (chaves, endereços, portas) mudou, comparamos só as
/// linhas de dados (`Chave = valor`), sem comentários e sem espaços nas pontas.
pub fn normalize_for_compare(left: &str, right: &str) -> bool {
    normalize_conf(left) == normalize_conf(right)
}

/// Linhas significativas de um `.conf`: sem comentários e sem vazias.
fn normalize_conf(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Procura marcadores `__NOME__` que sobraram na saída (template desconhecido).
pub fn find_leftover_placeholder(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index + 3 < bytes.len() {
        if bytes[index] == b'_' && bytes[index + 1] == b'_' {
            if let Some(offset) = text[index + 2..].find("__") {
                let name = &text[index + 2..index + 2 + offset];
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    return Some(format!("__{name}__"));
                }
                index += 2 + offset + 2;
                continue;
            }
        }
        index += 1;
    }
    None
}

/// Gera o `peers.nft` (lista de IPs ativos).
pub fn render_peers_nft(
    config: &ServerConfig,
    peers: &PeersFile,
    now_unix: i64,
) -> CliResult<String> {
    let active: Vec<&PeerRecord> = peers.active().collect();
    let _ = config.network().map_err(CliError::Core)?;

    let mut out = String::with_capacity(256);
    out.push_str(
        "# =============================================================================\n",
    );
    out.push_str("# desjanjador — conjunto de IPs autorizados (peers ativos)\n");
    out.push_str(
        "# =============================================================================\n",
    );
    out.push_str(&format!(
        "# Gerado por `desjanjador-server render` em {} — NÃO EDITE À MÃO.\n",
        iso8601_utc(now_unix)
    ));
    out.push_str(&format!(
        "# Peers ativos: {} | revogados: {}\n",
        active.len(),
        peers.revoked().count()
    ));
    out.push_str("#\n");
    out.push_str("# Uso: este arquivo serve para incluir a lista num bloco `set`:\n");
    out.push_str("#   set peer_ips {\n");
    out.push_str("#       type ipv4_addr\n");
    out.push_str("#       include \"/etc/fio/peers.nft\"\n");
    out.push_str("#   }\n");
    out.push_str("# O `nftables.conf` gerado pelo `render` já traz os IPs inline;\n");
    out.push_str("# este arquivo existe para quem prefere o modelo por `include`.\n");
    out.push_str(
        "# =============================================================================\n",
    );
    out.push('\n');
    if active.is_empty() {
        out.push_str("# Nenhum peer ativo: nenhuma linha `elements` é emitida.\n");
    } else {
        out.push_str("elements = { ");
        out.push_str(
            &active
                .iter()
                .map(|p| crate::net::fmt_ipv4(p.ip().unwrap_or(0)))
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push_str(" }\n");
    }
    Ok(out)
}

/// Grava todos os artefatos em `out_dir` (por padrão, o próprio `--dir`).
pub fn write_rendered(out_dir: &Path, rendered: &Rendered) -> CliResult<Vec<WrittenFile>> {
    std::fs::create_dir_all(out_dir)?;

    let wg_path = out_dir.join(&rendered.wg_conf_name);
    write_atomic(&wg_path, &rendered.wg_conf, true)?;
    restrict_permissions(&wg_path)?;

    let nft_path = out_dir.join("nftables.conf");
    write_atomic(&nft_path, &rendered.nftables, false)?;
    public_permissions(&nft_path)?;

    let peers_nft_path = out_dir.join("peers.nft");
    write_atomic(&peers_nft_path, &rendered.peers_nft, false)?;
    public_permissions(&peers_nft_path)?;

    let sha_path = out_dir.join(format!("{}.sha256", rendered.wg_conf_name));
    write_atomic(&sha_path, &rendered.sha256_file_contents(), false)?;
    public_permissions(&sha_path)?;

    Ok(vec![
        WrittenFile {
            path: wg_path,
            bytes: rendered.wg_conf.len(),
            secret: true,
        },
        WrittenFile {
            path: nft_path,
            bytes: rendered.nftables.len(),
            secret: false,
        },
        WrittenFile {
            path: peers_nft_path,
            bytes: rendered.peers_nft.len(),
            secret: false,
        },
        WrittenFile {
            path: sha_path,
            bytes: rendered.sha256_file_contents().len(),
            secret: false,
        },
    ])
}

/// Renderiza e grava, devolvendo o que foi escrito.
pub fn render_to_disk(
    paths: &StorePaths,
    config: &ServerConfig,
    peers: &PeersFile,
    server_private_key: &str,
    template: &str,
    out_dir: Option<&Path>,
    now_unix: i64,
) -> CliResult<(Rendered, Vec<WrittenFile>)> {
    let rendered = render_texts(config, peers, server_private_key, template, now_unix, None)?;
    let target = out_dir.unwrap_or(paths.dir.as_path());
    let written = write_rendered(target, &rendered)?;
    Ok((rendered, written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DnsSection, FirewallSection, PeerRecord, PeersFile, ServerConfig, ServerSection,
        WireguardSection,
    };

    fn config() -> ServerConfig {
        ServerConfig {
            schema: crate::SERVER_SCHEMA,
            created_unix: 1_700_000_000,
            generator: format!("{} {}", crate::BIN_NAME, crate::VERSION),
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
                post_up: Vec::new(),
                post_down: Vec::new(),
            },
            dns: DnsSection::default(),
            firewall: FirewallSection {
                ssh_port: 2222,
                wan_iface: "eth0".into(),
                masquerade: true,
            },
        }
    }

    fn peer(name: &str, ip: u8, revoked: Option<i64>) -> PeerRecord {
        PeerRecord {
            name: name.into(),
            public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
            private_key: None,
            address: format!("10.66.0.{ip}/32"),
            note: String::new(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            created_unix: 1_700_000_000,
            revoked_unix: revoked,
        }
    }

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    #[test]
    fn wg_conf_inclui_apenas_peers_ativos() {
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("Ativo", 2, None));
        peers.peers.push(peer("Revogado", 3, Some(1_700_500_000)));
        let text = render_wg_conf(&config(), &peers, KEY, 1_700_000_000).expect("gera");

        assert!(text.contains("Address = 10.66.0.1/24"));
        assert!(text.contains("ListenPort = 51820"));
        assert!(text.contains(&format!("PrivateKey = {KEY}")));
        assert!(text.contains("# nome: Ativo"));
        assert!(text.contains("AllowedIPs = 10.66.0.2/32"));
        assert!(!text.contains("# nome: Revogado"));
        assert!(!text.contains("10.66.0.3/32"));
        assert_eq!(text.matches("[Peer]").count(), 1);
    }

    #[test]
    fn wg_conf_com_dois_peers_tem_dois_blocos_peer() {
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("A", 2, None));
        peers.peers.push(peer("B", 4, None));
        let text = render_wg_conf(&config(), &peers, KEY, 1_700_000_000).expect("gera");
        assert_eq!(text.matches("[Peer]").count(), 2);
        assert_eq!(text.matches("PublicKey = ").count(), 2);
    }

    #[test]
    fn wg_conf_emite_post_up() {
        let mut cfg = config();
        cfg.wireguard.post_up = vec!["nft -f /etc/fio/nftables.conf".into()];
        cfg.wireguard.post_down = vec!["nft delete table inet fio".into()];
        let text = render_wg_conf(&cfg, &PeersFile::new(0), KEY, 0).expect("gera");
        assert!(text.contains("PostUp = nft -f /etc/fio/nftables.conf"));
        assert!(text.contains("PostDown = nft delete table inet fio"));
    }

    #[test]
    fn nftables_substitui_todos_os_marcadores() {
        let mut peers = PeersFile::new(0);
        peers.peers.push(peer("A", 2, None));
        peers.peers.push(peer("B", 7, None));
        let rendered = render_texts(
            &config(),
            &peers,
            KEY,
            EMBEDDED_TEMPLATE,
            1_700_000_000,
            Some("ens3"),
        )
        .expect("renderiza");

        let nft = &rendered.nftables;
        assert!(
            nft.contains("elements = { 10.66.0.2, 10.66.0.7 }"),
            "set com os IPs"
        );
        assert!(nft.contains("udp dport 51820"), "porta WG");
        assert!(nft.contains("tcp dport 2222"), "porta SSH");
        assert!(nft.contains("iifname \"ens3\""), "interface WAN");
        assert!(nft.contains("oifname \"ens3\""), "saída pela WAN");
        assert!(
            nft.contains("saddr != 10.66.0.0/24"),
            "anti-spoofing com a rede"
        );
        assert!(
            nft.contains("counter name \"fio_peer_10_66_0_2\""),
            "contador por peer"
        );
        assert!(nft.contains("counter name \"fio_peer_10_66_0_7\""));
        assert!(find_leftover_placeholder(nft).is_none());
        assert!(!nft.contains("__"));
    }

    #[test]
    fn nftables_sem_peers_nao_deixa_elementos_vazios() {
        let peers = PeersFile::new(0);
        let rendered = render_texts(&config(), &peers, KEY, EMBEDDED_TEMPLATE, 0, Some("eth0"))
            .expect("renderiza");
        assert!(!rendered.nftables.contains("elements = {  }"));
        assert!(!rendered.nftables.contains("elements = { }"));
        assert!(rendered.nftables.contains("nenhum peer ativo"));
        assert!(rendered
            .warnings
            .iter()
            .any(|w| w.contains("nenhum peer ativo")));
    }

    #[test]
    fn template_com_marcador_desconhecido_falha() {
        let params = TemplateParams {
            interface: "wg0".into(),
            network: "10.66.0.0/24".into(),
            wg_port: 51820,
            ssh_port: 22,
            wan: "eth0".into(),
            peers: Vec::new(),
        };
        let template = "table inet fio { } elements = { __PEERS__ } __BOGUS__";
        let err = render_nftables(template, &params).expect_err("deve falhar");
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn template_sem_linha_de_peers_falha_sem_peers() {
        let params = TemplateParams {
            interface: "wg0".into(),
            network: "10.66.0.0/24".into(),
            wg_port: 51820,
            ssh_port: 22,
            wan: "eth0".into(),
            peers: Vec::new(),
        };
        assert!(render_nftables("table inet fio { }", &params).is_err());
    }

    #[test]
    fn peers_nft_lista_ativos() {
        let mut peers = PeersFile::new(0);
        peers.peers.push(peer("A", 2, None));
        peers.peers.push(peer("B", 3, Some(99)));
        let text = render_peers_nft(&config(), &peers, 0).expect("gera");
        assert!(text.contains("elements = { 10.66.0.2 }"));
        assert!(!text.contains("10.66.0.3"));
    }

    #[test]
    fn peers_nft_vazio_nao_emite_elements() {
        let text = render_peers_nft(&config(), &PeersFile::new(0), 0).expect("gera");
        assert!(!text.contains("elements = {"));
        assert!(text.contains("Nenhum peer ativo"));
    }

    #[test]
    fn sha256_do_wg_conf_confere() {
        let peers = PeersFile::new(0);
        let rendered = render_texts(&config(), &peers, KEY, EMBEDDED_TEMPLATE, 0, Some("eth0"))
            .expect("renderiza");
        assert_eq!(
            rendered.wg_conf_sha256,
            sha256_hex(rendered.wg_conf.as_bytes())
        );
        assert!(rendered
            .sha256_file_contents()
            .starts_with(&rendered.wg_conf_sha256));
        assert!(rendered.sha256_file_contents().ends_with("  wg0.conf\n"));
    }

    #[test]
    fn resolve_wan_respeita_valor_explicito() {
        assert_eq!(resolve_wan("ens3"), ("ens3".to_string(), None));
        let (name, warning) = resolve_wan("auto");
        assert!(!name.is_empty());
        // Em Windows a detecção não roda: sempre sobra um aviso.
        #[cfg(not(target_os = "linux"))]
        assert!(warning.is_some());
    }
}
