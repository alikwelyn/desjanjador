//! Modelos persistidos: `server.toml` (configuração) e `peers.json` (cadastro
//! de peers com histórico de revogação).
//!
//! ## `server.toml`
//!
//! Arquivo **sem segredos**. A chave privada do servidor vive em `server.key`.
//! O TOML é escrito à mão (com comentários em pt-BR) por [`crate::store`]; a
//! leitura usa `serde`.
//!
//! ## `peers.json`
//!
//! JSON versionado com o histórico completo dos peers (nada é removido, o
//! `revoke` só carimba `revoked_unix`). Formato:
//!
//! ```json
//! {
//!   "schema": 1,
//!   "_doc": ["explicação do formato, mantida para quem abrir o arquivo"],
//!   "created_unix": 1700000000,
//!   "peers": [
//!     {
//!       "name": "Fulano-PC",
//!       "public_key": "…32 bytes em base64…",
//!       "private_key": "…chave do CLIENTE, guardada para reexportar o perfil…",
//!       "address": "10.66.0.2/32",
//!       "note": "notebook do Fulano",
//!       "allowed_ips": ["0.0.0.0/0", "::/0"],
//!       "created_unix": 1700000000,
//!       "revoked_unix": null
//!     }
//!   ]
//! }
//! ```
//!
//! Regras do schema:
//!
//! - `schema` identifica a versão do formato (hoje `1`); campos novos são
//!   sempre opcionais (`#[serde(default)]`) para permitir leitura de arquivos
//!   antigos;
//! - `revoked_unix: null` = peer ativo; qualquer inteiro = data da revogação;
//! - `private_key` é a chave privada **do cliente**, guardada apenas para
//!   permitir `peer export`. O arquivo inteiro é criado com permissão `0600`
//!   e nunca deve ser copiado para fora do servidor. `peer list --json` **não**
//!   inclui esse campo (ver [`PeerView`]);
//! - nomes são únicos (comparação sem diferenciar maiúsculas/minúsculas) e
//!   endereços de peers ativos também são únicos.

use std::collections::HashSet;

use fio_core::errors::{FioError, FioResult};
use serde::{Deserialize, Serialize};

use crate::net::{host_of_cidr, parse_ipv4, Ipv4Net};
use crate::util::iso8601_utc;

/// Seção `[server]` do `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSection {
    /// Endpoint público que os clientes usam (`host:porta`).
    pub endpoint: String,
    /// Chave pública do servidor (derivada de `server.key`).
    pub public_key: String,
    /// Endereço do servidor dentro do túnel (`10.66.0.1/24`).
    pub address: String,
}

/// Seção `[wireguard]` do `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireguardSection {
    /// Nome da interface (`wg0`).
    pub interface: String,
    /// Porta UDP de escuta.
    pub listen_port: u16,
    /// Rede do túnel em CIDR (`10.66.0.0/24`).
    pub network: String,
    /// MTU entregue aos clientes.
    pub mtu: u16,
    /// `PersistentKeepalive` dos clientes, em segundos.
    #[serde(default)]
    pub persistent_keepalive: u16,
    /// Comandos `PostUp` opcionais do `wg0.conf`, na ordem.
    #[serde(default)]
    pub post_up: Vec<String>,
    /// Comandos `PostDown` opcionais do `wg0.conf`, na ordem.
    #[serde(default)]
    pub post_down: Vec<String>,
}

/// Seção `[dns]` do `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSection {
    /// Servidores DNS entregues aos clientes.
    #[serde(default)]
    pub servers: Vec<String>,
}

/// Seção `[firewall]` do `server.toml` (usada pelo `render` do nftables).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallSection {
    /// Porta SSH de administração (liberada com rate limit).
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    /// Interface WAN, ou `auto` para detectar pela rota default no Linux.
    #[serde(default = "default_wan_iface")]
    pub wan_iface: String,
    /// Se o `render` deve emitir a regra de masquerade/SNAT.
    #[serde(default = "default_true")]
    pub masquerade: bool,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_wan_iface() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

/// Conteúdo do `server.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Versão do formato do arquivo ([`crate::SERVER_SCHEMA`]).
    pub schema: u32,
    /// Quando o `init` rodou.
    pub created_unix: i64,
    /// Quem gerou (`desjanjador-server 0.1.0`), usado pelo `check`.
    #[serde(default)]
    pub generator: String,
    /// `[server]`
    pub server: ServerSection,
    /// `[wireguard]`
    pub wireguard: WireguardSection,
    /// `[dns]`
    #[serde(default = "DnsSection::default")]
    pub dns: DnsSection,
    /// `[firewall]`
    #[serde(default = "FirewallSection::default")]
    pub firewall: FirewallSection,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            servers: vec![crate::DEFAULT_DNS.to_string()],
        }
    }
}

impl Default for FirewallSection {
    fn default() -> Self {
        Self {
            ssh_port: default_ssh_port(),
            wan_iface: default_wan_iface(),
            masquerade: true,
        }
    }
}

impl ServerConfig {
    /// Rede do túnel já interpretada.
    pub fn network(&self) -> FioResult<Ipv4Net> {
        Ipv4Net::parse(&self.wireguard.network)
    }

    /// IP do servidor dentro do túnel.
    pub fn server_ip(&self) -> FioResult<u32> {
        host_of_cidr(&self.server.address)
    }

    /// Endpoint sem a porta (`host`).
    pub fn endpoint_host(&self) -> &str {
        match self.server.endpoint.rsplit_once(':') {
            Some((host, _)) => host.trim_start_matches('[').trim_end_matches(']'),
            None => self.server.endpoint.as_str(),
        }
    }

    /// Porta declarada no endpoint, se parseável.
    pub fn endpoint_port(&self) -> Option<u16> {
        let (_, port) = self.server.endpoint.rsplit_once(':')?;
        port.parse().ok()
    }

    /// Primeiro DNS configurado (usado no perfil do cliente).
    pub fn primary_dns(&self) -> Option<&str> {
        self.dns.servers.first().map(String::as_str)
    }

    /// Valida a configuração isoladamente (sem tocar em `peers.json`).
    ///
    /// Devolve problemas (erros) e avisos (coisas que valem conferir).
    pub fn validate(&self) -> (Vec<String>, Vec<String>) {
        let mut problems = Vec::new();
        let mut warnings = Vec::new();

        if self.schema != crate::SERVER_SCHEMA {
            problems.push(format!(
                "schema {} não suportado (esta versão entende {})",
                self.schema,
                crate::SERVER_SCHEMA
            ));
        }

        if fio_core::profile::validate_endpoint(&self.server.endpoint).is_err() {
            problems.push(format!(
                "endpoint inválido: '{}' (esperado host:porta)",
                self.server.endpoint
            ));
        }
        if fio_core::profile::validate_key(&self.server.public_key).is_err() {
            problems.push("chave pública do servidor inválida em [server].public_key".into());
        }

        match Ipv4Net::parse(&self.wireguard.network) {
            Ok(net) => {
                if let Ok(server_ip) = self.server_ip() {
                    if server_ip != net.server() {
                        warnings.push(format!(
                            "endereço do servidor {} difere do primeiro host da rede ({})",
                            crate::net::fmt_ipv4(server_ip),
                            crate::net::fmt_ipv4(net.server())
                        ));
                    }
                } else {
                    problems.push(format!(
                        "[server].address inválido: '{}'",
                        self.server.address
                    ));
                }
            }
            Err(e) => problems.push(format!("[wireguard].network inválido: {e}")),
        }

        if self.wireguard.interface.trim().is_empty() {
            problems.push("[wireguard].interface vazio".into());
        } else if self.wireguard.interface.len() > 15 {
            problems.push(format!(
                "[wireguard].interface '{}' excede 15 caracteres (limite do kernel)",
                self.wireguard.interface
            ));
        }
        if self.wireguard.interface.contains(char::is_whitespace) {
            problems.push("[wireguard].interface não pode conter espaços".into());
        }

        if self.wireguard.listen_port == 0 {
            problems.push("[wireguard].listen_port não pode ser 0".into());
        }
        if let Some(port) = self.endpoint_port() {
            if port != self.wireguard.listen_port {
                warnings.push(format!(
                    "porta do endpoint ({port}) difere de [wireguard].listen_port ({})",
                    self.wireguard.listen_port
                ));
            }
        }
        if self.wireguard.mtu < 576 || self.wireguard.mtu > 1500 {
            warnings.push(format!(
                "MTU {} fora da faixa usual (576–1500); 1420 é o padrão do projeto",
                self.wireguard.mtu
            ));
        }
        if self.firewall.ssh_port == 0 {
            problems.push("[firewall].ssh_port não pode ser 0".into());
        }
        if self.firewall.wan_iface.trim().is_empty() {
            problems.push("[firewall].wan_iface vazio (use 'auto' ou o nome real)".into());
        }
        if self.dns.servers.iter().any(|d| d.trim().is_empty()) {
            problems.push("[dns].servers contém entrada vazia".into());
        }

        // Endpoint de documentação (RFC 5737) nunca vai funcionar de verdade.
        let host = self.endpoint_host();
        if is_documentation_address(host) {
            warnings.push(format!(
                "endpoint '{host}' é um endereço de documentação (RFC 5737); \
                 troque pelo IP/domínio público do seu servidor"
            ));
        }

        (problems, warnings)
    }
}

/// Se o host é um endereço de documentação (RFC 5737), impossível na prática.
pub fn is_documentation_address(host: &str) -> bool {
    const DOC_NETS: [&str; 3] = ["192.0.2.", "198.51.100.", "203.0.113."];
    DOC_NETS.iter().any(|prefix| host.starts_with(prefix))
}

/// Um peer cadastrado (ativo ou revogado).
#[derive(Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    /// Nome único (comparado sem diferenciar maiúsculas/minúsculas).
    pub name: String,
    /// Chave pública do cliente (é o que o servidor conhece no `wg0.conf`).
    pub public_key: String,
    /// Chave privada do cliente, guardada para permitir `peer export`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// Endereço do peer na rede do túnel (`10.66.0.2/32`).
    pub address: String,
    /// Anotação livre do operador.
    #[serde(default)]
    pub note: String,
    /// `AllowedIPs` escritos no perfil do cliente.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// Quando o peer foi criado.
    pub created_unix: i64,
    /// `None` = ativo; `Some(t)` = revogado em `t`.
    #[serde(default)]
    pub revoked_unix: Option<i64>,
}

impl std::fmt::Debug for PeerRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRecord")
            .field("name", &self.name)
            .field("public_key", &self.public_key)
            .field(
                "private_key",
                &if self.private_key.is_some() {
                    "[redacted]"
                } else {
                    "ausente"
                },
            )
            .field("address", &self.address)
            .field("note", &self.note)
            .field("allowed_ips", &self.allowed_ips)
            .field("created_unix", &self.created_unix)
            .field("revoked_unix", &self.revoked_unix)
            .finish()
    }
}

impl PeerRecord {
    /// Se o peer está ativo (não revogado).
    pub fn is_active(&self) -> bool {
        self.revoked_unix.is_none()
    }

    /// IP do peer, se o endereço for parseável.
    pub fn ip(&self) -> FioResult<u32> {
        host_of_cidr(&self.address)
    }

    /// Cópia sem segredos, pronta para imprimir (`peer list`, `--json`).
    pub fn view(&self) -> PeerView {
        PeerView {
            name: self.name.clone(),
            address: self.address.clone(),
            public_key: self.public_key.clone(),
            note: self.note.clone(),
            created_unix: self.created_unix,
            created: iso8601_utc(self.created_unix),
            revoked_unix: self.revoked_unix,
            revoked: self.revoked_unix.map(iso8601_utc),
            active: self.is_active(),
            has_secret: self.private_key.is_some(),
            last_handshake_unix: None,
            last_handshake: None,
        }
    }

    /// Acrescenta o último handshake conhecido (best-effort, vindo do `wg`).
    pub fn view_with_handshake(&self, handshake_unix: Option<i64>) -> PeerView {
        let mut view = self.view();
        view.last_handshake_unix = handshake_unix.filter(|t| *t > 0);
        view.last_handshake = view.last_handshake_unix.map(iso8601_utc);
        view
    }
}

/// Visão pública de um peer: **nunca** contém chave privada.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerView {
    pub name: String,
    pub address: String,
    pub public_key: String,
    pub note: String,
    pub created_unix: i64,
    /// `created_unix` em ISO 8601 UTC.
    pub created: String,
    pub revoked_unix: Option<i64>,
    /// `revoked_unix` em ISO 8601 UTC.
    pub revoked: Option<String>,
    pub active: bool,
    /// Se o perfil original ainda pode ser reexportado.
    pub has_secret: bool,
    /// Último handshake (seconds Unix), quando o `wg` local informa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake_unix: Option<i64>,
    /// `last_handshake_unix` em ISO 8601 UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake: Option<String>,
}

/// Conteúdo do `peers.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeersFile {
    /// Versão do formato ([`crate::PEERS_SCHEMA`]).
    pub schema: u32,
    /// Quando o arquivo foi criado.
    #[serde(default)]
    pub created_unix: i64,
    /// Documentação embutida (JSON não tem comentários).
    #[serde(rename = "_doc", default, skip_serializing_if = "Vec::is_empty")]
    pub doc: Vec<String>,
    /// Todos os peers, ativos e revogados, na ordem de criação.
    #[serde(default)]
    pub peers: Vec<PeerRecord>,
}

impl PeersFile {
    /// Arquivo vazio pronto para uso.
    pub fn new(created_unix: i64) -> Self {
        Self {
            schema: crate::PEERS_SCHEMA,
            created_unix,
            doc: doc_lines(),
            peers: Vec::new(),
        }
    }

    /// Peers ativos (não revogados), na ordem de criação.
    pub fn active(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.iter().filter(|p| p.is_active())
    }

    /// Peers revogados.
    pub fn revoked(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.iter().filter(|p| !p.is_active())
    }

    /// Procura por nome, sem diferenciar maiúsculas/minúsculas.
    pub fn find(&self, name: &str) -> Option<&PeerRecord> {
        let wanted = name.trim().to_lowercase();
        self.peers
            .iter()
            .find(|p| p.name.trim().to_lowercase() == wanted)
    }

    /// Procura por nome mutável (usado pelo `revoke`).
    pub fn find_mut(&mut self, name: &str) -> Option<&mut PeerRecord> {
        let wanted = name.trim().to_lowercase();
        self.peers
            .iter_mut()
            .find(|p| p.name.trim().to_lowercase() == wanted)
    }

    /// Se já existe algum peer (ativo ou revogado) com o nome.
    pub fn name_taken(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// Conjunto de IPs dos peers ativos.
    pub fn used_active(&self) -> FioResult<HashSet<u32>> {
        let mut set = HashSet::new();
        for peer in self.active() {
            set.insert(peer.ip()?);
        }
        Ok(set)
    }

    /// Conjunto de IPs já usados por qualquer peer (inclui revogados).
    pub fn used_ever(&self) -> FioResult<HashSet<u32>> {
        let mut set = HashSet::new();
        for peer in &self.peers {
            set.insert(peer.ip()?);
        }
        Ok(set)
    }

    /// Próximo IP livre, ou erro se a rede estiver esgotada.
    pub fn next_address(&self, net: &Ipv4Net) -> crate::error::CliResult<u32> {
        let used_active = self.used_active().map_err(crate::error::CliError::Core)?;
        let used_ever = self.used_ever().map_err(crate::error::CliError::Core)?;
        net.allocate(&used_active, &used_ever)
    }

    /// Valida o cadastro contra a configuração do servidor.
    ///
    /// Devolve `(problemas, avisos)`. Um problema é sempre bloqueante no
    /// `check` (exit code != 0).
    pub fn validate(&self, config: &ServerConfig) -> (Vec<String>, Vec<String>) {
        let mut problems = Vec::new();
        let mut warnings = Vec::new();

        if self.schema != crate::PEERS_SCHEMA {
            problems.push(format!(
                "peers.json com schema {} (esta versão entende {})",
                self.schema,
                crate::PEERS_SCHEMA
            ));
        }

        let net = Ipv4Net::parse(&config.wireguard.network).ok();
        let server_ip = config.server_ip().ok();

        let mut names: HashSet<String> = HashSet::new();
        let mut active_ips: HashSet<u32> = HashSet::new();
        let mut revoked_ips: HashSet<u32> = HashSet::new();

        for peer in &self.peers {
            let label = format!("peer '{}'", peer.name);
            let name_key = peer.name.trim().to_lowercase();
            if name_key.is_empty() {
                problems.push(format!("{label}: nome vazio"));
            } else if !names.insert(name_key) {
                problems.push(format!("{label}: nome duplicado"));
            }

            if let Err(e) = fio_core::profile::validate_key(&peer.public_key) {
                problems.push(format!("{label}: chave pública inválida ({e})"));
            }
            if let Some(secret) = &peer.private_key {
                if fio_core::profile::validate_key(secret).is_err() {
                    problems.push(format!("{label}: chave privada guardada é inválida"));
                }
            }

            match peer.ip() {
                Ok(ip) => {
                    if peer.address.trim() != crate::net::host_cidr(ip) {
                        warnings.push(format!(
                            "{label}: endereço '{}' não está normalizado como /32",
                            peer.address
                        ));
                    }
                    if let Some(server_ip) = server_ip {
                        if ip == server_ip {
                            problems.push(format!(
                                "{label}: usa o endereço do servidor ({})",
                                crate::net::fmt_ipv4(ip)
                            ));
                        }
                    }
                    if let Some(net) = net {
                        if !net.is_assignable(ip) {
                            problems.push(format!(
                                "{label}: {} está fora da faixa alocável de {}",
                                crate::net::fmt_ipv4(ip),
                                net.cidr()
                            ));
                        }
                    }
                    if peer.is_active() {
                        if !active_ips.insert(ip) {
                            problems.push(format!(
                                "{label}: IP {} duplicado entre peers ativos",
                                crate::net::fmt_ipv4(ip)
                            ));
                        }
                        if revoked_ips.contains(&ip) {
                            warnings.push(format!(
                                "{label}: reutiliza o IP {} de um peer revogado",
                                crate::net::fmt_ipv4(ip)
                            ));
                        }
                    } else {
                        revoked_ips.insert(ip);
                    }
                }
                Err(e) => problems.push(format!("{label}: endereço inválido ({e})")),
            }

            for cidr in &peer.allowed_ips {
                if fio_core::profile::validate_cidr(cidr).is_err() {
                    problems.push(format!("{label}: AllowedIPs inválido ('{cidr}')"));
                }
            }
            if peer.is_active() && peer.allowed_ips.is_empty() {
                warnings.push(format!("{label}: sem AllowedIPs (perfil não importável)"));
            }
            if peer.is_active() && peer.private_key.is_none() {
                warnings.push(format!(
                    "{label}: sem chave privada guardada; `peer export` não vai funcionar"
                ));
            }
            if peer.revoked_unix.is_some() && peer.revoked_unix.unwrap_or(0) < peer.created_unix {
                warnings.push(format!("{label}: revogado antes de ter sido criado"));
            }
        }

        (problems, warnings)
    }
}

/// Linhas de `_doc` gravadas no `peers.json` (JSON não aceita comentários).
pub fn doc_lines() -> Vec<String> {
    vec![
        "desjanjador — cadastro de peers do túnel (schema 1).".to_string(),
        "Gerado e mantido por `desjanjador-server`; não edite à mão sem parar o servidor."
            .to_string(),
        "revoked_unix = null  -> peer ativo (entra no wg0.conf e no nftables).".to_string(),
        "revoked_unix = <int> -> peer revogado (histórico preservado para auditoria).".to_string(),
        "private_key é a chave privada DO CLIENTE, guardada só para `peer export`.".to_string(),
        "Este arquivo tem permissão 0600. Nunca copie para fora do servidor.".to_string(),
    ]
}

/// Erro de configuração auxiliar para campos obrigatórios ausentes.
pub fn require<T>(value: Option<T>, what: &str) -> FioResult<T> {
    value.ok_or_else(|| FioError::Config(format!("campo obrigatório ausente: {what}")))
}

/// Interpreta um endereço de peer e valida contra a rede do servidor.
pub fn validate_peer_address(
    text: &str,
    net: &Ipv4Net,
    server_ip: u32,
) -> crate::error::CliResult<u32> {
    let ip = crate::net::normalize_peer_address(text)?;
    if ip == server_ip {
        return Err(crate::error::CliError::usage(format!(
            "{} é o endereço do servidor; escolha outro IP",
            crate::net::fmt_ipv4(ip)
        )));
    }
    if !net.is_assignable(ip) {
        return Err(crate::error::CliError::usage(format!(
            "{} não é alocável em {} (rede, broadcast e endereço do servidor são reservados)",
            crate::net::fmt_ipv4(ip),
            net.cidr()
        )));
    }
    Ok(ip)
}

/// Verifica se uma string parece um IPv4 (para mensagens de erro melhores).
pub fn looks_like_ipv4(text: &str) -> bool {
    text.split('.').count() == 4 && parse_ipv4(text).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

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
            firewall: FirewallSection::default(),
        }
    }

    fn peer(name: &str, addr: &str, revoked: Option<i64>) -> PeerRecord {
        PeerRecord {
            name: name.into(),
            public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
            private_key: Some("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".into()),
            address: addr.into(),
            note: String::new(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            created_unix: 1_700_000_000,
            revoked_unix: revoked,
        }
    }

    #[test]
    fn config_valida_nao_gera_problemas() {
        let (problems, warnings) = config().validate();
        assert!(problems.is_empty(), "problemas inesperados: {problems:?}");
        // O endpoint de exemplo é de documentação: gera aviso, não erro.
        assert!(warnings.iter().any(|w| w.contains("documentação")));
    }

    #[test]
    fn detecta_endpoint_e_chave_invalidos() {
        let mut cfg = config();
        cfg.server.endpoint = "sem-porta".into();
        cfg.server.public_key = "abc".into();
        let (problems, _) = cfg.validate();
        assert!(problems.iter().any(|p| p.contains("endpoint inválido")));
        assert!(problems.iter().any(|p| p.contains("chave pública")));
    }

    #[test]
    fn cadastro_valido_nao_gera_problemas() {
        let cfg = config();
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("Fulano-PC", "10.66.0.2/32", None));
        peers.peers.push(peer("Ciclano", "10.66.0.3/32", None));
        let (problems, warnings) = peers.validate(&cfg);
        assert!(problems.is_empty(), "problemas inesperados: {problems:?}");
        assert!(warnings.is_empty(), "avisos inesperados: {warnings:?}");
    }

    #[test]
    fn detecta_ip_duplicado_entre_ativos() {
        let cfg = config();
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("A", "10.66.0.2/32", None));
        peers.peers.push(peer("B", "10.66.0.2/32", None));
        let (problems, _) = peers.validate(&cfg);
        assert!(problems.iter().any(|p| p.contains("duplicado")));
    }

    #[test]
    fn detecta_nome_duplicado_ignorando_caixa() {
        let cfg = config();
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("Fulano", "10.66.0.2/32", None));
        peers.peers.push(peer("fulano", "10.66.0.3/32", None));
        let (problems, _) = peers.validate(&cfg);
        assert!(problems.iter().any(|p| p.contains("nome duplicado")));
    }

    #[test]
    fn detecta_ip_do_servidor_e_fora_da_rede() {
        let cfg = config();
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("A", "10.66.0.1/32", None));
        peers.peers.push(peer("B", "10.99.0.5/32", None));
        let (problems, _) = peers.validate(&cfg);
        assert!(problems.iter().any(|p| p.contains("endereço do servidor")));
        assert!(problems
            .iter()
            .any(|p| p.contains("fora da faixa alocável")));
    }

    #[test]
    fn reutilizar_ip_revogado_apenas_avisa() {
        let cfg = config();
        let mut peers = PeersFile::new(1_700_000_000);
        peers
            .peers
            .push(peer("Antigo", "10.66.0.2/32", Some(1_700_100_000)));
        peers.peers.push(peer("Novo", "10.66.0.2/32", None));
        let (problems, warnings) = peers.validate(&cfg);
        assert!(problems.is_empty(), "problemas inesperados: {problems:?}");
        assert!(warnings.iter().any(|w| w.contains("revogado")));
    }

    #[test]
    fn view_nao_expoe_segredo() {
        let p = peer("A", "10.66.0.2/32", None);
        let json = serde_json::to_string(&p.view()).expect("serializa");
        assert!(!json.contains("yAnz5TF"));
        assert!(json.contains("has_secret"));
        assert!(json.contains("2023-11-14T22:13:20Z"));
    }

    #[test]
    fn debug_de_peer_redige_chave() {
        let p = peer("A", "10.66.0.2/32", None);
        let debug = format!("{p:?}");
        assert!(!debug.contains("yAnz5TF"));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn alocacao_usa_proximo_livre() {
        let cfg = config();
        let net = cfg.network().expect("rede");
        let mut peers = PeersFile::new(1_700_000_000);
        peers.peers.push(peer("A", "10.66.0.2/32", None));
        peers.peers.push(peer("B", "10.66.0.3/32", Some(1)));
        assert_eq!(
            peers.next_address(&net).expect("aloca"),
            parse_ipv4("10.66.0.4").expect("ip")
        );
    }

    #[test]
    fn validacao_de_endereco_de_peer() {
        let net = Ipv4Net::parse("10.66.0.0/24").expect("rede");
        let server = net.server();
        assert!(validate_peer_address("10.66.0.9", &net, server).is_ok());
        assert!(validate_peer_address("10.66.0.1", &net, server).is_err());
        assert!(validate_peer_address("10.66.1.9", &net, server).is_err());
        assert!(validate_peer_address("10.66.0.255", &net, server).is_err());
    }

    #[test]
    fn looks_like_ipv4_ajuda_na_mensagem() {
        assert!(looks_like_ipv4("10.0.0.1"));
        assert!(!looks_like_ipv4("10.0.0"));
        assert!(!looks_like_ipv4("host.example"));
    }
}
