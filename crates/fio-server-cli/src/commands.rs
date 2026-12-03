//! Implementação dos comandos de alto nível: `init`, `peer add|list|revoke|export`
//! e `render`.
//!
//! Cada função recebe opções já validadas pelo clap e devolve uma struct de
//! resultado (`Outcome`) que o binário imprime. Nenhuma delas imprime nada —
//! isso mantém o formato de saída em um lugar só (`main.rs`) e facilita testar
//! a lógica.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use fio_core::errors::FioError;

use crate::error::{CliError, CliResult};
use crate::keys::{self, KeyOrigin};
use crate::model::{
    validate_peer_address, DnsSection, FirewallSection, PeerRecord, PeerView, PeersFile,
    ServerConfig, ServerSection, WireguardSection,
};
use crate::net::{host_cidr, Ipv4Net};
use crate::profile;
use crate::render::{self, Rendered, WrittenFile};
use crate::store::{self, StorePaths};
use crate::util::{self, iso8601_utc, write_atomic};

/// Tamanho máximo do nome de um peer (cabe em comentário de `wg0.conf` e em
/// nome de arquivo no Windows).
pub const MAX_PEER_NAME_LEN: usize = 64;

/// Opções do `desjanjador-server init`.
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// Diretório de configuração (`/etc/fio`).
    pub dir: PathBuf,
    /// Endpoint público (`host:porta`). Sem isso, usa o placeholder de
    /// documentação e avisa.
    pub endpoint: Option<String>,
    /// Rede do túnel em CIDR.
    pub network: String,
    /// Interface do túnel.
    pub interface: String,
    /// Servidores DNS entregues aos clientes (vazio = padrão do projeto).
    pub dns: Vec<String>,
    /// Porta UDP do WireGuard.
    pub port: u16,
    /// Porta SSH de administração (para o template do firewall).
    pub ssh_port: u16,
    /// Interface WAN (`auto` para detectar).
    pub wan: Option<String>,
    /// Sobrescreve uma configuração existente.
    pub force: bool,
}

/// Resultado do `init`.
#[derive(Debug, Clone)]
pub struct InitOutcome {
    /// Caminhos criados.
    pub paths: StorePaths,
    /// Chave pública gerada (a privada nunca é devolvida para a saída).
    pub public_key: String,
    /// Origem da chave (entropia do SO ou fallback `wg`).
    pub key_origin: KeyOrigin,
    /// When (Unix).
    pub created_unix: i64,
    /// Avisos para o operador.
    pub warnings: Vec<String>,
    /// Se sobrescreveu uma configuração anterior.
    pub overwritten: bool,
}

/// Cria `server.toml`, `server.key` e `peers.json` em `--dir`.
pub fn init(options: &InitOptions) -> CliResult<InitOutcome> {
    let paths = StorePaths::new(&options.dir);
    let overwritten = paths.is_initialized();
    if overwritten && !options.force {
        return Err(CliError::AlreadyInitialized(
            paths.config.display().to_string(),
        ));
    }

    let net = Ipv4Net::parse(&options.network).map_err(CliError::Core)?;
    let interface = validate_interface(&options.interface)?;
    if options.port == 0 {
        return Err(CliError::usage("--port não pode ser 0"));
    }
    if options.ssh_port == 0 {
        return Err(CliError::usage("--ssh-port não pode ser 0"));
    }

    let mut warnings = Vec::new();
    let endpoint = match options
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(text) => {
            fio_core::profile::validate_endpoint(text)
                .map_err(|e| CliError::usage(format!("endpoint inválido ('{text}'): {e}")))?;
            text.to_string()
        }
        None => {
            warnings.push(format!(
                "nenhum --endpoint informado: gravando o placeholder de documentação \
                 {}:{}. Edite [server].endpoint no server.toml (ou rode `init --force \
                 --endpoint <ip-ou-dominio>:<porta>`) antes de entregar perfis",
                crate::PLACEHOLDER_ENDPOINT_HOST,
                options.port
            ));
            format!("{}:{}", crate::PLACEHOLDER_ENDPOINT_HOST, options.port)
        }
    };

    let dns = if options.dns.is_empty() {
        vec![crate::DEFAULT_DNS.to_string()]
    } else {
        options.dns.clone()
    };

    let wan = options
        .wan
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();

    let now = util::unix_now();
    let pair = keys::generate()?;

    let config = ServerConfig {
        schema: crate::SERVER_SCHEMA,
        created_unix: now,
        generator: format!("{} {}", crate::BIN_NAME, crate::VERSION),
        server: ServerSection {
            endpoint,
            public_key: pair.public_key().to_string(),
            address: net.server_cidr(),
        },
        wireguard: WireguardSection {
            interface,
            listen_port: options.port,
            network: net.cidr(),
            mtu: crate::DEFAULT_MTU,
            persistent_keepalive: crate::DEFAULT_KEEPALIVE,
            post_up: Vec::new(),
            post_down: Vec::new(),
        },
        dns: DnsSection { servers: dns },
        firewall: FirewallSection {
            ssh_port: options.ssh_port,
            wan_iface: wan,
            masquerade: true,
        },
    };

    let (problems, config_warnings) = config.validate();
    warnings.extend(config_warnings);
    if !problems.is_empty() {
        return Err(CliError::usage(format!(
            "configuração inválida: {}",
            problems.join("; ")
        )));
    }

    if overwritten {
        warnings.push(
            "configuração anterior sobrescrita (--force): o server.key mudou, então \
             TODOS os perfis já entregues param de funcionar. Gere novos perfis com \
             `peer export` não resolve — é preciso recriar cada peer."
                .to_string(),
        );
    }

    paths.ensure_dirs()?;
    // Ordem importa: a chave primeiro. Se algo falhar depois, o diretório fica
    // com chave + config íntegros (e nunca com config apontando para chave
    // inexistente).
    store::save_server_key(&paths, pair.private_key())?;
    store::save_config(&paths, &config)?;
    if !paths.peers.is_file() || overwritten {
        store::save_peers(&paths, &PeersFile::new(now))?;
    }

    Ok(InitOutcome {
        paths,
        public_key: pair.public_key().to_string(),
        key_origin: pair.origin(),
        created_unix: now,
        warnings,
        overwritten,
    })
}

/// Valida o nome da interface do túnel (`wg0`).
pub fn validate_interface(interface: &str) -> CliResult<String> {
    let interface = interface.trim();
    if interface.is_empty() {
        return Err(CliError::usage("--interface não pode ser vazio"));
    }
    if interface.len() > 15 {
        return Err(CliError::usage(format!(
            "--interface '{interface}' excede 15 caracteres (limite do kernel)"
        )));
    }
    if interface.contains(char::is_whitespace)
        || interface.contains('/')
        || interface.contains('\\')
        || interface.contains("..")
    {
        return Err(CliError::usage(format!(
            "--interface '{interface}' contém caracteres inválidos"
        )));
    }
    Ok(interface.to_string())
}

/// Valida e normaliza o nome de um peer.
pub fn sanitize_name(name: &str) -> CliResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("--name não pode ser vazio"));
    }
    if trimmed.chars().count() > MAX_PEER_NAME_LEN {
        return Err(CliError::usage(format!(
            "nome muito longo ({} caracteres, máximo {MAX_PEER_NAME_LEN})",
            trimmed.chars().count()
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(CliError::usage(
            "o nome não pode conter caracteres de controle (quebra de linha, tab, ...)",
        ));
    }
    Ok(trimmed.to_string())
}

/// Opções do `desjanjador-server peer add`.
#[derive(Debug, Clone)]
pub struct PeerAddOptions {
    /// Diretório de configuração.
    pub dir: PathBuf,
    /// Nome do peer (único).
    pub name: String,
    /// Endereço pedido explicitamente (`10.66.0.9` ou `10.66.0.9/32`).
    pub address: Option<String>,
    /// Anotação livre.
    pub note: String,
    /// `AllowedIPs` do perfil do cliente (padrão: full tunnel).
    pub allowed_ips: Vec<String>,
    /// Onde gravar o perfil (arquivo ou diretório).
    pub out: Option<PathBuf>,
}

/// Resultado do `peer add`.
#[derive(Debug, Clone)]
pub struct PeerAddOutcome {
    /// Peer criado.
    pub peer: PeerRecord,
    /// Perfil WireGuard pronto para importar (contém a chave do CLIENTE).
    pub profile: String,
    /// Endereço alocado.
    pub address: String,
    /// Arquivo gravado, se `--out` foi usado.
    pub out_path: Option<PathBuf>,
    /// Total de peers ativos após a criação.
    pub active_peers: usize,
}

/// Cria um peer novo, aloca IP, gera par de chaves e monta o perfil.
pub fn peer_add(options: &PeerAddOptions) -> CliResult<PeerAddOutcome> {
    let paths = StorePaths::new(&options.dir);
    let config = store::load_config(&paths)?;
    let mut peers = store::load_peers(&paths)?;
    let name = sanitize_name(&options.name)?;

    if let Some(existing) = peers.find(&name) {
        if existing.is_active() {
            return Err(CliError::DuplicatePeer(existing.name.clone()));
        }
        return Err(CliError::usage(format!(
            "já existe um peer revogado chamado '{}' (revogado em {}); \
             escolha outro nome (o histórico é mantido para auditoria)",
            existing.name,
            existing
                .revoked_unix
                .map(iso8601_utc)
                .unwrap_or_else(|| "?".into())
        )));
    }

    let net = config.network().map_err(CliError::Core)?;
    let server_ip = config.server_ip().map_err(CliError::Core)?;
    let address = match options
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(text) => {
            let ip = validate_peer_address(text, &net, server_ip)?;
            for peer in peers.active() {
                let used = peer.ip().map_err(CliError::Core)?;
                if used == ip {
                    return Err(CliError::usage(format!(
                        "{} já pertence ao peer ativo '{}'; escolha outro endereço",
                        crate::net::fmt_ipv4(ip),
                        peer.name
                    )));
                }
            }
            ip
        }
        None => peers.next_address(&net)?,
    };

    let allowed_ips = if options.allowed_ips.is_empty() {
        vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
    } else {
        options.allowed_ips.clone()
    };
    for cidr in &allowed_ips {
        fio_core::profile::validate_cidr(cidr)
            .map_err(|e| CliError::usage(format!("--allowed-ips inválido ('{cidr}'): {e}")))?;
    }

    let pair = keys::generate()?;
    let now = util::unix_now();
    let peer = PeerRecord {
        name: name.clone(),
        public_key: pair.public_key().to_string(),
        private_key: Some(pair.private_key().to_string()),
        address: host_cidr(address),
        note: options.note.trim().to_string(),
        allowed_ips,
        created_unix: now,
        revoked_unix: None,
    };

    let profile_text = profile::render_client_profile(&config, &peer, pair.private_key(), now);
    // Autoverificação: o perfil só é entregue se o parser do fio-core aceitar.
    profile::verify_client_profile(&profile_text, &config, &peer)?;

    peers.peers.push(peer.clone());
    store::save_peers(&paths, &peers)?;

    let out_path = match &options.out {
        Some(raw) => {
            let path = resolve_out_path(raw, &peer.name)?;
            write_atomic(&path, &profile_text, true)?;
            util::restrict_permissions(&path)?;
            Some(path)
        }
        None => None,
    };

    let active_peers = peers.active().count();
    Ok(PeerAddOutcome {
        peer,
        profile: profile_text,
        address: host_cidr(address),
        out_path,
        active_peers,
    })
}

/// Resolve `--out`: diretório existente (ou terminado em separador) recebe
/// `<nome>.conf`; qualquer outra coisa é tratada como caminho de arquivo.
fn resolve_out_path(raw: &Path, peer_name: &str) -> CliResult<PathBuf> {
    let looks_like_dir = raw.is_dir() || raw.to_string_lossy().ends_with(['/', '\\']);
    if looks_like_dir {
        std::fs::create_dir_all(raw)?;
        return Ok(raw.join(profile::suggested_file_name(peer_name)));
    }
    if let Some(parent) = raw.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(raw.to_path_buf())
}

/// Resultado do `peer list`.
#[derive(Debug, Clone)]
pub struct PeerListOutcome {
    /// Configuração lida (para o cabeçalho).
    pub config: ServerConfig,
    /// Peers em forma pública (sem segredos).
    pub views: Vec<PeerView>,
    /// Quantos ativos.
    pub active: usize,
    /// Quantos revogados.
    pub revoked: usize,
}

/// Lista os peers do cadastro (ativos e, opcionalmente, revogados).
pub fn peer_list(
    dir: &Path,
    include_revoked: bool,
    handshakes: Option<&HashMap<String, i64>>,
) -> CliResult<PeerListOutcome> {
    let paths = StorePaths::new(dir);
    let config = store::load_config(&paths)?;
    let peers = store::load_peers(&paths)?;

    let mut views = Vec::new();
    for peer in &peers.peers {
        if !peer.is_active() && !include_revoked {
            continue;
        }
        let handshake = handshakes.and_then(|map| map.get(peer.public_key.trim()).copied());
        views.push(peer.view_with_handshake(handshake));
    }

    Ok(PeerListOutcome {
        active: peers.active().count(),
        revoked: peers.revoked().count(),
        views,
        config,
    })
}

/// Resultado do `peer revoke`.
#[derive(Debug, Clone)]
pub struct PeerRevokeOutcome {
    /// Peer revogado (já com `revoked_unix` preenchido).
    pub peer: PeerRecord,
    /// Peers ativos restantes.
    pub remaining_active: usize,
}

/// Revoga um peer (mantém o histórico e o perfil do `render` a partir de agora).
pub fn peer_revoke(dir: &Path, name: &str) -> CliResult<PeerRevokeOutcome> {
    let paths = StorePaths::new(dir);
    let _config = store::load_config(&paths)?;
    let mut peers = store::load_peers(&paths)?;
    let wanted = sanitize_name(name)?;

    let now = util::unix_now();
    let peer = match peers.find_mut(&wanted) {
        Some(peer) => {
            if let Some(when) = peer.revoked_unix {
                return Err(CliError::usage(format!(
                    "o peer '{}' já foi revogado em {}",
                    peer.name,
                    iso8601_utc(when)
                )));
            }
            peer.revoked_unix = Some(now);
            peer.clone()
        }
        None => return Err(CliError::PeerNotFound(wanted)),
    };

    store::save_peers(&paths, &peers)?;
    Ok(PeerRevokeOutcome {
        peer,
        remaining_active: peers.active().count(),
    })
}

/// Resultado do `peer export`.
#[derive(Debug, Clone)]
pub struct PeerExportOutcome {
    /// Peer exportado.
    pub peer: PeerRecord,
    /// Perfil regenerado (contém a chave privada do cliente).
    pub profile: String,
    /// Arquivo gravado, se `--out` foi usado.
    pub out_path: Option<PathBuf>,
}

/// Reimprime (e opcionalmente grava) o perfil de um peer existente.
pub fn peer_export(dir: &Path, name: &str, out: Option<&Path>) -> CliResult<PeerExportOutcome> {
    let paths = StorePaths::new(dir);
    let config = store::load_config(&paths)?;
    let peers = store::load_peers(&paths)?;
    let wanted = sanitize_name(name)?;

    let peer = peers
        .find(&wanted)
        .ok_or_else(|| CliError::PeerNotFound(wanted.clone()))?;

    if let Some(when) = peer.revoked_unix {
        return Err(CliError::PeerRevoked {
            name: peer.name.clone(),
            when: iso8601_utc(when),
        });
    }
    let Some(secret) = peer.private_key.as_deref() else {
        return Err(CliError::usage(format!(
            "o peer '{}' não tem chave privada guardada em peers.json; \
             recrie o peer com `peer add` (novo par de chaves)",
            peer.name
        )));
    };

    let now = util::unix_now();
    let profile_text = profile::render_client_profile(&config, peer, secret, now);
    profile::verify_client_profile(&profile_text, &config, peer)?;

    let out_path = match out {
        Some(raw) => {
            let path = resolve_out_path(raw, &peer.name)?;
            write_atomic(&path, &profile_text, true)?;
            util::restrict_permissions(&path)?;
            Some(path)
        }
        None => None,
    };

    Ok(PeerExportOutcome {
        peer: peer.clone(),
        profile: profile_text,
        out_path,
    })
}

/// Opções do `desjanjador-server render`.
#[derive(Debug, Clone)]
pub struct RenderOptions {
    /// Diretório de configuração.
    pub dir: PathBuf,
    /// Onde escrever (padrão: o próprio `--dir`).
    pub out_dir: Option<PathBuf>,
    /// Template do nftables alternativo (padrão: o embutido no binário).
    pub template_path: Option<PathBuf>,
}

/// Resultado do `render`.
#[derive(Debug, Clone)]
pub struct RenderOutcome {
    /// Conteúdo gerado.
    pub rendered: Rendered,
    /// Arquivos gravados.
    pub files: Vec<WrittenFile>,
    /// Avisos.
    pub warnings: Vec<String>,
    /// Interface usada.
    pub interface: String,
}

/// Gera `wg0.conf`, `nftables.conf`, `peers.nft` e o checksum.
pub fn render(options: &RenderOptions) -> CliResult<RenderOutcome> {
    let paths = StorePaths::new(&options.dir);
    let config = store::load_config(&paths)?;
    let peers = store::load_peers(&paths)?;
    let server_key = store::load_server_key(&paths)?;

    // Nunca renderizamos um cadastro inválido: o firewall e o wg0.conf seriam
    // gerados com dados errados e o operador aplicaria sem perceber.
    let (problems, peer_warnings) = peers.validate(&config);
    if !problems.is_empty() {
        return Err(CliError::usage(format!(
            "peers.json inválido, corrija antes de renderizar: {} \
             (detalhes em `desjanjador-server check --dir {}`)",
            problems.join("; "),
            options.dir.display()
        )));
    }

    let template = match &options.template_path {
        Some(path) => std::fs::read_to_string(path).map_err(|e| {
            CliError::usage(format!(
                "não foi possível ler o template '{}': {e}",
                path.display()
            ))
        })?,
        None => render::EMBEDDED_TEMPLATE.to_string(),
    };

    let now = util::unix_now();
    let (rendered, files) = render::render_to_disk(
        &paths,
        &config,
        &peers,
        server_key.as_str(),
        &template,
        options.out_dir.as_deref(),
        now,
    )?;

    let mut warnings = peer_warnings;
    warnings.extend(rendered.warnings.clone());

    Ok(RenderOutcome {
        interface: config.wireguard.interface.clone(),
        rendered,
        files,
        warnings,
    })
}

/// Carrega configuração + cadastro de uma vez (usado por `check`/`health`).
pub fn load_all(dir: &Path) -> CliResult<(StorePaths, ServerConfig, PeersFile)> {
    let paths = StorePaths::new(dir);
    let config = store::load_config(&paths)?;
    let peers = store::load_peers(&paths)?;
    Ok((paths, config, peers))
}

/// Formata a tabela de peers para o terminal (largura fixa por coluna).
pub fn format_peer_table(views: &[PeerView]) -> String {
    let headers = [
        "NOME",
        "ENDEREÇO",
        "CHAVE PÚBLICA",
        "CRIADO (UTC)",
        "REVOGADO (UTC)",
        "HANDSHAKE",
    ];
    let mut rows: Vec<[String; 6]> = Vec::with_capacity(views.len());
    for view in views {
        rows.push([
            if view.active {
                view.name.clone()
            } else {
                format!("{} (revogado)", view.name)
            },
            view.address.clone(),
            view.public_key.clone(),
            view.created.clone(),
            view.revoked.clone().unwrap_or_else(|| "—".into()),
            view.last_handshake.clone().unwrap_or_else(|| "—".into()),
        ]);
    }

    let mut widths = [0usize; 6];
    for (index, header) in headers.iter().enumerate() {
        widths[index] = header.chars().count();
    }
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    let push_line = |cells: [&str; 6], out: &mut String| {
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<width$}  ", width = widths[index]));
            }
        }
        out.push('\n');
    };
    push_line(headers, &mut out);
    let separator: Vec<String> = widths.iter().map(|w| "─".repeat(*w)).collect();
    out.push_str(&separator.join("  "));
    out.push('\n');
    for row in &rows {
        push_line(
            [&row[0], &row[1], &row[2], &row[3], &row[4], &row[5]],
            &mut out,
        );
    }
    out
}

/// Lê os últimos handshakes do `wg` local (best-effort).
///
/// Chama apenas `wg show <iface> latest-handshakes`, que **não** expõe chave
/// privada (diferente de `wg show` sem argumentos).
pub fn local_handshakes(interface: &str) -> Option<HashMap<String, i64>> {
    let output = crate::exec::run("wg", &["show", interface, "latest-handshakes"])?;
    let mut map = HashMap::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let public_key = fields.next()?;
        let timestamp: i64 = fields.next()?.parse().ok()?;
        map.insert(public_key.to_string(), timestamp);
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

/// Erro de "arquivo ausente" já formatado para o operador.
pub fn missing_file(path: &Path) -> CliError {
    CliError::Core(FioError::Config(format!(
        "arquivo ausente: {}",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomes_sao_validados() {
        assert_eq!(sanitize_name("  Fulano-PC ").expect("ok"), "Fulano-PC");
        assert_eq!(sanitize_name("João da Silva").expect("ok"), "João da Silva");
        assert!(sanitize_name("   ").is_err());
        assert!(sanitize_name("a\nb").is_err());
        assert!(sanitize_name(&"x".repeat(MAX_PEER_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn interface_e_validada() {
        assert_eq!(validate_interface(" wg0 ").expect("ok"), "wg0");
        assert!(validate_interface("").is_err());
        assert!(validate_interface("wg0 123").is_err());
        assert!(validate_interface("../etc").is_err());
        assert!(validate_interface(&"i".repeat(16)).is_err());
    }

    #[test]
    fn tabela_de_peers_tem_cabecalho() {
        let view = PeerView {
            name: "Fulano".into(),
            address: "10.66.0.2/32".into(),
            public_key: "chave".into(),
            note: String::new(),
            created_unix: 1_700_000_000,
            created: "2023-11-14T22:13:20Z".into(),
            revoked_unix: None,
            revoked: None,
            active: true,
            has_secret: true,
            last_handshake_unix: None,
            last_handshake: None,
        };
        let table = format_peer_table(&[view]);
        assert!(table.contains("NOME"));
        assert!(table.contains("CHAVE PÚBLICA"));
        assert!(table.contains("Fulano"));
        assert!(table.contains("—"));
    }
}
