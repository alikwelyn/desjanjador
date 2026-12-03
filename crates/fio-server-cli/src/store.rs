//! Persistência em disco: leitura/gravação de `server.toml`, `server.key` e
//! `peers.json`, sempre com escrita atômica.
//!
//! O `server.toml` é **escrito à mão** (com comentários em pt-BR explicando
//! cada campo) e lido com `serde`. `peers.json` é JSON puro, escrito por
//! `serde_json` com `_doc` embutido.

use std::path::{Path, PathBuf};

use fio_core::errors::FioError;
use zeroize::Zeroizing;

use crate::error::{CliError, CliResult};
use crate::model::{PeersFile, ServerConfig};
use crate::util::{toml_string, unix_now, write_atomic};

/// Nome do arquivo de configuração principal.
pub const CONFIG_FILE: &str = "server.toml";
/// Nome do arquivo com a chave privada do servidor.
pub const KEY_FILE: &str = "server.key";
/// Nome do cadastro de peers.
pub const PEERS_FILE: &str = "peers.json";

/// Caminhos derivados do diretório de configuração.
#[derive(Debug, Clone)]
pub struct StorePaths {
    /// Diretório de configuração (`/etc/fio` em produção).
    pub dir: PathBuf,
    /// `<dir>/server.toml`
    pub config: PathBuf,
    /// `<dir>/server.key`
    pub key: PathBuf,
    /// `<dir>/peers.json`
    pub peers: PathBuf,
}

impl StorePaths {
    /// Monta os caminhos a partir de `--dir`.
    pub fn new(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref().to_path_buf();
        Self {
            config: dir.join(CONFIG_FILE),
            key: dir.join(KEY_FILE),
            peers: dir.join(PEERS_FILE),
            dir,
        }
    }

    /// Se o diretório já tem uma configuração iniciada.
    pub fn is_initialized(&self) -> bool {
        self.config.is_file()
    }

    /// Cria o diretório com permissão restrita (0700 em Unix).
    ///
    /// O diretório guarda chaves privadas; em produção `/etc/fio` fica `0700`
    /// e pertence ao `root`.
    pub fn ensure_dirs(&self) -> CliResult<()> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Melhor esforço: não falha se não formos donos do diretório.
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

/// Lê o `server.toml`.
pub fn load_config(paths: &StorePaths) -> CliResult<ServerConfig> {
    if !paths.config.is_file() {
        return Err(CliError::MissingConfig(paths.config.display().to_string()));
    }
    let text = std::fs::read_to_string(&paths.config).map_err(|e| {
        CliError::Core(FioError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", paths.config.display()),
        )))
    })?;
    let config: ServerConfig = toml::from_str(&text).map_err(|e| {
        CliError::Core(FioError::Config(format!("{}: {e}", paths.config.display())))
    })?;
    Ok(config)
}

/// Lê a chave privada do servidor (base64, sem quebras de linha).
///
/// O valor vai para [`Zeroizing`], que zera a memória quando o `String` cai.
pub fn load_server_key(paths: &StorePaths) -> CliResult<Zeroizing<String>> {
    if !paths.key.is_file() {
        return Err(CliError::MissingConfig(format!(
            "{} (chave privada do servidor)",
            paths.key.display()
        )));
    }
    let raw = std::fs::read_to_string(&paths.key).map_err(|e| {
        CliError::Core(FioError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", paths.key.display()),
        )))
    })?;
    let key = raw.trim();
    if key.is_empty() {
        return Err(CliError::Core(FioError::Config(format!(
            "{} está vazio",
            paths.key.display()
        ))));
    }
    Ok(Zeroizing::new(key.to_string()))
}

/// Lê o `peers.json`. Se o arquivo não existir, devolve um cadastro vazio
/// (primeiro `peer add` não deve exigir `init` duas vezes).
pub fn load_peers(paths: &StorePaths) -> CliResult<PeersFile> {
    if !paths.peers.is_file() {
        return Ok(PeersFile::new(unix_now()));
    }
    let text = std::fs::read_to_string(&paths.peers).map_err(|e| {
        CliError::Core(FioError::Io(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", paths.peers.display()),
        )))
    })?;
    let peers: PeersFile = serde_json::from_str(&text).map_err(|e| {
        CliError::Core(FioError::Serialization(format!(
            "{}: {e}",
            paths.peers.display()
        )))
    })?;
    Ok(peers)
}

/// Lê o `peers.json` **exigindo** que ele exista (usado pelo `check`).
pub fn load_peers_required(paths: &StorePaths) -> CliResult<PeersFile> {
    if !paths.peers.is_file() {
        return Err(CliError::MissingConfig(format!(
            "{} (cadastro de peers)",
            paths.peers.display()
        )));
    }
    load_peers(paths)
}

/// Grava a chave privada do servidor com permissão `0600`.
pub fn save_server_key(paths: &StorePaths, private_key: &str) -> CliResult<()> {
    let body = format!("{private_key}\n");
    write_atomic(&paths.key, &body, true)?;
    Ok(())
}

/// Grava o `server.toml` (arquivo público, `0644`).
pub fn save_config(paths: &StorePaths, config: &ServerConfig) -> CliResult<()> {
    let text = config_to_toml(config);
    write_atomic(&paths.config, &text, false)?;
    Ok(())
}

/// Grava o `peers.json` com permissão `0600` (contém chaves de clientes).
pub fn save_peers(paths: &StorePaths, peers: &PeersFile) -> CliResult<()> {
    let mut body = serde_json::to_string_pretty(peers)?;
    body.push('\n');
    write_atomic(&paths.peers, &body, true)?;
    Ok(())
}

/// Serializa a configuração no TOML comentado que o `init` grava.
///
/// Escrever à mão (em vez de `toml::to_string`) permite comentar cada campo,
/// que é o que o operador vai ler às 3h da manhã quando algo quebrar.
pub fn config_to_toml(config: &ServerConfig) -> String {
    let mut out = String::with_capacity(2048);

    out.push_str(
        "# ============================================================================\n",
    );
    out.push_str("# desjanjador — configuração do servidor (bare metal Linux)\n");
    out.push_str(
        "# ============================================================================\n",
    );
    out.push_str("# Gerado por `desjanjador-server init`.\n");
    out.push_str(&format!(
        "# Criado em: {} ({})\n",
        crate::util::iso8601_utc(config.created_unix),
        config.created_unix
    ));
    out.push_str(&format!("# Gerador:   {}\n", config.generator));
    out.push_str("#\n");
    out.push_str("# Este arquivo NÃO contém segredos. A chave privada do servidor vive em\n");
    out.push_str("# `server.key` (mesmo diretório, permissão 0600) e nunca deve ser copiada.\n");
    out.push_str("# Depois de editar, rode `desjanjador-server check --dir <este diretório>`.\n");
    out.push_str(
        "# ============================================================================\n",
    );
    out.push('\n');
    out.push_str("# Versão do formato deste arquivo. Incrementos exigem migração.\n");
    out.push_str(&format!("schema = {}\n", config.schema));
    out.push_str("\n# Timestamp Unix (segundos) da criação deste arquivo.\n");
    out.push_str(&format!("created_unix = {}\n", config.created_unix));
    out.push_str("\n# Binário que gerou o arquivo (usado pelo `check`).\n");
    out.push_str(&format!("generator = {}\n", toml_string(&config.generator)));

    out.push_str("\n[server]\n");
    out.push_str("# Endpoint público que os clientes usam no perfil: host:porta.\n");
    out.push_str("# Use o IP fixo da VPS ou um domínio (ex.: wg.exemplo.com:51820).\n");
    out.push_str(&format!(
        "endpoint = {}\n",
        toml_string(&config.server.endpoint)
    ));
    out.push_str("\n# Chave pública do servidor (derivada de server.key — não edite à mão).\n");
    out.push_str(&format!(
        "public_key = {}\n",
        toml_string(&config.server.public_key)
    ));
    out.push_str("\n# Endereço do servidor dentro do túnel (primeiro host da rede).\n");
    out.push_str(&format!(
        "address = {}\n",
        toml_string(&config.server.address)
    ));

    out.push_str("\n[wireguard]\n");
    out.push_str("# Interface do kernel. Precisa casar com o nome do arquivo em\n");
    out.push_str("# /etc/wireguard/<interface>.conf gerado pelo `render`.\n");
    out.push_str(&format!(
        "interface = {}\n",
        toml_string(&config.wireguard.interface)
    ));
    out.push_str("\n# Porta UDP de escuta (a mesma do endpoint).\n");
    out.push_str(&format!("listen_port = {}\n", config.wireguard.listen_port));
    out.push_str("\n# Rede do túnel em CIDR. O servidor usa o primeiro host e os\n");
    out.push_str("# clientes são alocados a partir do segundo.\n");
    out.push_str(&format!(
        "network = {}\n",
        toml_string(&config.wireguard.network)
    ));
    out.push_str("\n# MTU entregue aos clientes. 1420 é o padrão seguro (1500 da WAN\n");
    out.push_str("# menos o overhead do WireGuard/IPv4).\n");
    out.push_str(&format!("mtu = {}\n", config.wireguard.mtu));
    out.push_str("\n# PersistentKeepalive dos clientes, em segundos (0 desliga).\n");
    out.push_str(&format!(
        "persistent_keepalive = {}\n",
        config.wireguard.persistent_keepalive
    ));
    out.push_str("\n# Comandos opcionais do wg0.conf, na ordem em que serão emitidos.\n");
    out.push_str("# Exemplo: aplicar o firewall junto com a interface:\n");
    out.push_str("#   post_up = [\"nft -f /etc/fio/nftables.conf\"]\n");
    out.push_str("#   post_down = []\n");
    out.push_str(&format!(
        "post_up = {}\n",
        toml_array(&config.wireguard.post_up)
    ));
    out.push_str(&format!(
        "post_down = {}\n",
        toml_array(&config.wireguard.post_down)
    ));

    out.push_str("\n[dns]\n");
    out.push_str("# Servidores DNS entregues aos clientes (o primeiro vai no perfil).\n");
    out.push_str("# Se os peers devem usar o próprio servidor como DNS, coloque o IP\n");
    out.push_str("# do túnel aqui (ex.: 10.66.0.1) e libere a porta 53 no firewall.\n");
    out.push_str(&format!("servers = {}\n", toml_array(&config.dns.servers)));

    out.push_str("\n[firewall]\n");
    out.push_str("# Porta SSH de administração (liberada com rate limit no nftables).\n");
    out.push_str(&format!("ssh_port = {}\n", config.firewall.ssh_port));
    out.push_str("\n# Interface WAN (\"auto\" detecta pela rota default, só em Linux).\n");
    out.push_str(&format!(
        "wan_iface = {}\n",
        toml_string(&config.firewall.wan_iface)
    ));
    out.push_str("\n# Emitir masquerade/SNAT para o tráfego que sai do túnel para a WAN.\n");
    out.push_str(&format!("masquerade = {}\n", config.firewall.masquerade));

    out
}

/// Formata `Vec<String>` como array TOML de uma linha.
fn toml_array(values: &[String]) -> String {
    if values.is_empty() {
        return "[]".to_string();
    }
    let items: Vec<String> = values.iter().map(|v| toml_string(v)).collect();
    format!("[{}]", items.join(", "))
}

/// Caminhos prontos para um `--dir`.
pub fn paths_for(dir: &Path) -> StorePaths {
    StorePaths::new(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsSection, FirewallSection, ServerSection, WireguardSection};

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
                post_up: vec!["nft -f /etc/fio/nftables.conf".into()],
                post_down: Vec::new(),
            },
            dns: DnsSection::default(),
            firewall: FirewallSection::default(),
        }
    }

    #[test]
    fn toml_gerado_volta_igual() {
        let original = config();
        let text = config_to_toml(&original);
        let parsed: ServerConfig = toml::from_str(&text).expect("TOML gerado precisa ser válido");
        assert_eq!(parsed.schema, original.schema);
        assert_eq!(parsed.server.endpoint, original.server.endpoint);
        assert_eq!(parsed.wireguard.network, original.wireguard.network);
        assert_eq!(parsed.wireguard.post_up, original.wireguard.post_up);
        assert_eq!(parsed.dns.servers, original.dns.servers);
        assert_eq!(parsed.firewall.ssh_port, original.firewall.ssh_port);
    }

    #[test]
    fn toml_gerado_tem_comentarios_em_pt_br() {
        let text = config_to_toml(&config());
        assert!(text.contains("# desjanjador — configuração do servidor"));
        assert!(text.contains("# Versão do formato deste arquivo"));
        // O arquivo público nunca pode conter a chave privada.
        assert!(!text.contains("PrivateKey"));
    }

    #[test]
    fn array_toml_vazio_e_com_itens() {
        assert_eq!(toml_array(&[]), "[]");
        assert_eq!(toml_array(&["a".into()]), "[\"a\"]");
        assert_eq!(toml_array(&["a".into(), "b".into()]), "[\"a\", \"b\"]");
    }

    #[test]
    fn paths_derivados() {
        let paths = StorePaths::new("C:\\tmp\\fio");
        assert!(paths.config.ends_with(CONFIG_FILE));
        assert!(paths.key.ends_with(KEY_FILE));
        assert!(paths.peers.ends_with(PEERS_FILE));
    }
}
