//! `desjanjador-server check` — validação completa antes de aplicar qualquer coisa.
//!
//! A ideia é rodar isto **antes** de cada `nft -f`/`systemctl restart`:
//! detecta chave trocada, IP duplicado, peer fora da rede, arquivos com
//! permissão errada, `wg0.conf` desatualizado e configuração gerada por uma
//! versão mais nova do binário.
//!
//! Exit code: `0` quando não há problemas (avisos não falham), `66`
//! (config inválida) ou o código do erro do `fio-core` quando não dá nem para
//! ler os arquivos.

use std::path::Path;

use serde::Serialize;

use crate::error::CliResult;
use crate::keys;
use crate::model::PeersFile;
use crate::render;
use crate::store::{self, StorePaths};
use crate::util::{iso8601_utc, read_to_string};

/// Resultado do `check`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    /// Diretório verificado.
    pub dir: String,
    /// Interface do túnel.
    pub interface: String,
    /// Rede do túnel.
    pub network: String,
    /// Endpoint configurado.
    pub endpoint: String,
    /// Peers ativos.
    pub peers_active: usize,
    /// Peers revogados.
    pub peers_revoked: usize,
    /// Quantas verificações rodaram.
    pub checks_run: usize,
    /// Problemas (bloqueiam o deploy).
    pub problems: Vec<String>,
    /// Avisos (não bloqueiam).
    pub warnings: Vec<String>,
    /// `true` se não há problemas.
    pub ok: bool,
}

impl CheckReport {
    /// Texto para o terminal.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("desjanjador — verificação do servidor\n");
        out.push_str(&format!("  diretório : {}\n", self.dir));
        out.push_str(&format!("  interface : {}\n", self.interface));
        out.push_str(&format!("  rede      : {}\n", self.network));
        out.push_str(&format!("  endpoint  : {}\n", self.endpoint));
        out.push_str(&format!(
            "  peers     : {} ativo(s), {} revogado(s)\n",
            self.peers_active, self.peers_revoked
        ));
        out.push_str(&format!("  verificações: {}\n", self.checks_run));
        out.push('\n');

        if self.warnings.is_empty() {
            out.push_str("Avisos: nenhum\n");
        } else {
            out.push_str(&format!("Avisos ({}):\n", self.warnings.len()));
            for warning in &self.warnings {
                out.push_str(&format!("  ⚠ {warning}\n"));
            }
        }
        out.push('\n');

        if self.problems.is_empty() {
            out.push_str("Resultado: OK — configuração consistente.\n");
        } else {
            out.push_str(&format!("Problemas ({}):\n", self.problems.len()));
            for problem in &self.problems {
                out.push_str(&format!("  ✗ {problem}\n"));
            }
            out.push_str("\nResultado: FALHOU — corrija os problemas acima.\n");
        }
        out
    }
}

/// Roda todas as verificações em `dir`.
pub fn run(dir: &Path) -> CliResult<CheckReport> {
    let paths = StorePaths::new(dir);
    let config = store::load_config(&paths)?;

    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut checks_run = 0usize;
    let mut peers_active = 0usize;
    let mut peers_revoked = 0usize;

    // 1) Campos do server.toml.
    checks_run += 1;
    let (config_problems, config_warnings) = config.validate();
    problems.extend(config_problems);
    warnings.extend(config_warnings);

    // 2) server.key existe, é válida e combina com a chave pública publicada.
    checks_run += 3;
    match store::load_server_key(&paths) {
        Ok(secret) => {
            if let Err(e) = fio_core::profile::validate_key(secret.as_str()) {
                problems.push(format!("server.key inválido: {e}"));
            } else {
                match keys::public_key_of(secret.as_str()) {
                    Ok(derived) => {
                        if derived != config.server.public_key.trim() {
                            problems.push(
                                "a chave pública do server.toml não corresponde ao \
                                 server.key (o arquivo foi editado ou trocado à mão)"
                                    .to_string(),
                            );
                        }
                    }
                    Err(e) => {
                        problems.push(format!("não foi possível derivar a chave pública: {e}"))
                    }
                }
            }

            // Permissão do segredo (só faz sentido em Unix).
            checks_run += 1;
            #[cfg(unix)]
            match crate::util::file_mode(&paths.key) {
                Some(mode) if mode & 0o077 != 0 => problems.push(format!(
                    "server.key está com permissão {:o}; use 0600 \
                     (`chmod 600 {}`)",
                    mode,
                    paths.key.display()
                )),
                Some(_) => {}
                None => warnings.push("não foi possível ler as permissões de server.key".into()),
            }
            #[cfg(not(unix))]
            {
                warnings.push(
                    "checagem de permissão de arquivos ignorada: no Windows as chaves \
                     são protegidas pelo ACL de %ProgramData%\\desjanjador"
                        .to_string(),
                );
            }
        }
        Err(e) => problems.push(format!("server.key: {e}")),
    }

    // 3) Cadastro de peers.
    checks_run += 2;
    let peers: Option<PeersFile> = if paths.peers.is_file() {
        match store::load_peers(&paths) {
            Ok(peers) => {
                peers_active = peers.active().count();
                peers_revoked = peers.revoked().count();
                let (peer_problems, peer_warnings) = peers.validate(&config);
                problems.extend(peer_problems);
                warnings.extend(peer_warnings);
                #[cfg(unix)]
                match crate::util::file_mode(&paths.peers) {
                    Some(mode) if mode & 0o077 != 0 => problems.push(format!(
                        "peers.json está com permissão {:o}; contém chaves de clientes, \
                         use 0600 (`chmod 600 {}`)",
                        mode,
                        paths.peers.display()
                    )),
                    _ => {}
                }
                Some(peers)
            }
            Err(e) => {
                problems.push(format!("peers.json não pôde ser lido: {e}"));
                None
            }
        }
    } else {
        warnings.push(format!(
            "{} ainda não existe (nenhum peer cadastrado); rode `peer add`",
            paths.peers.display()
        ));
        peers_active = 0;
        None
    };

    // 4) O template embutido precisa ter todos os marcadores que o `render`
    //    substitui — se um marcador sumir do template, o firewall sai errado.
    checks_run += 1;
    for placeholder in render::SCALAR_PLACEHOLDERS
        .iter()
        .chain(render::LIST_PLACEHOLDERS.iter())
    {
        if !render::EMBEDDED_TEMPLATE.contains(placeholder) {
            problems.push(format!(
                "defeito de build: o template embutido do nftables não contém {placeholder}"
            ));
        }
    }

    // 5) Configuração gerada por uma versão mais nova do binário.
    checks_run += 1;
    if let Some(version) = generator_version(&config.generator) {
        if let Ok(current) = semver::Version::parse(crate::VERSION) {
            if version > current {
                warnings.push(format!(
                    "o server.toml foi gerado pelo desjanjador-server {version}, mais novo que \
                     este binário ({current}); atualize o desjanjador-server do servidor"
                ));
            }
        }
    }

    // 6) Artefatos gerados estão em dia com a configuração atual?
    checks_run += 1;
    check_rendered_artifacts(
        &paths,
        &config,
        peers.as_ref(),
        &mut problems,
        &mut warnings,
    );

    Ok(CheckReport {
        dir: paths.dir.display().to_string(),
        interface: config.wireguard.interface.clone(),
        network: config.wireguard.network.clone(),
        endpoint: config.server.endpoint.clone(),
        peers_active,
        peers_revoked,
        checks_run,
        ok: problems.is_empty(),
        problems,
        warnings,
    })
}

/// Compara o `<iface>.conf` existente com o que o `render` produziria hoje.
///
/// Só gera **aviso**: o operador pode ter copiado o arquivo para
/// `/etc/wireguard` e a cópia local ficar velha de propósito. Mas o aviso
/// evita o clássico "adicionei o peer e esqueci de renderizar".
fn check_rendered_artifacts(
    paths: &StorePaths,
    config: &crate::model::ServerConfig,
    peers: Option<&PeersFile>,
    problems: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(peers) = peers else { return };
    let wg_path = paths
        .dir
        .join(format!("{}.conf", config.wireguard.interface));
    if !wg_path.is_file() {
        return;
    }
    let Ok(secret) = store::load_server_key(paths) else {
        return;
    };
    // `wan_override` fixo: não executa `ip route` durante o check.
    let wan = if config.firewall.wan_iface.eq_ignore_ascii_case("auto") {
        "eth0".to_string()
    } else {
        config.firewall.wan_iface.clone()
    };
    let Ok(rendered) = render::render_texts(
        config,
        peers,
        secret.as_str(),
        render::EMBEDDED_TEMPLATE,
        0,
        Some(&wan),
    ) else {
        return;
    };

    let existing = match read_to_string(&wg_path) {
        Ok(text) => text,
        Err(e) => {
            problems.push(format!("{}: {e}", wg_path.display()));
            return;
        }
    };
    match render::normalize_for_compare(&existing, &rendered.wg_conf) {
        true => {}
        false => warnings.push(format!(
            "{} está desatualizado em relação ao cadastro (o cabeçalho tem data e \
             checksum, então isso é esperado depois de qualquer render); rode \
             `desjanjador-server render --dir {}` de novo se quiser conferir",
            wg_path.display(),
            paths.dir.display()
        )),
    }
}

/// Extrai a versão semver de `generator` (`desjanjador-server 0.1.0` → `0.1.0`).
fn generator_version(generator: &str) -> Option<semver::Version> {
    generator
        .split_whitespace()
        .last()
        .and_then(|token| semver::Version::parse(token.trim_start_matches('v')).ok())
}

/// Data legível de um Unix timestamp (reexportada para os testes).
pub fn when(unix: i64) -> String {
    iso8601_utc(unix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extrai_versao_do_generator() {
        assert_eq!(
            generator_version("desjanjador-server 0.1.0").map(|v| v.to_string()),
            Some("0.1.0".to_string())
        );
        assert_eq!(
            generator_version("desjanjador-server").map(|v| v.to_string()),
            None
        );
        assert_eq!(generator_version("").map(|v| v.to_string()), None);
    }

    #[test]
    fn relatorio_em_texto_marca_sucesso() {
        let report = CheckReport {
            dir: "/etc/fio".into(),
            interface: "wg0".into(),
            network: "10.66.0.0/24".into(),
            endpoint: "203.0.113.10:51820".into(),
            peers_active: 1,
            peers_revoked: 0,
            checks_run: 3,
            problems: Vec::new(),
            warnings: vec!["aviso".into()],
            ok: true,
        };
        let text = report.to_text();
        assert!(text.contains("Resultado: OK"));
        assert!(text.contains("aviso"));
    }

    #[test]
    fn relatorio_em_texto_marca_falha() {
        let report = CheckReport {
            dir: "/etc/fio".into(),
            interface: "wg0".into(),
            network: "10.66.0.0/24".into(),
            endpoint: "203.0.113.10:51820".into(),
            peers_active: 0,
            peers_revoked: 0,
            checks_run: 1,
            problems: vec!["IP duplicado".into()],
            warnings: Vec::new(),
            ok: false,
        };
        let text = report.to_text();
        assert!(text.contains("Resultado: FALHOU"));
        assert!(text.contains("IP duplicado"));
    }
}
