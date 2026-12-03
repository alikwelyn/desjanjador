//! `desjanjador-server health` — diagnóstico do servidor, tolerante a falha.
//!
//! Regra de ouro: **nada aqui pode quebrar**. Cada verificação é best-effort:
//! se o comando externo não existe, se não temos permissão, se o arquivo do
//! `/proc` não está lá, o campo vira `null` e a verificação explica o motivo em
//! vez de abortar o diagnóstico. Quem roda isso está justamente investigando
//! um servidor que já está com problema.
//!
//! O que é consultado (quando disponível, sempre em Linux):
//!
//! | item        | fonte                                                        |
//! |-------------|--------------------------------------------------------------|
//! | WireGuard   | `wg show <iface> public-key|listen-port|latest-handshakes`    |
//! | serviço     | `systemctl is-active|is-enabled fio-wg.service`               |
//! | porta UDP   | `/proc/net/udp` + `/proc/net/udp6`                            |
//! | forward     | `/proc/sys/net/ipv4/ip_forward`                               |
//! | rota        | `ip route show default`                                       |
//! | NAT         | `nft list chain inet fio postrouting`                         |
//! | disco       | `df -P -B1 <dir>`                                             |
//! | journal     | `journalctl -u fio-wg -p err -n 20`                           |
//!
//! Nunca chamamos `wg show` sem argumentos: ele imprime a chave privada.

use std::path::Path;

use serde::Serialize;

use crate::error::CliResult;
use crate::exec;
use crate::model::ServerConfig;
use crate::store::{self, StorePaths};
use crate::util::{iso8601_utc, unix_now};

/// Versão do formato do relatório (`health --json`).
pub const HEALTH_SCHEMA: u32 = 1;

/// Resultado agregado do diagnóstico.
#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    /// Versão do formato do relatório.
    pub schema: u32,
    /// Versão do `desjanjador-server`.
    pub version: String,
    /// Alvo de compilação.
    pub target: &'static str,
    /// Quando rodou (Unix).
    pub generated_unix: i64,
    /// Quando rodou (ISO 8601 UTC).
    pub generated_at: String,
    /// `true` se nenhuma verificação de severidade `error` falhou.
    pub ok: bool,
    /// Configuração do servidor.
    pub config: HealthConfig,
    /// Estado do WireGuard.
    pub wireguard: HealthWireguard,
    /// Estado da unit systemd.
    pub systemd: HealthSystemd,
    /// Rede (porta, forward, rota, NAT).
    pub network: HealthNetwork,
    /// Espaço em disco.
    pub disk: Option<HealthDisk>,
    /// Journal do serviço.
    pub journal: HealthJournal,
    /// Verificações individuais.
    pub checks: Vec<HealthCheck>,
}

/// Dados da configuração carregada.
#[derive(Debug, Clone, Serialize)]
pub struct HealthConfig {
    /// Diretório.
    pub dir: String,
    /// Interface do túnel.
    pub interface: String,
    /// Rede do túnel.
    pub network: String,
    /// Endpoint público.
    pub endpoint: String,
    /// Peers ativos.
    pub peers_active: usize,
    /// Peers revogados.
    pub peers_revoked: usize,
}

/// Estado do WireGuard lido do `wg`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HealthWireguard {
    /// Se o binário `wg` respondeu.
    pub available: bool,
    /// Chave pública da interface (não é segredo).
    pub public_key: Option<String>,
    /// Porta de escuta.
    pub listen_port: Option<u16>,
    /// Handshakes por peer.
    pub latest_handshakes: Vec<Handshake>,
    /// Motivo de indisponibilidade.
    pub error: Option<String>,
}

/// Handshake de um peer.
#[derive(Debug, Clone, Serialize)]
pub struct Handshake {
    /// Chave pública do peer.
    pub public_key: String,
    /// Timestamp Unix do último handshake (`0` = nunca).
    pub unix: i64,
    /// Timestamp em ISO 8601 (`null` quando nunca houve handshake).
    pub at: Option<String>,
}

/// Estado da unit systemd.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HealthSystemd {
    /// Nome da unit.
    pub unit: String,
    /// `systemctl is-active`.
    pub active: Option<String>,
    /// `systemctl is-enabled`.
    pub enabled: Option<String>,
    /// Motivo de indisponibilidade.
    pub error: Option<String>,
}

/// Estado de rede.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HealthNetwork {
    /// Se a porta UDP do WireGuard está em escuta.
    pub udp_listening: Option<bool>,
    /// De onde veio a informação (`/proc/net/udp`, `ss`, ...).
    pub udp_source: Option<String>,
    /// `net.ipv4.ip_forward` ligado.
    pub ip_forward: Option<bool>,
    /// Rota default.
    pub default_route: Option<String>,
    /// Se há masquerade/SNAT na tabela do desjanjador.
    pub masquerade: Option<bool>,
    /// Motivo de indisponibilidade.
    pub error: Option<String>,
}

/// Uso de disco do diretório de configuração.
#[derive(Debug, Clone, Serialize)]
pub struct HealthDisk {
    /// Caminho consultado.
    pub path: String,
    /// Bytes livres.
    pub free_bytes: u64,
    /// Bytes totais.
    pub total_bytes: u64,
    /// Percentual usado (0–100).
    pub used_percent: f64,
}

/// Erros recentes do journal.
#[derive(Debug, Clone, Serialize, Default)]
pub struct HealthJournal {
    /// Unit consultada.
    pub unit: String,
    /// Última linha de erro, se houver.
    pub last_error: Option<String>,
    /// Quantas linhas de erro vieram.
    pub error_lines: usize,
    /// Motivo de indisponibilidade.
    pub error: Option<String>,
}

/// Uma verificação individual.
#[derive(Debug, Clone, Serialize)]
pub struct HealthCheck {
    /// Identificador estável (`wg_interface`, `systemd_unit`, ...).
    pub id: String,
    /// Se passou (ou foi pulada por ser informativa).
    pub ok: bool,
    /// `error`, `warning` ou `info`.
    pub severity: String,
    /// Explicação legível.
    pub detail: String,
}

impl HealthCheck {
    fn new(id: &str, ok: bool, severity: &str, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            ok,
            severity: severity.to_string(),
            detail: detail.into(),
        }
    }

    fn ok(id: &str, detail: impl Into<String>) -> Self {
        Self::new(id, true, "info", detail)
    }

    fn fail(id: &str, severity: &str, detail: impl Into<String>) -> Self {
        Self::new(id, false, severity, detail)
    }

    fn skipped(id: &str, detail: impl Into<String>) -> Self {
        Self::new(id, true, "info", detail)
    }
}

impl HealthReport {
    /// Texto para o terminal (pt-BR).
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("desjanjador — diagnóstico do servidor\n");
        out.push_str(&format!(
            "  gerado em {} (desjanjador-server {}, {})\n",
            self.generated_at, self.version, self.target
        ));
        out.push_str(&format!("  diretório : {}\n", self.config.dir));
        out.push_str(&format!(
            "  túnel     : {} ({}, endpoint {})\n",
            self.config.interface, self.config.network, self.config.endpoint
        ));
        out.push_str(&format!(
            "  peers     : {} ativo(s), {} revogado(s)\n",
            self.config.peers_active, self.config.peers_revoked
        ));
        out.push('\n');

        out.push_str("WireGuard\n");
        if self.wireguard.available {
            out.push_str(&format!(
                "  interface : {} | porta {}\n",
                self.wireguard.public_key.as_deref().unwrap_or("?"),
                self.wireguard
                    .listen_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "?".into())
            ));
            if self.wireguard.latest_handshakes.is_empty() {
                out.push_str("  handshakes: nenhum peer realizou handshake\n");
            } else {
                for handshake in &self.wireguard.latest_handshakes {
                    out.push_str(&format!(
                        "  handshake : {} → {}\n",
                        short_key(&handshake.public_key),
                        handshake.at.clone().unwrap_or_else(|| "nunca".into())
                    ));
                }
            }
        } else {
            out.push_str(&format!(
                "  indisponível: {}\n",
                self.wireguard
                    .error
                    .as_deref()
                    .unwrap_or("motivo desconhecido")
            ));
        }

        out.push('\n');
        out.push_str("Serviço\n");
        out.push_str(&format!(
            "  unit      : {} (active: {}, enabled: {})\n",
            self.systemd.unit,
            self.systemd.active.as_deref().unwrap_or("?"),
            self.systemd.enabled.as_deref().unwrap_or("?")
        ));
        if let Some(error) = &self.systemd.error {
            out.push_str(&format!("  aviso     : {error}\n"));
        }

        out.push('\n');
        out.push_str("Rede\n");
        out.push_str(&format!(
            "  porta UDP : {}\n",
            describe_bool(self.network.udp_listening, "em escuta", "fechada")
        ));
        out.push_str(&format!(
            "  ip_forward: {}\n",
            describe_bool(self.network.ip_forward, "ligado", "desligado")
        ));
        out.push_str(&format!(
            "  rota      : {}\n",
            self.network
                .default_route
                .as_deref()
                .unwrap_or("desconhecida")
        ));
        out.push_str(&format!(
            "  NAT       : {}\n",
            describe_bool(self.network.masquerade, "presente", "ausente")
        ));
        if let Some(error) = &self.network.error {
            out.push_str(&format!("  aviso     : {error}\n"));
        }

        out.push('\n');
        out.push_str("Disco\n");
        match &self.disk {
            Some(disk) => out.push_str(&format!(
                "  {} : {:.1}% usado ({} livres de {})\n",
                disk.path,
                disk.used_percent,
                human_bytes(disk.free_bytes),
                human_bytes(disk.total_bytes)
            )),
            None => out.push_str("  indisponível\n"),
        }

        out.push('\n');
        out.push_str("Journal\n");
        match self.journal.last_error.as_deref() {
            Some(line) => out.push_str(&format!("  último erro: {line}\n")),
            None => out.push_str(&format!(
                "  sem erros recentes ({})\n",
                self.journal.error.as_deref().unwrap_or("ok")
            )),
        }

        out.push('\n');
        let errors = self
            .checks
            .iter()
            .filter(|check| !check.ok && check.severity == "error")
            .count();
        let warnings = self
            .checks
            .iter()
            .filter(|check| !check.ok && check.severity == "warning")
            .count();
        if errors == 0 && warnings == 0 {
            out.push_str("Resultado: OK — nada falhou.\n");
        } else if errors == 0 {
            out.push_str(&format!(
                "Resultado: OK — {warnings} aviso(s), nenhum erro crítico.\n"
            ));
        } else {
            out.push_str(&format!(
                "Resultado: FALHOU — {errors} erro(s) e {warnings} aviso(s):\n"
            ));
            for check in &self.checks {
                if !check.ok && check.severity == "error" {
                    out.push_str(&format!("  ✗ [erro] {}: {}\n", check.id, check.detail));
                }
            }
        }
        out.push_str("\nVerificações:\n");
        for check in &self.checks {
            let mark = if check.ok { "✓" } else { "✗" };
            out.push_str(&format!(
                "  {mark} [{}] {} — {}\n",
                check.severity, check.id, check.detail
            ));
        }
        out
    }
}

/// Resume um booleano opcional em texto.
fn describe_bool<'a>(value: Option<bool>, yes: &'a str, no: &'a str) -> &'a str {
    match value {
        Some(true) => yes,
        Some(false) => no,
        None => "indisponível",
    }
}

/// Encurta uma chave pública para exibição (`abc…xyz`).
fn short_key(key: &str) -> String {
    if key.chars().count() <= 16 {
        return key.to_string();
    }
    let head: String = key.chars().take(10).collect();
    let tail: String = key
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// Formata bytes em unidade legível.
fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Roda o diagnóstico completo.
///
/// `no_exec = true` desliga **todas** as execuções externas (usado nos testes
/// e em ambientes onde não se quer chamar `systemctl`/`nft`).
pub fn run(dir: &Path, no_exec: bool) -> CliResult<HealthReport> {
    let paths = StorePaths::new(dir);
    let config = store::load_config(&paths)?;
    let peers = store::load_peers(&paths)?;

    let now = unix_now();
    let mut checks: Vec<HealthCheck> = Vec::new();

    let peers_active = peers.active().count();
    let peers_revoked = peers.revoked().count();
    if peers_active == 0 {
        checks.push(HealthCheck::new(
            "peers",
            false,
            "warning",
            "nenhum peer ativo: o túnel está no ar mas ninguém consegue usar",
        ));
    } else {
        checks.push(HealthCheck::ok(
            "peers",
            format!("{peers_active} peer(s) ativo(s)"),
        ));
    }

    let wireguard = probe_wireguard(&config, no_exec, &mut checks);
    let systemd = probe_systemd(no_exec, &mut checks);
    let network = probe_network(&config, no_exec, &mut checks);
    let disk = probe_disk(dir, no_exec, &mut checks);
    let journal = probe_journal(no_exec, &mut checks);

    let ok = checks
        .iter()
        .all(|check| check.ok || check.severity != "error");

    Ok(HealthReport {
        schema: HEALTH_SCHEMA,
        version: crate::VERSION.to_string(),
        target: fio_core::version::TARGET,
        generated_unix: now,
        generated_at: iso8601_utc(now),
        ok,
        config: HealthConfig {
            dir: paths.dir.display().to_string(),
            interface: config.wireguard.interface.clone(),
            network: config.wireguard.network.clone(),
            endpoint: config.server.endpoint.clone(),
            peers_active,
            peers_revoked,
        },
        wireguard,
        systemd,
        network,
        disk,
        journal,
        checks,
    })
}

/// Consulta o `wg` (sem expor segredos).
fn probe_wireguard(
    config: &ServerConfig,
    no_exec: bool,
    checks: &mut Vec<HealthCheck>,
) -> HealthWireguard {
    let mut info = HealthWireguard {
        available: false,
        ..Default::default()
    };
    if no_exec {
        info.error = Some("execução externa desativada (--no-exec)".into());
        checks.push(HealthCheck::skipped(
            "wg_interface",
            "consulta ao WireGuard ignorada (--no-exec)",
        ));
        return info;
    }
    if !cfg!(target_os = "linux") {
        // Windows/macOS: não existe `wg show` local a consultar. Num host que
        // não é o servidor, o health continua útil para validar a configuração.
        info.error = Some(
            "o diagnóstico do WireGuard local só roda no servidor Linux \
             (aqui não há `wg show`); a configuração foi validada normalmente"
                .into(),
        );
        checks.push(HealthCheck::skipped(
            "wg_interface",
            "diagnóstico do WireGuard indisponível fora do Linux",
        ));
        return info;
    }

    let iface = config.wireguard.interface.trim();
    let public_key = exec::run("wg", &["show", iface, "public-key"]);
    let Some(public_key) = public_key else {
        info.error = Some(format!(
            "`wg show {iface} public-key` não respondeu — o binário `wg` está instalado? \
             a interface está no ar? (tente `wg-quick up {iface}` ou `systemctl start {}`)",
            crate::WG_SYSTEMD_UNIT
        ));
        checks.push(HealthCheck::fail(
            "wg_interface",
            "error",
            info.error.clone().unwrap_or_default(),
        ));
        return info;
    };

    info.available = true;
    info.public_key = Some(public_key.trim().to_string());
    info.listen_port = exec::run("wg", &["show", iface, "listen-port"])
        .and_then(|text| text.trim().parse::<u16>().ok());

    if let Some(raw) = exec::run("wg", &["show", iface, "latest-handshakes"]) {
        for line in raw.lines() {
            let mut fields = line.split_whitespace();
            let (Some(key), Some(stamp)) = (fields.next(), fields.next()) else {
                continue;
            };
            let Ok(unix) = stamp.parse::<i64>() else {
                continue;
            };
            info.latest_handshakes.push(Handshake {
                public_key: key.to_string(),
                unix,
                at: if unix > 0 {
                    Some(iso8601_utc(unix))
                } else {
                    None
                },
            });
        }
    }

    checks.push(HealthCheck::ok(
        "wg_interface",
        format!(
            "interface {iface} no ar (porta {})",
            info.listen_port
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".into())
        ),
    ));

    // Handshake recente é o teste definitivo de que o túnel funciona. É
    // informativo: um peer pode simplesmente estar desligado.
    let recent = info
        .latest_handshakes
        .iter()
        .any(|h| h.unix > 0 && now_minus(h.unix) < 300);
    if info.latest_handshakes.is_empty() {
        checks.push(HealthCheck::new(
            "wg_handshake",
            false,
            "warning",
            "nenhum peer fez handshake desde que a interface subiu",
        ));
    } else if recent {
        checks.push(HealthCheck::ok(
            "wg_handshake",
            "handshake recente (< 5 min) de pelo menos um peer",
        ));
    } else {
        checks.push(HealthCheck::new(
            "wg_handshake",
            false,
            "warning",
            "nenhum handshake nos últimos 5 minutos (peer desligado ou NAT/porta bloqueada)",
        ));
    }

    info
}

/// Segundos desde `unix` até agora (ou `i64::MAX` se estiver no futuro).
fn now_minus(unix: i64) -> i64 {
    let now = unix_now();
    if unix > now {
        i64::MAX
    } else {
        now - unix
    }
}

/// Consulta o systemd.
fn probe_systemd(no_exec: bool, checks: &mut Vec<HealthCheck>) -> HealthSystemd {
    let mut info = HealthSystemd {
        unit: crate::WG_SYSTEMD_UNIT.to_string(),
        ..Default::default()
    };
    if no_exec {
        info.error = Some("execução externa desativada (--no-exec)".into());
        checks.push(HealthCheck::skipped(
            "systemd_unit",
            "consulta ao systemd ignorada (--no-exec)",
        ));
        return info;
    }
    if !cfg!(target_os = "linux") {
        info.error = Some("systemd só existe em Linux; verificação indisponível".into());
        checks.push(HealthCheck::skipped(
            "systemd_unit",
            "systemd indisponível neste sistema operacional",
        ));
        return info;
    }

    match exec::run_status("systemctl", &["is-active", crate::WG_SYSTEMD_UNIT]) {
        Some((_, text)) => {
            let text = text.trim().to_string();
            info.active = Some(if text.is_empty() {
                "desconhecido".to_string()
            } else {
                text.clone()
            });
            if text == "active" {
                checks.push(HealthCheck::ok(
                    "systemd_unit",
                    format!("{} está ativo", crate::WG_SYSTEMD_UNIT),
                ));
            } else {
                checks.push(HealthCheck::fail(
                    "systemd_unit",
                    "error",
                    format!(
                        "{} está '{text}' — veja `journalctl -u {} -n 50`",
                        crate::WG_SYSTEMD_UNIT,
                        crate::WG_SYSTEMD_UNIT
                    ),
                ));
            }
        }
        None => {
            info.error = Some("`systemctl` não respondeu".into());
            checks.push(HealthCheck::fail(
                "systemd_unit",
                "error",
                "`systemctl` não respondeu (o host está com systemd?)",
            ));
        }
    }

    if let Some((_, text)) = exec::run_status("systemctl", &["is-enabled", crate::WG_SYSTEMD_UNIT])
    {
        info.enabled = Some(text.trim().to_string());
    }

    info
}

/// Consulta porta UDP, forward, rota e NAT.
fn probe_network(
    config: &ServerConfig,
    no_exec: bool,
    checks: &mut Vec<HealthCheck>,
) -> HealthNetwork {
    let mut info = HealthNetwork::default();
    if no_exec {
        info.error = Some("execução externa desativada (--no-exec)".into());
        checks.push(HealthCheck::skipped(
            "udp_port",
            "consulta de rede ignorada (--no-exec)",
        ));
        return info;
    }

    let port = config.wireguard.listen_port;
    match udp_listening(port) {
        Some((listening, source)) => {
            info.udp_listening = Some(listening);
            info.udp_source = Some(source.clone());
            if listening {
                checks.push(HealthCheck::ok(
                    "udp_port",
                    format!("porta UDP {port} em escuta ({source})"),
                ));
            } else {
                checks.push(HealthCheck::fail(
                    "udp_port",
                    "error",
                    format!(
                        "porta UDP {port} não está em escuta: o WireGuard não subiu ou \
                         está em outra porta ({source})"
                    ),
                ));
            }
        }
        None => {
            checks.push(HealthCheck::skipped(
                "udp_port",
                "não foi possível ler a tabela de sockets UDP deste sistema",
            ));
        }
    }

    info.ip_forward = read_proc_bool("/proc/sys/net/ipv4/ip_forward");
    match info.ip_forward {
        Some(true) => checks.push(HealthCheck::ok("ip_forward", "net.ipv4.ip_forward = 1")),
        Some(false) => checks.push(HealthCheck::fail(
            "ip_forward",
            "error",
            "net.ipv4.ip_forward = 0: os peers não vão alcançar a internet \
             (veja /etc/sysctl.d/99-fio.conf)",
        )),
        None => checks.push(HealthCheck::skipped(
            "ip_forward",
            "net.ipv4.ip_forward indisponível (não é Linux?)",
        )),
    }

    info.default_route = exec::run("ip", &["route", "show", "default"])
        .map(|text| text.lines().next().unwrap_or("").trim().to_string())
        .filter(|line| !line.is_empty());
    if info.default_route.is_some() {
        checks.push(HealthCheck::ok("default_route", "rota default presente"));
    } else {
        checks.push(HealthCheck::new(
            "default_route",
            false,
            "warning",
            "não foi possível ler a rota default (comando `ip` ausente?)",
        ));
    }

    info.masquerade = exec::run(
        "nft",
        &["list", "chain", "inet", "desjanjador", "postrouting"],
    )
    .map(|text| text.contains("masquerade") || text.contains("snat"));
    match info.masquerade {
        Some(true) => checks.push(HealthCheck::ok(
            "masquerade",
            "regra de NAT presentes na tabela inet fio",
        )),
        Some(false) => checks.push(HealthCheck::new(
            "masquerade",
            false,
            "warning",
            "nenhuma regra de masquerade/SNAT na tabela inet fio: os peers vão sair \
             com o IP do túnel e não vão navegar",
        )),
        None => checks.push(HealthCheck::skipped(
            "masquerade",
            "não foi possível consultar o nftables (binário ausente ou sem permissão)",
        )),
    }

    info
}

/// Consulta o espaço em disco.
fn probe_disk(dir: &Path, no_exec: bool, checks: &mut Vec<HealthCheck>) -> Option<HealthDisk> {
    if no_exec {
        checks.push(HealthCheck::skipped(
            "disk",
            "consulta de disco ignorada (--no-exec)",
        ));
        return None;
    }
    if !cfg!(target_os = "linux") {
        checks.push(HealthCheck::skipped(
            "disk",
            "espaço em disco só é consultado em Linux (df)",
        ));
        return None;
    }

    let path = dir.to_string_lossy().to_string();
    // `-P` = formato portável (uma linha por filesystem, sem quebra);
    // `-B1` = bytes exatos.
    let output = exec::run("df", &["-P", "-B1", &path])?;
    let line = output.lines().nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 {
        return None;
    }
    let total_bytes: u64 = fields[1].parse().ok()?;
    let free_bytes: u64 = fields[3].parse().ok()?;
    let used_percent = if total_bytes == 0 {
        0.0
    } else {
        ((total_bytes - free_bytes) as f64 / total_bytes as f64) * 100.0
    };

    if used_percent >= 98.0 || free_bytes < 100 * 1024 * 1024 {
        checks.push(HealthCheck::fail(
            "disk",
            "error",
            format!(
                "disco quase cheio em {path}: {:.1}% usado ({} livres) — \
                 o WireGuard e os logs podem parar de funcionar",
                used_percent,
                human_bytes(free_bytes)
            ),
        ));
    } else if used_percent >= 90.0 {
        checks.push(HealthCheck::new(
            "disk",
            false,
            "warning",
            format!("disco em {:.1}% de uso em {path}", used_percent),
        ));
    } else {
        checks.push(HealthCheck::ok(
            "disk",
            format!(
                "{:.1}% usado ({} livres)",
                used_percent,
                human_bytes(free_bytes)
            ),
        ));
    }

    Some(HealthDisk {
        path,
        free_bytes,
        total_bytes,
        used_percent,
    })
}

/// Consulta o journal do serviço (best-effort).
fn probe_journal(no_exec: bool, checks: &mut Vec<HealthCheck>) -> HealthJournal {
    let mut info = HealthJournal {
        unit: crate::WG_SYSTEMD_UNIT.to_string(),
        ..Default::default()
    };
    if no_exec {
        info.error = Some("execução externa desativada (--no-exec)".into());
        return info;
    }
    if !cfg!(target_os = "linux") {
        info.error = Some("journal só existe em Linux".into());
        return info;
    }

    match exec::run(
        "journalctl",
        &[
            "-u",
            crate::WG_SYSTEMD_UNIT,
            "-n",
            "20",
            "--no-pager",
            "-p",
            "err",
            "-o",
            "cat",
        ],
    ) {
        Some(text) => {
            let lines: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && *line != "-- No entries --")
                .collect();
            info.error_lines = lines.len();
            info.last_error = lines.last().map(|line| line.to_string());
            if info.error_lines == 0 {
                checks.push(HealthCheck::ok(
                    "journal",
                    "sem erros no journal do serviço",
                ));
            } else {
                checks.push(HealthCheck::new(
                    "journal",
                    false,
                    "warning",
                    format!(
                        "{} linha(s) de erro no journal de {}",
                        info.error_lines,
                        crate::WG_SYSTEMD_UNIT
                    ),
                ));
            }
        }
        None => {
            info.error = Some("`journalctl` não respondeu ou não há permissão".into());
            checks.push(HealthCheck::skipped(
                "journal",
                "journal indisponível (sem systemd-journald ou sem permissão)",
            ));
        }
    }
    info
}

/// Lê um arquivo de `/proc/sys` com valor 0/1.
fn read_proc_bool(path: &str) -> Option<bool> {
    let text = std::fs::read_to_string(path).ok()?;
    match text.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Procura a porta UDP em `/proc/net/udp` (IPv4) e `/proc/net/udp6`.
///
/// Formato de cada linha: `sl local_address rem_address st ...`, com
/// `local_address` em `ADDR_HEX:PORT_HEX`. É leitura direta do kernel, sem
/// depender de `ss`/`netstat` (que podem não estar instalados).
fn udp_listening(port: u16) -> Option<(bool, String)> {
    let needle = format!(":{port:04X}");
    let mut sources = Vec::new();
    let mut found = false;
    for file in ["/proc/net/udp", "/proc/net/udp6"] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        sources.push(file);
        for line in text.lines().skip(1) {
            let Some(local) = line.split_whitespace().nth(1) else {
                continue;
            };
            if local.to_ascii_uppercase().ends_with(&needle) {
                found = true;
            }
        }
    }
    if sources.is_empty() {
        // Fallback: `ss -lun` quando /proc não está acessível (container).
        if let Some(text) = exec::run("ss", &["-lun"]) {
            let needle = format!(":{port} ");
            let hit = text.contains(&needle);
            return Some((hit, "ss -lun".to_string()));
        }
        return None;
    }
    Some((found, sources.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_legiveis() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KB");
        assert_eq!(human_bytes(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn chave_curta_nao_vaza_o_meio() {
        let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let short = short_key(key);
        assert!(short.starts_with("yAnz5TF+lX"));
        assert!(short.contains('…'));
        assert!(!short.contains("zlMNq"));
    }

    #[test]
    fn descreve_booleanos() {
        assert_eq!(describe_bool(Some(true), "sim", "nao"), "sim");
        assert_eq!(describe_bool(Some(false), "sim", "nao"), "nao");
        assert_eq!(describe_bool(None, "sim", "nao"), "indisponível");
    }

    #[test]
    fn leitura_de_proc_fora_do_linux_nao_quebra() {
        assert!(
            read_proc_bool("/proc/sys/net/ipv4/ip_forward").is_none() || cfg!(target_os = "linux")
        );
    }

    #[test]
    fn porta_udp_consulta_nao_entra_em_panico() {
        let _ = udp_listening(1);
    }
}
