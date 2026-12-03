//! Diagnóstico: checks tolerantes a falha, RTT com percentis, DNS e MTU.
//!
//! Regra de ouro: **nada aqui dá `panic`**. Cada medição é envolvida e vira
//! um [`DiagnosticCheck`] com `ok`/`detail`; quando a informação não existe, o
//! texto diz por quê.
//!
//! ## Fontes reais das medidas
//!
//! * **RTT**: [`std::net::TcpStream::connect_timeout`] até `host:porta` do
//!   endpoint do servidor, N amostras. É o *SYN → SYN-ACK/RST*: mede o
//!   caminho até o servidor, não a qualidade do túnel UDP já estabelecido.
//!   Documentado como **aproximação**: se o host descarta TCP, todas as
//!   amostras dão timeout e o relatório diz "sem resposta TCP" em vez de
//!   inventar latência. ICMP (`IcmpSendEcho`) exigiria `IPHLPAPI` extra e
//!   privilégios de raw socket em alguns ambientes — não usado aqui.
//! * **DNS**: `std::net::ToSocketAddrs` (resolvedor do sistema).
//! * **MTU**: [`crate::policy::RouteOs::get_mtu`] (IP Helper) da interface do
//!   túnel.
//! * **Handshake/bytes**: vêm de [`crate::engine::EngineStatus`], que o motor
//!   real preenche a partir de `WireGuardGetConfiguration`.
//!
//! ## Percentis e jitter
//!
//! `p50/p95/p99` por índice em vetor ordenado (nearest-rank) e `jitter` como
//! média das diferenças absolutas entre amostras consecutivas — a mesma
//! definição do RFC 3550 simplificada, arredondada para ms.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use fio_core::ipc::{DiagnosticCheck, ServerSummary};
use fio_core::Config;

use crate::engine::EngineStatus;
use crate::policy::RouteOs;

/// Timeout por tentativa de RTT.
pub const RTT_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Amostras padrão de RTT.
pub const RTT_SAMPLES: usize = 5;

/// Estatísticas de RTT em milissegundos.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RttStats {
    pub p50: u32,
    pub p95: u32,
    pub p99: u32,
    pub jitter: u32,
    /// Menor e maior amostra.
    pub min: u32,
    pub max: u32,
    pub samples: Vec<u32>,
}

impl RttStats {
    /// Calcula as estatísticas de uma lista de amostras (não vazia).
    pub fn from_samples(mut samples: Vec<u32>) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        samples.sort_unstable();
        let jitter = if samples.len() < 2 {
            0
        } else {
            let mut total: u64 = 0;
            for pair in samples.windows(2) {
                total += u64::from(pair[1].saturating_sub(pair[0]));
            }
            (total / (samples.len() as u64 - 1)) as u32
        };
        Some(Self {
            p50: percentile(&samples, 50),
            p95: percentile(&samples, 95),
            p99: percentile(&samples, 99),
            jitter,
            min: *samples.first().unwrap_or(&0),
            max: *samples.last().unwrap_or(&0),
            samples,
        })
    }
}

/// Percentil *nearest-rank* de um vetor **já ordenado**.
pub fn percentile(sorted: &[u32], p: u8) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let p = p.min(100) as usize;
    if p == 0 {
        return sorted[0];
    }
    let rank = ((p * sorted.len()) as f64 / 100.0).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

/// Resultado de uma medição de RTT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RttMeasurement {
    /// `None` quando nenhuma amostra respondeu.
    pub stats: Option<RttStats>,
    pub target: String,
    pub method: &'static str,
    /// Motivo legível quando não houve medição.
    pub error: Option<String>,
}

impl RttMeasurement {
    pub fn to_check(&self) -> DiagnosticCheck {
        match &self.stats {
            Some(stats) => DiagnosticCheck {
                id: "net.rtt".into(),
                label: "Latência até o servidor".into(),
                ok: true,
                detail: format!(
                    "p50 {} ms · p95 {} ms · p99 {} ms · jitter {} ms ({} amostras TCP de {})",
                    stats.p50,
                    stats.p95,
                    stats.p99,
                    stats.jitter,
                    stats.samples.len(),
                    self.target
                ),
            },
            None => DiagnosticCheck {
                id: "net.rtt".into(),
                label: "Latência até o servidor".into(),
                ok: false,
                detail: format!(
                    "sem amostras para {}: {}",
                    self.target,
                    self.error
                        .clone()
                        .unwrap_or_else(|| "nenhuma resposta TCP".into())
                ),
            },
        }
    }
}

/// Mede RTT por TCP connect (amostras independentes).
pub fn measure_rtt_tcp(host: &str, port: u16, samples: usize) -> RttMeasurement {
    let target = format!("{host}:{port}");
    let samples = samples.clamp(1, 20);
    let addresses: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(err) => {
            return RttMeasurement {
                stats: None,
                target,
                method: "tcp_connect",
                error: Some(format!("resolução falhou: {err}")),
            }
        }
    };
    let Some(address) = addresses.first().copied() else {
        return RttMeasurement {
            stats: None,
            target,
            method: "tcp_connect",
            error: Some("host não resolveu para nenhum endereço".into()),
        };
    };

    let mut measured: Vec<u32> = Vec::with_capacity(samples);
    let mut last_error: Option<String> = None;
    for _ in 0..samples {
        let started = Instant::now();
        match TcpStream::connect_timeout(&address, RTT_TIMEOUT) {
            Ok(stream) => {
                let elapsed = started.elapsed().as_millis() as u32;
                measured.push(elapsed);
                // Fecha imediatamente: não queremos gastar socket nem mandar dados.
                drop(stream);
            }
            Err(err) => {
                // Recusa (RST) também é resposta: o tempo até o RST é RTT válido.
                let message = err.to_string();
                if message.contains("refused") {
                    measured.push(started.elapsed().as_millis() as u32);
                } else {
                    last_error = Some(message);
                }
            }
        }
    }

    if measured.is_empty() {
        return RttMeasurement {
            stats: None,
            target,
            method: "tcp_connect",
            error: Some(last_error.unwrap_or_else(|| "todas as amostras expiraram".into())),
        };
    }
    RttMeasurement {
        stats: RttStats::from_samples(measured),
        target,
        method: "tcp_connect",
        error: None,
    }
}

/// Resolve um host e devolve até `limit` endereços.
pub fn resolve_host(host: &str, port: u16, limit: usize) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS falhou para {host}: {e}"))?;
    for addr in addrs.take(limit.max(1)) {
        out.push(addr.ip().to_string());
    }
    if out.is_empty() {
        return Err(format!("nenhum endereço para {host}"));
    }
    Ok(out)
}

/// Checks básicos (sem tocar na rede além do necessário).
///
/// Assinatura do plano do produto: `collect(engine_status, server, config)`.
pub fn collect(
    engine_status: &EngineStatus,
    server: &ServerSummary,
    config: &Config,
) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();

    checks.push(DiagnosticCheck {
        id: "engine.kind".into(),
        label: "Motor de rede".into(),
        ok: true,
        detail: format!(
            "{} — {}",
            engine_status.kind.as_str(),
            if engine_status.up { "de pé" } else { "parado" }
        ),
    });

    checks.push(DiagnosticCheck {
        id: "engine.adapter".into(),
        label: "Adaptador do túnel".into(),
        ok: engine_status.adapter.is_some() || !engine_status.up,
        detail: engine_status
            .adapter
            .clone()
            .unwrap_or_else(|| "sem adaptador (túnel parado)".into()),
    });

    let handshake_detail = match engine_status.last_handshake_unix {
        Some(at) => {
            let age = fio_core::events::now_unix() - at;
            format!("último handshake há {} s", age.max(0))
        }
        None => "nenhum handshake registrado".into(),
    };
    let timeout_secs = engine_status.handshake_max_age_secs(config.engine.handshake_timeout_ms);
    let handshake_ok = match engine_status.last_handshake_unix {
        Some(at) => fio_core::events::now_unix() - at <= timeout_secs,
        None => !engine_status.up,
    };
    checks.push(DiagnosticCheck {
        id: "engine.handshake".into(),
        label: "Handshake do túnel".into(),
        ok: handshake_ok,
        detail: handshake_detail,
    });

    checks.push(DiagnosticCheck {
        id: "engine.error".into(),
        label: "Último erro do motor".into(),
        ok: engine_status.last_error.is_none(),
        detail: engine_status
            .last_error
            .clone()
            .unwrap_or_else(|| "nenhum erro".into()),
    });

    checks.push(DiagnosticCheck {
        id: "engine.counters".into(),
        label: "Contadores do motor".into(),
        ok: true,
        detail: format!(
            "tx {} bytes · rx {} bytes",
            engine_status.tx_bytes, engine_status.rx_bytes
        ),
    });

    // Servidor.
    let endpoint_ok = fio_core::profile::validate_endpoint(&server.endpoint).is_ok();
    checks.push(DiagnosticCheck {
        id: "server.endpoint".into(),
        label: "Endpoint do servidor".into(),
        ok: endpoint_ok,
        detail: if server.endpoint.is_empty() {
            "perfil sem endpoint".into()
        } else {
            server.endpoint.clone()
        },
    });
    checks.push(DiagnosticCheck {
        id: "server.probe".into(),
        label: "Última sondagem do servidor".into(),
        ok: server.online || server.last_probe_unix.is_none(),
        detail: match server.last_probe_unix {
            Some(at) => format!(
                "{} há {} s (RTT {:?} ms)",
                if server.online { "online" } else { "offline" },
                (fio_core::events::now_unix() - at).max(0),
                server.rtt_ms
            ),
            None => "nenhuma sondagem ainda".into(),
        },
    });

    // Configuração.
    checks.push(DiagnosticCheck {
        id: "config.profile".into(),
        label: "Perfil importado".into(),
        ok: config.profile.is_some(),
        detail: match &config.profile {
            Some(profile) => format!(
                "{} ({})",
                profile.display_name,
                profile.server_key_fingerprint()
            ),
            None => "nenhum perfil importado".into(),
        },
    });
    checks.push(DiagnosticCheck {
        id: "config.routing".into(),
        label: "Modo de roteamento".into(),
        ok: true,
        detail: format!(
            "{:?} · kill_switch={} · block_dns_leak={} · regras={}",
            config.routing.mode,
            config.routing.kill_switch,
            config.routing.block_dns_leak,
            config.routing.rules.len()
        ),
    });
    if config.routing.kill_switch {
        checks.push(DiagnosticCheck {
            id: "policy.kill_switch".into(),
            label: "Kill switch".into(),
            ok: false,
            detail: "pedido na configuração, mas NÃO implementado por rotas (precisa de WFP). \
                     O túnel conecta sem kill switch."
                .into(),
        });
    }
    checks.push(DiagnosticCheck {
        id: "config.mtu".into(),
        label: "MTU configurado".into(),
        ok: (576..=1500).contains(&profile_mtu(config)),
        detail: format!("{} bytes", profile_mtu(config)),
    });

    checks
}

/// MTU efetivo do perfil (ou 1420 quando não há perfil).
fn profile_mtu(config: &Config) -> u16 {
    config.profile.as_ref().map(|p| p.mtu).unwrap_or(1420)
}

/// Checks que dependem do SO e de rede: chamados pelo `Lifecycle`/IPC.
pub fn collect_extended(
    engine_status: &EngineStatus,
    server: &ServerSummary,
    config: &Config,
    os: &dyn RouteOs,
    rtt: Option<&RttMeasurement>,
) -> Vec<DiagnosticCheck> {
    let mut checks = collect(engine_status, server, config);

    // Adaptadores visíveis.
    match os.list_interfaces() {
        Ok(interfaces) => {
            let tunnel = engine_status.adapter.as_deref().and_then(|alias| {
                interfaces
                    .iter()
                    .find(|i| i.alias.eq_ignore_ascii_case(alias))
            });
            checks.push(DiagnosticCheck {
                id: "net.adapters".into(),
                label: "Adaptadores de rede".into(),
                ok: engine_status.adapter.is_none() || tunnel.is_some(),
                detail: format!(
                    "{} interface(s) com rota; túnel: {}",
                    interfaces.len(),
                    match tunnel {
                        Some(iface) => format!("{} (MTU {})", iface.alias, iface.mtu),
                        None => "não encontrado".into(),
                    }
                ),
            });
            if let Some(iface) = tunnel {
                let expected = config
                    .profile
                    .as_ref()
                    .map(|p| u32::from(p.mtu))
                    .unwrap_or(1420);
                checks.push(DiagnosticCheck {
                    id: "net.mtu".into(),
                    label: "MTU efetivo do túnel".into(),
                    ok: iface.mtu == expected,
                    detail: format!(
                        "interface {} = {}, perfil = {}",
                        iface.alias, iface.mtu, expected
                    ),
                });
            }
        }
        Err(err) => checks.push(DiagnosticCheck {
            id: "net.adapters".into(),
            label: "Adaptadores de rede".into(),
            ok: false,
            detail: format!(
                "não foi possível listar interfaces: {}",
                fio_core::sanitize::clean(&err.to_string())
            ),
        }),
    }

    // Rotas para o endpoint do servidor.
    let endpoint = configured_endpoint(config, server);
    if let Some((host, port)) = endpoint {
        let resolution = resolve_host(&host, port, 4);
        checks.push(DiagnosticCheck {
            id: "net.dns".into(),
            label: "Resolução do servidor".into(),
            ok: resolution.is_ok(),
            detail: match &resolution {
                Ok(addresses) => format!("{host} → {}", addresses.join(", ")),
                Err(message) => message.clone(),
            },
        });
        if let Some(measurement) = rtt {
            checks.push(measurement.to_check());
        } else {
            checks.push(measure_rtt_tcp(&host, port, RTT_SAMPLES).to_check());
        }
    }

    // Rotas do adaptador.
    if let Some(adapter) = &engine_status.adapter {
        match (os.luid_for(adapter), os.list_routes()) {
            (Ok(Some(luid)), Ok(routes)) => {
                let count = routes.iter().filter(|r| r.interface_luid == luid).count();
                checks.push(DiagnosticCheck {
                    id: "policy.routes".into(),
                    label: "Rotas pelo túnel".into(),
                    ok: count > 0 || !engine_status.up,
                    detail: format!("{count} rota(s) na interface {adapter}"),
                });
            }
            (_, Err(err)) => checks.push(DiagnosticCheck {
                id: "policy.routes".into(),
                label: "Rotas pelo túnel".into(),
                ok: false,
                detail: format!(
                    "não foi possível ler a tabela de rotas: {}",
                    fio_core::sanitize::clean(&err.to_string())
                ),
            }),
            _ => checks.push(DiagnosticCheck {
                id: "policy.routes".into(),
                label: "Rotas pelo túnel".into(),
                ok: false,
                detail: format!("adaptador {adapter} não tem LUID (túnel parado?)"),
            }),
        }
    }

    checks
}

/// Extrai `(host, porta)` do endpoint do perfil ou do servidor.
fn configured_endpoint(config: &Config, server: &ServerSummary) -> Option<(String, u16)> {
    let endpoint = config
        .profile
        .as_ref()
        .map(|p| p.endpoint.clone())
        .filter(|e| !e.is_empty())
        .or_else(|| {
            if server.endpoint.is_empty() {
                None
            } else {
                Some(server.endpoint.clone())
            }
        })?;
    let (host, port) = endpoint.rsplit_once(':')?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port: u16 = port.parse().ok()?;
    Some((host, port))
}

/// Checks extras só com o SO (sem rede) — usados em `--dry-run`.
pub fn collect_offline(os: &dyn RouteOs) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::new();
    match os.list_interfaces() {
        Ok(interfaces) => checks.push(DiagnosticCheck {
            id: "net.adapters".into(),
            label: "Adaptadores de rede".into(),
            ok: true,
            detail: format!("{} interface(s) com rota", interfaces.len()),
        }),
        Err(err) => checks.push(DiagnosticCheck {
            id: "net.adapters".into(),
            label: "Adaptadores de rede".into(),
            ok: false,
            detail: format!(
                "não foi possível listar interfaces: {}",
                fio_core::sanitize::clean(&err.to_string())
            ),
        }),
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentis_de_uma_lista_ordenada() {
        let sorted = vec![10, 20, 30, 40, 50];
        assert_eq!(percentile(&sorted, 0), 10);
        assert_eq!(percentile(&sorted, 50), 30);
        assert_eq!(percentile(&sorted, 100), 50);
        assert_eq!(percentile(&[], 95), 0);
    }

    #[test]
    fn stats_basicas() {
        let stats = RttStats::from_samples(vec![40, 10, 30, 20]).expect("stats");
        assert_eq!(stats.min, 10);
        assert_eq!(stats.max, 40);
        assert_eq!(stats.p50, 20);
        // Jitter = média das diferenças (10+10+10)/3 = 10.
        assert_eq!(stats.jitter, 10);
        assert_eq!(stats.samples, vec![10, 20, 30, 40]);
        assert!(RttStats::from_samples(Vec::new()).is_none());
    }

    #[test]
    fn stats_com_uma_amostra_tem_jitter_zero() {
        let stats = RttStats::from_samples(vec![7]).expect("stats");
        assert_eq!(stats.jitter, 0);
        assert_eq!(stats.p99, 7);
    }

    #[test]
    fn rtt_contra_servidor_local_nao_panica() {
        // Um listener local garante amostras determinísticas e rápidas.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let measurement = measure_rtt_tcp("127.0.0.1", port, 3);
        assert_eq!(measurement.method, "tcp_connect");
        let stats = measurement.stats.expect("amostras locais");
        assert_eq!(stats.samples.len(), 3);
        assert!(measurement.error.is_none());
        drop(listener);
    }

    #[test]
    fn rtt_de_host_inexistente_devolve_erro_sem_panico() {
        let measurement = measure_rtt_tcp("host.invalido.para.teste.fio", 9, 1);
        assert!(measurement.stats.is_none());
        assert!(measurement.error.is_some());
        let check = measurement.to_check();
        assert!(!check.ok);
    }

    #[test]
    fn resolve_host_local() {
        let addresses = resolve_host("localhost", 80, 4).expect("resolver localhost");
        assert!(!addresses.is_empty());
        assert!(resolve_host("host.invalido.para.teste.fio", 80, 1).is_err());
    }

    #[test]
    fn collect_cobre_estado_do_motor_e_config() {
        let status = EngineStatus {
            kind: crate::engine::EngineKind::Mock,
            up: true,
            adapter: Some("desjanjador".into()),
            last_handshake_unix: Some(fio_core::events::now_unix()),
            tx_bytes: 100,
            rx_bytes: 200,
            last_error: None,
        };
        let server = ServerSummary {
            endpoint: "203.0.113.10:51820".into(),
            online: true,
            rtt_ms: Some(23),
            jitter_ms: Some(2),
            last_handshake_unix: Some(fio_core::events::now_unix()),
            last_probe_unix: Some(fio_core::events::now_unix()),
            key_fingerprint: "HIgo9xNz…".into(),
        };
        let config = Config::default();
        let checks = collect(&status, &server, &config);
        assert!(checks.len() >= 8);
        assert!(checks.iter().any(|c| c.id == "engine.handshake" && c.ok));
        assert!(checks.iter().any(|c| c.id == "config.profile" && !c.ok));
        assert!(checks.iter().all(|c| !c.label.is_empty()));
    }

    #[test]
    fn wireguard_aceita_handshake_entre_renovacoes() {
        let config = Config::default();
        let server = ServerSummary::default();
        let now = fio_core::events::now_unix();
        for (handshake, expected) in [
            (Some(now - 41), true),
            (Some(now - 181), false),
            (None, false),
        ] {
            let status = EngineStatus {
                kind: crate::engine::EngineKind::WireGuard,
                up: true,
                last_handshake_unix: handshake,
                ..EngineStatus::default()
            };
            let checks = collect(&status, &server, &config);
            let check = checks
                .iter()
                .find(|check| check.id == "engine.handshake")
                .unwrap();
            assert_eq!(check.ok, expected, "{}", check.detail);
        }
    }

    #[test]
    fn collect_extended_nao_panica_com_fake() {
        let os = crate::policy::FakeRouteOs::new();
        os.add_interface("desjanjador", 700);
        let status = EngineStatus {
            kind: crate::engine::EngineKind::Mock,
            up: false,
            ..EngineStatus::default()
        };
        let checks = collect_extended(
            &status,
            &ServerSummary::default(),
            &Config::default(),
            &os,
            None,
        );
        assert!(!checks.is_empty());
        let offline = collect_offline(&os);
        assert_eq!(offline.len(), 1);
    }
}
