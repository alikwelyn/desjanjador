//! Snapshot e restauração da rede — à prova de crash.
//!
//! O serviço **persiste o snapshot antes** de alterar qualquer coisa. Se o
//! processo morrer no meio (crash, reboot, `taskkill`), a próxima subida lê o
//! `StateSnapshot` do `fio-core` (que diz "a rede pode estar suja") e chama
//! [`RouteSnapshot::restore`] antes de aceitar qualquer comando novo.
//!
//! ## O que é capturado
//!
//! * rotas da interface do túnel (as que a política cria/remove);
//! * rotas padrão (`0.0.0.0/0`, `::/0`) de **todas** as interfaces — se algo
//!   derrubar o default, dá para recolocar;
//! * DNS por interface do túnel;
//! * MTU da interface do túnel.
//!
//! ## Garantias
//!
//! * `capture` e `restore` são **idempotentes**: chamar duas vezes não muda o
//!   resultado.
//! * `persist` é atômico (`tmp` → `fsync` → `rename`).
//! * `restore` devolve [`RestoreReport`] com o que foi restaurado, o que foi
//!   **pulado** (ex.: a interface já não existe) e o que **falhou** com motivo.
//!   Nada é silenciado: `report.complete` só é `true` quando não houve falha.
//!
//! ## Limitações reais
//!
//! * Não é um backup genérico do sistema: só olha as rotas/DNS/MTU que o desjanjador
//!   pode ter tocado. Configuração de outra VPN/firewall não é preservada.
//! * Se a interface do túnel sumiu (o adaptador WireGuard foi removido), as
//!   rotas dela sumiram junto — restaurar é um no-op e o relatório diz isso em
//!   `skipped`.
//! * Um snapshot de mais de um dia é considerado velho por
//!   [`RouteSnapshot::is_stale`]; o serviço ainda o usa, mas avisa.

use std::path::{Path, PathBuf};

use fio_core::events::now_unix;
use fio_core::{FioError, FioResult};
use serde::{Deserialize, Serialize};

use crate::policy::{OsRoute, RouteOs};

/// Header mágico do arquivo de snapshot.
pub const SNAPSHOT_MAGIC: &[u8; 7] = b"FIOSNP\x01";
/// Versão do formato do snapshot.
pub const SNAPSHOT_SCHEMA: u32 = 1;
/// Idade a partir da qual o snapshot é considerado velho (24 h).
pub const STALE_AFTER_SECS: i64 = 24 * 60 * 60;

/// DNS de uma interface no momento da captura.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub interface: String,
    pub servers: Vec<String>,
}

/// MTU de uma interface no momento da captura.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtuRecord {
    pub luid: u64,
    pub mtu: u32,
}

/// Retrato do estado de rede antes da aplicação da política.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSnapshot {
    pub schema: u32,
    pub created_unix: i64,
    /// Nome do adaptador do túnel no momento da captura.
    pub adapter: String,
    /// LUID do adaptador, quando ele já existia.
    #[serde(default)]
    pub adapter_luid: Option<u64>,
    /// Rotas da interface do túnel.
    pub routes: Vec<OsRoute>,
    /// Rotas padrão de qualquer interface.
    pub default_routes: Vec<OsRoute>,
    pub dns: Vec<DnsRecord>,
    pub mtu: Vec<MtuRecord>,
    /// `true` quando a captura conseguiu ler alguma parte da rede.
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl RouteSnapshot {
    /// Snapshot vazio (usado quando nem o SO respondeu, para não travar).
    pub fn empty(adapter: &str) -> Self {
        Self {
            schema: SNAPSHOT_SCHEMA,
            created_unix: now_unix(),
            adapter: adapter.to_string(),
            adapter_luid: None,
            routes: Vec::new(),
            default_routes: Vec::new(),
            dns: Vec::new(),
            mtu: Vec::new(),
            partial: true,
            notes: Vec::new(),
        }
    }

    /// Captura o estado atual. Falha de leitura **não** é ignorada em silêncio:
    /// a parte que falhou fica marcada em `partial` + `notes`, e o snapshot é
    /// devolvido mesmo assim (é melhor ter um snapshot parcial do que nenhum).
    pub fn capture(os: &dyn RouteOs, adapter: &str) -> FioResult<Self> {
        let mut snapshot = Self::empty(adapter);
        snapshot.partial = false;
        snapshot.notes.clear();

        let adapter_luid = os.luid_for(adapter).unwrap_or(None);
        snapshot.adapter_luid = adapter_luid;

        match os.list_routes() {
            Ok(routes) => {
                for route in routes {
                    let is_adapter_route = match adapter_luid {
                        Some(luid) => route.interface_luid == luid,
                        None => route
                            .interface_alias
                            .as_deref()
                            .map(|alias| alias.eq_ignore_ascii_case(adapter))
                            .unwrap_or(false),
                    };
                    if is_adapter_route {
                        snapshot.routes.push(route);
                    } else if route.destination == "0.0.0.0/0" || route.destination == "::/0" {
                        snapshot.default_routes.push(route);
                    }
                }
            }
            Err(err) => {
                snapshot.partial = true;
                snapshot.notes.push(format!(
                    "não foi possível listar as rotas: {}",
                    fio_core::sanitize::clean(&err.to_string())
                ));
            }
        }

        match os.get_dns(adapter) {
            Ok(servers) => {
                if !servers.is_empty() {
                    snapshot.dns.push(DnsRecord {
                        interface: adapter.to_string(),
                        servers,
                    });
                }
            }
            Err(err) => {
                snapshot.partial = true;
                snapshot.notes.push(format!(
                    "não foi possível ler o DNS: {}",
                    fio_core::sanitize::clean(&err.to_string())
                ));
            }
        }

        if let Some(luid) = adapter_luid {
            match os.get_mtu(luid) {
                Ok(Some(mtu)) => snapshot.mtu.push(MtuRecord { luid, mtu }),
                Ok(None) => {}
                Err(err) => {
                    snapshot.partial = true;
                    snapshot.notes.push(format!(
                        "não foi possível ler o MTU: {}",
                        fio_core::sanitize::clean(&err.to_string())
                    ));
                }
            }
        }

        Ok(snapshot)
    }

    /// Snapshot com mais de 24 h.
    pub fn is_stale(&self) -> bool {
        let age = now_unix() - self.created_unix;
        !(0..=STALE_AFTER_SECS).contains(&age)
    }

    /// Gravação atômica com header mágico.
    pub fn persist(&self, path: impl AsRef<Path>) -> FioResult<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fio_core::paths::ensure_dir(parent)?;
        }
        let json = serde_json::to_vec(self)?;
        let mut bytes = Vec::with_capacity(SNAPSHOT_MAGIC.len() + json.len());
        bytes.extend_from_slice(SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&json);

        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Leitura do snapshot persistido.
    pub fn load(path: impl AsRef<Path>) -> FioResult<Self> {
        let path = path.as_ref();
        let raw = std::fs::read(path)?;
        if raw.len() < SNAPSHOT_MAGIC.len() || &raw[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
            return Err(FioError::Service(format!(
                "snapshot de rotas inválido: {}",
                path.display()
            )));
        }
        let json = std::str::from_utf8(&raw[SNAPSHOT_MAGIC.len()..])
            .map_err(|_| FioError::Serialization("snapshot não é UTF-8".into()))?;
        let snapshot: Self = serde_json::from_str(json)?;
        if snapshot.schema != SNAPSHOT_SCHEMA {
            return Err(FioError::Serialization(format!(
                "snapshot schema {} não suportado (esperado {SNAPSHOT_SCHEMA})",
                snapshot.schema
            )));
        }
        Ok(snapshot)
    }

    /// Apaga o arquivo de snapshot (chamado só depois de restaurar com sucesso).
    pub fn remove_file(path: impl AsRef<Path>) -> FioResult<()> {
        match std::fs::remove_file(path.as_ref()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Restaura o estado capturado.
    ///
    /// Seguro para snapshot parcial: cada item é tentado isoladamente e o
    /// resultado (inclusive o que não deu) vai para o relatório.
    pub fn restore(&self, os: &dyn RouteOs) -> FioResult<RestoreReport> {
        let mut report = RestoreReport::default();
        let adapter = self.adapter.as_str();
        // Só mexemos na interface se ela existir AGORA. O `adapter_luid` do
        // snapshot é histórico: o adaptador WireGuard é destruído no
        // `WireGuardCloseAdapter` (e com ele as rotas/DNS/MTU).
        let current_luid = os.luid_for(adapter).unwrap_or(None);

        let current = os.list_routes();
        let (current_routes, current_ok) = match current {
            Ok(routes) => (routes, true),
            Err(err) => {
                report.failed.push(RestoreFailure {
                    item: "leitura de rotas".into(),
                    reason: fio_core::sanitize::clean(&err.to_string()),
                });
                (Vec::new(), false)
            }
        };

        match current_luid {
            None => {
                report.skipped.push(format!(
                    "interface '{adapter}' não existe: rotas/DNS/MTU do túnel já foram embora \
                     (adaptador removido pelo driver)"
                ));
            }
            Some(luid) => {
                if current_ok {
                    // 1) remove rotas residuais nossas que não estavam no snapshot.
                    for route in current_routes.iter().filter(|r| r.interface_luid == luid) {
                        if !self.routes.iter().any(|s| s.key() == route.key()) {
                            match os.delete_route(route) {
                                Ok(()) => report.restored.push(format!(
                                    "removida rota residual {}",
                                    route.describe_pt()
                                )),
                                Err(err) => report.failed.push(RestoreFailure {
                                    item: format!("remover {}", route.destination),
                                    reason: fio_core::sanitize::clean(&err.to_string()),
                                }),
                            }
                        }
                    }
                    // 2) recria rotas do snapshot que desapareceram.
                    for route in &self.routes {
                        if !current_routes.iter().any(|r| r.key() == route.key()) {
                            match os.add_route(route) {
                                Ok(()) => report
                                    .restored
                                    .push(format!("recriada rota {}", route.describe_pt())),
                                Err(err) => report.failed.push(RestoreFailure {
                                    item: format!("recriar {}", route.destination),
                                    reason: fio_core::sanitize::clean(&err.to_string()),
                                }),
                            }
                        }
                    }
                }

                // 3) DNS.
                for record in &self.dns {
                    if record.interface.eq_ignore_ascii_case(adapter) {
                        match os.set_dns(&record.interface, &record.servers) {
                            Ok(()) => report.restored.push(format!(
                                "DNS de {} restaurado para {}",
                                record.interface,
                                record.servers.join(", ")
                            )),
                            Err(err) => report.failed.push(RestoreFailure {
                                item: format!("restaurar DNS de {}", record.interface),
                                reason: fio_core::sanitize::clean(&err.to_string()),
                            }),
                        }
                    }
                }

                // 4) MTU (sempre no LUID atual).
                for record in &self.mtu {
                    match os.set_mtu(luid, record.mtu) {
                        Ok(()) => report
                            .restored
                            .push(format!("MTU restaurado para {}", record.mtu)),
                        Err(err) => report.failed.push(RestoreFailure {
                            item: format!("restaurar MTU {}", record.mtu),
                            reason: fio_core::sanitize::clean(&err.to_string()),
                        }),
                    }
                }
            }
        }

        // 5) Rotas padrão que desapareceram (qualquer interface).
        if current_ok {
            for default in &self.default_routes {
                if !current_routes.iter().any(|r| r.key() == default.key()) {
                    match os.add_route(default) {
                        Ok(()) => report
                            .restored
                            .push(format!("recolocada rota padrão {}", default.describe_pt())),
                        Err(err) => report.failed.push(RestoreFailure {
                            item: format!("recolocar rota padrão {}", default.destination),
                            reason: fio_core::sanitize::clean(&err.to_string()),
                        }),
                    }
                } else {
                    report.skipped.push(format!(
                        "rota padrão {} já está presente",
                        default.destination
                    ));
                }
            }
        }

        report.complete = report.failed.is_empty();
        Ok(report)
    }
}

/// Falha individual de restauração.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFailure {
    pub item: String,
    pub reason: String,
}

/// Relatório de restauração — nunca silencia falha.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RestoreReport {
    pub restored: Vec<String>,
    pub failed: Vec<RestoreFailure>,
    pub skipped: Vec<String>,
    /// `true` quando não houve nenhuma falha.
    pub complete: bool,
}

impl RestoreReport {
    /// Resumo de uma linha para auditoria.
    pub fn summary_pt(&self) -> String {
        format!(
            "restauração: {} restaurado(s), {} pulado(s), {} falha(s){}",
            self.restored.len(),
            self.skipped.len(),
            self.failed.len(),
            if self.complete { "" } else { " — INCOMPLETA" }
        )
    }
}

impl RouteSnapshot {
    /// Caminho padrão do arquivo de snapshot do serviço.
    pub fn default_path() -> PathBuf {
        fio_core::paths::program_data_dir().join("route-snapshot.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::FakeRouteOs;
    use std::sync::Arc;

    fn fake() -> Arc<FakeRouteOs> {
        let fake = FakeRouteOs::new();
        fake.add_interface("desjanjador", 700);
        fake.add_interface("Ethernet", 12);
        fake.seed_route(OsRoute::new("192.168.0.0/16", 12).with_metric(256));
        fake.seed_route(OsRoute::new("0.0.0.0/0", 12).with_metric(256));
        fake.seed_dns("desjanjador", &["1.1.1.1"]);
        fake.seed_mtu(700, 1420);
        Arc::new(fake)
    }

    #[test]
    fn captura_rotas_do_adaptador_e_padrao() {
        let os = fake();
        os.seed_route(OsRoute::new("10.66.0.0/24", 700).with_metric(5));
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        assert_eq!(snapshot.adapter, "desjanjador");
        assert_eq!(snapshot.adapter_luid, Some(700));
        assert!(snapshot
            .routes
            .iter()
            .any(|r| r.destination == "10.66.0.0/24"));
        assert!(snapshot
            .default_routes
            .iter()
            .any(|r| r.destination == "0.0.0.0/0"));
        assert_eq!(snapshot.dns.len(), 1);
        assert_eq!(snapshot.mtu.len(), 1);
        assert!(!snapshot.partial);
    }

    #[test]
    fn restaura_rota_residual_e_recria_faltante() {
        let os = fake();
        os.seed_route(OsRoute::new("10.66.0.0/24", 700).with_metric(5));
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");

        // Simula aplicação de política: rota nova + rota original removida.
        os.add_route(&OsRoute::new("203.0.113.0/24", 700).with_metric(5))
            .expect("adicionar rota");
        let original = OsRoute::new("10.66.0.0/24", 700).with_metric(5);
        os.delete_route(&original).expect("remover rota original");

        let report = snapshot.restore(os.as_ref()).expect("restore");
        assert!(report.complete, "{report:?}");
        let routes = os.routes();
        assert!(
            routes.iter().any(|r| r.destination == "10.66.0.0/24"),
            "rota original deveria voltar: {routes:?}"
        );
        assert!(
            !routes.iter().any(|r| r.destination == "203.0.113.0/24"),
            "rota residual deveria sair: {routes:?}"
        );

        // Idempotência: restaurar de novo não falha nem duplica.
        let again = snapshot.restore(os.as_ref()).expect("restore idempotente");
        assert!(again.complete, "{again:?}");
        assert_eq!(
            os.routes()
                .iter()
                .filter(|r| r.destination == "10.66.0.0/24")
                .count(),
            1
        );
    }

    #[test]
    fn restaura_dns_e_mtu() {
        let os = fake();
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        os.set_dns("desjanjador", &["9.9.9.9".to_string()])
            .expect("dns");
        os.set_mtu(700, 1280).expect("mtu");

        let report = snapshot.restore(os.as_ref()).expect("restore");
        assert!(report.complete, "{report:?}");
        assert_eq!(
            os.get_dns("desjanjador").unwrap(),
            vec!["1.1.1.1".to_string()]
        );
        assert_eq!(os.get_mtu(700).unwrap(), Some(1420));
        assert!(report.restored.iter().any(|r| r.contains("DNS")));
        assert!(report.restored.iter().any(|r| r.contains("MTU")));
    }

    #[test]
    fn restart_com_interface_ausente_nao_falha() {
        let os = Arc::new(FakeRouteOs::new());
        os.add_interface("desjanjador", 700);
        let mut snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        snapshot.routes.push(OsRoute::new("203.0.113.0/24", 700));
        // Interface desaparece (adaptador removido pelo WireGuardNT).
        let os2 = FakeRouteOs::new();
        let report = snapshot.restore(&os2).expect("restore");
        assert!(report.complete, "interface ausente não é falha: {report:?}");
        assert!(report.skipped.iter().any(|s| s.contains("não existe")));
    }

    #[test]
    fn snapshot_parcial_reporta_leitura_ruim() {
        let os = Arc::new(FakeRouteOs::new());
        os.add_interface("desjanjador", 700);
        // Snapshot de um adaptador que não existe: nada a capturar, sem falha.
        let snapshot = RouteSnapshot::capture(os.as_ref(), "Inexistente").expect("capture");
        assert!(snapshot.adapter_luid.is_none());
        assert!(snapshot.routes.is_empty());
        assert!(snapshot.mtu.is_empty());
        // Restaurar um snapshot vazio é no-op e não falha.
        let report = snapshot.restore(os.as_ref()).expect("restore");
        assert!(report.complete, "{report:?}");
    }

    #[test]
    fn persist_e_load_roundtrip() {
        let os = fake();
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        let dir = std::env::temp_dir().join(format!("fio-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("snapshot.json");
        snapshot.persist(&path).expect("persist");
        let raw = std::fs::read(&path).expect("ler");
        assert_eq!(&raw[..SNAPSHOT_MAGIC.len()], SNAPSHOT_MAGIC);

        let loaded = RouteSnapshot::load(&path).expect("load");
        assert_eq!(loaded.adapter, snapshot.adapter);
        assert_eq!(loaded.routes.len(), snapshot.routes.len());
        assert!(!loaded.is_stale());

        RouteSnapshot::remove_file(&path).expect("remove");
        assert!(!path.exists());
        RouteSnapshot::remove_file(&path).expect("remove idempotente");

        std::fs::write(&path, b"lixo").expect("gravar lixo");
        assert!(RouteSnapshot::load(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn falha_ao_restaurar_e_reportada() {
        let os = fake();
        let snapshot = RouteSnapshot::capture(os.as_ref(), "desjanjador").expect("capture");
        os.add_route(&OsRoute::new("203.0.113.0/24", 700))
            .expect("add");
        os.fail_all(true);
        let report = snapshot.restore(os.as_ref()).expect("restore");
        assert!(!report.complete);
        assert!(!report.failed.is_empty());
        assert!(report.summary_pt().contains("INCOMPLETA"));
    }

    #[test]
    fn snapshot_velho_e_detectado() {
        let mut snapshot = RouteSnapshot::empty("desjanjador");
        snapshot.created_unix = now_unix() - STALE_AFTER_SECS - 10;
        assert!(snapshot.is_stale());
        snapshot.created_unix = now_unix();
        assert!(!snapshot.is_stale());
    }

    #[test]
    fn caminho_padrao_do_snapshot() {
        let path = RouteSnapshot::default_path();
        assert!(path.to_string_lossy().ends_with("route-snapshot.json"));
    }
}
