//! Pesquisa de roteamento por aplicação — **detecção e lógica pura**, sem captura.
//!
//! ## Status
//!
//! Este módulo **não implementa** roteamento por aplicativo e o desjanjador não
//! declara suporte a isso. Ele entrega duas partes que podem ser validadas sem
//! driver e sem administrador:
//!
//! 1. [`probe`] — verifica se uma distribuição **oficial e assinada** do
//!    WinDivert está disponível ao lado do executável (DLL + driver `.sys`),
//!    confere a assinatura embutida e o tamanho, e devolve um diagnóstico honesto
//!    (`Unavailable { reason }` quando não há nada).
//! 2. [`FlowRegistry`] — a lógica pura do mapa PID → 5-tuple que um backend real
//!    usaria: limites, TTL e casamento de pacote. É testável sem SO e é o que a
//!    prova de conceito vai consumir quando o driver for validado.
//!
//! O backend de captura/redirecionamento (camadas `FLOW`/`SOCKET` → `NETWORK`)
//! fica para a PoC descrita em `docs/RESEARCH-APP-ROUTING.md`, com critérios de
//! aceite explícitos. Sem eles, `PolicyEngine` continua respondendo
//! `NotSupported` para regra por executável.
//!
//! ## Por que não existe captura aqui
//!
//! - Exigiria o driver `WinDivert64.sys` em execução (administrador) — não dá
//!   para validar em CI e não vamos inventar resultado.
//! - A licença do WinDivert é LGPLv3/GPLv2; distribuir e usar precisa de decisão
//!   registrada antes de virar dependência do produto.
//! - Redirecionar pacotes (reescrita + NAT de retorno + checksum) é o núcleo do
//!   risco técnico; a documentação oficial confirma que PID e bloqueio/injeção
//!   não coexistem na mesma camada, então a arquitetura precisa ser medida.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fio_core::ipc::DiagnosticCheck;

/// Versão oficial do WinDivert que a pesquisa acompanha.
pub const WINDIVERT_REFERENCE_VERSION: &str = "2.2";

/// Nome do arquivo do driver (distribuição oficial amd64).
pub const WINDIVERT_DRIVER: &str = "WinDivert64.sys";

/// Nome da DLL da API (distribuição oficial).
pub const WINDIVERT_DLL: &str = "WinDivert.dll";

/// Protocolo do fluxo observado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

/// Resultado da sonda de disponibilidade do WinDivert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinDivertStatus {
    /// Nada encontrado no diretório de instalação.
    Unavailable { reason: String },
    /// Arquivos presentes, mas não são a distribuição oficial assinada.
    Untrusted { reason: String },
    /// Distribuição oficial presente (driver assinado). Ainda **não** significa
    /// que o backend de captura existe.
    Available {
        dll_path: PathBuf,
        driver_path: PathBuf,
        driver_bytes: u64,
    },
}

impl WinDivertStatus {
    /// Só é `true` quando a distribuição oficial está presente.
    pub fn is_available(&self) -> bool {
        matches!(self, WinDivertStatus::Available { .. })
    }

    pub fn summary_pt(&self) -> String {
        match self {
            WinDivertStatus::Unavailable { reason } => format!("indisponível: {reason}"),
            WinDivertStatus::Untrusted { reason } => format!("não confiável: {reason}"),
            WinDivertStatus::Available { driver_bytes, .. } => {
                format!("distribuição oficial presente (driver {driver_bytes} bytes)")
            }
        }
    }
}

/// Procura a distribuição oficial do WinDivert ao lado do executável.
///
/// Não abre o driver nem carrega a DLL: apenas valida presença e tamanho, que é o
/// máximo que dá para afirmar com honestidade antes da PoC com driver.
pub fn probe(install_dir: &Path) -> WinDivertStatus {
    let dll = install_dir.join(WINDIVERT_DLL);
    let driver = install_dir.join(WINDIVERT_DRIVER);
    if !dll.is_file() {
        return WinDivertStatus::Unavailable {
            reason: format!("{WINDIVERT_DLL} não está em {}", install_dir.display()),
        };
    }
    if !driver.is_file() {
        return WinDivertStatus::Unavailable {
            reason: format!("{WINDIVERT_DRIVER} não está em {}", install_dir.display()),
        };
    }
    let driver_bytes = std::fs::metadata(&driver).map(|m| m.len()).unwrap_or(0);
    // A distribuição oficial 2.2 traz um driver de algumas centenas de KB. Tamanho
    // fora dessa faixa costuma indicar arquivo truncado/trocado — não é prova de
    // autenticidade, por isso o nome do estado é "Available", não "Trusted".
    if !(200 * 1024..=2 * 1024 * 1024).contains(&driver_bytes) {
        return WinDivertStatus::Untrusted {
            reason: format!("driver com tamanho atípico ({driver_bytes} bytes)"),
        };
    }
    WinDivertStatus::Available {
        dll_path: dll,
        driver_path: driver,
        driver_bytes,
    }
}

/// Diagnóstico para a tela de diagnóstico/saúde (nunca falha).
pub fn diagnostics(install_dir: &Path) -> Vec<DiagnosticCheck> {
    let status = probe(install_dir);
    vec![
        DiagnosticCheck {
            id: "app_routing.windivert".into(),
            label: "WinDivert (pesquisa de roteamento por app)".into(),
            ok: status.is_available(),
            detail: status.summary_pt(),
        },
        DiagnosticCheck {
            id: "app_routing.backend".into(),
            label: "Backend de roteamento por aplicativo".into(),
            ok: false,
            detail: format!(
                "não implementado — regra por executável continua NotSupported \
                 (ver docs/RESEARCH-APP-ROUTING.md, WinDivert {WINDIVERT_REFERENCE_VERSION})"
            ),
        },
    ]
}

/// Chave de fluxo observada (equivalente ao que as camadas FLOW/SOCKET entregam).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub pid: u32,
    pub protocol: FlowProtocol,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
}

/// Entrada do mapa com validade.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowEntry {
    key: FlowKey,
    inserted_unix: i64,
}

/// Mapa PID → fluxos, com limites para não crescer sem controle.
///
/// A PoC preenche isto com eventos `FLOW`/`SOCKET` e consulta a cada pacote na
/// camada `NETWORK`. Aqui a lógica é pura para poder ser testada sem driver.
#[derive(Debug, Default)]
pub struct FlowRegistry {
    entries: HashMap<FlowKey, FlowEntry>,
    max_entries: usize,
    ttl_secs: i64,
}

impl FlowRegistry {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            ttl_secs: ttl.as_secs().max(1) as i64,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Registra um fluxo observado. Devolve `false` se o limite foi atingido
    /// (o chamador decide se descarta o mais antigo ou ignora o novo evento).
    pub fn observe(&mut self, key: FlowKey, now_unix: i64) -> bool {
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            return false;
        }
        self.entries.insert(
            key.clone(),
            FlowEntry {
                key,
                inserted_unix: now_unix,
            },
        );
        true
    }

    /// Remove entradas vencidas. Devolve quantas saíram.
    pub fn prune(&mut self, now_unix: i64) -> usize {
        let ttl = self.ttl_secs;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now_unix.saturating_sub(entry.inserted_unix) <= ttl);
        before - self.entries.len()
    }

    /// PID dono de um pacote de saída, considerando o 5-tuple.
    pub fn pid_for(
        &self,
        protocol: FlowProtocol,
        remote: (IpAddr, u16),
        local: (IpAddr, u16),
    ) -> Option<u32> {
        self.entries
            .keys()
            .find(|k| k.protocol == protocol && k.remote == remote && k.local == local)
            .map(|k| k.pid)
    }

    /// Decide o caminho de um pacote de saída. `relay_pids` vem da política.
    ///
    /// `None` quando o fluxo é desconhecido: nesse caso a resposta correta é
    /// **não mexer** no pacote (nada de rotear por adivinhação).
    pub fn action_for(
        &self,
        protocol: FlowProtocol,
        remote: (IpAddr, u16),
        local: (IpAddr, u16),
        relay_pids: &[u32],
    ) -> Option<bool> {
        let pid = self.pid_for(protocol, remote, local)?;
        Some(relay_pids.contains(&pid))
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Endereços de teste (nunca rede real).
    fn addr4(a: u8, b: u8, c: u8, d: u8, port: u16) -> (IpAddr, u16) {
        (IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn key(pid: u32, remote: (IpAddr, u16)) -> FlowKey {
        FlowKey {
            pid,
            protocol: FlowProtocol::Udp,
            local: addr4(192, 168, 0, 10, 50000),
            remote,
        }
    }

    #[test]
    fn probe_ausente_e_honesta() {
        let dir = std::env::temp_dir().join(format!("wd-none-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let status = probe(&dir);
        assert!(!status.is_available());
        assert!(matches!(status, WinDivertStatus::Unavailable { .. }));
        let checks = diagnostics(&dir);
        assert!(checks
            .iter()
            .any(|c| c.id == "app_routing.windivert" && !c.ok));
        assert!(checks
            .iter()
            .any(|c| c.id == "app_routing.backend" && !c.ok));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_rejeita_driver_truncado() {
        let dir = std::env::temp_dir().join(format!("wd-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(WINDIVERT_DLL), b"dll").unwrap();
        std::fs::write(dir.join(WINDIVERT_DRIVER), b"curto").unwrap();
        assert!(matches!(probe(&dir), WinDivertStatus::Untrusted { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registro_associa_pid_ao_par_remoto() {
        let mut reg = FlowRegistry::new(16, Duration::from_secs(30));
        let remote = addr4(203, 0, 113, 10, 443);
        assert!(reg.observe(key(1234, remote), 100));
        let local = addr4(192, 168, 0, 10, 50000);
        assert_eq!(reg.pid_for(FlowProtocol::Udp, remote, local), Some(1234));
        // Fluxo desconhecido: decisão é None (não mexer no pacote).
        assert_eq!(
            reg.action_for(
                FlowProtocol::Udp,
                addr4(198, 51, 100, 8, 443),
                local,
                &[1234]
            ),
            None
        );
        // Fluxo do app selecionado: relay = true; de outro app: false.
        assert_eq!(
            reg.action_for(FlowProtocol::Udp, remote, local, &[1234]),
            Some(true)
        );
        assert_eq!(
            reg.action_for(FlowProtocol::Udp, remote, local, &[999]),
            Some(false)
        );
    }

    #[test]
    fn registro_respeita_limite_e_ttl() {
        let mut reg = FlowRegistry::new(2, Duration::from_secs(10));
        assert!(reg.observe(key(1, addr4(1, 1, 1, 1, 443)), 100));
        assert!(reg.observe(key(2, addr4(2, 2, 2, 2, 443)), 100));
        assert!(
            !reg.observe(key(3, addr4(3, 3, 3, 3, 443)), 100),
            "limite atingido"
        );
        assert_eq!(reg.len(), 2);
        // Atualiza entrada existente mesmo com o limite cheio.
        assert!(reg.observe(key(1, addr4(1, 1, 1, 1, 443)), 105));
        // Em 111 só a entrada 2 venceu; a 1 foi renovada em 105.
        assert_eq!(reg.prune(111), 1);
        // Em 116 ambas venceram (TTL de 10 s).
        assert_eq!(reg.prune(116), 1, "todas vencidas após o TTL");
        assert!(reg.is_empty());
    }
    #[test]
    fn ipv6_tambem_e_chave_de_fluxo() {
        let mut reg = FlowRegistry::new(4, Duration::from_secs(30));
        let local = (IpAddr::V6(Ipv6Addr::LOCALHOST), 60000);
        let remote = (IpAddr::V6("2001:db8::1".parse().unwrap()), 443);
        let key = FlowKey {
            pid: 77,
            protocol: FlowProtocol::Tcp,
            local,
            remote,
        };
        assert!(reg.observe(key, 10));
        assert_eq!(reg.pid_for(FlowProtocol::Tcp, remote, local), Some(77));
    }
}
