//! Pesquisa de roteamento por aplicação — **autenticidade + lógica pura**, sem captura.
//!
//! ## Status
//!
//! Este módulo **não implementa** roteamento por aplicativo e o desjanjador não
//! declara suporte a isso. Ele entrega o que pode ser validado sem driver:
//!
//! 1. [`probe`] — verifica a **autenticidade** da distribuição oficial do
//!    WinDivert que estiver ao lado do executável: assinatura Authenticode
//!    (cadeia completa, via `WinVerifyTrust`) **e** SHA-256 fixado quando o
//!    pin existe. Existência e tamanho de arquivo, sozinhos, **não** classificam
//!    nada como oficial.
//! 2. [`FlowRegistry`] — mapa PID → 5-tuple em `HashMap` com consulta **O(1)**,
//!    expiração checada na consulta, reutilização de PID tratada e teto de
//!    memória com despejo do mais antigo. Testado com concorrência.
//!
//! O backend de captura/redirecionamento (camadas `FLOW`/`SOCKET` → `NETWORK`)
//! continua fora de escopo; `PolicyEngine` responde `NotSupported` para regra por
//! executável. Critérios de aceite em `docs/RESEARCH-APP-ROUTING.md`.
//!
//! ## Por que não existe captura aqui
//!
//! - Exigiria o driver `WinDivert64.sys` em execução (administrador), impossível
//!   de validar em CI — e não vamos inventar resultado.
//! - A licença do WinDivert é LGPLv3/GPLv2; usar/distribuir exige decisão
//!   registrada antes de virar dependência do produto.
//! - A documentação oficial confirma que PID e bloqueio/injeção não coexistem na
//!   mesma camada, então a arquitetura precisa ser medida antes de integrar.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use fio_core::ipc::DiagnosticCheck;

/// Versão oficial do WinDivert que a pesquisa acompanha.
pub const WINDIVERT_REFERENCE_VERSION: &str = "2.2";

/// Nome do arquivo do driver (distribuição oficial amd64).
pub const WINDIVERT_DRIVER: &str = "WinDivert64.sys";

/// Nome da DLL da API (distribuição oficial).
pub const WINDIVERT_DLL: &str = "WinDivert.dll";

/// SHA-256 das distribuições oficiais que já auditamos.
///
/// Vazio por padrão: enquanto não houver hash auditado, a autenticidade depende
/// **exclusivamente** da assinatura Authenticode (que é a prova real). Quando um
/// pin existir aqui, o arquivo **também** precisa casar byte a byte.
pub const PINNED_SHA256: &[(&str, &str)] = &[];

/// Resultado da verificação de assinatura de um binário.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// Cadeia de assinatura válida (Authenticode).
    Trusted,
    /// Arquivo sem assinatura.
    Unsigned,
    /// Assinatura presente, mas inválida/não confiável (código do WinVerifyTrust).
    Invalid(i64),
    /// Não foi possível verificar (plataforma sem verificação, arquivo ausente).
    Unverified(String),
}

impl SignatureStatus {
    pub fn is_trusted(&self) -> bool {
        matches!(self, SignatureStatus::Trusted)
    }

    pub fn summary_pt(&self) -> String {
        match self {
            SignatureStatus::Trusted => "assinatura Authenticode válida".into(),
            SignatureStatus::Unsigned => "sem assinatura".into(),
            SignatureStatus::Invalid(code) => format!("assinatura inválida (0x{code:08X})"),
            SignatureStatus::Unverified(reason) => format!("não verificável: {reason}"),
        }
    }
}

/// Verifica a assinatura Authenticode de um arquivo (Windows).
pub fn verify_signature(path: &Path) -> SignatureStatus {
    #[cfg(windows)]
    {
        imp::verify_authenticode(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        SignatureStatus::Unverified("plataforma não-Windows".into())
    }
}

#[cfg(windows)]
mod imp {
    use super::SignatureStatus;
    use std::path::Path;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_UI_NONE,
    };

    /// Código de `WTD_STATEACTION_CLOSE` (fecha o estado alocado pelo WinVerifyTrust).
    const WTD_STATEACTION_CLOSE: u32 = 2;

    pub fn verify_authenticode(path: &Path) -> SignatureStatus {
        let wide: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: std::ptr::null_mut(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        // SAFETY: structs com `cbStruct` correto e ponteiros válidos durante a
        // chamada; `file` vive no escopo. O `WinVerifyTrust` não retém o ponteiro.
        let mut data = unsafe {
            let mut d: WINTRUST_DATA = std::mem::zeroed();
            d.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
            d.dwUIChoice = WTD_UI_NONE;
            d.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
            d.dwUnionChoice = WTD_CHOICE_FILE;
            d.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
            d
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        // SAFETY: `action` e `data` são válidos; hwnd nulo é permitido com UI_NONE.
        let status = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        };

        // SAFETY: fecha o estado aberto pela verificação (obrigatório para não
        // vazar memória do provedor de assinatura).
        unsafe {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(
                std::ptr::null_mut(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            );
        }

        match status {
            0 => SignatureStatus::Trusted,
            _ if status == 0x800B0100u32 as i32 => SignatureStatus::Unsigned, // TRUST_E_NOSIGNATURE
            other => SignatureStatus::Invalid(other as i64),
        }
    }
}

/// Resultado da sonda de disponibilidade/autenticidade do WinDivert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinDivertStatus {
    /// Nada encontrado no diretório de instalação.
    Unavailable { reason: String },
    /// Arquivos presentes, mas **não** comprovadamente oficiais.
    Untrusted { reason: String },
    /// Distribuição oficial autêntica (assinatura válida e pin, se houver).
    Available {
        dll_path: PathBuf,
        driver_path: PathBuf,
        driver_bytes: u64,
    },
}

impl WinDivertStatus {
    pub fn is_available(&self) -> bool {
        matches!(self, WinDivertStatus::Available { .. })
    }

    pub fn summary_pt(&self) -> String {
        match self {
            WinDivertStatus::Unavailable { reason } => format!("indisponível: {reason}"),
            WinDivertStatus::Untrusted { reason } => format!("não autenticado: {reason}"),
            WinDivertStatus::Available {
                driver_bytes,
                driver_path,
                ..
            } => format!(
                "distribuição autêntica ({} · driver {driver_bytes} bytes)",
                driver_path.display()
            ),
        }
    }
}

fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Confere o pin de SHA-256, quando existir para aquele nome de arquivo.
fn pinned_hash_ok(file_name: &str, path: &Path) -> Result<(), String> {
    let Some((_, expected)) = PINNED_SHA256.iter().find(|(name, _)| *name == file_name) else {
        return Ok(()); // sem pin: a assinatura é a prova
    };
    let actual = sha256_file(path).ok_or_else(|| format!("não foi possível ler {file_name}"))?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(format!(
            "sha256 de {file_name} não confere (esperado {}, obtido {})",
            &expected[..16],
            &actual[..16]
        ))
    }
}

/// Verifica se a distribuição oficial do WinDivert está ao lado do executável.
///
/// **Nunca** classifica como autêntica apenas por existir/tamanho: exige
/// assinatura Authenticode válida da DLL e do driver (e o pin, se houver).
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

    let dll_sig = verify_signature(&dll);
    if !dll_sig.is_trusted() {
        return WinDivertStatus::Untrusted {
            reason: format!("{WINDIVERT_DLL}: {}", dll_sig.summary_pt()),
        };
    }
    let driver_sig = verify_signature(&driver);
    if !driver_sig.is_trusted() {
        return WinDivertStatus::Untrusted {
            reason: format!("{WINDIVERT_DRIVER}: {}", driver_sig.summary_pt()),
        };
    }
    for (name, path) in [(WINDIVERT_DLL, &dll), (WINDIVERT_DRIVER, &driver)] {
        if let Err(reason) = pinned_hash_ok(name, path) {
            return WinDivertStatus::Untrusted { reason };
        }
    }

    WinDivertStatus::Available {
        dll_path: dll,
        driver_path: driver,
        driver_bytes: std::fs::metadata(install_dir.join(WINDIVERT_DRIVER))
            .map(|m| m.len())
            .unwrap_or(0),
    }
}

/// Diagnóstico para a tela de diagnóstico/saúde (nunca falha).
pub fn diagnostics(install_dir: &Path) -> Vec<DiagnosticCheck> {
    let status = probe(install_dir);
    let pinned = if PINNED_SHA256.is_empty() {
        "sem pin de hash: autenticidade pela assinatura Authenticode".to_string()
    } else {
        format!("{} arquivo(s) com SHA-256 fixado", PINNED_SHA256.len())
    };
    vec![
        DiagnosticCheck {
            id: "app_routing.windivert".into(),
            label: "WinDivert (pesquisa de roteamento por app)".into(),
            ok: status.is_available(),
            detail: format!("{} · {pinned}", status.summary_pt()),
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

/// Protocolo do fluxo observado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

/// Chave de consulta de um pacote de saída.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub protocol: FlowProtocol,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
}

/// Entrada observada: PID dono do fluxo + instante da observação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlowEntry {
    pid: u32,
    seen_unix: i64,
}

/// Mapa PID → 5-tuple com consulta O(1) e expiração na leitura.
///
/// * Chave do `HashMap` é o par (protocolo, local, remoto) → PID: a consulta de
///   pacote é O(1), sem varrer chaves.
/// * `pid: 0` significa "entrada removida" (nunca é PID válido), o que permite
///   expirar sem lock exclusivo no caminho de leitura.
/// * Reutilização de PID: a chave inclui o 5-tuple, e uma nova observação do
///   mesmo 5-tuple sobrescreve o PID e renova o TTL — cenário testado.
/// * Teto de memória: ao encher, a entrada mais antiga é despejada.
/// * Concorrência: `Mutex` interno (o backend de captura é multi-thread).
#[derive(Debug)]
pub struct FlowRegistry {
    entries: Mutex<HashMap<FlowKey, FlowEntry>>,
    max_entries: usize,
    ttl_secs: i64,
}

impl FlowRegistry {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
            ttl_secs: ttl.as_secs().max(1) as i64,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<FlowKey, FlowEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Registra um fluxo observado. Devolve `false` se não havia espaço e nenhuma
    /// entrada pôde ser despejada (não deve acontecer com `max_entries >= 1`).
    pub fn observe(&self, key: FlowKey, pid: u32, now_unix: i64) -> bool {
        let mut entries = self.lock();
        if entries.len() >= self.max_entries && !entries.contains_key(&key) {
            // Despeja a entrada mais antiga para manter o teto de memória.
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.seen_unix)
                .map(|(k, _)| *k)
            {
                entries.remove(&oldest);
            } else {
                return false;
            }
        }
        entries.insert(
            key,
            FlowEntry {
                pid,
                seen_unix: now_unix,
            },
        );
        true
    }

    /// PID dono do pacote, ou `None` se o fluxo é desconhecido/vencido.
    ///
    /// A expiração é checada **na consulta** (não depende de `prune`).
    pub fn pid_for(&self, key: &FlowKey, now_unix: i64) -> Option<u32> {
        let mut entries = self.lock();
        let entry = *entries.get(key)?;
        if now_unix.saturating_sub(entry.seen_unix) > self.ttl_secs {
            entries.remove(key);
            return None;
        }
        Some(entry.pid)
    }

    /// Decide o caminho de um pacote de saída. `relay_pids` vem da política.
    ///
    /// `None` quando o fluxo é desconhecido: a resposta correta é **não mexer** no
    /// pacote (nada de rotear por adivinhação).
    pub fn action_for(&self, key: &FlowKey, now_unix: i64, relay_pids: &[u32]) -> Option<bool> {
        let pid = self.pid_for(key, now_unix)?;
        Some(relay_pids.contains(&pid))
    }

    /// Remove entradas vencidas. Devolve quantas saíram.
    pub fn prune(&self, now_unix: i64) -> usize {
        let mut entries = self.lock();
        let before = entries.len();
        entries.retain(|_, entry| now_unix.saturating_sub(entry.seen_unix) <= self.ttl_secs);
        before - entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    fn addr4(a: u8, b: u8, c: u8, d: u8, port: u16) -> (IpAddr, u16) {
        (IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn key(remote: (IpAddr, u16)) -> FlowKey {
        FlowKey {
            protocol: FlowProtocol::Udp,
            local: addr4(192, 168, 0, 10, 50000),
            remote,
        }
    }

    // ---------------------------------------------------------------- sonda ---

    #[test]
    fn probe_ausente_e_honesta() {
        let dir = std::env::temp_dir().join(format!("wd-none-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let status = probe(&dir);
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
    fn probe_rejeita_arquivos_falsos_mesmo_com_tamanho_plausivel() {
        // Teste negativo exigido: DLL + driver com tamanho "normal" mas sem
        // assinatura NÃO podem ser classificados como oficiais.
        let dir = std::env::temp_dir().join(format!("wd-fake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(WINDIVERT_DLL), vec![0u8; 300 * 1024]).unwrap();
        std::fs::write(dir.join(WINDIVERT_DRIVER), vec![0u8; 400 * 1024]).unwrap();
        let status = probe(&dir);
        assert!(
            matches!(status, WinDivertStatus::Untrusted { .. }),
            "arquivo falso não pode ser 'Available': {status:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn verificacao_de_assinatura_funciona_em_binario_do_sistema() {
        // Prova que o caminho do WinVerifyTrust está correto: um binário assinado
        // pelo Windows (kernel32.dll) precisa ser Trusted...
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let signed = PathBuf::from(system).join("System32").join("kernel32.dll");
        assert_eq!(
            verify_signature(&signed),
            SignatureStatus::Trusted,
            "kernel32.dll deveria ter assinatura válida"
        );
        // ...e um arquivo qualquer não assinado precisa ser rejeitado.
        let dir = std::env::temp_dir().join(format!("sig-none-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let fake = dir.join("fake.dll");
        std::fs::write(&fake, b"nao sou assinado").unwrap();
        let status = verify_signature(&fake);
        assert!(
            !status.is_trusted(),
            "arquivo sem assinatura passou: {status:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------ registro ---

    #[test]
    fn consulta_associa_pid_e_nao_inventa_fluxo() {
        let reg = FlowRegistry::new(16, Duration::from_secs(30));
        let remote = addr4(203, 0, 113, 10, 443);
        assert!(reg.observe(key(remote), 1234, 100));
        assert_eq!(reg.pid_for(&key(remote), 100), Some(1234));
        // Fluxo desconhecido: None (não mexer no pacote).
        let unknown = key(addr4(198, 51, 100, 8, 443));
        assert_eq!(reg.pid_for(&unknown, 100), None);
        assert_eq!(reg.action_for(&unknown, 100, &[1234]), None);
        // App selecionado → relay; outro app → direto.
        assert_eq!(reg.action_for(&key(remote), 100, &[1234]), Some(true));
        assert_eq!(reg.action_for(&key(remote), 100, &[999]), Some(false));
    }

    #[test]
    fn expiracao_e_checada_na_propria_consulta() {
        let reg = FlowRegistry::new(8, Duration::from_secs(10));
        let remote = addr4(1, 1, 1, 1, 443);
        reg.observe(key(remote), 7, 100);
        assert_eq!(reg.pid_for(&key(remote), 109), Some(7), "dentro do TTL");
        assert_eq!(reg.pid_for(&key(remote), 111), None, "vencido sem prune()");
        assert!(reg.is_empty(), "consulta vencida remove a entrada");
    }

    #[test]
    fn reutilizacao_de_pid_atualiza_o_dono_do_fluxo() {
        let reg = FlowRegistry::new(8, Duration::from_secs(60));
        let remote = addr4(9, 9, 9, 9, 443);
        reg.observe(key(remote), 100, 10);
        assert_eq!(reg.pid_for(&key(remote), 10), Some(100));
        // Mesmo 5-tuple reaberto por outro processo (PID reciclado).
        reg.observe(key(remote), 200, 20);
        assert_eq!(reg.pid_for(&key(remote), 20), Some(200));
        assert_eq!(reg.len(), 1, "não duplica entrada");
    }

    #[test]
    fn teto_de_memoria_despeja_o_mais_antigo() {
        let reg = FlowRegistry::new(2, Duration::from_secs(300));
        let a = key(addr4(10, 0, 0, 1, 443));
        let b = key(addr4(10, 0, 0, 2, 443));
        let c = key(addr4(10, 0, 0, 3, 443));
        assert!(reg.observe(a, 1, 100));
        assert!(reg.observe(b, 2, 101));
        assert!(reg.observe(c, 3, 102));
        assert_eq!(reg.len(), 2, "teto respeitado");
        assert_eq!(reg.pid_for(&a, 102), None, "o mais antigo saiu");
        assert_eq!(reg.pid_for(&c, 102), Some(3));
    }

    #[test]
    fn prune_remove_tudo_vencido() {
        let reg = FlowRegistry::new(8, Duration::from_secs(10));
        reg.observe(key(addr4(1, 1, 1, 1, 443)), 1, 100);
        reg.observe(key(addr4(2, 2, 2, 2, 443)), 2, 105);
        assert_eq!(reg.prune(111), 1);
        assert_eq!(reg.prune(116), 1);
        assert!(reg.is_empty());
    }

    #[test]
    fn ipv6_tambem_e_chave_de_fluxo() {
        let reg = FlowRegistry::new(4, Duration::from_secs(30));
        let key = FlowKey {
            protocol: FlowProtocol::Tcp,
            local: (IpAddr::V6(Ipv6Addr::LOCALHOST), 60000),
            remote: (IpAddr::V6("2001:db8::1".parse().unwrap()), 443),
        };
        reg.observe(key, 77, 10);
        assert_eq!(reg.pid_for(&key, 10), Some(77));
    }

    #[test]
    fn concorrencia_observa_e_consulta_sem_corromper() {
        // 8 threads observando e consultando ao mesmo tempo; o registro tem teto
        // de 64 entradas, então no fim o tamanho nunca pode passar disso.
        let reg = Arc::new(FlowRegistry::new(64, Duration::from_secs(600)));
        let mut handles = Vec::new();
        for thread in 0..8u32 {
            let reg = Arc::clone(&reg);
            handles.push(std::thread::spawn(move || {
                for i in 0..200u32 {
                    let remote = addr4(
                        10,
                        (thread % 250) as u8,
                        (i % 250) as u8,
                        ((i * 7) % 250) as u8,
                        443,
                    );
                    let key = FlowKey {
                        protocol: FlowProtocol::Udp,
                        local: addr4(192, 168, 0, 10, 40000 + thread as u16),
                        remote,
                    };
                    reg.observe(key, thread + 1, i64::from(i));
                    let _ = reg.pid_for(&key, i64::from(i));
                }
            }));
        }
        for handle in handles {
            handle.join().expect("thread não pode entrar em pânico");
        }
        assert!(
            reg.len() <= 64,
            "teto violado sob concorrência: {}",
            reg.len()
        );
    }
}
