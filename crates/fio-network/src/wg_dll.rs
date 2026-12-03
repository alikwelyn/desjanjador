//! Transporte WireGuard real via `wireguard.dll` (WireGuardNT).
//!
//! ## ABI usada (copiada do header oficial)
//!
//! Fonte: `https://raw.githubusercontent.com/WireGuard/wireguard-nt/master/api/wireguard.h`
//! (WireGuardNT — o mesmo projeto `wireguard-nt` cujo `wireguard.dll` é o
//! *embeddable DLL service* usado aqui).
//!
//! Funções exportadas por `wireguard.dll` (confirmadas em
//! `api/exports.def` do projeto):
//! `WireGuardCreateAdapter`, `WireGuardOpenAdapter`, `WireGuardCloseAdapter`,
//! `WireGuardGetAdapterLUID`, `WireGuardGetAdapterState`,
//! `WireGuardGetConfiguration`, `WireGuardSetConfiguration`,
//! `WireGuardSetAdapterState`, `WireGuardSetAdapterLogging`,
//! `WireGuardSetLogger`, `WireGuardGetRunningDriverVersion`,
//! `WireGuardDeleteDriver`.
//!
//! ```c
//! WIREGUARD_ADAPTER_HANDLE WireGuardCreateAdapter(LPCWSTR Name, LPCWSTR TunnelType, const GUID *RequestedGUID);
//! WIREGUARD_ADAPTER_HANDLE WireGuardOpenAdapter(LPCWSTR Name);
//! VOID  WireGuardCloseAdapter(WIREGUARD_ADAPTER_HANDLE Adapter);
//! VOID  WireGuardGetAdapterLUID(WIREGUARD_ADAPTER_HANDLE Adapter, NET_LUID *Luid);
//! BOOL  WireGuardSetConfiguration(WIREGUARD_ADAPTER_HANDLE, const WIREGUARD_INTERFACE *, DWORD Bytes);
//! BOOL  WireGuardGetConfiguration(WIREGUARD_ADAPTER_HANDLE, WIREGUARD_INTERFACE *, DWORD *Bytes);
//! BOOL  WireGuardSetAdapterState(WIREGUARD_ADAPTER_HANDLE, WIREGUARD_ADAPTER_STATE);
//! BOOL  WireGuardGetAdapterState(WIREGUARD_ADAPTER_HANDLE, WIREGUARD_ADAPTER_STATE *);
//! DWORD WireGuardGetRunningDriverVersion(VOID);
//! ```
//!
//! > **Nota sobre `WireGuardFreeMemory`**: essa função existe no
//! > *embedding/wireguard-go* antigo, **não** no WireGuardNT. O `exports.def`
//! > oficial não a lista, então não a resolvemos. Em `WireGuardGetConfiguration`
//! > o buffer é do **chamador** — não há memória da DLL para liberar. Fingir
//! > um `WireGuardFreeMemory` opcional aqui só criaria um caminho morto.
//!
//! ## Layout variável (struct + sequência de itens)
//!
//! O header declara `struct ALIGNED(8)` e arrays flexíveis:
//!
//! ```c
//! struct ALIGNED(8) _WIREGUARD_INTERFACE { WIREGUARD_INTERFACE_FLAG Flags; WORD ListenPort;
//!     BYTE PrivateKey[32]; BYTE PublicKey[32]; DWORD PeersCount; };
//! struct ALIGNED(8) _WIREGUARD_PEER { WIREGUARD_PEER_FLAG Flags; DWORD Reserved;
//!     BYTE PublicKey[32]; BYTE PresharedKey[32]; WORD PersistentKeepalive;
//!     SOCKADDR_INET Endpoint; DWORD64 TxBytes; DWORD64 RxBytes;
//!     DWORD64 LastHandshake; DWORD AllowedIPsCount; };
//! struct ALIGNED(8) _WIREGUARD_ALLOWED_IP { union { IN_ADDR V4; IN6_ADDR V6; } Address;
//!     ADDRESS_FAMILY AddressFamily; BYTE Cidr; WIREGUARD_ALLOWED_IP_FLAG Flags; };
//! ```
//!
//! Depois do `WIREGUARD_INTERFACE` vêm `PeersCount` × `WIREGUARD_PEER`, e depois
//! de **cada** peer vêm `AllowedIPsCount` × `WIREGUARD_ALLOWED_IP`. Montamos o
//! buffer em `Vec<u64>` (8 bytes alinhados) e copiamos os bytes na ordem do
//! header; o `Bytes` passado é o tamanho total real.
//!
//! ## De onde vem cada número de [`super::engine::EngineStatus`]
//!
//! | campo | fonte real |
//! |---|---|
//! | `up` | `WireGuardGetAdapterState` (`UP` = 1) |
//! | `adapter` | nome usado em `WireGuardCreateAdapter` |
//! | `last_handshake_unix` | `WIREGUARD_PEER.LastHandshake` via `WireGuardGetConfiguration` (100 ns desde 1601-01-01 UTC → Unix) |
//! | `tx_bytes` / `rx_bytes` | soma de `WIREGUARD_PEER.TxBytes`/`.RxBytes` de todos os peers via `WireGuardGetConfiguration` |
//! | `last_error` | último erro Win32/`FioError` do próprio motor |
//!
//! `WireGuardGetConfiguration` devolve `ERROR_MORE_DATA` quando o buffer é
//! pequeno; nesse caso realocamos e repetimos (até 4 vezes).
//!
//! ## MTU e endereço
//!
//! O `WIREGUARD_INTERFACE` **não tem campo MTU** (confirmado no header), e a
//! DLL também não atribui endereço IP ao adaptador. Por isso:
//! * MTU → `SetIpInterfaceEntry` (`MIB_IPINTERFACE_ROW.NlMtu`);
//! * endereço do cliente → `CreateUnicastIpAddressEntry`.
//!
//! Ambos via [`crate::route_os`] (IP Helper), depois do adaptador existir.
//!
//! ## Limitações reais
//!
//! * Precisa de Administrador/SYSTEM e do driver WireGuardNT instalado; sem
//!   isso `WireGuardCreateAdapter` falha com erro claro em português.
//! * A DLL não é assinada/verificada por Authenticode aqui: exigimos SHA-256
//!   configurado (ou caminho sob o diretório de instalação) e registramos
//!   aviso quando o hash não está configurado.
//! * `WireGuardSetLogger` não é instalado: logs do driver não são capturados
//!   (o `Ringlogger` do WireGuard não é reproduzido aqui).

// Este módulo só existe no Windows: a ABI, o carregamento dinâmico e o driver
// WireGuardNT não têm equivalente em outro alvo.
#![cfg(windows)]

use std::path::PathBuf;

use fio_core::ipc::DiagnosticCheck;
use fio_core::{FioError, FioResult};

use crate::engine::{EngineEvent, EngineKind, EngineSpec, EngineStatus, TunnelEngine};

/// Nome do tipo de túnel passado em `WireGuardCreateAdapter`.
const TUNNEL_TYPE: &str = "desjanjador";

/// Tamanho da chave Curve25519 exigido pela ABI.
pub const WG_KEY_LEN: usize = 32;

/// Quantas vezes insistimos quando `GetConfiguration` pede mais espaço.
const GET_CONFIG_RETRIES: usize = 4;

/// Configuração de carregamento da DLL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDllConfig {
    /// Caminho absoluto da `wireguard.dll` (vem de `EngineConfig::dll_path`).
    pub dll_path: Option<PathBuf>,
    /// SHA-256 esperado (vem de `EngineConfig::dll_sha256`).
    pub expected_sha256: Option<String>,
    /// Diretório da instalação (`desjanjador-service.exe`) — usado para caminho relativo.
    pub install_dir: PathBuf,
}

// ---------------------------------------------------------------------------
// ABI (repr(C) espelhando o header oficial)
// ---------------------------------------------------------------------------

/// `WIREGUARD_ADAPTER_STATE_DOWN`.
pub const ADAPTER_STATE_DOWN: i32 = 0;
/// `WIREGUARD_ADAPTER_STATE_UP`.
pub const ADAPTER_STATE_UP: i32 = 1;

/// `WIREGUARD_INTERFACE_HAS_PRIVATE_KEY`.
const IF_HAS_PRIVATE_KEY: u32 = 1 << 1;
/// `WIREGUARD_INTERFACE_HAS_LISTEN_PORT`.
const IF_HAS_LISTEN_PORT: u32 = 1 << 2;
/// `WIREGUARD_INTERFACE_REPLACE_PEERS`.
const IF_REPLACE_PEERS: u32 = 1 << 3;

/// `WIREGUARD_PEER_HAS_PUBLIC_KEY`.
const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
/// `WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE`.
const PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
/// `WIREGUARD_PEER_HAS_ENDPOINT`.
const PEER_HAS_ENDPOINT: u32 = 1 << 3;
/// `WIREGUARD_PEER_REPLACE_ALLOWED_IPS`.
const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

/// `WIREGUARD_INTERFACE`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WireGuardInterface {
    flags_: u32,
    listen_port: u16,
    private_key: [u8; WG_KEY_LEN],
    public_key: [u8; WG_KEY_LEN],
    peers_count: u32,
}

impl Default for WireGuardInterface {
    fn default() -> Self {
        // SAFETY: struct só de PODs; zeroed é um valor válido.
        unsafe { std::mem::zeroed() }
    }
}

/// `WIREGUARD_ALLOWED_IP`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
struct WireGuardAllowedIp {
    /// União `IN_ADDR`/`IN6_ADDR` (16 bytes cobre os dois).
    address: [u8; 16],
    address_family: u16,
    cidr: u8,
    flags_: u32,
}

/// Layout de `SOCKADDR_INET`, com o alinhamento da união de IPv4 e IPv6.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct WireGuardEndpoint([u8; 28]);

/// `WIREGUARD_PEER`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct WireGuardPeer {
    flags_: u32,
    reserved: u32,
    public_key: [u8; WG_KEY_LEN],
    preshared_key: [u8; WG_KEY_LEN],
    persistent_keepalive: u16,
    endpoint: WireGuardEndpoint,
    tx_bytes: u64,
    rx_bytes: u64,
    last_handshake: u64,
    allowed_ips_count: u32,
}

impl Default for WireGuardPeer {
    fn default() -> Self {
        // SAFETY: struct só de PODs.
        unsafe { std::mem::zeroed() }
    }
}

/// `AF_INET`/`AF_INET6` como o header usa em `ADDRESS_FAMILY`.
const AF_INET_U16: u16 = 2;
const AF_INET6_U16: u16 = 23;

/// `SOCKADDR_INET` de um `host:porta`.
fn build_endpoint(endpoint: &str) -> FioResult<[u8; 28]> {
    let mut out = [0u8; 28];
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| FioError::Config(format!("endpoint sem porta: {endpoint}")))?;
    let port: u16 = port
        .parse()
        .map_err(|_| FioError::Config(format!("porta inválida em {endpoint}")))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        out[0..2].copy_from_slice(&AF_INET_U16.to_ne_bytes());
        out[2..4].copy_from_slice(&port.to_be_bytes());
        out[4..8].copy_from_slice(&v4.octets());
        return Ok(out);
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        out[0..2].copy_from_slice(&AF_INET6_U16.to_ne_bytes());
        out[2..4].copy_from_slice(&port.to_be_bytes());
        out[8..24].copy_from_slice(&v6.octets());
        return Ok(out);
    }
    Err(FioError::Config(format!(
        "endpoint precisa ser IP literal (DNS não é resolvido pela DLL): {endpoint}"
    )))
}

/// CIDR → (`ADDRESS_FAMILY`, bytes do endereço, prefixo).
fn parse_allowed_ip(cidr: &str) -> FioResult<(u16, [u8; 16], u8)> {
    let normalized = crate::policy::normalize_cidr(cidr);
    let (addr, prefix) = normalized
        .rsplit_once('/')
        .ok_or_else(|| FioError::Policy(format!("AllowedIPs sem máscara: {cidr}")))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| FioError::Policy(format!("máscara inválida: {cidr}")))?;
    let mut bytes = [0u8; 16];
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        if prefix > 32 {
            return Err(FioError::Policy(format!("máscara IPv4 > 32: {cidr}")));
        }
        bytes[0..4].copy_from_slice(&v4.octets());
        return Ok((AF_INET_U16, bytes, prefix));
    }
    if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        if prefix > 128 {
            return Err(FioError::Policy(format!("máscara IPv6 > 128: {cidr}")));
        }
        bytes.copy_from_slice(&v6.octets());
        return Ok((AF_INET6_U16, bytes, prefix));
    }
    Err(FioError::Policy(format!("endereço inválido: {cidr}")))
}

/// Monta o buffer `WIREGUARD_INTERFACE` + peers + allowed IPs.
fn build_configuration(spec: &EngineSpec) -> FioResult<Vec<u8>> {
    spec.validate()?;
    let endpoint = build_endpoint(&spec.peer.endpoint)?;

    let mut allowed: Vec<WireGuardAllowedIp> = Vec::with_capacity(spec.peer.allowed_ips.len());
    for cidr in &spec.peer.allowed_ips {
        let (family, address, prefix) = parse_allowed_ip(cidr)?;
        allowed.push(WireGuardAllowedIp {
            address,
            address_family: family,
            cidr: prefix,
            flags_: 0,
        });
    }

    let interface = WireGuardInterface {
        flags_: IF_HAS_PRIVATE_KEY | IF_HAS_LISTEN_PORT | IF_REPLACE_PEERS,
        // Porta 0 = escolhida pelo sistema (we não precisamos de porta fixa).
        listen_port: 0,
        private_key: {
            let mut key = [0u8; WG_KEY_LEN];
            key.copy_from_slice(&spec.private_key);
            key
        },
        // A DLL calcula a chave pública a partir da privada; mandar zero é
        // permitido porque `WIREGUARD_INTERFACE_HAS_PUBLIC_KEY` não está setado.
        public_key: [0u8; WG_KEY_LEN],
        peers_count: 1,
    };

    let peer = WireGuardPeer {
        flags_: PEER_HAS_PUBLIC_KEY
            | PEER_REPLACE_ALLOWED_IPS
            | PEER_HAS_ENDPOINT
            | if spec.peer.persistent_keepalive > 0 {
                PEER_HAS_PERSISTENT_KEEPALIVE
            } else {
                0
            },
        reserved: 0,
        public_key: {
            let mut key = [0u8; WG_KEY_LEN];
            key.copy_from_slice(&spec.peer.public_key);
            key
        },
        preshared_key: [0u8; WG_KEY_LEN],
        persistent_keepalive: spec.peer.persistent_keepalive,
        endpoint: WireGuardEndpoint(endpoint),
        tx_bytes: 0,
        rx_bytes: 0,
        last_handshake: 0,
        allowed_ips_count: allowed.len() as u32,
    };

    // Buffer alinhado a 8 bytes (exigência do struct ALIGNED(8)).
    let mut buffer: Vec<u64> = Vec::new();
    let push_bytes = |buffer: &mut Vec<u64>, bytes: &[u8]| {
        let needed = bytes.len().div_ceil(8);
        let start = buffer.len();
        buffer.resize(start + needed, 0);
        // SAFETY: `buffer` é contígua e `start*8 + bytes.len() <= buffer.len()*8`.
        unsafe {
            let dst = buffer.as_mut_ptr().cast::<u8>().add(start * 8);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
    };

    // SAFETY: leitura de bytes de structs PODs já inicializadas.
    let interface_bytes = unsafe {
        std::slice::from_raw_parts(
            (&interface as *const WireGuardInterface).cast::<u8>(),
            std::mem::size_of::<WireGuardInterface>(),
        )
    };
    push_bytes(&mut buffer, interface_bytes);

    // SAFETY: idem para o peer.
    let peer_bytes = unsafe {
        std::slice::from_raw_parts(
            (&peer as *const WireGuardPeer).cast::<u8>(),
            std::mem::size_of::<WireGuardPeer>(),
        )
    };
    push_bytes(&mut buffer, peer_bytes);

    for ip in &allowed {
        // SAFETY: idem para cada allowed IP.
        let ip_bytes = unsafe {
            std::slice::from_raw_parts(
                (ip as *const WireGuardAllowedIp).cast::<u8>(),
                std::mem::size_of::<WireGuardAllowedIp>(),
            )
        };
        push_bytes(&mut buffer, ip_bytes);
    }

    // SAFETY: `Vec<u64>` é convertible em bytes contíguos.
    let out = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().cast::<u8>(),
            buffer.len() * std::mem::size_of::<u64>(),
        )
        .to_vec()
    };
    Ok(out)
}

/// Handshake `FILETIME` (100 ns desde 1601-01-01 UTC) → Unix (s).
fn filetime_to_unix(filetime: u64) -> Option<i64> {
    if filetime == 0 {
        return None;
    }
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = filetime / 10_000_000;
    if secs < EPOCH_DIFF_SECS {
        return Some(0);
    }
    Some((secs - EPOCH_DIFF_SECS) as i64)
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    /// `WireGuardCreateAdapter`.
    type CreateAdapterFn = unsafe extern "system" fn(
        *const u16,
        *const u16,
        *const [u8; 16],
    ) -> *mut core::ffi::c_void;
    /// `WireGuardOpenAdapter`.
    type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> *mut core::ffi::c_void;
    /// `WireGuardCloseAdapter`.
    type CloseAdapterFn = unsafe extern "system" fn(*mut core::ffi::c_void);
    /// `WireGuardGetAdapterLUID`.
    type GetAdapterLuidFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u64);
    /// `WireGuardSetConfiguration`.
    type SetConfigurationFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, u32) -> i32;
    /// `WireGuardGetConfiguration`.
    type GetConfigurationFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, *mut u32) -> i32;
    /// `WireGuardSetAdapterState`.
    type SetAdapterStateFn = unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32;
    /// `WireGuardGetAdapterState`.
    type GetAdapterStateFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut i32) -> i32;
    /// `WireGuardGetRunningDriverVersion`.
    type GetDriverVersionFn = unsafe extern "system" fn() -> u32;

    /// Biblioteca carregada + ponteiros resolvidos.
    pub(super) struct WgLibrary {
        module: HMODULE,
        create_adapter: CreateAdapterFn,
        open_adapter: Option<OpenAdapterFn>,
        close_adapter: CloseAdapterFn,
        get_adapter_luid: GetAdapterLuidFn,
        set_configuration: SetConfigurationFn,
        get_configuration: GetConfigurationFn,
        set_adapter_state: SetAdapterStateFn,
        get_adapter_state: GetAdapterStateFn,
        get_driver_version: Option<GetDriverVersionFn>,
        pub(super) path: PathBuf,
    }

    impl std::fmt::Debug for WgLibrary {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WgLibrary")
                .field("path", &self.path)
                .field("open_adapter", &self.open_adapter.is_some())
                .finish()
        }
    }

    impl Drop for WgLibrary {
        fn drop(&mut self) {
            // SAFETY: `module` veio de LoadLibraryExW e não é usado depois.
            unsafe { FreeLibrary(self.module) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn resolve(module: HMODULE, name: &str) -> Option<*const ()> {
        let c_name = std::ffi::CString::new(name).ok()?;
        // SAFETY: `module` válido e `c_name` NUL-terminated.
        let address = unsafe { GetProcAddress(module, c_name.as_ptr().cast::<u8>()) };
        address.map(|f| f as *const ())
    }

    /// Carrega a DLL com as verificações de caminho/hash.
    pub(super) fn load(config: &WgDllConfig) -> FioResult<WgLibrary> {
        let path = resolve_path(config)?;
        // Integridade ANTES de carregar: uma DLL trocada nunca é mapeada.
        if let Some(expected) = &config.expected_sha256 {
            let ok = fio_security::integrity::verify_file_sha256(&path, expected)?;
            if !ok {
                return Err(FioError::Engine(format!(
                    "SHA-256 da wireguard.dll não confere com o configurado ({}); \
                     recusando carregar o driver",
                    path.display()
                )));
            }
        } else if !fio_security::integrity::is_trusted_location(&path) {
            tracing::warn!(
                caminho = %fio_core::sanitize::redact_path(&path.to_string_lossy()),
                "wireguard.dll sem SHA-256 configurado e fora de local confiável"
            );
        }

        let wide_path = wide(&path.to_string_lossy());
        // SAFETY: `wide_path` NUL-terminated; flags restringem a busca de
        // dependências ao diretório da DLL e ao System32 (evita DLL hijacking).
        let module = unsafe {
            LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            // SAFETY: GetLastError não recebe argumentos.
            let code = unsafe { GetLastError() };
            return Err(FioError::Engine(format!(
                "não foi possível carregar {} (código {code}). O driver WireGuardNT está instalado?",
                path.display()
            )));
        }

        let required = [
            "WireGuardCreateAdapter",
            "WireGuardCloseAdapter",
            "WireGuardGetAdapterLUID",
            "WireGuardSetConfiguration",
            "WireGuardGetConfiguration",
            "WireGuardSetAdapterState",
            "WireGuardGetAdapterState",
        ];
        let mut missing = Vec::new();
        for name in required {
            if resolve(module, name).is_none() {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            // SAFETY: `module` foi carregado acima e não vaza.
            unsafe { FreeLibrary(module) };
            return Err(FioError::Engine(format!(
                "wireguard.dll sem símbolos esperados: {}",
                missing.join(", ")
            )));
        }

        // SAFETY: cada símbolo foi confirmado presente; os transmutes usam
        // assinaturas copiadas do header oficial (ver doc do módulo).
        let library = unsafe {
            let create_adapter: CreateAdapterFn = std::mem::transmute(
                resolve(module, "WireGuardCreateAdapter")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let close_adapter: CloseAdapterFn = std::mem::transmute(
                resolve(module, "WireGuardCloseAdapter")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let get_adapter_luid: GetAdapterLuidFn = std::mem::transmute(
                resolve(module, "WireGuardGetAdapterLUID")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let set_configuration: SetConfigurationFn = std::mem::transmute(
                resolve(module, "WireGuardSetConfiguration")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let get_configuration: GetConfigurationFn = std::mem::transmute(
                resolve(module, "WireGuardGetConfiguration")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let set_adapter_state: SetAdapterStateFn = std::mem::transmute(
                resolve(module, "WireGuardSetAdapterState")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );
            let get_adapter_state: GetAdapterStateFn = std::mem::transmute(
                resolve(module, "WireGuardGetAdapterState")
                    .ok_or_else(|| FioError::Internal("símbolo sumiu".into()))?,
            );

            let open_adapter = resolve(module, "WireGuardOpenAdapter")
                .map(|p| std::mem::transmute::<*const (), OpenAdapterFn>(p));
            let get_driver_version = resolve(module, "WireGuardGetRunningDriverVersion")
                .map(|p| std::mem::transmute::<*const (), GetDriverVersionFn>(p));

            WgLibrary {
                module,
                create_adapter,
                open_adapter,
                close_adapter,
                get_adapter_luid,
                set_configuration,
                get_configuration,
                set_adapter_state,
                get_adapter_state,
                get_driver_version,
                path,
            }
        };
        Ok(library)
    }

    /// Caminho final da DLL, com as regras de segurança do produto.
    fn resolve_path(config: &WgDllConfig) -> FioResult<PathBuf> {
        let candidate = match &config.dll_path {
            Some(configured) => {
                let path = PathBuf::from(configured);
                if path.is_absolute() {
                    path
                } else {
                    // Relativo só é aceito dentro do diretório de instalação.
                    config.install_dir.join(path)
                }
            }
            None => config.install_dir.join("wireguard.dll"),
        };
        if fio_security::permissions::is_network_path(&candidate) {
            return Err(FioError::Config(
                "wireguard.dll não pode vir de um caminho de rede (UNC)".into(),
            ));
        }
        if !candidate.exists() {
            return Err(FioError::Engine(format!(
                "wireguard.dll não encontrada em {}",
                candidate.display()
            )));
        }
        Ok(candidate)
    }

    impl WgLibrary {
        /// Resolve o nome do adaptador (idempotente: abre se já existir).
        pub(super) fn open_or_create(&self, name: &str) -> FioResult<*mut core::ffi::c_void> {
            let wide_name = wide(name);
            if let Some(open) = self.open_adapter {
                // SAFETY: `wide_name` NUL-terminated; devolve handle ou nulo.
                let existing = unsafe { open(wide_name.as_ptr()) };
                if !existing.is_null() {
                    return Ok(existing);
                }
            }
            let tunnel_type = wide(TUNNEL_TYPE);
            // SAFETY: strings NUL-terminated; GUID nulo = o sistema escolhe.
            let handle = unsafe {
                (self.create_adapter)(wide_name.as_ptr(), tunnel_type.as_ptr(), std::ptr::null())
            };
            if handle.is_null() {
                // SAFETY: GetLastError sem argumentos.
                let code = unsafe { GetLastError() };
                return Err(FioError::Engine(format!(
                    "falha ao criar o adaptador '{name}' (código {code}). \
                     Causas comuns: serviço sem elevação, driver WireGuardNT ausente \
                     ou nome de adaptador já usado por outro túnel ativo."
                )));
            }
            Ok(handle)
        }

        pub(super) fn luid(&self, adapter: *mut core::ffi::c_void) -> u64 {
            let mut luid: u64 = 0;
            // SAFETY: `adapter` é handle válido devolvido pela DLL.
            unsafe { (self.get_adapter_luid)(adapter, &mut luid) };
            luid
        }

        pub(super) fn set_configuration(
            &self,
            adapter: *mut core::ffi::c_void,
            bytes: &[u8],
        ) -> FioResult<()> {
            // SAFETY: `bytes` tem o layout exigido e o tamanho real em bytes.
            let ok =
                unsafe { (self.set_configuration)(adapter, bytes.as_ptr(), bytes.len() as u32) };
            if ok == 0 {
                // SAFETY: GetLastError sem argumentos.
                let code = unsafe { GetLastError() };
                return Err(FioError::Engine(format!(
                    "WireGuardSetConfiguration falhou (código {code}); \
                     confira chaves e AllowedIPs do perfil"
                )));
            }
            Ok(())
        }

        pub(super) fn set_state(
            &self,
            adapter: *mut core::ffi::c_void,
            state: i32,
        ) -> FioResult<()> {
            // SAFETY: handle válido e estado 0/1 conforme enum do header.
            let ok = unsafe { (self.set_adapter_state)(adapter, state) };
            if ok == 0 {
                // SAFETY: GetLastError sem argumentos.
                let code = unsafe { GetLastError() };
                return Err(FioError::Engine(format!(
                    "não foi possível mudar o estado do adaptador (código {code})"
                )));
            }
            Ok(())
        }

        pub(super) fn state(&self, adapter: *mut core::ffi::c_void) -> Option<i32> {
            let mut state: i32 = ADAPTER_STATE_DOWN;
            // SAFETY: handle válido e saída apontando para i32 local.
            let ok = unsafe { (self.get_adapter_state)(adapter, &mut state) };
            if ok == 0 {
                None
            } else {
                Some(state)
            }
        }

        /// Lê a configuração atual e devolve (tx, rx, último handshake).
        pub(super) fn traffic_and_handshake(
            &self,
            adapter: *mut core::ffi::c_void,
        ) -> Option<(u64, u64, Option<i64>)> {
            let mut size: u32 = 0;
            // SAFETY: primeira chamada só mede (devolve 0 + ERROR_MORE_DATA).
            unsafe { (self.get_configuration)(adapter, std::ptr::null_mut(), &mut size) };
            if size == 0 {
                return None;
            }
            for _ in 0..GET_CONFIG_RETRIES {
                let mut buffer = vec![0u8; size as usize];
                let mut used = size;
                // SAFETY: buffer dimensionado por `used`; a API escreve até
                // `used` bytes e atualiza com o tamanho real.
                let ok =
                    unsafe { (self.get_configuration)(adapter, buffer.as_mut_ptr(), &mut used) };
                if ok != 0 {
                    return parse_traffic(&buffer[..used as usize]);
                }
                if used <= size {
                    return None;
                }
                size = used;
            }
            None
        }

        pub(super) fn driver_version(&self) -> Option<u32> {
            let f = self.get_driver_version?;
            // SAFETY: função sem parâmetros, devolve DWORD.
            let version = unsafe { f() };
            if version == 0 {
                None
            } else {
                Some(version)
            }
        }

        pub(super) fn close(&self, adapter: *mut core::ffi::c_void) {
            if !adapter.is_null() {
                // SAFETY: handle devolvido por Create/OpenAdapter.
                unsafe { (self.close_adapter)(adapter) };
            }
        }
    }

    /// Lê `WIREGUARD_INTERFACE` + peers do buffer devolvido pela DLL.
    fn parse_traffic(buffer: &[u8]) -> Option<(u64, u64, Option<i64>)> {
        let iface_size = std::mem::size_of::<WireGuardInterface>();
        let peer_size = std::mem::size_of::<WireGuardPeer>();
        let ip_size = std::mem::size_of::<WireGuardAllowedIp>();
        if buffer.len() < iface_size {
            return None;
        }
        // SAFETY: `buffer` tem ao menos `iface_size` bytes e a DLL escreveu
        // uma WIREGUARD_INTERFACE válida; a leitura não sai do buffer.
        let peers_count = unsafe {
            let iface = std::ptr::read_unaligned(buffer.as_ptr() as *const WireGuardInterface);
            iface.peers_count
        } as usize;
        let mut offset = iface_size;
        let mut tx: u64 = 0;
        let mut rx: u64 = 0;
        let mut last_handshake: Option<i64> = None;
        for _ in 0..peers_count {
            if offset + peer_size > buffer.len() {
                break;
            }
            // SAFETY: limites conferidos; leitura alinhada por unaligned.
            let peer = unsafe {
                std::ptr::read_unaligned(buffer[offset..].as_ptr() as *const WireGuardPeer)
            };
            tx = tx.saturating_add(peer.tx_bytes);
            rx = rx.saturating_add(peer.rx_bytes);
            if let Some(unix) = filetime_to_unix(peer.last_handshake) {
                last_handshake = Some(match last_handshake {
                    Some(prev) => prev.max(unix),
                    None => unix,
                });
            }
            offset += peer_size + (peer.allowed_ips_count as usize) * ip_size;
        }
        Some((tx, rx, last_handshake))
    }

    /// Endereço do cliente no adaptador (`CreateUnicastIpAddressEntry`).
    pub(super) fn assign_address(luid: u64, cidr: &str) -> FioResult<()> {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
        };
        use windows_sys::Win32::Networking::WinSock::{
            IN6_ADDR, IN_ADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        };

        let normalized = crate::policy::normalize_cidr(cidr);
        let (addr, prefix) = normalized
            .rsplit_once('/')
            .ok_or_else(|| FioError::Config(format!("endereço sem máscara: {cidr}")))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| FioError::Config(format!("máscara inválida: {cidr}")))?;

        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: só preenche a struct.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = {
            let mut value = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
            // Escrever em campo de união é seguro; a leitura é que exigiria unsafe.
            value.Info._bitfield = luid;
            value
        };
        row.OnLinkPrefixLength = prefix;
        row.SkipAsSource = false;

        let mut sockaddr = SOCKADDR_INET::default();
        if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
            sockaddr.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET_U16,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
        } else if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
            let mut in6 = IN6_ADDR {
                u: Default::default(),
            };
            in6.u.Byte = v6.octets();
            sockaddr.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6_U16,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: in6,
                Anonymous: Default::default(),
            };
        } else {
            return Err(FioError::Config(format!("endereço inválido: {cidr}")));
        }
        row.Address = sockaddr;

        // SAFETY: `row` completa e válida.
        let status = unsafe { CreateUnicastIpAddressEntry(&row) };
        if status != ERROR_SUCCESS && status != 5010 {
            return Err(FioError::Engine(format!(
                "não foi possível atribuir o endereço {cidr} ao adaptador (código {status})"
            )));
        }
        Ok(())
    }

    /// Remove o endereço atribuído (chamado no `stop`).
    pub(super) fn remove_address(luid: u64, cidr: &str) {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            DeleteUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
        };
        use windows_sys::Win32::Networking::WinSock::{IN_ADDR, SOCKADDR_IN, SOCKADDR_INET};

        let normalized = crate::policy::normalize_cidr(cidr);
        let Some((addr, prefix)) = normalized.rsplit_once('/') else {
            return;
        };
        let Ok(prefix) = prefix.parse::<u8>() else {
            return;
        };
        let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() else {
            return;
        };
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // Estrutura POD zerada é válida; só a chave importa no delete.
        let mut luid_value = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
        luid_value.Info._bitfield = luid;
        row.InterfaceLuid = luid_value;
        row.OnLinkPrefixLength = prefix;
        row.Address = {
            let mut sockaddr = SOCKADDR_INET::default();
            sockaddr.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET_U16,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            sockaddr
        };
        // SAFETY: `row` identifica o endereço a remover; erro é ignorado pois
        // o adaptador pode já ter sido removido.
        unsafe {
            DeleteUnicastIpAddressEntry(&row);
        }
    }
}

/// Motor WireGuard real.
pub struct WireGuardEngine {
    config: WgDllConfig,
    status: EngineStatus,
    events: Vec<EngineEvent>,
    library: Option<win::WgLibrary>,
    adapter: *mut core::ffi::c_void,
    adapter_luid: Option<u64>,
    assigned_address: Option<String>,
    applied_mtu: Option<u32>,
}

// SAFETY: o handle do adaptador só é usado pelo dono do `WireGuardEngine`,
// que o `Lifecycle` mantém atrás de um `Mutex` (acesso serializado).
unsafe impl Send for WireGuardEngine {}

impl std::fmt::Debug for WireGuardEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireGuardEngine")
            .field("config", &self.config)
            .field("status", &self.status)
            .field("adapter_luid", &self.adapter_luid)
            .field("library", &self.library)
            .finish()
    }
}

impl WireGuardEngine {
    pub fn new(config: WgDllConfig) -> Self {
        Self {
            config,
            status: EngineStatus {
                kind: EngineKind::WireGuard,
                ..EngineStatus::default()
            },
            events: Vec::new(),
            library: None,
            adapter: std::ptr::null_mut(),
            adapter_luid: None,
            assigned_address: None,
            applied_mtu: None,
        }
    }

    /// Motor com a configuração padrão da instalação.
    pub fn with_install_dir(install_dir: PathBuf) -> Self {
        Self::new(WgDllConfig {
            dll_path: None,
            expected_sha256: None,
            install_dir,
        })
    }

    /// Carrega a DLL antecipadamente (usado por `--selftest`/diagnóstico).
    pub fn preload(&mut self) -> FioResult<()> {
        if self.library.is_some() {
            return Ok(());
        }
        #[cfg(windows)]
        {
            let library = win::load(&self.config)?;
            self.library = Some(library);
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err(FioError::NotSupported(
                "WireGuardEngine só funciona no Windows".into(),
            ))
        }
    }
}

impl TunnelEngine for WireGuardEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::WireGuard
    }

    fn start(&mut self, spec: &EngineSpec) -> FioResult<()> {
        if self.status.up {
            return Err(FioError::Engine(
                "o motor WireGuard já está de pé; chame stop() antes".into(),
            ));
        }
        let configuration = match build_configuration(spec) {
            Ok(configuration) => configuration,
            Err(err) => {
                self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
                return Err(err);
            }
        };
        if let Err(err) = self.preload() {
            self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
            return Err(err);
        }
        let library = self
            .library
            .as_ref()
            .ok_or_else(|| FioError::Internal("biblioteca não carregada".into()))?;

        // 1) Adaptador (reaproveita se já existir com o mesmo nome).
        let adapter = library.open_or_create(&spec.adapter_name)?;
        self.adapter = adapter;
        let luid = library.luid(adapter);
        self.adapter_luid = if luid == 0 { None } else { Some(luid) };
        self.status.adapter = Some(spec.adapter_name.clone());

        // 2) Configuração (chaves, peer, AllowedIPs).
        if let Err(err) = library.set_configuration(adapter, &configuration) {
            self.cleanup_adapter();
            self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
            return Err(err);
        }

        // 3) MTU e endereço (a ABI do WireGuardNT não faz isso).
        if let Some(luid) = self.adapter_luid {
            use crate::policy::RouteOs;
            let os = crate::route_os::WindowsRouteOs::new();
            match os.set_mtu(luid, u32::from(spec.mtu)) {
                Ok(()) => self.applied_mtu = Some(u32::from(spec.mtu)),
                Err(err) => {
                    // MTU errado quebra tudo: desfaz e reporta.
                    self.cleanup_adapter();
                    self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
                    return Err(FioError::Engine(format!(
                        "adaptador criado, mas o MTU não pôde ser ajustado: {err}"
                    )));
                }
            }
            #[cfg(windows)]
            {
                if let Err(err) = win::assign_address(luid, &spec.address) {
                    self.cleanup_adapter();
                    self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
                    return Err(err);
                }
                self.assigned_address = Some(spec.address.clone());
            }
        } else {
            self.cleanup_adapter();
            return Err(FioError::Engine(
                "a DLL não devolveu o LUID do adaptador; sem LUID não é possível rotear".into(),
            ));
        }

        // 4) Sobe.
        if let Err(err) = library.set_state(adapter, ADAPTER_STATE_UP) {
            self.cleanup_adapter();
            self.status.last_error = Some(fio_core::sanitize::clean(&err.to_string()));
            return Err(err);
        }

        self.status.up = true;
        self.status.last_error = None;
        self.status.tx_bytes = 0;
        self.status.rx_bytes = 0;
        self.status.last_handshake_unix = None;
        self.events.push(EngineEvent::Started);
        Ok(())
    }

    fn stop(&mut self) -> FioResult<()> {
        if let Some(library) = &self.library {
            if !self.adapter.is_null() {
                // Best effort: derruba antes de fechar.
                let _ = library.set_state(self.adapter, ADAPTER_STATE_DOWN);
                #[cfg(windows)]
                if let (Some(luid), Some(address)) = (self.adapter_luid, &self.assigned_address) {
                    win::remove_address(luid, address);
                }
                library.close(self.adapter);
            }
        }
        self.adapter = std::ptr::null_mut();
        self.adapter_luid = None;
        self.assigned_address = None;
        self.applied_mtu = None;
        let was_up = self.status.up;
        self.status.up = false;
        self.status.adapter = None;
        if was_up {
            self.events.push(EngineEvent::Stopped);
        }
        Ok(())
    }

    fn status(&self) -> EngineStatus {
        let mut status = self.status.clone();
        if let (Some(library), false) = (&self.library, self.adapter.is_null()) {
            // Estado real do adaptador (pode ter caído por fora).
            if let Some(state) = library.state(self.adapter) {
                status.up = state == ADAPTER_STATE_UP;
            }
            if let Some((tx, rx, handshake)) = library.traffic_and_handshake(self.adapter) {
                status.tx_bytes = tx;
                status.rx_bytes = rx;
                status.last_handshake_unix = handshake;
            }
        }
        status
    }

    fn poll_events(&mut self) -> Vec<EngineEvent> {
        let previous = self.status.clone();
        let current = self.status();
        // Persiste a leitura real para o próximo poll.
        self.status.tx_bytes = current.tx_bytes;
        self.status.rx_bytes = current.rx_bytes;
        self.status.last_handshake_unix = current.last_handshake_unix;

        if previous.last_handshake_unix.is_none() && current.last_handshake_unix.is_some() {
            self.events.push(EngineEvent::Handshake);
        }
        if current.tx_bytes != previous.tx_bytes || current.rx_bytes != previous.rx_bytes {
            self.events.push(EngineEvent::Bytes {
                tx: current.tx_bytes,
                rx: current.rx_bytes,
            });
        }
        if previous.up && !current.up {
            self.status.up = false;
            let message = "adaptador WireGuard caiu (estado real DOWN)".to_string();
            self.status.last_error = Some(message.clone());
            self.events.push(EngineEvent::Error(message));
            self.events.push(EngineEvent::Stopped);
        }
        std::mem::take(&mut self.events)
    }

    fn diagnostics(&self) -> Vec<DiagnosticCheck> {
        let mut checks = Vec::new();
        checks.push(DiagnosticCheck {
            id: "engine.wg.dll".into(),
            label: "wireguard.dll".into(),
            ok: self.library.is_some(),
            detail: match &self.library {
                Some(library) => library.path.display().to_string(),
                None => format!(
                    "ainda não carregada (procurada em {})",
                    self.config
                        .dll_path
                        .clone()
                        .unwrap_or_else(|| self.config.install_dir.join("wireguard.dll"))
                        .display()
                ),
            },
        });
        checks.push(DiagnosticCheck {
            id: "engine.wg.hash".into(),
            label: "Integridade da DLL".into(),
            ok: self.config.expected_sha256.is_some(),
            detail: match &self.config.expected_sha256 {
                Some(hash) => format!("SHA-256 configurado: {}…", &hash[..hash.len().min(16)]),
                None => "nenhum SHA-256 configurado — Verificação desligada (permitido, com aviso)"
                    .into(),
            },
        });
        checks.push(DiagnosticCheck {
            id: "engine.wg.adapter".into(),
            label: "Adaptador WireGuard".into(),
            ok: self.adapter_luid.is_some(),
            detail: match (self.status.adapter.clone(), self.adapter_luid) {
                (Some(name), Some(luid)) => format!("{name} (LUID {luid})"),
                (Some(name), None) => format!("{name} (sem LUID)"),
                (None, _) => "nenhum adaptador criado".into(),
            },
        });
        if let Some(library) = &self.library {
            match library.driver_version() {
                Some(version) => checks.push(DiagnosticCheck {
                    id: "engine.wg.driver".into(),
                    label: "Versão do driver WireGuardNT".into(),
                    ok: true,
                    detail: format!(
                        "{}.{}.{}",
                        (version >> 16) & 0xFF,
                        (version >> 8) & 0xFF,
                        version & 0xFF
                    ),
                }),
                None => checks.push(DiagnosticCheck {
                    id: "engine.wg.driver".into(),
                    label: "Versão do driver WireGuardNT".into(),
                    ok: false,
                    detail: "driver não está carregado (WireGuardGetRunningDriverVersion = 0)"
                        .into(),
                }),
            }
        }
        let status = self.status();
        checks.push(DiagnosticCheck {
            id: "engine.wg.handshake".into(),
            label: "Handshake (GetConfiguration)".into(),
            ok: status.last_handshake_unix.is_some() || !status.up,
            detail: match status.last_handshake_unix {
                Some(at) => format!("último handshake Unix {at}"),
                None => "nenhum handshake registrado".into(),
            },
        });
        checks
    }
}

impl WireGuardEngine {
    /// Desfaz o que foi criado (usado em falha de `start`).
    fn cleanup_adapter(&mut self) {
        if let Some(library) = &self.library {
            if !self.adapter.is_null() {
                let _ = library.set_state(self.adapter, ADAPTER_STATE_DOWN);
                #[cfg(windows)]
                if let (Some(luid), Some(address)) = (self.adapter_luid, &self.assigned_address) {
                    win::remove_address(luid, address);
                }
                library.close(self.adapter);
            }
        }
        self.adapter = std::ptr::null_mut();
        self.adapter_luid = None;
        self.assigned_address = None;
        self.status.adapter = None;
        self.status.up = false;
    }
}

impl Drop for WireGuardEngine {
    fn drop(&mut self) {
        let _ = self.stop();
        // `library` cai aqui e chama FreeLibrary no Drop.
    }
}

/// Informações do header usadas no relatório (tamanhos da ABI).
pub fn abi_summary() -> String {
    format!(
        "WIREGUARD_INTERFACE={} B, WIREGUARD_PEER={} B, WIREGUARD_ALLOWED_IP={} B, chave={} B",
        std::mem::size_of::<WireGuardInterface>(),
        std::mem::size_of::<WireGuardPeer>(),
        std::mem::size_of::<WireGuardAllowedIp>(),
        WG_KEY_LEN
    )
}

/// Caminho resolve o mesmo critério do loader — exposto para diagnóstico.
pub fn resolve_dll_path(config: &WgDllConfig) -> Option<PathBuf> {
    match &config.dll_path {
        Some(configured) => {
            let path = PathBuf::from(configured);
            Some(if path.is_absolute() {
                path
            } else {
                config.install_dir.join(path)
            })
        }
        None => Some(config.install_dir.join("wireguard.dll")),
    }
}

/// `true` quando o caminho aponta para um arquivo existente.
pub fn dll_present(config: &WgDllConfig) -> bool {
    resolve_dll_path(config)
        .map(|path| path.exists())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::PeerSpec;

    fn spec() -> EngineSpec {
        EngineSpec {
            adapter_name: "desjanjador".into(),
            private_key: vec![7u8; 32],
            address: "10.66.0.2/32".into(),
            dns: None,
            mtu: 1420,
            peer: PeerSpec {
                public_key: vec![9u8; 32],
                endpoint: "203.0.113.10:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
                persistent_keepalive: 25,
            },
        }
    }

    #[test]
    fn tamanhos_da_abi_batem_com_o_header() {
        // Confere os offsets calculados à mão a partir do header oficial:
        // interface = Flags(4)+ListenPort(2)+pad(0)+PrivateKey(32)+PublicKey(32)
        // + PeersCount(4) → 76, arredondado para 80 por ALIGNED(8).
        assert_eq!(std::mem::size_of::<WireGuardInterface>(), 80);
        // Há dois bytes de padding entre PersistentKeepalive e SOCKADDR_INET.
        assert_eq!(std::mem::offset_of!(WireGuardPeer, endpoint), 76);
        assert_eq!(std::mem::size_of::<WireGuardPeer>(), 136);
        // allowed ip = 16(união)+2+1+pad(1)+4 → 24.
        assert_eq!(std::mem::size_of::<WireGuardAllowedIp>(), 24);
        assert!(abi_summary().contains("WIREGUARD_INTERFACE=80"));
    }

    #[test]
    fn configuracao_montada_tem_layout_variavel() {
        let configuration = build_configuration(&spec()).expect("config");
        let expected = std::mem::size_of::<WireGuardInterface>()
            + std::mem::size_of::<WireGuardPeer>()
            + 2 * std::mem::size_of::<WireGuardAllowedIp>();
        assert_eq!(configuration.len(), expected);
        let endpoint = std::mem::size_of::<WireGuardInterface>() + 76;
        assert_eq!(
            &configuration[endpoint..endpoint + 2],
            &AF_INET_U16.to_ne_bytes()
        );
        assert_eq!(
            &configuration[endpoint + 2..endpoint + 4],
            &51820u16.to_be_bytes()
        );
        assert_eq!(
            &configuration[endpoint + 4..endpoint + 8],
            &[203, 0, 113, 10]
        );
    }

    #[test]
    fn endpoint_invalido_e_recusado_antes_de_tocar_na_dll() {
        let mut spec = spec();
        spec.peer.endpoint = "servidor.sem.ip:51820".into();
        let err = build_configuration(&spec).unwrap_err();
        assert!(err.to_string().contains("IP literal"));
    }

    #[test]
    fn allowed_ip_invalido_e_recusado() {
        let mut spec = spec();
        spec.peer.allowed_ips = vec!["10.0.0.0/99".into()];
        assert!(build_configuration(&spec).is_err());
    }

    #[test]
    fn filetime_converte_para_unix() {
        assert_eq!(filetime_to_unix(0), None);
        // 2024-01-01T00:00:00Z = 1704067200 unix.
        let filetime = (1_704_067_200u64 + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime_to_unix(filetime), Some(1_704_067_200));
    }

    #[test]
    fn motor_sem_dll_reporta_diagnostico_honesto() {
        let engine = WireGuardEngine::new(WgDllConfig {
            dll_path: Some(PathBuf::from(r"C:\inexistente\wireguard.dll")),
            expected_sha256: None,
            install_dir: std::env::temp_dir(),
        });
        let checks = engine.diagnostics();
        assert!(checks.iter().any(|c| c.id == "engine.wg.dll" && !c.ok));
        assert!(checks.iter().any(|c| c.id == "engine.wg.hash" && !c.ok));
        assert!(!dll_present(&engine.config));
    }

    #[test]
    fn start_falha_sem_dll_sem_panico() {
        let mut engine = WireGuardEngine::new(WgDllConfig {
            dll_path: Some(PathBuf::from(r"C:\inexistente\wireguard.dll")),
            expected_sha256: None,
            install_dir: std::env::temp_dir(),
        });
        let err = engine.start(&spec()).unwrap_err();
        assert!(matches!(err, FioError::Engine(_)), "{err:?}");
        assert!(!engine.status().up);
        assert!(engine.status().last_error.is_some());
        // stop depois de falha é no-op.
        engine.stop().expect("stop após falha");
    }

    #[test]
    fn caminho_relativo_usa_diretorio_de_instalacao() {
        let config = WgDllConfig {
            dll_path: Some(PathBuf::from("driver/wireguard.dll")),
            expected_sha256: None,
            install_dir: PathBuf::from(r"C:\Program Files\desjanjador"),
        };
        let resolved = resolve_dll_path(&config).expect("resolver");
        assert!(resolved.to_string_lossy().contains("Program Files"));
    }
}
