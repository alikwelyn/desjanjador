//! Implementação real de [`crate::policy::RouteOs`] sobre o IP Helper do
//! Windows.
//!
//! ## O que é real aqui
//!
//! * Rotas: `GetIpForwardTable2` (leitura), `CreateIpForwardEntry2` (criação),
//!   `DeleteIpForwardEntry2` (remoção) — a mesma API que `netsh interface ipv4
//!   add route` usa. IPv4 e IPv6 (`AF_INET`/`AF_INET6`).
//! * Interfaces: LUID via `ConvertInterfaceAliasToLuid`; alias a partir do LUID
//!   com `ConvertInterfaceLuidToAlias`; MTU e tipo via `GetIfEntry2`
//!   (`MIB_IF_ROW2.Mtu`/`TunnelType`).
//! * MTU: `GetIpInterfaceEntry`/`SetIpInterfaceEntry` (`MIB_IPINTERFACE_ROW.
//!   NlMtu`). O `WIREGUARD_INTERFACE` da DLL **não** tem campo de MTU — por
//!   isso o MTU é ajustado aqui, depois do adaptador existir.
//! * DNS: `GetInterfaceDnsSettings`/`SetInterfaceDnsSettings` com
//!   `DNS_INTERFACE_SETTINGS` e `DNS_SETTING_NAMESERVER`.
//!
//! ## Limitações reais
//!
//! * Requer **Administrador/SYSTEM**: `CreateIpForwardEntry2`/`DeleteIpForward
//!   Entry2`/`SetIpInterfaceEntry`/`SetInterfaceDnsSettings` devolvem
//!   `ERROR_ACCESS_DENIED` sem elevação. O erro é propagado com texto claro —
//!   nunca engolido.
//! * `list_interfaces` é derivada das rotas + `GetIfEntry2`: interfaces sem
//!   nenhuma rota não aparecem. Para o desjanjador isso basta (adaptador do túnel
//!   sempre tem rota), mas não é um inventário completo da máquina.
//! * Não há noção de "dono" da rota na API: distinguimos as nossas por
//!   destino + LUID. Se outro programa criar exatamente a mesma rota, a
//!   remoção pode afetá-lo — daí o snapshot em [`crate::rollback`].
//! * DNS é aplicado por interface inteira (todos os processos).

use std::sync::Arc;

use fio_core::{FioError, FioResult};

use crate::policy::{normalize_cidr, OsInterface, OsRoute, RouteOs};

/// LUID do adaptador (valor de `NET_LUID_LH`).
pub fn luid_value(luid: windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH) -> u64 {
    // SAFETY: NET_LUID_LH é uma união de u64 com um bitfield de 64 bits; ler
    // `Value` é a leitura definida para a variante que o Windows preenche.
    unsafe { luid.Info._bitfield }
}

fn luid_from_value(value: u64) -> windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH {
    let mut luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
    // Escrever no campo da união é seguro (a leitura é que exige unsafe).
    luid.Info._bitfield = value;
    luid
}

/// Implementação real. Sem estado: cada chamada consulta o sistema.
#[derive(Debug, Clone, Default)]
pub struct WindowsRouteOs;

impl WindowsRouteOs {
    pub fn new() -> Self {
        Self
    }

    /// Instância pronta para `Arc<dyn RouteOs>`.
    pub fn shared() -> Arc<dyn RouteOs> {
        Arc::new(Self)
    }
}

/// Converte um `WIN32_ERROR` em [`FioError`] com contexto em português.
fn win_error(context: &str, code: u32) -> FioError {
    let detail = match code {
        5 => "acesso negado (o serviço precisa de Administrador/SYSTEM)",
        87 => "parâmetro inválido",
        1168 => "elemento não encontrado",
        5010 => "objeto já existe",
        _ => "erro do IP Helper",
    };
    FioError::Policy(format!("{context}: código {code} ({detail})"))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{
        ERROR_MORE_DATA, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid,
        CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIfEntry2,
        GetInterfaceDnsSettings, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpForwardEntry,
        SetInterfaceDnsSettings, SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS,
        DNS_SETTING_NAMESERVER, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN_ADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    };

    // Constante de `IPPROTO` usada em `MIB_IPFORWARD_ROW2.Protocol`.
    const MIB_IPPROTO_NETMGMT: i32 = 3;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `SOCKADDR_INET` a partir de um endereço IPv4/IPv6 textual.
    fn sockaddr_from_ip(text: &str) -> Option<(SOCKADDR_INET, u8)> {
        let mut addr = SOCKADDR_INET::default();
        if let Ok(v4) = text.parse::<std::net::Ipv4Addr>() {
            let in_addr = IN_ADDR {
                S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(v4.octets()),
                },
            };
            addr.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: in_addr,
                sin_zero: [0; 8],
            };
            return Some((addr, 32));
        }
        if let Ok(v6) = text.parse::<std::net::Ipv6Addr>() {
            let mut in6 = IN6_ADDR {
                u: Default::default(),
            };
            in6.u.Byte = v6.octets();
            addr.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: in6,
                Anonymous: Default::default(),
            };
            return Some((addr, 128));
        }
        None
    }

    /// Texto a partir de um `SOCKADDR_INET` (vazio se a família não for IP).
    fn ip_from_sockaddr(addr: &SOCKADDR_INET) -> Option<String> {
        // SAFETY: `si_family` é o campo comum a todas as variantes da união.
        let family = unsafe { addr.si_family };
        match family {
            AF_INET => {
                // SAFETY: família AF_INET garante a variante Ipv4; ler o campo
                // `S_addr` da união é a leitura definida para esse caso.
                let v4 = unsafe { addr.Ipv4 };
                // SAFETY: `sin_addr` foi preenchido pelo sistema para AF_INET.
                let raw = unsafe { v4.sin_addr.S_un.S_addr };
                Some(std::net::Ipv4Addr::from(raw.to_ne_bytes()).to_string())
            }
            AF_INET6 => {
                // SAFETY: família AF_INET6 garante a variante Ipv6.
                let v6 = unsafe { addr.Ipv6 };
                // SAFETY: `sin6_addr` foi preenchido pelo sistema para AF_INET6.
                let bytes = unsafe { v6.sin6_addr.u.Byte };
                Some(std::net::Ipv6Addr::from(bytes).to_string())
            }
            _ => None,
        }
    }

    fn cidr_from_prefix(
        prefix: &windows_sys::Win32::NetworkManagement::IpHelper::IP_ADDRESS_PREFIX,
    ) -> String {
        let base = ip_from_sockaddr(&prefix.Prefix).unwrap_or_else(|| "0.0.0.0".into());
        format!("{base}/{}", prefix.PrefixLength)
    }

    fn parse_cidr(cidr: &str) -> FioResult<(SOCKADDR_INET, u8)> {
        let normalized = normalize_cidr(cidr);
        let (addr, prefix) = normalized
            .rsplit_once('/')
            .ok_or_else(|| FioError::Policy(format!("CIDR sem máscara: {cidr}")))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| FioError::Policy(format!("máscara inválida em {cidr}")))?;
        let (sockaddr, max_prefix) = sockaddr_from_ip(addr)
            .ok_or_else(|| FioError::Policy(format!("endereço inválido em {cidr}")))?;
        if prefix > max_prefix {
            return Err(FioError::Policy(format!("máscara grande demais em {cidr}")));
        }
        Ok((sockaddr, prefix))
    }

    pub(super) fn route_rows() -> FioResult<Vec<MIB_IPFORWARD_ROW2>> {
        let mut rows = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let mut table: *mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_TABLE2 =
                std::ptr::null_mut();
            // SAFETY: a API aloca a tabela; liberamos com FreeMibTable abaixo.
            let status = unsafe { GetIpForwardTable2(family, &mut table) };
            if status != ERROR_SUCCESS || table.is_null() {
                // IPv6 pode estar desabilitado; não é fatal para a política IPv4.
                continue;
            }
            // SAFETY: `table` aponta para uma MIB_IPFORWARD_TABLE2 válida com
            // `NumEntries` linhas contíguas.
            let entries = unsafe {
                let count = (*table).NumEntries as usize;
                let first = (*table).Table.as_ptr();
                std::slice::from_raw_parts(first, count).to_vec()
            };
            // SAFETY: tabela alocada por GetIpForwardTable2.
            unsafe { FreeMibTable(table as *const core::ffi::c_void) };
            rows.extend(entries);
        }
        Ok(rows)
    }

    pub(super) fn lookup_alias(luid: u64) -> Option<String> {
        let luid = luid_from_value(luid);
        let mut buffer = [0u16; 257];
        // SAFETY: buffer dimensionado para MAX_ADAPTER_NAME (257 u16).
        let status =
            unsafe { ConvertInterfaceLuidToAlias(&luid, buffer.as_mut_ptr(), buffer.len()) };
        if status != ERROR_SUCCESS {
            return None;
        }
        // SAFETY: a API escreveu uma string NUL-terminated no buffer.
        let len = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..len]))
    }

    pub(super) fn interface_guid(luid: u64) -> FioResult<windows_sys::core::GUID> {
        let luid = luid_from_value(luid);
        let mut guid = windows_sys::core::GUID::from_u128(0);
        // SAFETY: `luid` é válido e `guid` é um ponteiro de saída válido.
        let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
        if status != ERROR_SUCCESS {
            return Err(win_error("interface sem GUID", status));
        }
        Ok(guid)
    }

    fn row_from_route(route: &OsRoute) -> FioResult<MIB_IPFORWARD_ROW2> {
        let (destination, prefix_len) = parse_cidr(&route.destination)?;
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: InitializeIpForwardEntry só preenche a estrutura recebida.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid_from_value(route.interface_luid);
        row.DestinationPrefix.Prefix = destination;
        row.DestinationPrefix.PrefixLength = prefix_len;
        if let Some(next_hop) = &route.next_hop {
            if let Some((sockaddr, _)) = sockaddr_from_ip(next_hop) {
                row.NextHop = sockaddr;
            }
        }
        row.Metric = route.metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        Ok(row)
    }

    pub(super) fn list_routes() -> FioResult<Vec<OsRoute>> {
        let rows = route_rows()?;
        Ok(rows
            .iter()
            .map(|row| OsRoute {
                destination: cidr_from_prefix(&row.DestinationPrefix),
                interface_luid: luid_value(row.InterfaceLuid),
                interface_alias: lookup_alias(luid_value(row.InterfaceLuid)),
                next_hop: ip_from_sockaddr(&row.NextHop),
                metric: row.Metric,
                protocol: format!("proto:{}", row.Protocol),
            })
            .collect())
    }

    pub(super) fn add_route(route: &OsRoute) -> FioResult<()> {
        let row = row_from_route(route)?;
        // SAFETY: `row` é uma MIB_IPFORWARD_ROW2 válida e completa.
        let status = unsafe { CreateIpForwardEntry2(&row) };
        if status == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(()); // idempotente
        }
        if status != ERROR_SUCCESS {
            return Err(win_error(
                &format!("não foi possível criar a rota {}", route.destination),
                status,
            ));
        }
        Ok(())
    }

    pub(super) fn delete_route(route: &OsRoute) -> FioResult<()> {
        let row = row_from_route(route)?;
        // SAFETY: `row` é válida; só a chave (prefixo + LUID + nexthop) importa.
        let status = unsafe { DeleteIpForwardEntry2(&row) };
        if status == ERROR_NOT_FOUND || status == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(()); // já não existe: idempotente
        }
        if status != ERROR_SUCCESS {
            return Err(win_error(
                &format!("não foi possível remover a rota {}", route.destination),
                status,
            ));
        }
        Ok(())
    }

    pub(super) fn list_interfaces() -> FioResult<Vec<OsInterface>> {
        let mut by_luid: std::collections::BTreeMap<u64, OsInterface> =
            std::collections::BTreeMap::new();
        for route in list_routes()? {
            by_luid.entry(route.interface_luid).or_insert(OsInterface {
                luid: route.interface_luid,
                alias: route
                    .interface_alias
                    .clone()
                    .unwrap_or_else(|| format!("if{}", route.interface_luid)),
                if_index: 0,
                mtu: 0,
                is_tunnel: false,
            });
        }
        for (luid, entry) in by_luid.iter_mut() {
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: luid_from_value(*luid),
                ..MIB_IF_ROW2::default()
            };
            // SAFETY: `row` válida com apenas o LUID preenchido.
            let status = unsafe { GetIfEntry2(&mut row) };
            if status == ERROR_SUCCESS {
                entry.mtu = row.Mtu;
                entry.if_index = row.InterfaceIndex;
                if !row.Alias.is_empty() {
                    let len = row
                        .Alias
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(row.Alias.len());
                    entry.alias = String::from_utf16_lossy(&row.Alias[..len]);
                }
                // TunnelType != 0 indica adaptador do tipo túnel.
                entry.is_tunnel = row.TunnelType != 0;
            }
        }
        Ok(by_luid.into_values().collect())
    }

    pub(super) fn luid_for(alias: &str) -> FioResult<Option<u64>> {
        let alias = wide(alias);
        let mut luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
        // SAFETY: `alias` é NUL-terminated e `luid` é saída válida.
        let status = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) };
        if status != ERROR_SUCCESS {
            return Ok(None);
        }
        Ok(Some(luid_value(luid)))
    }

    pub(super) fn set_dns(interface: &str, servers: &[String]) -> FioResult<()> {
        let Some(luid) = luid_for(interface)? else {
            return Err(FioError::Policy(format!(
                "interface '{interface}' não existe para DNS"
            )));
        };
        let guid = interface_guid(luid)?;
        let joined = servers.join(",");
        let mut name_server: Vec<u16> = joined.encode_utf16().chain(std::iter::once(0)).collect();
        let settings = DNS_INTERFACE_SETTINGS {
            Version: 1,
            Flags: u64::from(DNS_SETTING_NAMESERVER),
            NameServer: name_server.as_mut_ptr(),
            ..DNS_INTERFACE_SETTINGS::default()
        };
        // SAFETY: `guid` válido; `settings` referencia `name_server`, que vive
        // até o fim da chamada.
        let status = unsafe { SetInterfaceDnsSettings(guid, &settings) };
        if status != ERROR_SUCCESS {
            return Err(win_error(
                "não foi possível aplicar DNS na interface",
                status,
            ));
        }
        Ok(())
    }

    pub(super) fn get_dns(interface: &str) -> FioResult<Vec<String>> {
        let Some(luid) = luid_for(interface)? else {
            return Ok(Vec::new());
        };
        let guid = interface_guid(luid)?;
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: 1,
            Flags: u64::from(DNS_SETTING_NAMESERVER),
            ..DNS_INTERFACE_SETTINGS::default()
        };
        // SAFETY: estrutura versionada; a API aloca as strings e o chamador
        // libera com FreeInterfaceDnsSettings.
        let status = unsafe { GetInterfaceDnsSettings(guid, &mut settings) };
        if status == ERROR_MORE_DATA {
            return Ok(Vec::new());
        }
        if status != ERROR_SUCCESS {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        if !settings.NameServer.is_null() {
            // SAFETY: string NUL-terminated alocada pela API.
            let len = (0..)
                .take_while(|i| unsafe { *settings.NameServer.add(*i) } != 0)
                .count();
            // SAFETY: leitura dos `len` u16 confirmados acima.
            let slice = unsafe { std::slice::from_raw_parts(settings.NameServer, len) };
            let text = String::from_utf16_lossy(slice);
            result = text
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        // SAFETY: libera as strings alocadas por GetInterfaceDnsSettings.
        unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::FreeInterfaceDnsSettings(&mut settings)
        };
        Ok(result)
    }

    pub(super) fn get_mtu(luid: u64) -> FioResult<Option<u32>> {
        let mut row = MIB_IPINTERFACE_ROW {
            InterfaceLuid: luid_from_value(luid),
            Family: AF_INET,
            ..MIB_IPINTERFACE_ROW::default()
        };
        // SAFETY: `row` tem família + LUID, o suficiente como chave.
        let status = unsafe { GetIpInterfaceEntry(&mut row) };
        if status != ERROR_SUCCESS {
            return Ok(None);
        }
        Ok(Some(row.NlMtu))
    }

    pub(super) fn set_mtu(luid: u64, mtu: u32) -> FioResult<()> {
        let mut row = MIB_IPINTERFACE_ROW {
            InterfaceLuid: luid_from_value(luid),
            Family: AF_INET,
            ..MIB_IPINTERFACE_ROW::default()
        };
        // SAFETY: leitura por chave (família + LUID).
        let status = unsafe { GetIpInterfaceEntry(&mut row) };
        if status != ERROR_SUCCESS {
            return Err(win_error(
                "interface não encontrada para ajustar MTU",
                status,
            ));
        }
        row.NlMtu = mtu;
        // SAFETY: `row` foi lida do sistema e só NlMtu mudou.
        let status = unsafe { SetIpInterfaceEntry(&mut row) };
        if status != ERROR_SUCCESS {
            return Err(win_error(
                &format!("não foi possível definir MTU {mtu}"),
                status,
            ));
        }
        Ok(())
    }
}

impl RouteOs for WindowsRouteOs {
    fn name(&self) -> &'static str {
        "windows-iphlpapi"
    }

    fn list_routes(&self) -> FioResult<Vec<OsRoute>> {
        #[cfg(windows)]
        {
            imp::list_routes()
        }
        #[cfg(not(windows))]
        {
            Err(not_supported())
        }
    }

    fn add_route(&self, route: &OsRoute) -> FioResult<()> {
        #[cfg(windows)]
        {
            imp::add_route(route)
        }
        #[cfg(not(windows))]
        {
            let _ = route;
            Err(not_supported())
        }
    }

    fn delete_route(&self, route: &OsRoute) -> FioResult<()> {
        #[cfg(windows)]
        {
            imp::delete_route(route)
        }
        #[cfg(not(windows))]
        {
            let _ = route;
            Err(not_supported())
        }
    }

    fn list_interfaces(&self) -> FioResult<Vec<OsInterface>> {
        #[cfg(windows)]
        {
            imp::list_interfaces()
        }
        #[cfg(not(windows))]
        {
            Err(not_supported())
        }
    }

    fn luid_for(&self, alias: &str) -> FioResult<Option<u64>> {
        #[cfg(windows)]
        {
            imp::luid_for(alias)
        }
        #[cfg(not(windows))]
        {
            let _ = alias;
            Ok(None)
        }
    }

    fn set_dns(&self, interface: &str, servers: &[String]) -> FioResult<()> {
        #[cfg(windows)]
        {
            imp::set_dns(interface, servers)
        }
        #[cfg(not(windows))]
        {
            let _ = (interface, servers);
            Err(not_supported())
        }
    }

    fn get_dns(&self, interface: &str) -> FioResult<Vec<String>> {
        #[cfg(windows)]
        {
            imp::get_dns(interface)
        }
        #[cfg(not(windows))]
        {
            let _ = interface;
            Ok(Vec::new())
        }
    }

    fn get_mtu(&self, luid: u64) -> FioResult<Option<u32>> {
        #[cfg(windows)]
        {
            imp::get_mtu(luid)
        }
        #[cfg(not(windows))]
        {
            let _ = luid;
            Ok(None)
        }
    }

    fn set_mtu(&self, luid: u64, mtu: u32) -> FioResult<()> {
        #[cfg(windows)]
        {
            imp::set_mtu(luid, mtu)
        }
        #[cfg(not(windows))]
        {
            let _ = (luid, mtu);
            Err(not_supported())
        }
    }
}

#[cfg(not(windows))]
fn not_supported() -> FioError {
    FioError::NotSupported("tabela de rotas do Windows só existe no Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nome_da_implementacao() {
        assert_eq!(WindowsRouteOs::new().name(), "windows-iphlpapi");
    }

    #[cfg(windows)]
    #[test]
    fn listar_rotas_nao_quebra() {
        // Sem elevação a leitura ainda funciona; só a escrita exige admin.
        let routes = WindowsRouteOs::new().list_routes().expect("listar rotas");
        assert!(!routes.is_empty(), "toda máquina tem ao menos uma rota");
        assert!(routes.iter().all(|r| r.destination.contains('/')));
    }

    #[cfg(windows)]
    #[test]
    fn alias_da_interface_resolve_para_o_luid_da_rota() {
        let os = WindowsRouteOs::new();
        let routes = os.list_routes().expect("rotas");
        let interfaces = os.list_interfaces().expect("interfaces");
        let interface = interfaces
            .iter()
            .find(|interface| interface.if_index != 0)
            .expect("interface existente");
        assert_eq!(
            os.luid_for(&interface.alias).expect("resolver alias"),
            Some(interface.luid)
        );
        assert!(routes.iter().any(|route| {
            route.interface_luid == interface.luid
                && route.interface_alias.as_deref() == Some(interface.alias.as_str())
        }));
        let mtu = os.get_mtu(interface.luid).expect("ler MTU");
        assert!(mtu.is_some(), "deveria conseguir ler o MTU da interface");
    }
}
