//! Aritmética de rede IPv4 usada para alocar o endereço de cada peer dentro da
//! rede do túnel.
//!
//! Convenções do projeto:
//!
//! - o **primeiro** endereço utilizável da rede é o servidor (`10.66.0.1`);
//! - os **clientes** começam em `10.66.0.2` e vão até o último endereço
//!   utilizável antes do broadcast;
//! - endereço de rede e de broadcast nunca são atribuídos;
//! - a alocação prefere endereços nunca usados (nem por peers revogados),
//!   para não "ressuscitar" um IP histórico. Se a rede estiver cheia de IPs
//!   históricos, reaproveita o menor IP livre entre os peers **ativos**.

use std::collections::HashSet;
use std::net::Ipv4Addr;

use fio_core::errors::{FioError, FioResult};

use crate::error::{CliError, CliResult};

/// Rede IPv4 em CIDR, normalizada (endereço de rede + prefixo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    base: u32,
    prefix: u8,
}

impl Ipv4Net {
    /// Interpreta `10.66.0.0/24`. Aceita qualquer endereço dentro da faixa
    /// (normaliza para o endereço de rede).
    ///
    /// Só IPv4: a alocação de peers é feita na rede IPv4 do túnel (o IPv6, se
    /// existir, é configurado manualmente no `wg0.conf`).
    pub fn parse(cidr: &str) -> FioResult<Self> {
        fio_core::profile::validate_cidr(cidr).map_err(FioError::Config)?;
        let (addr, prefix) = cidr.rsplit_once('/').ok_or_else(|| {
            FioError::Config(format!("'{cidr}' não está no formato endereço/máscara"))
        })?;
        let ip: Ipv4Addr = addr.trim().parse().map_err(|_| {
            FioError::Config(format!(
                "'{cidr}' não é uma rede IPv4 (esta ferramenta aloca peers em IPv4)"
            ))
        })?;
        let prefix: u8 = prefix
            .trim()
            .parse()
            .map_err(|_| FioError::Config(format!("máscara inválida em '{cidr}'")))?;
        if !(8..=30).contains(&prefix) {
            return Err(FioError::Config(format!(
                "máscara /{prefix} não suportada: use de /8 a /30 \
                 (precisa sobrar ao menos um endereço para cliente)"
            )));
        }
        let base = u32::from(ip) & Self::mask_for(prefix);
        Ok(Self { base, prefix })
    }

    /// Máscara de rede para um prefixo (`/24` → `255.255.255.0`).
    pub fn mask_for(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    /// Prefixo (`/24` → 24).
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Endereço de rede como `u32`.
    pub fn base(&self) -> u32 {
        self.base
    }

    /// Máscara como `u32`.
    pub fn mask(&self) -> u32 {
        Self::mask_for(self.prefix)
    }

    /// Endereço de broadcast.
    pub fn broadcast(&self) -> u32 {
        self.base | !self.mask()
    }

    /// Endereço do servidor: primeiro utilizável da rede (`rede + 1`).
    pub fn server(&self) -> u32 {
        self.base + 1
    }

    /// Primeiro endereço entregue a um cliente (`rede + 2`).
    pub fn first_peer(&self) -> u32 {
        self.base + 2
    }

    /// Último endereço utilizável (antes do broadcast).
    pub fn last_host(&self) -> u32 {
        self.broadcast() - 1
    }

    /// Se o endereço pertence à rede.
    pub fn contains(&self, addr: u32) -> bool {
        addr & self.mask() == self.base
    }

    /// Se o endereço é alocável para um cliente (nem rede, nem broadcast, nem
    /// servidor).
    pub fn is_assignable(&self, addr: u32) -> bool {
        self.contains(addr) && addr >= self.first_peer() && addr <= self.last_host()
    }

    /// Rede em notação CIDR (`10.66.0.0/24`).
    pub fn cidr(&self) -> String {
        format!("{}/{}", fmt_ipv4(self.base), self.prefix)
    }

    /// Endereço do servidor com a máscara da rede (`10.66.0.1/24`).
    pub fn server_cidr(&self) -> String {
        format!("{}/{}", fmt_ipv4(self.server()), self.prefix)
    }

    /// Quantidade de endereços alocáveis para clientes.
    pub fn peer_capacity(&self) -> u64 {
        (self.last_host() as u64).saturating_sub(self.first_peer() as u64) + 1
    }

    /// Aloca o próximo endereço livre.
    ///
    /// `used_active` são os IPs dos peers não revogados; `used_ever` inclui
    /// também os revogados (histórico).
    pub fn allocate(&self, used_active: &HashSet<u32>, used_ever: &HashSet<u32>) -> CliResult<u32> {
        // 1ª passada: endereço que nunca foi usado.
        for addr in self.first_peer()..=self.last_host() {
            if !used_ever.contains(&addr) {
                return Ok(addr);
            }
        }
        // 2ª passada: reaproveita endereço de peer revogado.
        for addr in self.first_peer()..=self.last_host() {
            if !used_active.contains(&addr) {
                return Ok(addr);
            }
        }
        Err(CliError::NetworkExhausted(self.cidr()))
    }
}

/// Interpreta um IPv4 (`10.66.0.2`).
pub fn parse_ipv4(text: &str) -> FioResult<u32> {
    text.trim()
        .parse::<Ipv4Addr>()
        .map(u32::from)
        .map_err(|_| FioError::Config(format!("'{text}' não é um endereço IPv4 válido")))
}

/// Formata um `u32` como IPv4 pontuado.
pub fn fmt_ipv4(value: u32) -> String {
    Ipv4Addr::from(value).to_string()
}

/// Formata um `u32` como endereço de host `/32` (formato do `AllowedIPs`).
pub fn host_cidr(value: u32) -> String {
    format!("{}/32", fmt_ipv4(value))
}

/// Normaliza o endereço informado pelo operador para `a.b.c.d/32`.
///
/// Aceita `10.66.0.5` e `10.66.0.5/32`; máscara diferente de `/32` é rejeitada
/// (cada peer é um host único na rede do túnel).
pub fn normalize_peer_address(text: &str) -> CliResult<u32> {
    let (addr, prefix) = match text.trim().rsplit_once('/') {
        Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
        None => (text.trim(), None),
    };
    if let Some(prefix) = prefix {
        if prefix != "32" {
            return Err(CliError::usage(format!(
                "endereço de peer precisa ser /32 (recebido '/{prefix}')"
            )));
        }
    }
    parse_ipv4(addr).map_err(CliError::Core)
}

/// Extrai o IP de um CIDR de host (`10.66.0.2/32` → `10.66.0.2`).
pub fn host_of_cidr(cidr: &str) -> FioResult<u32> {
    let (addr, _) = cidr
        .rsplit_once('/')
        .ok_or_else(|| FioError::Config(format!("'{cidr}' não é um CIDR")))?;
    parse_ipv4(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[&str]) -> HashSet<u32> {
        values.iter().map(|v| parse_ipv4(v).expect("ip")).collect()
    }

    #[test]
    fn normaliza_prefixo_e_endereco_de_rede() {
        let net = Ipv4Net::parse("10.66.0.0/24").expect("parse");
        assert_eq!(net.cidr(), "10.66.0.0/24");
        assert_eq!(net.server(), parse_ipv4("10.66.0.1").expect("ip"));
        assert_eq!(net.server_cidr(), "10.66.0.1/24");
        assert_eq!(net.first_peer(), parse_ipv4("10.66.0.2").expect("ip"));
        assert_eq!(net.broadcast(), parse_ipv4("10.66.0.255").expect("ip"));
        assert_eq!(net.last_host(), parse_ipv4("10.66.0.254").expect("ip"));
        assert_eq!(net.peer_capacity(), 253);

        // Endereço dentro da faixa é normalizado para a rede.
        let net2 = Ipv4Net::parse("10.66.0.77/24").expect("parse");
        assert_eq!(net2.cidr(), "10.66.0.0/24");
    }

    #[test]
    fn rejeita_mascaras_invalidas() {
        assert!(Ipv4Net::parse("10.66.0.0/31").is_err());
        assert!(Ipv4Net::parse("10.66.0.0/32").is_err());
        assert!(Ipv4Net::parse("10.66.0.0/7").is_err());
        assert!(Ipv4Net::parse("2001:db8::/64").is_err());
        assert!(Ipv4Net::parse("10.66.0.0").is_err());
    }

    #[test]
    fn pertinencia_e_assignabilidade() {
        let net = Ipv4Net::parse("10.66.0.0/24").expect("parse");
        assert!(net.contains(parse_ipv4("10.66.0.0").expect("ip")));
        assert!(!net.contains(parse_ipv4("10.66.1.1").expect("ip")));
        assert!(!net.is_assignable(parse_ipv4("10.66.0.1").expect("ip")));
        assert!(net.is_assignable(parse_ipv4("10.66.0.2").expect("ip")));
        assert!(!net.is_assignable(parse_ipv4("10.66.0.255").expect("ip")));
    }

    #[test]
    fn aloca_sequencial_e_pula_historico() {
        let net = Ipv4Net::parse("10.66.0.0/24").expect("parse");
        let active = set(&["10.66.0.2", "10.66.0.3"]);
        let ever = set(&["10.66.0.2", "10.66.0.3", "10.66.0.9"]);
        assert_eq!(
            net.allocate(&active, &ever).expect("aloca"),
            parse_ipv4("10.66.0.4").expect("ip")
        );

        // Com todos os IPs nunca usados ocupados, reaproveita o menor revogado.
        let mut active_all = HashSet::new();
        let mut ever_all = HashSet::new();
        for addr in net.first_peer()..=net.last_host() {
            ever_all.insert(addr);
        }
        active_all.insert(parse_ipv4("10.66.0.7").expect("ip"));
        assert_eq!(
            net.allocate(&active_all, &ever_all).expect("aloca"),
            parse_ipv4("10.66.0.2").expect("ip")
        );
    }

    #[test]
    fn rede_cheia_falha() {
        let net = Ipv4Net::parse("10.0.0.0/30").expect("parse");
        assert_eq!(net.peer_capacity(), 1);
        let active = set(&["10.0.0.2"]);
        let err = net.allocate(&active, &active).expect_err("deve falhar");
        assert_eq!(err.exit_code(), 65);
    }

    #[test]
    fn normaliza_endereco_de_peer() {
        assert_eq!(
            normalize_peer_address("10.66.0.5").expect("ok"),
            parse_ipv4("10.66.0.5").expect("ip")
        );
        assert_eq!(
            normalize_peer_address("10.66.0.5/32").expect("ok"),
            parse_ipv4("10.66.0.5").expect("ip")
        );
        assert!(normalize_peer_address("10.66.0.5/24").is_err());
        assert!(normalize_peer_address("10.66.0").is_err());
        assert_eq!(
            host_cidr(parse_ipv4("10.66.0.5").expect("ip")),
            "10.66.0.5/32"
        );
    }
}
