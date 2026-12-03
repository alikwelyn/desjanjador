//! Camada de política de rotas — **independente do transporte**.
//!
//! Esta é a parte que dá nome ao produto: o motor sobe o túnel, mas quem
//! decide *o que passa por ele* é esta camada. Ela não conhece WireGuard: só
//! fala com [`RouteOs`] (tabela de rotas do sistema) e devolve um
//! [`PolicyPlan`] auditável.
//!
//! ## Implementações
//!
//! * [`DestinationRoutesPolicy`] — **real**. Split tunneling por **destino**
//!   (CIDR) via `GetIpForwardTable2`/`CreateIpForwardEntry2`/
//!   `DeleteIpForwardEntry2` na implementação [`crate::route_os::WindowsRouteOs`].
//!   Regras `App` e `Block` **não** são implementáveis assim e o `plan()`
//!   devolve [`fio_core::FioError::NotSupported`] com mensagem explícita — não
//!   fingimos cumprir o que a tabela de rotas não cumpre. É exatamente a
//!   limitação que mantém "seleção por aplicativo" como *pendente de
//!   validação* no produto.
//! * [`NoopPolicy`] — não altera nada. Usada em `--dry-run` e em testes de
//!   lifecycle que não querem mexer na rede.
//! * [`WfpPolicy`] — **PESQUISA**. `plan()` sempre devolve `NotSupported`.
//!   [`WfpPolicy::availability`] informa se o mecanismo WFP está presente
//!   (`FwpmEngineOpen0` abre um engine handle) e qual filtragem por app seria
//!   necessária. Não existe redirecionamento implementado: WFP filtra, não
//!   altera a interface de saída de um socket (isso exigiria um callout
//!   driver próprio).
//!
//! ## Limitações honestas do roteamento por destino
//!
//! * **Não é seleção por aplicativo.** Uma rota `1.2.3.0/24 → túnel` afeta
//!   *todos* os processos que falarem com esse destino, inclusive o que o
//!   usuário queria fora do túnel.
//! * **DNS é tudo-ou-nada.** Aplicamos servidores DNS na interface do túnel
//!   (métrica da interface), mas o Windows escolhe o resolvedor por rota; não
//!   há como garantir "DNS do Discord pelo túnel, DNS do Chrome direto" sem
//!   WFP/filtro por porta.
//! * **Bloqueio (kill switch) não existe por rota.** Bloquear exige filtro de
//!   pacotes (WFP) — devolvemos `NotSupported`.
//! * **Rota de destino é acumulativa**: a última interface que responder
//!   ganha por *métrica*, não por "prioridade de regra". O plano ordena por
//!   métrica e a verificação confere o estado final, não a intenção.
//! * **Revert** devolve a tabela ao estado anterior apenas para rotas criadas
//!   por nós (identificadas por destino + LUID). Rotas que outro processo
//!   criou no meio do caminho não são removidas — [`crate::rollback`] cobre
//!   esse caso com snapshot completo.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use fio_core::ipc::DiagnosticCheck;
use fio_core::{FioError, FioResult};
use sha2::{Digest, Sha256};

/// Natureza da política aplicada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    /// Rotas de destino no sistema (implementado).
    DestinationRoutes,
    /// Windows Filtering Platform (pesquisa: só diagnóstico).
    Wfp,
    /// Nada é alterado.
    Noop,
}

impl PolicyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyKind::DestinationRoutes => "destination_routes",
            PolicyKind::Wfp => "wfp",
            PolicyKind::Noop => "noop",
        }
    }
}

/// O que fazer com o tráfego que casa com a regra.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Sai pela interface física (nenhuma rota pelo túnel).
    Direct,
    /// Sai pelo adaptador indicado (o túnel).
    Relay { adapter: String },
    /// Descarta o tráfego — exige WFP; não implementado por rota.
    Block,
}

impl PolicyAction {
    pub fn is_relay(&self) -> bool {
        matches!(self, PolicyAction::Relay { .. })
    }
}

/// Escopo de uma regra.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// Processo (`Discord.exe`) — **não suportado** por rotas de destino.
    App { exe: String },
    /// Destino CIDR (`203.0.113.0/24`).
    Destination { cidr: String },
    /// Todo o tráfego.
    All,
}

/// Regra declarativa.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PolicyRule {
    pub scope: RuleScope,
    pub action: PolicyAction,
}

impl PolicyRule {
    pub fn destination(cidr: &str, action: PolicyAction) -> Self {
        Self {
            scope: RuleScope::Destination {
                cidr: cidr.to_string(),
            },
            action,
        }
    }

    pub fn app(exe: &str, action: PolicyAction) -> Self {
        Self {
            scope: RuleScope::App {
                exe: exe.to_string(),
            },
            action,
        }
    }

    pub fn all(action: PolicyAction) -> Self {
        Self {
            scope: RuleScope::All,
            action,
        }
    }
}

/// Pedido de política (entrada de [`PolicyEngine::plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequest {
    /// Adaptador do túnel (nome/alias do Windows).
    pub adapter: String,
    pub rules: Vec<PolicyRule>,
    pub kill_switch: bool,
    pub block_dns_leak: bool,
    /// Servidores DNS a aplicar na interface do túnel.
    pub dns_servers: Vec<String>,
    /// Manter rede local (`192.168.0.0/16` etc.) direta.
    pub lan_bypass: bool,
    /// Ação para quem não casa com nenhuma regra.
    pub default_action: PolicyAction,
    pub now_unix: i64,
}

impl PolicyRequest {
    pub fn new(adapter: impl Into<String>) -> Self {
        Self {
            adapter: adapter.into(),
            rules: Vec::new(),
            kill_switch: false,
            block_dns_leak: true,
            dns_servers: Vec::new(),
            lan_bypass: true,
            default_action: PolicyAction::Direct,
            now_unix: fio_core::events::now_unix(),
        }
    }

    pub fn with_rules(mut self, rules: Vec<PolicyRule>) -> Self {
        self.rules = rules;
        self
    }

    /// Monta o pedido a partir da configuração de roteamento do `fio-core`.
    pub fn from_config(config: &fio_core::Config, adapter: impl Into<String>) -> Self {
        let routing = &config.routing;
        let dns_servers = config
            .profile
            .as_ref()
            .and_then(|p| p.dns.clone())
            .map(|dns| split_dns(&dns))
            .unwrap_or_default();
        let mut request = Self::new(adapter);
        request.kill_switch = routing.kill_switch;
        request.block_dns_leak = routing.block_dns_leak;
        request.lan_bypass = routing.include_lan;
        request.dns_servers = dns_servers;
        request.default_action = match routing.default_action {
            fio_core::config::RouteAction::Direct => PolicyAction::Direct,
            fio_core::config::RouteAction::Relay => PolicyAction::Relay {
                adapter: request.adapter.clone(),
            },
            fio_core::config::RouteAction::Block => PolicyAction::Block,
        };
        let relay = PolicyAction::Relay {
            adapter: request.adapter.clone(),
        };
        // Regras efetivas dependem do modo (docs/ARCHITECTURE.md §6.2):
        // a tabela de rotas do Windows só roteia por DESTINO; seleção por
        // processo exigiria WFP/callout driver e devolve NotSupported.
        request.rules = match routing.mode {
            fio_core::config::RoutingMode::Direct => Vec::new(),
            fio_core::config::RoutingMode::FullTunnel => {
                vec![PolicyRule::destination("0.0.0.0/0", relay)]
            }
            fio_core::config::RoutingMode::Selective => routing
                .rules
                .iter()
                .filter(|rule| rule.enabled)
                .map(|rule| {
                    let action = match rule.action {
                        fio_core::config::RouteAction::Direct => PolicyAction::Direct,
                        fio_core::config::RouteAction::Relay => relay.clone(),
                        fio_core::config::RouteAction::Block => PolicyAction::Block,
                    };
                    if let Some(cidr) = &rule.cidr {
                        return PolicyRule::destination(cidr, action);
                    }
                    match (&rule.executable, &rule.path) {
                        (Some(exe), _) => PolicyRule::app(exe, action),
                        (None, Some(path)) => PolicyRule::app(path, action),
                        (None, None) => PolicyRule::all(action),
                    }
                })
                .collect(),
        };
        request
    }
}

fn split_dns(value: &str) -> Vec<String> {
    value
        .split([',', ' '])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Rota concreta que o plano pretende ter ao final.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlannedRoute {
    /// Destino em CIDR.
    pub destination: String,
    /// Ação desejada para esse destino.
    pub action: PolicyAction,
    /// Métrica da rota (menor = mais prioritária).
    pub metric: u32,
    /// Origem da decisão (para auditoria).
    pub origin: String,
}

/// Plano auditável devolvido por [`PolicyEngine::plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPlan {
    pub kind: PolicyKind,
    pub rules: Vec<PolicyRule>,
    pub kill_switch: bool,
    pub block_dns_leak: bool,
    pub adapter: String,
    pub created_unix: i64,
    /// SHA-256 do conteúdo do plano — permite detectar plano trocado.
    pub fingerprint: String,
    /// Rotas que `apply` vai efetivamente garantir.
    pub routes: Vec<PlannedRoute>,
    /// DNS a aplicar na interface do túnel.
    pub dns_servers: Vec<String>,
    /// Avisos honestos sobre o que o plano **não** cobre.
    pub notes: Vec<String>,
}

impl PolicyPlan {
    /// Plano vazio (usado por [`NoopPolicy`] e em `--dry-run`).
    pub fn empty(kind: PolicyKind, adapter: impl Into<String>) -> Self {
        let adapter = adapter.into();
        let mut plan = Self {
            kind,
            rules: Vec::new(),
            kill_switch: false,
            block_dns_leak: false,
            adapter,
            created_unix: fio_core::events::now_unix(),
            fingerprint: String::new(),
            routes: Vec::new(),
            dns_servers: Vec::new(),
            notes: Vec::new(),
        };
        plan.fingerprint = plan.compute_fingerprint();
        plan
    }

    /// Recalcula o fingerprint a partir do conteúdo normalizado.
    pub fn compute_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.kind.as_str().as_bytes());
        hasher.update(self.adapter.as_bytes());
        hasher.update([self.kill_switch as u8, self.block_dns_leak as u8]);
        for route in &self.routes {
            hasher.update(route.destination.as_bytes());
            hasher.update(format!("{:?}", route.action).as_bytes());
            hasher.update(route.metric.to_le_bytes());
        }
        for dns in &self.dns_servers {
            hasher.update(dns.as_bytes());
        }
        let digest = hasher.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Rotas de relay (as que criam entradas na tabela).
    pub fn relay_routes(&self) -> impl Iterator<Item = &PlannedRoute> {
        self.routes.iter().filter(|r| r.action.is_relay())
    }
}

/// Resultado da verificação pós-aplicação.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyVerification {
    pub ok: bool,
    pub checked: usize,
    /// Rotas/DNS que deveriam existir e não existem.
    pub missing: Vec<String>,
    /// Rotas/DNS que existem e não deveriam.
    pub extra: Vec<String>,
    pub notes: Vec<String>,
}

impl PolicyVerification {
    pub fn summary_pt(&self) -> String {
        if self.ok {
            format!("política verificada ({} itens)", self.checked)
        } else {
            format!(
                "política divergente: {} faltando, {} sobrando",
                self.missing.len(),
                self.extra.len()
            )
        }
    }
}

/// Contrato da camada de política.
pub trait PolicyEngine: Send {
    fn kind(&self) -> PolicyKind;
    fn plan(&self, request: &PolicyRequest) -> FioResult<PolicyPlan>;
    fn apply(&mut self, plan: &PolicyPlan) -> FioResult<()>;
    fn revert(&mut self, plan: &PolicyPlan) -> FioResult<()>;
    fn verify(&self, plan: &PolicyPlan) -> FioResult<PolicyVerification>;
}

// ---------------------------------------------------------------------------
// Abstração de SO para rotas
// ---------------------------------------------------------------------------

/// Rota como o SO a vê (subconjunto de `MIB_IPFORWARD_ROW2`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OsRoute {
    /// Destino em CIDR (`0.0.0.0/0`, `10.66.0.0/24`).
    pub destination: String,
    /// LUID da interface de saída.
    pub interface_luid: u64,
    /// Alias da interface, quando conhecido.
    #[serde(default)]
    pub interface_alias: Option<String>,
    /// Próximo salto (`0.0.0.0` = on-link).
    #[serde(default)]
    pub next_hop: Option<String>,
    #[serde(default)]
    pub metric: u32,
    /// Protocolo/origem (`netmgmt`, `dhcp`, `manual`, ...).
    #[serde(default)]
    pub protocol: String,
}

impl OsRoute {
    pub fn new(destination: &str, interface_luid: u64) -> Self {
        Self {
            destination: normalize_cidr(destination),
            interface_luid,
            interface_alias: None,
            next_hop: None,
            metric: 0,
            protocol: "netmgmt".into(),
        }
    }

    pub fn with_metric(mut self, metric: u32) -> Self {
        self.metric = metric;
        self
    }

    pub fn with_alias(mut self, alias: &str) -> Self {
        self.interface_alias = Some(alias.to_string());
        self
    }

    /// Chave de identidade usada para idempotência (destino + interface).
    pub fn key(&self) -> String {
        format!("{}@{}", self.destination, self.interface_luid)
    }

    pub fn describe_pt(&self) -> String {
        format!(
            "{} via {} (métrica {})",
            self.destination,
            self.interface_alias
                .clone()
                .unwrap_or_else(|| format!("LUID {}", self.interface_luid)),
            self.metric
        )
    }
}

/// Interface de rede visível ao SO.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OsInterface {
    pub luid: u64,
    pub alias: String,
    #[serde(default)]
    pub if_index: u32,
    #[serde(default)]
    pub mtu: u32,
    #[serde(default)]
    pub is_tunnel: bool,
}

/// Acesso à tabela de rotas/DNS/MTU do sistema.
///
/// Recebe `&self`: as implementações reais são sem estado (chamam a API) e
/// [`FakeRouteOs`] usa `Mutex` interno, o que permite compartilhar um único
/// `Arc<dyn RouteOs>` entre política, rollback e diagnóstico.
pub trait RouteOs: Send + Sync {
    fn name(&self) -> &'static str;
    fn list_routes(&self) -> FioResult<Vec<OsRoute>>;
    fn add_route(&self, route: &OsRoute) -> FioResult<()>;
    fn delete_route(&self, route: &OsRoute) -> FioResult<()>;
    fn list_interfaces(&self) -> FioResult<Vec<OsInterface>>;
    fn luid_for(&self, alias: &str) -> FioResult<Option<u64>>;
    fn set_dns(&self, interface: &str, servers: &[String]) -> FioResult<()>;
    fn get_dns(&self, interface: &str) -> FioResult<Vec<String>>;
    fn get_mtu(&self, luid: u64) -> FioResult<Option<u32>>;
    fn set_mtu(&self, luid: u64, mtu: u32) -> FioResult<()>;
}

/// Normaliza um CIDR (remove espaços, garante `/prefixo`).
pub fn normalize_cidr(cidr: &str) -> String {
    let trimmed = cidr.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        format!("{trimmed}/128")
    } else {
        format!("{trimmed}/32")
    }
}

// ---------------------------------------------------------------------------
// FakeRouteOs (em memória, usado em 100% dos testes)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FakeState {
    routes: Vec<OsRoute>,
    dns: BTreeMap<String, Vec<String>>,
    mtu: BTreeMap<u64, u32>,
    luids: BTreeMap<String, u64>,
    calls: Vec<String>,
    fail_next: Option<String>,
    fail_all: bool,
}

/// Implementação em memória de [`RouteOs`] — **nenhum teste toca na tabela de
/// rotas real do Windows.**
#[derive(Debug, Default)]
pub struct FakeRouteOs {
    state: Mutex<FakeState>,
}

impl FakeRouteOs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra uma interface (alias → LUID).
    pub fn add_interface(&self, alias: &str, luid: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.luids.insert(alias.to_string(), luid);
        }
    }

    /// Registra uma interface de túnel com alias e LUID.
    pub fn with_interface(alias: &str, luid: u64) -> Self {
        let fake = Self::new();
        fake.add_interface(alias, luid);
        fake
    }

    /// Pré-carrega uma rota (simula estado anterior à aplicação).
    pub fn seed_route(&self, route: OsRoute) {
        if let Ok(mut state) = self.state.lock() {
            if !state.routes.iter().any(|r| r.key() == route.key()) {
                state.routes.push(route);
            }
        }
    }

    /// Pré-carrega DNS de uma interface.
    pub fn seed_dns(&self, interface: &str, servers: &[&str]) {
        if let Ok(mut state) = self.state.lock() {
            state.dns.insert(
                interface.to_string(),
                servers.iter().map(|s| s.to_string()).collect(),
            );
        }
    }

    pub fn seed_mtu(&self, luid: u64, mtu: u32) {
        if let Ok(mut state) = self.state.lock() {
            state.mtu.insert(luid, mtu);
        }
    }

    /// Rotas atuais (cópia).
    pub fn routes(&self) -> Vec<OsRoute> {
        self.state
            .lock()
            .map(|s| s.routes.clone())
            .unwrap_or_default()
    }

    /// Chamadas registradas, em ordem (`add:ciclo`, `del:...`, `dns:...`).
    pub fn calls(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.calls.clone())
            .unwrap_or_default()
    }

    /// Faz a *próxima* operação de escrita falhar com a mensagem dada.
    pub fn fail_next(&self, message: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.fail_next = Some(message.to_string());
        }
    }

    /// Faz **todas** as escritas falharem (simula SO quebrado).
    pub fn fail_all(&self, enabled: bool) {
        if let Ok(mut state) = self.state.lock() {
            state.fail_all = enabled;
        }
    }

    fn check_failure(state: &mut FakeState, operation: &str) -> FioResult<()> {
        state.calls.push(operation.to_string());
        if state.fail_all {
            return Err(FioError::Policy(format!(
                "FakeRouteOs: falha simulada em {operation}"
            )));
        }
        if let Some(message) = state.fail_next.take() {
            return Err(FioError::Policy(format!(
                "FakeRouteOs: {message} ({operation})"
            )));
        }
        Ok(())
    }
}

impl RouteOs for FakeRouteOs {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn list_routes(&self) -> FioResult<Vec<OsRoute>> {
        let state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Ok(state.routes.clone())
    }

    fn add_route(&self, route: &OsRoute) -> FioResult<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Self::check_failure(&mut state, &format!("add:{}", route.key()))?;
        if !state.routes.iter().any(|r| r.key() == route.key()) {
            state.routes.push(route.clone());
        }
        Ok(())
    }

    fn delete_route(&self, route: &OsRoute) -> FioResult<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Self::check_failure(&mut state, &format!("del:{}", route.key()))?;
        state.routes.retain(|r| r.key() != route.key());
        Ok(())
    }

    fn list_interfaces(&self) -> FioResult<Vec<OsInterface>> {
        let state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Ok(state
            .luids
            .iter()
            .map(|(alias, luid)| OsInterface {
                luid: *luid,
                alias: alias.clone(),
                if_index: (*luid as u32) & 0xFFFF,
                mtu: state.mtu.get(luid).copied().unwrap_or(1420),
                is_tunnel: alias.starts_with("desjanjador") || alias.contains("WireGuard"),
            })
            .collect())
    }

    fn luid_for(&self, alias: &str) -> FioResult<Option<u64>> {
        let state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Ok(state.luids.get(alias).copied())
    }

    fn set_dns(&self, interface: &str, servers: &[String]) -> FioResult<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Self::check_failure(&mut state, &format!("dns:{interface}"))?;
        state.dns.insert(interface.to_string(), servers.to_vec());
        Ok(())
    }

    fn get_dns(&self, interface: &str) -> FioResult<Vec<String>> {
        let state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Ok(state.dns.get(interface).cloned().unwrap_or_default())
    }

    fn get_mtu(&self, luid: u64) -> FioResult<Option<u32>> {
        let state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Ok(state.mtu.get(&luid).copied())
    }

    fn set_mtu(&self, luid: u64, mtu: u32) -> FioResult<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| FioError::Internal("FakeRouteOs envenenado".into()))?;
        Self::check_failure(&mut state, &format!("mtu:{luid}"))?;
        state.mtu.insert(luid, mtu);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Política por rotas de destino (implementação real)
// ---------------------------------------------------------------------------

/// Split tunneling por **destino**, usando a tabela de rotas do sistema.
pub struct DestinationRoutesPolicy {
    os: Arc<dyn RouteOs>,
    adapter: String,
    /// DNS que existia antes de aplicarmos (para reverter de verdade).
    previous_dns: Option<(String, Vec<String>)>,
    /// Fingerprint do último plano aplicado com sucesso.
    applied: Option<String>,
}

impl std::fmt::Debug for DestinationRoutesPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DestinationRoutesPolicy")
            .field("os", &self.os.name())
            .field("adapter", &self.adapter)
            .field("applied", &self.applied)
            .finish()
    }
}

impl DestinationRoutesPolicy {
    pub fn new(os: Arc<dyn RouteOs>, adapter: impl Into<String>) -> Self {
        Self {
            os,
            adapter: adapter.into(),
            previous_dns: None,
            applied: None,
        }
    }

    /// Métrica usada nas rotas do túnel. Menor que a padrão do Windows (256+
    /// para interfaces físicas), garantindo que a rota do túnel ganhe.
    pub const RELAY_METRIC: u32 = 5;

    /// CIDRs de rede local que permanecem diretas quando `lan_bypass`.
    const LAN_CIDRS: &'static [&'static str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ];

    fn relay_action(&self) -> PolicyAction {
        PolicyAction::Relay {
            adapter: self.adapter.clone(),
        }
    }
}

impl PolicyEngine for DestinationRoutesPolicy {
    fn kind(&self) -> PolicyKind {
        PolicyKind::DestinationRoutes
    }

    fn plan(&self, request: &PolicyRequest) -> FioResult<PolicyPlan> {
        if request.adapter.trim().is_empty() {
            return Err(FioError::Policy("adaptador do túnel vazio".into()));
        }
        if !request.adapter.eq_ignore_ascii_case(&self.adapter) {
            return Err(FioError::Policy(format!(
                "plano pedido para '{}' mas a política aponta para '{}'",
                request.adapter, self.adapter
            )));
        }
        // Recusas honestas: o que a tabela de rotas não sabe fazer.
        if let Some(rule) = request
            .rules
            .iter()
            .find(|r| matches!(r.scope, RuleScope::App { .. }))
        {
            let exe = match &rule.scope {
                RuleScope::App { exe } => exe.clone(),
                _ => String::new(),
            };
            return Err(FioError::NotSupported(format!(
                "rota por aplicativo ('{exe}') não é implementável só com a tabela de rotas: \
                 o roteamento do Windows é por destino/interface, não por processo. \
                 Use regras de destino (CIDR) ou aguarde a validação da camada WFP."
            )));
        }
        if request.kill_switch {
            return Err(FioError::NotSupported(
                "kill switch exige filtro de pacotes (WFP) e não é implementável por rotas: \
                 uma rota não bloqueia pacotes. Desligue routing.kill_switch enquanto a \
                 camada WFP estiver em pesquisa."
                    .into(),
            ));
        }

        let mut notes = Vec::new();
        let mut routes: Vec<PlannedRoute> = Vec::new();

        for rule in &request.rules {
            let (cidr, is_all) = match &rule.scope {
                RuleScope::Destination { cidr } => (normalize_cidr(cidr), false),
                RuleScope::All => ("0.0.0.0/0".to_string(), true),
                RuleScope::App { .. } => unreachable!("App já recusado acima"),
            };
            fio_core::profile::validate_cidr(&cidr).map_err(|e| {
                FioError::Policy(format!("regra com destino inválido '{cidr}': {e}"))
            })?;
            match &rule.action {
                PolicyAction::Relay { adapter } => {
                    if !adapter.eq_ignore_ascii_case(&self.adapter) {
                        return Err(FioError::Policy(format!(
                            "regra pede relay por '{adapter}' mas só existe o túnel '{}'",
                            self.adapter
                        )));
                    }
                    routes.push(PlannedRoute {
                        destination: cidr,
                        action: self.relay_action(),
                        metric: Self::RELAY_METRIC,
                        origin: if is_all {
                            "regra:todo-o-tráfego".into()
                        } else {
                            "regra:destino".into()
                        },
                    });
                }
                PolicyAction::Direct => {
                    if is_all {
                        notes.push(
                            "regra 'direto para tudo' não cria rota: é o comportamento padrão"
                                .into(),
                        );
                    } else {
                        routes.push(PlannedRoute {
                            destination: cidr,
                            action: PolicyAction::Direct,
                            metric: 0,
                            origin: "regra:destino".into(),
                        });
                    }
                }
                PolicyAction::Block => {
                    return Err(FioError::NotSupported(format!(
                        "bloqueio de '{cidr}' exige firewall/WFP; uma rota não descarta pacotes"
                    )));
                }
            }
        }

        // Rede local continua direta quando pedido: em modo túnel integral
        // precisamos de rotas diretas explícitas, senão tudo vai para o túnel.
        if request.lan_bypass {
            for cidr in Self::LAN_CIDRS {
                if routes.iter().any(|r| r.destination == *cidr) {
                    continue;
                }
                routes.push(PlannedRoute {
                    destination: (*cidr).to_string(),
                    action: PolicyAction::Direct,
                    metric: 0,
                    origin: "politica:rede-local".into(),
                });
            }
            notes.push("rede local (RFC1918) mantida fora do túnel".into());
        }

        let mut dns_servers = Vec::new();
        if request.block_dns_leak {
            if request.dns_servers.is_empty() {
                notes.push(
                    "bloqueio de vazamento de DNS pedido, mas o perfil não define DNS: \
                     a interface do túnel usará o DNS que o Windows escolher (risco de vazamento)"
                        .into(),
                );
            } else {
                dns_servers = request.dns_servers.clone();
                notes.push(format!(
                    "DNS da interface do túnel definido para {} (não há filtro por porta — WFP pendente)",
                    dns_servers.join(", ")
                ));
            }
        } else if !request.dns_servers.is_empty() {
            dns_servers = request.dns_servers.clone();
        }

        if request.default_action.is_relay() && !routes.iter().any(|r| r.destination == "0.0.0.0/0")
        {
            notes.push(
                "default_action=relay sem regra 'todo o tráfego': apenas os destinos listados \
                 entram no túnel"
                    .into(),
            );
        }

        let mut plan = PolicyPlan {
            kind: PolicyKind::DestinationRoutes,
            rules: request.rules.clone(),
            kill_switch: request.kill_switch,
            block_dns_leak: request.block_dns_leak,
            adapter: self.adapter.clone(),
            created_unix: if request.now_unix > 0 {
                request.now_unix
            } else {
                fio_core::events::now_unix()
            },
            fingerprint: String::new(),
            routes,
            dns_servers,
            notes,
        };
        plan.fingerprint = plan.compute_fingerprint();
        Ok(plan)
    }

    fn apply(&mut self, plan: &PolicyPlan) -> FioResult<()> {
        if plan.fingerprint != plan.compute_fingerprint() {
            return Err(FioError::Policy(
                "plano alterado depois de criado (fingerprint não confere)".into(),
            ));
        }
        if plan.kind != PolicyKind::DestinationRoutes {
            return Err(FioError::Policy(format!(
                "política por destino recebeu plano {:?}",
                plan.kind
            )));
        }
        if !plan.adapter.eq_ignore_ascii_case(&self.adapter) {
            return Err(FioError::Policy(format!(
                "plano é para o adaptador '{}', política para '{}'",
                plan.adapter, self.adapter
            )));
        }
        let Some(luid) = self.os.luid_for(&self.adapter)? else {
            return Err(FioError::Policy(format!(
                "adaptador '{}' não existe (o túnel subiu?)",
                self.adapter
            )));
        };

        // DNS: guarda o estado anterior uma única vez.
        if !plan.dns_servers.is_empty() && self.previous_dns.is_none() {
            let previous = self.os.get_dns(&self.adapter).unwrap_or_default();
            self.previous_dns = Some((self.adapter.clone(), previous));
        }

        let mut failures: Vec<String> = Vec::new();
        for route in &plan.routes {
            match &route.action {
                PolicyAction::Relay { .. } => {
                    let os_route = OsRoute::new(&route.destination, luid)
                        .with_metric(route.metric)
                        .with_alias(&self.adapter);
                    if let Err(err) = self.os.add_route(&os_route) {
                        failures.push(format!("{}: {err}", route.destination));
                    }
                }
                PolicyAction::Direct => {
                    // "Direto" = garantir que não existe rota de relay nossa
                    // para o destino (a rota padrão do sistema volta a valer).
                    let existing = self.os.list_routes().unwrap_or_default();
                    for candidate in existing
                        .iter()
                        .filter(|r| r.destination == route.destination && r.interface_luid == luid)
                    {
                        if let Err(err) = self.os.delete_route(candidate) {
                            failures.push(format!("{}: {err}", route.destination));
                        }
                    }
                }
                PolicyAction::Block => {
                    failures.push(format!(
                        "{}: bloqueio não suportado por rota",
                        route.destination
                    ));
                }
            }
        }

        if !plan.dns_servers.is_empty() {
            if let Err(err) = self.os.set_dns(&self.adapter, &plan.dns_servers) {
                failures.push(format!("dns: {err}"));
            }
        }

        if !failures.is_empty() {
            return Err(FioError::Policy(format!(
                "falha ao aplicar {} de {} itens do plano: {}",
                failures.len(),
                plan.routes.len() + usize::from(!plan.dns_servers.is_empty()),
                failures.join("; ")
            )));
        }
        self.applied = Some(plan.fingerprint.clone());
        Ok(())
    }

    fn revert(&mut self, plan: &PolicyPlan) -> FioResult<()> {
        let Some(luid) = self.os.luid_for(&self.adapter)? else {
            // Adaptador já não existe: nada a reverter na tabela.
            return Ok(());
        };
        let mut failures: Vec<String> = Vec::new();
        let existing = self.os.list_routes().unwrap_or_default();
        for route in &plan.routes {
            if !route.action.is_relay() {
                continue;
            }
            for candidate in existing
                .iter()
                .filter(|r| r.destination == route.destination && r.interface_luid == luid)
            {
                if let Err(err) = self.os.delete_route(candidate) {
                    failures.push(format!("{}: {err}", route.destination));
                }
            }
        }
        if let Some((interface, previous)) = self.previous_dns.take() {
            if let Err(err) = self.os.set_dns(&interface, &previous) {
                failures.push(format!("dns: {err}"));
            }
        }
        self.applied = None;
        if !failures.is_empty() {
            return Err(FioError::Policy(format!(
                "reversão parcial da política: {}",
                failures.join("; ")
            )));
        }
        Ok(())
    }

    fn verify(&self, plan: &PolicyPlan) -> FioResult<PolicyVerification> {
        let routes = self.os.list_routes()?;
        let luid = self.os.luid_for(&self.adapter)?;
        let mut verification = PolicyVerification {
            checked: 0,
            ..PolicyVerification::default()
        };

        for route in &plan.routes {
            verification.checked += 1;
            let present = match luid {
                Some(luid) => routes
                    .iter()
                    .any(|r| r.destination == route.destination && r.interface_luid == luid),
                None => false,
            };
            match (&route.action, present) {
                (PolicyAction::Relay { .. }, false) => {
                    verification.missing.push(route.destination.clone());
                }
                (PolicyAction::Relay { .. }, true) => {}
                (PolicyAction::Direct, true) => {
                    verification.extra.push(route.destination.clone());
                }
                (PolicyAction::Direct, false) => {}
                (PolicyAction::Block, _) => {
                    verification
                        .extra
                        .push(format!("{} (bloqueio não suportado)", route.destination));
                }
            }
        }

        if !plan.dns_servers.is_empty() {
            verification.checked += 1;
            let current = self.os.get_dns(&self.adapter)?;
            if current != plan.dns_servers {
                verification.notes.push(format!(
                    "DNS da interface é {current:?}, plano pede {:?}",
                    plan.dns_servers
                ));
            }
        }

        verification.ok = verification.missing.is_empty() && verification.extra.is_empty();
        Ok(verification)
    }
}

// ---------------------------------------------------------------------------
// Noop
// ---------------------------------------------------------------------------

/// Política que não altera nada (`--dry-run` e testes de lifecycle).
#[derive(Debug, Default)]
pub struct NoopPolicy {
    adapter: String,
}

impl NoopPolicy {
    pub fn new(adapter: impl Into<String>) -> Self {
        Self {
            adapter: adapter.into(),
        }
    }
}

impl PolicyEngine for NoopPolicy {
    fn kind(&self) -> PolicyKind {
        PolicyKind::Noop
    }

    fn plan(&self, request: &PolicyRequest) -> FioResult<PolicyPlan> {
        let mut plan = PolicyPlan::empty(PolicyKind::Noop, self.adapter.clone());
        plan.rules = request.rules.clone();
        plan.note_ignored();
        plan.fingerprint = plan.compute_fingerprint();
        Ok(plan)
    }

    fn apply(&mut self, _plan: &PolicyPlan) -> FioResult<()> {
        Ok(())
    }

    fn revert(&mut self, _plan: &PolicyPlan) -> FioResult<()> {
        Ok(())
    }

    fn verify(&self, plan: &PolicyPlan) -> FioResult<PolicyVerification> {
        Ok(PolicyVerification {
            ok: true,
            checked: plan.rules.len(),
            notes: vec!["NoopPolicy: nada foi aplicado (modo simulado)".into()],
            ..PolicyVerification::default()
        })
    }
}

impl PolicyPlan {
    fn note_ignored(&mut self) {
        self.notes
            .push("política Noop: nenhuma rota, DNS ou MTU foi alterado neste modo".into());
        if self.kill_switch || self.block_dns_leak {
            self.notes
                .push("kill switch / bloqueio de DNS não são aplicados pelo Noop".into());
        }
    }
}

// ---------------------------------------------------------------------------
// WFP (PESQUISA)
// ---------------------------------------------------------------------------

/// Disponibilidade do Windows Filtering Platform nesta máquina.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpAvailability {
    /// `fwpuclnt.dll` carregou.
    pub module_loaded: bool,
    /// `FwpmEngineOpen0` abriu um engine handle (a WFP está utilizável).
    pub engine_opens: bool,
    /// Explicação em português (inclusive quando falhou).
    pub detail: String,
}

/// **PESQUISA**: política via WFP.
///
/// Não há redirecionamento implementado — WFP filtra pacotes, não muda a
/// interface de saída de um socket existente. Bloquear por aplicativo e fazer
/// kill switch seriam possíveis com filtros `FWP_ACTION_BLOCK` por
/// `FWPM_CONDITION_ALE_APP_ID`, mas encaminhar o processo para o túnel exige
/// um *callout driver* próprio (o redirect layer). Por isso `plan()` devolve
/// `NotSupported` e este tipo existe apenas para diagnóstico.
#[derive(Debug, Default)]
pub struct WfpPolicy {
    adapter: String,
}

impl WfpPolicy {
    pub fn new(adapter: impl Into<String>) -> Self {
        Self {
            adapter: adapter.into(),
        }
    }

    /// Verifica se o motor da WFP está disponível (não cria filtros).
    pub fn availability(&self) -> WfpAvailability {
        #[cfg(windows)]
        {
            crate::wfp_probe::probe()
        }
        #[cfg(not(windows))]
        {
            WfpAvailability {
                module_loaded: false,
                engine_opens: false,
                detail: "WFP só existe no Windows".into(),
            }
        }
    }

    /// Checks de diagnóstico da camada WFP (inclui o que faltaria implementar).
    pub fn diagnostics(&self) -> Vec<DiagnosticCheck> {
        let availability = self.availability();
        vec![
            DiagnosticCheck {
                id: "policy.wfp.availability".into(),
                label: "Windows Filtering Platform".into(),
                ok: availability.engine_opens,
                detail: availability.detail,
            },
            DiagnosticCheck {
                id: "policy.wfp.redirect".into(),
                label: "Redirecionamento por aplicativo (WFP)".into(),
                ok: false,
                detail: format!(
                    "NÃO IMPLEMENTADO. Filtragem por app exigiria FWPM_CONDITION_ALE_APP_ID + \
                     camada de callout (redirect) para o adaptador '{}'. Hoje o desjanjador só faz \
                     roteamento por destino via tabela de rotas.",
                    self.adapter
                ),
            },
        ]
    }
}

impl PolicyEngine for WfpPolicy {
    fn kind(&self) -> PolicyKind {
        PolicyKind::Wfp
    }

    fn plan(&self, _request: &PolicyRequest) -> FioResult<PolicyPlan> {
        Err(FioError::NotSupported(
            "PESQUISA: política WFP não implementada; use DestinationRoutes".into(),
        ))
    }

    fn apply(&mut self, _plan: &PolicyPlan) -> FioResult<()> {
        Err(FioError::NotSupported(
            "PESQUISA: aplicar política WFP não implementado".into(),
        ))
    }

    fn revert(&mut self, _plan: &PolicyPlan) -> FioResult<()> {
        Err(FioError::NotSupported(
            "PESQUISA: reverter política WFP não implementado".into(),
        ))
    }

    fn verify(&self, _plan: &PolicyPlan) -> FioResult<PolicyVerification> {
        Err(FioError::NotSupported(
            "PESQUISA: verificar política WFP não implementado".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay() -> PolicyAction {
        PolicyAction::Relay {
            adapter: "desjanjador".into(),
        }
    }

    fn fake() -> Arc<FakeRouteOs> {
        let fake = FakeRouteOs::new();
        fake.add_interface("desjanjador", 700);
        fake.add_interface("Ethernet", 12);
        Arc::new(fake)
    }

    #[test]
    fn plano_por_destino_cria_rotas_de_relay() {
        let os = fake();
        let policy = DestinationRoutesPolicy::new(os.clone(), "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("203.0.113.0/24", relay())]);
        let plan = policy.plan(&req).expect("plano");
        assert_eq!(plan.kind, PolicyKind::DestinationRoutes);
        assert!(plan
            .routes
            .iter()
            .any(|r| r.destination == "203.0.113.0/24" && r.action.is_relay()));
        assert_eq!(plan.fingerprint.len(), 64);
        assert_eq!(plan.fingerprint, plan.compute_fingerprint());
    }

    #[test]
    fn plano_recusa_app_com_not_supported() {
        let os = fake();
        let policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::app("Discord.exe", relay())]);
        let err = policy.plan(&req).unwrap_err();
        assert!(matches!(err, FioError::NotSupported(_)));
        assert!(err.to_string().contains("aplicativo"));
    }

    #[test]
    fn plano_recusa_bloqueio_e_kill_switch() {
        let os = fake();
        let policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("desjanjador").with_rules(vec![PolicyRule::destination(
            "1.2.3.0/24",
            PolicyAction::Block,
        )]);
        assert!(matches!(
            policy.plan(&req).unwrap_err(),
            FioError::NotSupported(_)
        ));

        let mut req2 = PolicyRequest::new("desjanjador");
        req2.kill_switch = true;
        assert!(matches!(
            policy.plan(&req2).unwrap_err(),
            FioError::NotSupported(_)
        ));
    }

    #[test]
    fn plano_rejeita_adaptador_errado_e_cidr_invalido() {
        let os = fake();
        let policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("Outro");
        assert!(policy.plan(&req).is_err());

        let bad = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("300.1.1.1/33", relay())]);
        assert!(policy.plan(&bad).is_err());
    }

    #[test]
    fn apply_revert_verify_no_fake() {
        let os = fake();
        let mut policy = DestinationRoutesPolicy::new(os.clone(), "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("203.0.113.0/24", relay())]);
        let plan = policy.plan(&req).expect("plano");

        policy.apply(&plan).expect("apply");
        let routes = os.routes();
        assert!(
            routes
                .iter()
                .any(|r| r.destination == "203.0.113.0/24" && r.interface_luid == 700),
            "rota de relay deveria existir: {routes:?}"
        );

        let verification = policy.verify(&plan).expect("verify");
        assert!(verification.ok, "{verification:?}");

        policy.revert(&plan).expect("revert");
        assert!(
            !os.routes()
                .iter()
                .any(|r| r.destination == "203.0.113.0/24"),
            "rota deveria ter sido removida"
        );
        let verification = policy.verify(&plan).expect("verify pós-revert");
        assert!(!verification.ok);
        assert_eq!(verification.missing.len(), 1);
    }

    #[test]
    fn apply_e_idempotente() {
        let os = fake();
        let mut policy = DestinationRoutesPolicy::new(os.clone(), "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("198.51.100.0/24", relay())]);
        let plan = policy.plan(&req).expect("plano");
        policy.apply(&plan).expect("apply 1");
        policy.apply(&plan).expect("apply 2");
        let count = os
            .routes()
            .iter()
            .filter(|r| r.destination == "198.51.100.0/24")
            .count();
        assert_eq!(count, 1, "não pode duplicar rota");
    }

    #[test]
    fn apply_falha_quando_adaptador_nao_existe() {
        let os = Arc::new(FakeRouteOs::new());
        let mut policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("203.0.113.0/24", relay())]);
        let plan = policy.plan(&req).expect("plano");
        let err = policy.apply(&plan).unwrap_err();
        assert!(err.to_string().contains("não existe"));
    }

    #[test]
    fn apply_reporta_erro_do_os_sem_silenciar() {
        let os = fake();
        let mut policy = DestinationRoutesPolicy::new(os.clone(), "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("203.0.113.0/24", relay())]);
        let plan = policy.plan(&req).expect("plano");
        os.fail_next("tabela de rotas cheia");
        let err = policy.apply(&plan).unwrap_err();
        assert!(err.to_string().contains("falha ao aplicar"));
    }

    #[test]
    fn plano_adulterado_e_recusado() {
        let os = fake();
        let mut policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("desjanjador")
            .with_rules(vec![PolicyRule::destination("203.0.113.0/24", relay())]);
        let mut plan = policy.plan(&req).expect("plano");
        plan.routes.push(PlannedRoute {
            destination: "8.8.8.8/32".into(),
            action: relay(),
            metric: 5,
            origin: "injetado".into(),
        });
        assert!(policy.apply(&plan).is_err());
    }

    #[test]
    fn dns_aplicado_e_revertido() {
        let os = fake();
        os.seed_dns("desjanjador", &["1.1.1.1"]);
        let mut policy = DestinationRoutesPolicy::new(os.clone(), "desjanjador");
        let mut req = PolicyRequest::new("desjanjador");
        req.dns_servers = vec!["10.66.0.1".into()];
        req.block_dns_leak = true;
        let plan = policy.plan(&req).expect("plano");
        policy.apply(&plan).expect("apply");
        assert_eq!(
            os.get_dns("desjanjador").unwrap(),
            vec!["10.66.0.1".to_string()]
        );
        policy.revert(&plan).expect("revert");
        assert_eq!(
            os.get_dns("desjanjador").unwrap(),
            vec!["1.1.1.1".to_string()]
        );
    }

    #[test]
    fn rede_local_fica_direta() {
        let os = fake();
        let policy = DestinationRoutesPolicy::new(os, "desjanjador");
        let req = PolicyRequest::new("desjanjador").with_rules(vec![PolicyRule::all(relay())]);
        let plan = policy.plan(&req).expect("plano");
        assert!(
            plan.routes
                .iter()
                .any(|r| r.destination == "192.168.0.0/16"
                    && matches!(r.action, PolicyAction::Direct))
        );
        assert!(plan.routes.iter().any(|r| r.destination == "0.0.0.0/0"));
    }

    #[test]
    fn noop_nunca_falha_e_nao_aplica_nada() {
        let mut policy = NoopPolicy::new("desjanjador");
        let mut req = PolicyRequest::new("desjanjador");
        req.kill_switch = true;
        let plan = policy.plan(&req).expect("plano noop");
        assert_eq!(plan.kind, PolicyKind::Noop);
        assert!(plan.routes.is_empty());
        policy.apply(&plan).expect("apply noop");
        policy.revert(&plan).expect("revert noop");
        assert!(policy.verify(&plan).expect("verify noop").ok);
    }

    #[test]
    fn wfp_e_pesquisa_e_devolve_not_supported() {
        let policy = WfpPolicy::new("desjanjador");
        let req = PolicyRequest::new("desjanjador");
        assert!(matches!(
            policy.plan(&req).unwrap_err(),
            FioError::NotSupported(_)
        ));
        let checks = policy.diagnostics();
        assert!(checks.iter().any(|c| c.id == "policy.wfp.availability"));
        assert!(checks
            .iter()
            .any(|c| c.id == "policy.wfp.redirect" && !c.ok));
    }

    #[test]
    fn padrao_e_direct_sem_fallback_silencioso() {
        // Produção: nada passa pelo túnel até o usuário escolher uma política.
        let config = fio_core::Config::default();
        assert_eq!(config.routing.mode, fio_core::config::RoutingMode::Direct);
        let req = PolicyRequest::from_config(&config, "desjanjador");
        assert!(
            req.rules.is_empty(),
            "modo direct não pode gerar regra de relay (sem fallback silencioso)"
        );
        let policy = DestinationRoutesPolicy::new(fake(), "desjanjador");
        let plan = policy.plan(&req).expect("direct planeja vazio");
        assert!(plan.rules.is_empty());
    }

    #[test]
    fn from_config_modo_integral_vira_rota_default() {
        // Túnel integral só quando escolhido EXPLICITAMENTE: rota 0.0.0.0/0.
        let mut config = fio_core::Config::default();
        config.routing.mode = fio_core::config::RoutingMode::FullTunnel;
        let req = PolicyRequest::from_config(&config, "desjanjador");
        assert_eq!(req.rules.len(), 1);
        match &req.rules[0].scope {
            RuleScope::Destination { cidr } => assert_eq!(cidr, "0.0.0.0/0"),
            other => panic!("esperava regra de destino, veio {other:?}"),
        }
        assert!(matches!(req.rules[0].action, PolicyAction::Relay { .. }));
        // Com um RouteOs falso o plano é montável (nenhum teste toca a rede real).
        let policy = DestinationRoutesPolicy::new(fake(), "desjanjador");
        let plan = policy.plan(&req).expect("túnel integral deve planejar");
        assert_eq!(plan.kind, PolicyKind::DestinationRoutes);
        assert!(!plan.rules.is_empty());
    }

    #[test]
    fn from_config_seletivo_por_aplicativo_e_pesquisa() {
        // Seleção por aplicativo continua devolvendo NotSupported — é a limitação
        // declarada do produto (WFP em pesquisa), não um bug escondido.
        let mut config = fio_core::Config::default();
        config.routing.mode = fio_core::config::RoutingMode::Selective;
        let req = PolicyRequest::from_config(&config, "desjanjador");
        assert_eq!(req.rules.len(), 3, "config padrão tem 3 regras por app");
        assert!(req
            .rules
            .iter()
            .all(|r| matches!(r.scope, RuleScope::App { .. })));
        let policy = DestinationRoutesPolicy::new(fake(), "desjanjador");
        assert!(matches!(
            policy.plan(&req).unwrap_err(),
            FioError::NotSupported(_)
        ));
    }

    #[test]
    fn from_config_seletivo_por_cidr_funciona() {
        // A forma de seleção que a tabela de rotas consegue cumprir: CIDR.
        let mut config = fio_core::Config::default();
        config.routing.mode = fio_core::config::RoutingMode::Selective;
        config.routing.rules = vec![fio_core::config::RouteRule {
            id: "discord-voice".into(),
            executable: None,
            path: None,
            cidr: Some("162.159.128.0/18".into()),
            action: fio_core::config::RouteAction::Relay,
            priority: 10,
            enabled: true,
            note: "voz do Discord (exemplo)".into(),
        }];
        let req = PolicyRequest::from_config(&config, "desjanjador");
        assert_eq!(req.rules.len(), 1);
        match &req.rules[0].scope {
            RuleScope::Destination { cidr } => assert_eq!(cidr, "162.159.128.0/18"),
            other => panic!("esperava destino, veio {other:?}"),
        }
        let policy = DestinationRoutesPolicy::new(fake(), "desjanjador");
        assert!(policy.plan(&req).is_ok());
    }

    #[test]
    fn normaliza_cidr() {
        assert_eq!(normalize_cidr("10.0.0.1"), "10.0.0.1/32");
        assert_eq!(normalize_cidr(" 10.0.0.0/24 "), "10.0.0.0/24");
        assert_eq!(normalize_cidr("::1"), "::1/128");
    }
}
