//! Configuração persistida em TOML.
//!
//! Tudo o que é segredo (chave privada do cliente, chave pré-compartilhada)
//! fica no cofre protegido por DPAPI em `secrets.dat`; o TOML guarda apenas a
//! referência (`secret_ref`). Assim, copiar o `config.toml` nunca vaza chaves.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::errors::{FioError, FioResult};
use crate::paths;
use crate::profile::{self, ImportedProfile};

/// Configuração completa do desjanjador (uma por máquina).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Versão do schema; migrações são aplicadas em [`Config::migrate`].
    pub schema: u32,
    /// Perfil de acesso atribuído a esta máquina (importado do servidor).
    pub profile: Option<Profile>,
    pub update: UpdateConfig,
    pub telemetry: TelemetryConfig,
    pub routing: RoutingConfig,
    pub logging: LoggingConfig,
    pub ui: UiConfig,
    pub engine: EngineConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: crate::CONFIG_SCHEMA,
            profile: None,
            update: UpdateConfig::default(),
            telemetry: TelemetryConfig::default(),
            routing: RoutingConfig::default(),
            logging: LoggingConfig::default(),
            ui: UiConfig::default(),
            engine: EngineConfig::default(),
        }
    }
}

/// Perfil individual de acesso (equivalente ao `wg0.conf` do cliente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Identificador curto, ex.: `alik-pc`.
    pub id: String,
    /// Rótulo exibido na interface.
    pub display_name: String,
    /// `host:porta` do bare metal.
    pub endpoint: String,
    /// Chave pública do servidor (base64, 32 bytes).
    pub server_public_key: String,
    /// Endereço do cliente na rede interna do túnel (ex.: `10.66.0.2/32`).
    pub client_address: String,
    /// DNS a usar enquanto o túnel está ativo.
    pub dns: Option<String>,
    pub mtu: u16,
    pub persistent_keepalive: u16,
    /// Destinos que passam pelo túnel quando o modo é túnel integral.
    pub allowed_ips: Vec<String>,
    /// Nome do segredo no cofre DPAPI. Nunca a chave em si.
    pub secret_ref: String,
    pub created_unix: i64,
}

impl Profile {
    /// Nome do segredo derivado do id do perfil.
    pub fn secret_name(id: &str) -> String {
        format!("profile/{id}/private-key")
    }

    /// Chave pública "amigável" para logs (8 primeiros caracteres).
    pub fn server_key_fingerprint(&self) -> String {
        let key = self.server_public_key.as_str();
        if key.len() <= 8 {
            "??".to_string()
        } else {
            format!("{}…", &key[..8])
        }
    }
}

/// Canal de atualização seguido pelo cliente.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

/// Como o aplicativo reage quando existe versão mais nova obrigatória.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateEnforcement {
    /// Bloqueia conectar até instalar a versão exigida.
    #[default]
    Hard,
    /// Avisa, mas permite conectar (usado só em desenvolvimento).
    Soft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateConfig {
    /// URL do manifesto JSON publicado junto ao release.
    pub manifest_url: String,
    pub channel: UpdateChannel,
    pub enforcement: UpdateEnforcement,
    pub check_on_start: bool,
    pub check_interval_secs: u64,
    /// Verificação de SHA-256 do instalador baixado (sempre ligada no release).
    pub verify_sha256: bool,
    /// Exige assinatura Ed25519 válida no manifesto (fail-closed). Padrão: falso
    /// no beta; ligue quando o pipeline passar a assinar o manifesto.
    pub require_signature: bool,
    /// Instalação silenciosa após o download (senão a UI pede confirmação).
    pub auto_install: bool,
    /// Tempo máximo de download, em segundos.
    pub download_timeout_secs: u64,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            manifest_url:
                "https://raw.githubusercontent.com/alikwelyn/desjanjador/main/dist/manifest.json"
                    .to_string(),
            channel: UpdateChannel::Stable,
            // Atualização obrigatória DESLIGADA por padrão (beta): o manifesto só bloqueia
            // o uso quando o dono configurar `enforcement = "hard"`.
            enforcement: UpdateEnforcement::Soft,
            check_on_start: true,
            check_interval_secs: 6 * 60 * 60,
            verify_sha256: true,
            require_signature: false,
            auto_install: false,
            download_timeout_secs: 300,
        }
    }
}

/// Telemetria própria (webhook do dono do projeto) — opt-out, sem terceiros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Desligado por padrão (privacidade). O envio automático de erro e o
    /// diagnóstico manual só saem se o usuário ligar isto explicitamente.
    pub enabled: bool,
    /// Endpoint próprio (webhook). Vazio = usa o padrão compilado.
    pub endpoint: String,
    pub include_system_info: bool,
    /// Envia hostname, usuário e caminho do executável. Padrão: **não**.
    pub include_identity: bool,
    pub include_logs: bool,
    pub include_network_samples: bool,
    /// Tamanho máximo do relatório enviado.
    pub max_report_bytes: usize,
    pub send_on_error: bool,
    pub send_on_update: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            include_system_info: true,
            include_identity: false,
            include_logs: true,
            include_network_samples: true,
            max_report_bytes: 3800,
            send_on_error: true,
            send_on_update: true,
        }
    }
}

/// Modo de roteamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    /// Nada passa pelo túnel (aplicativo apenas conecta e mede).
    #[default]
    Direct,
    /// Todo o tráfego IPv4/IPv6 passa pelo túnel.
    #[serde(alias = "full-tunnel")]
    FullTunnel,
    /// Somente as regras ativas passam pelo túnel.
    Selective,
}

/// Ação de uma regra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    /// Sai pela interface física, ignorando o túnel.
    #[default]
    Direct,
    /// Passa pelo relay WireGuard.
    Relay,
    /// Descarta o tráfego.
    Block,
}

/// Regra de roteamento por aplicativo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: String,
    /// Nome do executável, ex.: `Discord.exe`.
    pub executable: Option<String>,
    /// Caminho absoluto opcional (mais restritivo que o nome).
    pub path: Option<String>,
    /// Destino CIDR opcional (ex.: `162.159.128.0/18`). É a única forma de o
    /// roteamento seletivo funcionar só com a tabela de rotas — seleção por
    /// processo depende da camada WFP (pesquisa).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    pub action: RouteAction,
    /// Menor número = maior prioridade.
    pub priority: u8,
    pub enabled: bool,
    pub note: String,
}

impl RouteRule {
    pub fn new(id: &str, executable: &str, action: RouteAction, priority: u8) -> Self {
        Self {
            id: id.to_string(),
            executable: Some(executable.to_string()),
            path: None,
            cidr: None,
            action,
            priority,
            enabled: true,
            note: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub mode: RoutingMode,
    /// Se verdadeiro, derruba o tráfego que não esteja no túnel enquanto conectado.
    pub kill_switch: bool,
    /// Bloqueia DNS fora do túnel para evitar vazamento.
    pub block_dns_leak: bool,
    /// Permitir acesso à rede local (impressoras, NAS) sempre direto.
    pub include_lan: bool,
    /// Ação para processos sem regra.
    pub default_action: RouteAction,
    pub rules: Vec<RouteRule>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            // Produção: NADA passa pelo túnel até o usuário escolher uma política
            // explicitamente. Não há fallback silencioso para túnel integral — um
            // relay a 200-300 ms pioraria jogos, navegação e o resto da máquina.
            mode: RoutingMode::Direct,
            kill_switch: false,
            block_dns_leak: true,
            include_lan: true,
            default_action: RouteAction::Direct,
            // Regras de exemplo: só valem em `mode = "selective"` e só as por
            // destino (CIDR) são cumpríveis hoje; por executável é pesquisa.
            rules: vec![
                RouteRule::new("discord-voice", "Discord.exe", RouteAction::Relay, 10),
                RouteRule::new("discord-ptb", "DiscordPTB.exe", RouteAction::Relay, 20),
                RouteRule::new(
                    "discord-canary",
                    "DiscordCanary.exe",
                    RouteAction::Relay,
                    20,
                ),
            ],
        }
    }
}

impl RoutingConfig {
    /// Decide a ação para um processo, respeitando prioridade e habilitação.
    pub fn action_for(&self, exe_name: &str) -> RouteAction {
        let mut best: Option<&RouteRule> = None;
        for rule in self.rules.iter().filter(|r| r.enabled) {
            let matches = rule
                .executable
                .as_deref()
                .map(|name| name.eq_ignore_ascii_case(exe_name))
                .unwrap_or(false);
            if matches && best.map(|b| rule.priority < b.priority).unwrap_or(true) {
                best = Some(rule);
            }
        }
        best.map(|r| r.action).unwrap_or(self.default_action)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub audit_enabled: bool,
    pub console: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            max_files: 5,
            max_file_bytes: 1024 * 1024,
            audit_enabled: true,
            console: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    pub start_with_windows: bool,
    pub minimize_to_tray: bool,
    pub close_to_tray: bool,
    pub language: String,
    pub show_advanced: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            start_with_windows: false,
            minimize_to_tray: true,
            close_to_tray: true,
            language: "pt-BR".into(),
            show_advanced: false,
        }
    }
}

/// Motor de rede selecionado (a camada de política é independente).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    /// Usa WireGuard real se a DLL oficial estiver presente e íntegra.
    #[default]
    Auto,
    /// WireGuard real, falha se a DLL não estiver disponível.
    ///
    /// O nome canônico no TOML é `wireguard`; `wire_guard` (como o
    /// `rename_all` geraria) continua aceito para não quebrar config antiga.
    #[serde(rename = "wireguard", alias = "wire_guard")]
    WireGuard,
    /// Motor simulado: não altera a rede. Usado em PoC, testes e CI.
    Mock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EngineConfig {
    pub kind: EngineKind,
    /// Caminho da `wireguard.dll` oficial (embeddable-dll-service).
    pub dll_path: Option<String>,
    /// SHA-256 esperado da DLL (verificação de integridade antes de carregar).
    pub dll_sha256: Option<String>,
    /// Nome do adaptador virtual criado pelo WireGuardNT.
    pub adapter_name: String,
    pub handshake_timeout_ms: u64,
    pub health_interval_secs: u64,
    /// Intervalo do monitor de RTT até o servidor.
    pub probe_interval_secs: u64,
    pub probe_host: String,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            kind: EngineKind::Auto,
            dll_path: None,
            dll_sha256: None,
            adapter_name: "desjanjador".into(),
            handshake_timeout_ms: 15_000,
            health_interval_secs: 30,
            probe_interval_secs: 60,
            probe_host: String::new(),
        }
    }
}

impl Config {
    /// Carrega do caminho padrão; se não existir, devolve o padrão.
    pub fn load_default() -> FioResult<Self> {
        Self::load(paths::config_path())
    }

    pub fn load(path: impl AsRef<Path>) -> FioResult<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = std::fs::read_to_string(path)?;
        let mut cfg: Config = toml::from_str(&text)?;
        cfg.migrate();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Carrega sem validar (a UI precisa abrir mesmo com config incompleta).
    pub fn load_lenient(path: impl AsRef<Path>) -> FioResult<Self> {
        let text = std::fs::read_to_string(path)?;
        let mut cfg: Config = toml::from_str(&text)?;
        cfg.migrate();
        Ok(cfg)
    }

    /// Grava de forma atômica (arquivo temporário + rename).
    pub fn save(&self, path: impl AsRef<Path>) -> FioResult<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            paths::ensure_dir(parent)?;
        }
        let text = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Aplica migrações de schema.
    pub fn migrate(&mut self) {
        if self.schema < crate::CONFIG_SCHEMA {
            self.schema = crate::CONFIG_SCHEMA;
        }
    }

    /// Validação de invariantes. Mensagens em português, sem vazar segredos.
    pub fn validate(&self) -> FioResult<()> {
        if self.schema != crate::CONFIG_SCHEMA {
            return Err(FioError::Config(format!(
                "schema {} não suportado (esperado {})",
                self.schema,
                crate::CONFIG_SCHEMA
            )));
        }
        if let Some(p) = &self.profile {
            p.validate()?;
        }
        if !self.update.manifest_url.is_empty() && !self.update.manifest_url.starts_with("http") {
            return Err(FioError::Config(
                "update.manifest_url precisa ser http(s)".into(),
            ));
        }
        if self.engine.adapter_name.is_empty() || self.engine.adapter_name.len() > 64 {
            return Err(FioError::Config(
                "engine.adapter_name precisa ter 1..=64 caracteres".into(),
            ));
        }
        if self.routing.rules.len() > 256 {
            return Err(FioError::Config("máximo de 256 regras de rota".into()));
        }
        for rule in &self.routing.rules {
            if rule.executable.is_none() && rule.path.is_none() && rule.cidr.is_none() {
                return Err(FioError::Config(format!(
                    "regra {} não tem executável, caminho nem CIDR",
                    rule.id
                )));
            }
            if let Some(cidr) = &rule.cidr {
                crate::profile::validate_cidr(cidr).map_err(|e| {
                    FioError::Config(format!("regra {} com CIDR inválido: {e}", rule.id))
                })?;
            }
        }
        Ok(())
    }

    /// Aplica um perfil importado, devolvendo a chave privada que o chamador
    /// deve gravar no cofre DPAPI (nunca no TOML).
    pub fn apply_imported(
        &mut self,
        imported: &ImportedProfile,
        id: &str,
        now_unix: i64,
    ) -> String {
        let secret_ref = Profile::secret_name(id);
        self.profile = Some(imported.to_profile(id, &secret_ref, now_unix));
        secret_ref
    }

    /// Exige perfil válido (usado antes de conectar).
    pub fn require_profile(&self) -> FioResult<&Profile> {
        self.profile
            .as_ref()
            .ok_or_else(|| FioError::Config("nenhum perfil importado".into()))
    }

    /// Estado de prontidão para conexão, com motivo legível.
    pub fn readiness(&self) -> std::result::Result<(), String> {
        match &self.profile {
            None => Err("Importe o perfil de acesso antes de conectar".into()),
            Some(p) => p
                .validate()
                .map_err(|e| crate::sanitize::clean(&e.to_string())),
        }
    }
}

impl Profile {
    pub fn validate(&self) -> FioResult<()> {
        if self.id.trim().is_empty() {
            return Err(FioError::Config("perfil sem id".into()));
        }
        profile::validate_key(&self.server_public_key)
            .map_err(|e| FioError::Config(format!("chave pública do servidor: {e}")))?;
        profile::validate_endpoint(&self.endpoint)
            .map_err(|e| FioError::Config(format!("endpoint: {e}")))?;
        profile::validate_cidr(&self.client_address)
            .map_err(|e| FioError::Config(format!("endereço do cliente: {e}")))?;
        if !(576..=1500).contains(&self.mtu) {
            return Err(FioError::Config("MTU fora da faixa 576..=1500".into()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Endpoint de relatório compilado (webhook do dono do projeto).
// Guardado ofuscado para não aparecer em `strings desjanjador.exe` nem em buscas no
// repositório. Não é segurança forte — é apenas higiene.
// ---------------------------------------------------------------------------
// Endpoint de relatório: **nada compilado no binário**.
//
// Antes havia um webhook embutido (ofuscado em XOR). Isso era uma falha de
// segurança: qualquer pessoa que extraísse o token de um binário distribuído
// poderia postar no webhook do projeto. Agora o endpoint só existe se o dono
// da máquina configurar `[telemetry] endpoint = "..."` (ou passar
// `--webhook <url>` na revisão manual). Sem endpoint, a telemetria fica
// efetivamente desligada e o relatório é gravado apenas em arquivo local.
// ---------------------------------------------------------------------------

/// Endpoint de telemetria padrão: vazio de propósito (nada embutido).
pub fn default_report_endpoint() -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_valido_para_tudo_menos_perfil() {
        let cfg = Config::default();
        assert!(cfg.validate().is_ok(), "{:?}", cfg.validate());
        assert!(cfg.readiness().is_err());
    }

    #[test]
    fn nenhum_endpoint_embutido_no_binario() {
        // Webhook embutido virava token extraível de qualquer build distribuída.
        assert!(default_report_endpoint().is_empty());
        assert!(Config::default().telemetry.endpoint.is_empty());
        assert!(!Config::default().telemetry.enabled);
        assert!(!Config::default().telemetry.include_identity);
    }

    #[test]
    fn regra_por_prioridade() {
        let mut cfg = RoutingConfig::default();
        cfg.rules.push(RouteRule {
            id: "discord-direct".into(),
            executable: Some("Discord.exe".into()),
            path: None,
            cidr: None,
            action: RouteAction::Direct,
            priority: 5,
            enabled: true,
            note: "override".into(),
        });
        assert_eq!(cfg.action_for("discord.exe"), RouteAction::Direct);
        assert_eq!(cfg.action_for("chrome.exe"), RouteAction::Direct);
    }

    #[test]
    fn toml_roundtrip() {
        let cfg = Config::default();
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn chave_privada_nao_aparece_no_toml() {
        let cfg = Config::default();
        let text = toml::to_string_pretty(&cfg).unwrap();
        assert!(!text.contains("PrivateKey"));
        assert!(!text.contains("private_key"));
    }
}
