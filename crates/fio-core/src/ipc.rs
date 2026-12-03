//! Protocolo IPC entre `desjanjador.exe` (interface) e `desjanjador-service.exe` (serviço).
//!
//! Transporte: Named Pipe `\\.\pipe\desjanjador-service-v1`, mensagens JSON separadas
//! por `\n` (um objeto por linha). Cada requisição carrega um `id`; a resposta
//! ecoa o mesmo `id`. O serviço valida o SID do cliente e a ACL do pipe antes
//! de atender qualquer coisa.

use serde::{Deserialize, Serialize};

use crate::config::{EngineKind, RouteAction, UpdateChannel, UpdateEnforcement};
use crate::state::ConnectionState;

/// Máximo de bytes de uma linha JSON aceita pelo serviço (anti-DoS).
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// Máximo de linhas de log incluídas em um diagnóstico.
pub const MAX_LOG_LINES: usize = 200;

/// Metadados de build enviados no handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    pub version: String,
    pub commit: String,
    pub target: String,
    pub profile: String,
    pub built_at: String,
    pub protocol: u32,
}

/// Requisição do cliente para o serviço.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum Request {
    /// Primeira mensagem: identifica o cliente.
    Hello {
        build: BuildInfo,
        pid: u32,
    },
    Ping,
    /// Estado completo para a tela única.
    Status,
    /// Inicia a conexão (pode ser recusada por atualização obrigatória).
    Connect {
        profile_id: Option<String>,
    },
    Disconnect,
    /// Força a reconciliação/rollback da rede.
    Recover,
    /// Diagnóstico detalhado para o botão "Diagnóstico".
    Diagnostics {
        include_logs: bool,
    },
    /// Consulta (ou força) a checagem de versão.
    UpdateCheck {
        force: bool,
    },
    /// Baixa, verifica e executa o instalador da versão exigida.
    UpdateApply,
    /// Lê a configuração efetiva (segredos sempre omitidos).
    GetConfig,
    /// Substitui a configuração (validada antes de aplicar).
    SetConfig {
        config: Box<crate::Config>,
    },
    /// Importa um perfil no formato WireGuard e grava o segredo no cofre.
    ImportProfile {
        text: String,
        profile_id: String,
    },
    ActivateProfile {
        code: String,
    },
    /// Exporta o perfil atual como texto WireGuard, com a chave privada.
    /// Requer que o cliente seja o mesmo usuário que importou.
    ExportProfile,
    /// Relatório de telemetria manual (webhook próprio).
    SendReport {
        note: String,
    },
    /// Encerra o serviço (usado pelo instalador/desinstalador).
    Shutdown,
}

/// Payload de resposta bem-sucedida.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "res", rename_all = "snake_case")]
pub enum Response {
    Hello {
        build: BuildInfo,
        /// SID do usuário autorizado a falar com o serviço.
        owner_sid: String,
        pid: u32,
    },
    Pong {
        build: BuildInfo,
        uptime_secs: u64,
    },
    Status(Box<StatusReport>),
    StateChanged {
        event: crate::state::StateEvent,
    },
    Diagnostics(Box<DiagnosticsReport>),
    Update(Box<UpdateStatus>),
    Config(Box<ConfigView>),
    Profile {
        id: String,
        /// Texto WireGuard com a chave privada (ou vazio se não autorizado).
        wireguard_text: String,
    },
    Report {
        sent: bool,
        message: String,
    },
    Accepted {
        message: String,
    },
    Bye,
}

/// Configuração como vista pelo cliente (sem segredos nem caminhos internos).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigView {
    pub profile_id: Option<String>,
    pub profile_display_name: Option<String>,
    pub server_endpoint: Option<String>,
    pub server_key_fingerprint: Option<String>,
    pub routing_mode: crate::config::RoutingMode,
    pub rules: Vec<RouteRuleView>,
    pub update_channel: UpdateChannel,
    pub update_enforcement: UpdateEnforcement,
    pub telemetry_enabled: bool,
    pub start_with_windows: bool,
    pub engine: EngineKind,
    pub schema: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteRuleView {
    pub id: String,
    pub executable: Option<String>,
    pub action: RouteAction,
    pub enabled: bool,
}

/// Erro estruturado devolvido pelo serviço.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    /// Versão exigida quando `code == "update_required"`.
    pub required_version: Option<String>,
}

impl IpcError {
    pub fn new(code: &str, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
            retryable,
            required_version: None,
        }
    }

    pub fn update_required(current: &str, required: &str) -> Self {
        Self {
            code: "update_required".into(),
            message: format!("Instale a versão {required} para continuar (instalada: {current})"),
            retryable: true,
            required_version: Some(required.to_string()),
        }
    }

    pub fn not_authorized(message: impl Into<String>) -> Self {
        Self::new("not_authorized", message, false)
    }
}

impl From<crate::errors::FioError> for IpcError {
    fn from(e: crate::errors::FioError) -> Self {
        let mut err = IpcError::new(
            e.code(),
            crate::sanitize::clean(&e.to_string()),
            e.retryable(),
        );
        if let crate::errors::FioError::UpdateRequired { required, .. } = e {
            err.required_version = Some(required);
        }
        err
    }
}

/// Envelope de requisição.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    pub req: Request,
}

/// Resultado transportado no envelope de resposta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcResult {
    Ok(Response),
    Err(IpcError),
}

/// Envelope de resposta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub id: u64,
    pub res: IpcResult,
}

impl ResponseEnvelope {
    pub fn ok(id: u64, response: Response) -> Self {
        Self {
            id,
            res: IpcResult::Ok(response),
        }
    }

    pub fn err(id: u64, error: IpcError) -> Self {
        Self {
            id,
            res: IpcResult::Err(error),
        }
    }

    /// Serializa para uma linha JSON (sem `\n` interno).
    pub fn to_line(&self) -> String {
        let mut s = serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"id":0,"res":{"err":{"code":"internal","message":"falha ao serializar resposta","retryable":false,"required_version":null}}}"#.to_string()
        });
        s.push('\n');
        s
    }
}

impl RequestEnvelope {
    pub fn new(id: u64, req: Request) -> Self {
        Self { id, req }
    }

    pub fn to_line(&self) -> String {
        let mut s = serde_json::to_string(self).unwrap_or_default();
        s.push('\n');
        s
    }

    pub fn parse(line: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(line)
    }
}

/// Resumo do servidor remoto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ServerSummary {
    pub endpoint: String,
    pub online: bool,
    /// RTT medido até o servidor (não até o Discord).
    pub rtt_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub last_handshake_unix: Option<i64>,
    pub last_probe_unix: Option<i64>,
    pub key_fingerprint: String,
}

/// Resumo do túnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EngineSummary {
    pub kind: String,
    pub adapter: Option<String>,
    pub tunnel_up: bool,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_error: Option<String>,
}

/// Tipo de rota exibido na linha de status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    #[default]
    Direct,
    Relay,
    Blocked,
    Unknown,
}

impl RouteKind {
    pub fn label_pt(self) -> &'static str {
        match self {
            RouteKind::Direct => "Rota direta",
            RouteKind::Relay => "Via relay",
            RouteKind::Blocked => "Bloqueado",
            RouteKind::Unknown => "Desconhecido",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStatus {
    pub name: String,
    pub kind: RouteKind,
    pub detail: String,
}

/// Status da atualização obrigatória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current: String,
    pub latest: Option<String>,
    pub required: bool,
    pub enforcement: UpdateEnforcement,
    pub checked_unix: Option<i64>,
    pub changelog_url: Option<String>,
    pub download_url: Option<String>,
    pub sha256: Option<String>,
    pub notes: Option<String>,
    pub last_error: Option<String>,
    pub download_percent: Option<u8>,
    pub stage: UpdateStage,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current: crate::version::VERSION.to_string(),
            latest: None,
            required: false,
            enforcement: UpdateEnforcement::Hard,
            checked_unix: None,
            changelog_url: None,
            download_url: None,
            sha256: None,
            notes: None,
            last_error: None,
            download_percent: None,
            stage: UpdateStage::Unknown,
        }
    }
}

/// Onde o processo de atualização está.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    #[default]
    Unknown,
    Checking,
    UpToDate,
    /// Versão mais nova disponível, atualização opcional.
    Available,
    Required,
    Downloading,
    Downloaded,
    Installing,
    Failed,
}

/// Contadores acumulados desde o início do serviço.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Counters {
    pub connects: u64,
    pub disconnects: u64,
    pub reconnect_attempts: u64,
    pub rollbacks: u64,
    pub handshake_failures: u64,
    pub ipc_requests: u64,
    pub ipc_rejected: u64,
}

/// Informação de erro exibida no rodapé/diagnóstico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorInfo {
    pub code: String,
    pub message: String,
    pub at_unix: i64,
}

/// Relatório completo consumido pela tela única.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub schema: u32,
    pub state: ConnectionState,
    pub state_since_unix: i64,
    pub state_reason: String,
    pub generation: u64,
    pub service_running: bool,
    pub service_uptime_secs: u64,
    pub engine: EngineSummary,
    pub server: ServerSummary,
    pub relay_active: bool,
    pub routes: Vec<RouteStatus>,
    pub update: UpdateStatus,
    pub counters: Counters,
    pub last_error: Option<ErrorInfo>,
    pub profile_id: Option<String>,
    pub build: BuildInfo,
    pub dry_run: bool,
}

impl Default for StatusReport {
    fn default() -> Self {
        Self {
            schema: 1,
            state: ConnectionState::Disconnected,
            state_since_unix: 0,
            state_reason: String::new(),
            generation: 0,
            service_running: false,
            service_uptime_secs: 0,
            engine: EngineSummary::default(),
            server: ServerSummary::default(),
            relay_active: false,
            routes: Vec::new(),
            update: UpdateStatus::default(),
            counters: Counters::default(),
            last_error: None,
            profile_id: None,
            build: crate::version::build_info(),
            dry_run: false,
        }
    }
}

/// Relatório de diagnóstico (texto + dados estruturados).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub generated_unix: i64,
    pub status: StatusReport,
    pub checks: Vec<DiagnosticCheck>,
    pub log_tail: Vec<String>,
    pub platform: PlatformInfo,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PlatformInfo {
    pub os: String,
    pub os_build: String,
    pub arch: String,
    pub elevation: String,
    pub ram_total_mb: u64,
    pub ram_available_mb: u64,
    pub cpu_name: String,
    pub cpu_threads: u32,
    pub uptime_secs: u64,
    pub hostname: String,
    pub username: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let env = RequestEnvelope::new(7, Request::Connect { profile_id: None });
        let line = env.to_line();
        assert!(line.ends_with('\n'));
        let parsed = RequestEnvelope::parse(line.trim()).unwrap();
        assert_eq!(parsed, env);
    }

    #[test]
    fn resposta_de_erro_serializa() {
        let env = ResponseEnvelope::err(3, IpcError::update_required("0.1.0", "0.2.0"));
        let line = env.to_line();
        assert!(line.contains("\"err\""));
        assert!(line.contains("update_required"));
    }

    #[test]
    fn status_default_tem_build() {
        let s = StatusReport::default();
        assert_eq!(s.build.version, crate::version::VERSION);
    }

    #[test]
    fn erro_de_dominio_vira_ipc_error() {
        let e = crate::errors::FioError::UpdateRequired {
            current: "0.1.0".into(),
            required: "0.2.0".into(),
        };
        let ipc: IpcError = e.into();
        assert_eq!(ipc.code, "update_required");
        assert_eq!(ipc.required_version.as_deref(), Some("0.2.0"));
    }
}
