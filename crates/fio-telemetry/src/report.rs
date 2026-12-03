//! Montagem do relatório e do payload de webhook (Discord).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use fio_core::ipc::{BuildInfo, DiagnosticCheck, StatusReport};
use fio_core::sanitize;

use crate::platform::PlatformFacts;

/// Limite prático de um payload do Discord (6000 chars + margem).
pub const DISCORD_MAX_BYTES: usize = 5800;

/// Motivo do relatório.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    Startup,
    Diagnostic,
    Error,
    Update,
    Manual,
    Shutdown,
}

impl ReportKind {
    pub fn label_pt(self) -> &'static str {
        match self {
            ReportKind::Startup => "inicialização",
            ReportKind::Diagnostic => "diagnóstico",
            ReportKind::Error => "erro",
            ReportKind::Update => "atualização",
            ReportKind::Manual => "manual",
            ReportKind::Shutdown => "encerramento",
        }
    }
}

/// Relatório completo de diagnóstico.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub kind: ReportKind,
    pub generated_unix: i64,
    pub note: String,
    pub build: BuildInfo,
    pub status: Option<StatusReport>,
    pub platform: PlatformFacts,
    pub log_tail: Vec<String>,
    pub checks: Vec<DiagnosticCheck>,
    pub extra: BTreeMap<String, String>,
}

impl Report {
    pub fn new(kind: ReportKind, note: impl Into<String>) -> Self {
        Self {
            schema: 1,
            kind,
            generated_unix: fio_core::events::now_unix(),
            note: sanitize::clean(&note.into()),
            build: fio_core::version::build_info(),
            status: None,
            platform: PlatformFacts::collect(),
            log_tail: Vec::new(),
            checks: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    /// Relatório de diagnóstico a partir do estado do serviço.
    pub fn diagnostic(status: &StatusReport, note: impl Into<String>) -> Self {
        let mut r = Self::new(ReportKind::Diagnostic, note);
        r.status = Some(status.clone());
        r.build = status.build.clone();
        r
    }

    pub fn with_status(mut self, status: StatusReport) -> Self {
        self.status = Some(status);
        self
    }

    /// Anexa linhas de log já lidas do arquivo (sanitizadas aqui).
    pub fn with_logs(mut self, lines: Vec<String>) -> Self {
        self.log_tail = lines
            .into_iter()
            .take(fio_core::ipc::MAX_LOG_LINES)
            .map(|l| sanitize::truncate(&sanitize::redact(&l), 240))
            .collect();
        self
    }

    pub fn with_checks(mut self, checks: Vec<DiagnosticCheck>) -> Self {
        self.checks = checks;
        self
    }

    pub fn with_extra(mut self, key: &str, value: impl Into<String>) -> Self {
        self.extra
            .insert(key.to_string(), sanitize::clean(&value.into()));
        self
    }

    /// Remove dados que identificam a máquina/usuário do relatório.
    ///
    /// Aplicado por padrão (`include_identity = false`): o relatório continua
    /// útil para diagnóstico (estado, versão, rotas, RTT) sem carregar
    /// hostname, usuário nem o caminho do executável.
    pub fn strip_identity(&mut self) {
        self.platform.hostname = "[oculto]".to_string();
        self.platform.username = "[oculto]".to_string();
        self.platform.exe_path = "[oculto]".to_string();
        self.platform.exe_sha256 = String::new();
        for line in self.log_tail.iter_mut() {
            *line = fio_core::sanitize::redact_path(line);
        }
    }

    /// Remove também o inventário de hardware/SO (quando `include_system_info = false`).
    pub fn strip_system_info(&mut self) {
        self.platform.os = "oculto".to_string();
        self.platform.os_build = "oculto".to_string();
        self.platform.os_display_version = String::new();
        self.platform.os_edition = String::new();
        self.platform.cpu = "oculto".to_string();
        self.platform.cpu_threads = 0;
        self.platform.ram_total_mb = 0;
        self.platform.ram_available_mb = 0;
        self.platform.uptime_secs = 0;
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }

    /// Resumo em uma linha usado no conteúdo da mensagem.
    pub fn summary_line(&self) -> String {
        let state = self
            .status
            .as_ref()
            .map(|s| s.state.label_pt())
            .unwrap_or("sem status");
        format!(
            "**desjanjador** · relatório `{}` · v{} · {} · {state}",
            self.kind.label_pt(),
            self.build.version,
            self.platform.hostname
        )
    }
}

/// Mensagem no formato de webhook do Discord.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscordMessage {
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub content: String,
    pub embeds: Vec<Embed>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Embed {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub color: u32,
    pub fields: Vec<EmbedField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<EmbedFooter>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedField {
    pub name: String,
    pub value: String,
    pub inline: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedFooter {
    pub text: String,
}

const COLOR_BLUE: u32 = 0x3B_82_F6;
const COLOR_GREEN: u32 = 0x3B_A5_5D;
const COLOR_RED: u32 = 0xED_42_45;
const COLOR_GRAY: u32 = 0x2B_2D_31;
const COLOR_YELLOW: u32 = 0xFE_E7_5C;

fn field(name: &str, value: impl Into<String>, inline: bool) -> EmbedField {
    EmbedField {
        name: name.to_string(),
        value: sanitize::truncate(&sanitize::redact(&value.into()), 1000),
        inline,
    }
}

impl Report {
    /// Converte em mensagem de webhook respeitando o limite do Discord.
    ///
    /// A estratégia é montar primeiro todos os embeds e, se passar do limite,
    /// remover primeiro o log, depois detalhes e por fim encurtar descrições.
    pub fn to_discord(&self, max_bytes: usize) -> DiscordMessage {
        let color = match self.kind {
            ReportKind::Error => COLOR_RED,
            ReportKind::Update => COLOR_YELLOW,
            ReportKind::Startup | ReportKind::Shutdown => COLOR_GRAY,
            _ => COLOR_BLUE,
        };

        let mut embeds: Vec<Embed> = Vec::new();

        // Embed 1 — identidade e estado.
        let mut summary_fields = vec![
            field(
                "Versão",
                format!("{} ({})", self.build.version, self.build.commit),
                true,
            ),
            field("Alvo", self.build.target.clone(), true),
            field("Protocolo IPC", self.build.protocol.to_string(), true),
        ];
        if let Some(status) = &self.status {
            summary_fields.push(field("Estado", status.state.label_pt(), true));
            summary_fields.push(field("Motivo", status.state_reason.clone(), true));
            summary_fields.push(field("Geração", status.generation.to_string(), true));
            summary_fields.push(field(
                "Serviço (uptime)",
                format!("{} s", status.service_uptime_secs),
                true,
            ));
            summary_fields.push(field(
                "Conecta/desconecta",
                format!(
                    "{} / {}",
                    status.counters.connects, status.counters.disconnects
                ),
                true,
            ));
            summary_fields.push(field(
                "Rollbacks",
                status.counters.rollbacks.to_string(),
                true,
            ));
        }
        embeds.push(Embed {
            title: Some(self.summary_line()),
            description: Some(if self.note.is_empty() {
                format!(
                    "Relatório `{}` gerado em {}",
                    self.kind.label_pt(),
                    self.generated_unix
                )
            } else {
                self.note.clone()
            }),
            color,
            fields: summary_fields,
            footer: Some(EmbedFooter {
                text: format!("schema {} · sem telemetria de terceiros", self.schema),
            }),
        });

        // Embed 2 — rede.
        if let Some(status) = &self.status {
            let mut net_fields = vec![
                field("Servidor", status.server.endpoint.clone(), true),
                field(
                    "RTT",
                    status
                        .server
                        .rtt_ms
                        .map(|r| format!("{r} ms"))
                        .unwrap_or_else(|| "—".into()),
                    true,
                ),
                field(
                    "Online",
                    if status.server.online { "sim" } else { "não" }.to_string(),
                    true,
                ),
                field("Motor", status.engine.kind.clone(), true),
                field(
                    "Adaptador",
                    status.engine.adapter.clone().unwrap_or_else(|| "—".into()),
                    true,
                ),
                field(
                    "Túnel",
                    if status.engine.tunnel_up {
                        "ativo"
                    } else {
                        "inativo"
                    }
                    .to_string(),
                    true,
                ),
                field(
                    "Tráfego",
                    format!(
                        "TX {} / RX {}",
                        human_bytes(status.engine.tx_bytes),
                        human_bytes(status.engine.rx_bytes)
                    ),
                    false,
                ),
            ];
            for route in status.routes.iter().take(6) {
                net_fields.push(field(
                    &route.name,
                    format!("{} — {}", route.kind.label_pt(), route.detail),
                    true,
                ));
            }
            embeds.push(Embed {
                title: Some("Rede".into()),
                description: None,
                color,
                fields: net_fields,
                footer: None,
            });

            // Embed 3 — atualização.
            let upd = &status.update;
            embeds.push(Embed {
                title: Some("Atualização".into()),
                description: None,
                color: if upd.required { COLOR_RED } else { COLOR_GREEN },
                fields: vec![
                    field("Instalada", upd.current.clone(), true),
                    field(
                        "Disponível",
                        upd.latest.clone().unwrap_or_else(|| "—".into()),
                        true,
                    ),
                    field(
                        "Obrigatória",
                        if upd.required {
                            "sim (bloqueia uso)"
                        } else {
                            "não"
                        }
                        .to_string(),
                        true,
                    ),
                    field("Estágio", format!("{:?}", upd.stage), true),
                    field("Enforcement", format!("{:?}", upd.enforcement), true),
                    field(
                        "Última checagem",
                        upd.checked_unix
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| "—".into()),
                        true,
                    ),
                ],
                footer: None,
            });
        }

        // Embed 4 — plataforma.
        let p = &self.platform;
        embeds.push(Embed {
            title: Some("Plataforma".into()),
            description: None,
            color: COLOR_GRAY,
            fields: vec![
                field("SO", format!("{} {}", p.os, p.os_build), false),
                field(
                    "Versão/edição",
                    format!("{} · {}", p.os_display_version, p.os_edition),
                    true,
                ),
                field("Arquitetura", p.arch.clone(), true),
                field("Elevação", p.elevated.clone(), true),
                field(
                    "CPU",
                    format!("{} ({} threads)", p.cpu, p.cpu_threads),
                    false,
                ),
                field(
                    "RAM",
                    format!("{} MB livres de {} MB", p.ram_available_mb, p.ram_total_mb),
                    true,
                ),
                field(
                    "Processo",
                    format!("WS {} KB · privado {} KB", p.working_set_kb, p.private_kb),
                    true,
                ),
                field("PID", p.process_id.to_string(), true),
                field(
                    "Executável",
                    format!("{} ({} bytes)", p.exe_path, p.exe_size),
                    false,
                ),
                field(
                    "SHA-256 do exe",
                    if p.exe_sha256.is_empty() {
                        "—".into()
                    } else {
                        p.exe_sha256.clone()
                    },
                    false,
                ),
            ],
            footer: None,
        });

        // Embed 5 — checks e extras.
        if !self.checks.is_empty() || !self.extra.is_empty() {
            let mut fields: Vec<EmbedField> = self
                .checks
                .iter()
                .take(14)
                .map(|c| {
                    field(
                        &format!("{} {}", if c.ok { "✅" } else { "❌" }, c.label),
                        c.detail.clone(),
                        false,
                    )
                })
                .collect();
            for (k, v) in self.extra.iter().take(12) {
                fields.push(field(k, v.clone(), true));
            }
            embeds.push(Embed {
                title: Some("Diagnóstico".into()),
                description: None,
                color,
                fields,
                footer: None,
            });
        }

        // Embed 6 — log (o primeiro a ser cortado).
        if !self.log_tail.is_empty() {
            let text = self
                .log_tail
                .iter()
                .rev()
                .take(30)
                .rev()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            embeds.push(Embed {
                title: Some("Log (tail)".into()),
                description: Some(format!("```\n{}\n```", sanitize::truncate(&text, 3500))),
                color: COLOR_GRAY,
                fields: Vec::new(),
                footer: None,
            });
        }

        let mut message = DiscordMessage {
            username: "desjanjador · diagnóstico".into(),
            content: String::new(),
            embeds,
        };
        fit_to_limit(&mut message, max_bytes);
        message
    }
}

/// Ajusta a mensagem até caber em `max_bytes` (corta log, extras e descrições).
fn fit_to_limit(message: &mut DiscordMessage, max_bytes: usize) {
    let size = |m: &DiscordMessage| serde_json::to_string(m).map(|s| s.len()).unwrap_or(0);
    let mut guard = 0;
    while size(message) > max_bytes && guard < 64 {
        guard += 1;
        if message.embeds.len() > 4 {
            message.embeds.pop();
            continue;
        }
        let mut trimmed = false;
        for embed in message.embeds.iter_mut() {
            if let Some(desc) = embed.description.as_mut() {
                if desc.chars().count() > 400 {
                    *desc = sanitize::truncate(desc, 400);
                    trimmed = true;
                }
            }
            while embed.fields.len() > 6 {
                embed.fields.pop();
                trimmed = true;
            }
            for f in embed.fields.iter_mut() {
                if f.value.chars().count() > 300 {
                    f.value = sanitize::truncate(&f.value, 300);
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            // Último recurso: remove embeds do fim.
            if message.embeds.len() > 1 {
                message.embeds.pop();
            } else {
                break;
            }
        }
    }
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fio_core::state::ConnectionState;

    fn fake_status() -> StatusReport {
        let mut s = StatusReport::default();
        s.state = ConnectionState::Connected;
        s.state_reason = "handshake ok".into();
        s.server.endpoint = "203.0.113.10:51820".into();
        s.server.rtt_ms = Some(245);
        s.engine.kind = "mock".into();
        s.engine.tunnel_up = true;
        s.engine.tx_bytes = 3_500_000;
        s.engine.rx_bytes = 1_200_000;
        s.update.required = false;
        s
    }

    #[test]
    fn payload_cabe_no_limite_do_discord() {
        let mut report = Report::diagnostic(&fake_status(), "teste");
        report = report.with_logs(
            (0..200)
                .map(|i| format!("linha de log {i} com algum texto para ocupar espaço"))
                .collect(),
        );
        report = report.with_extra("nota", "x".repeat(600));
        let msg = report.to_discord(DISCORD_MAX_BYTES);
        let json = serde_json::to_string(&msg).unwrap();
        assert!(
            json.len() <= DISCORD_MAX_BYTES,
            "payload tem {} bytes",
            json.len()
        );
        assert!(!msg.embeds.is_empty());
        assert!(msg.embeds.len() <= 10);
    }

    #[test]
    fn sanitiza_segredo_no_log() {
        let mut report = Report::new(ReportKind::Error, "falha");
        report.platform = PlatformFacts::default();
        report = report.with_logs(vec![
            "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".to_string(),
        ]);
        let msg = report.to_discord(DISCORD_MAX_BYTES);
        let json = serde_json::to_string(&msg).unwrap();
        assert!(!json.contains("yAnz5TF"), "segredo vazou para o payload");
        assert!(json.contains("redacted"));
    }

    #[test]
    fn resumo_menciona_estado() {
        let report = Report::diagnostic(&fake_status(), "");
        assert!(report.summary_line().contains("Conectado"));
        assert!(report.summary_line().contains("diagnóstico"));
    }

    #[test]
    fn humano_bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
    }
}
