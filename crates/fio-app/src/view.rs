//! Modelo de apresentação (view-model) da tela.
//!
//! Este módulo não toca em Win32: transforma `StatusReport` + `UpdateGate` em
//! textos e decisões de interface. Por isso todo o "o que aparece na tela" é
//! testável sem janela, sem serviço e sem rede.

use fio_core::ipc::{DiagnosticsReport, RouteKind, StatusReport};
use fio_core::state::{ConnectionState, TrayState};

use crate::layout::Body;
use crate::theme::{accent_for_state, Color};
use crate::update_gate::{Stage, UpdateGate};

/// Estados que o `--render-preview` consegue desenhar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewState {
    Disconnected,
    Connected,
    Update,
    Error,
    Degraded,
    Busy,
    /// Painel de diagnóstico (extensão do `--render-preview`, para inspeção).
    Diagnostics,
}

impl PreviewState {
    /// Converte o valor de `--preview-state`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disconnected" | "desconectado" => Some(PreviewState::Disconnected),
            "connected" | "conectado" => Some(PreviewState::Connected),
            "update" | "atualizacao" | "atualização" => Some(PreviewState::Update),
            "error" | "erro" => Some(PreviewState::Error),
            "degraded" | "instavel" | "instável" => Some(PreviewState::Degraded),
            "busy" | "ocupado" | "connecting" => Some(PreviewState::Busy),
            "diagnostics" | "diagnostico" | "diagnóstico" => Some(PreviewState::Diagnostics),
            _ => None,
        }
    }

    /// Nome canônico (usado em mensagens de erro).
    pub fn as_str(self) -> &'static str {
        match self {
            PreviewState::Disconnected => "disconnected",
            PreviewState::Connected => "connected",
            PreviewState::Update => "update",
            PreviewState::Error => "error",
            PreviewState::Degraded => "degraded",
            PreviewState::Busy => "busy",
            PreviewState::Diagnostics => "diagnostics",
        }
    }
}

/// Ação disparada pelo botão principal/secundário.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Connect,
    Disconnect,
    Update,
    SendReport,
    Back,
    None,
}

/// Intenção visual de uma linha (cor do LED/valor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Ok,
    Warn,
    Bad,
}

/// Linha de status (`Servidor`, `RTT`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub label: String,
    pub value: String,
    pub tone: Tone,
}

/// Faixa superior (atualização obrigatória ou aviso de checagem).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub title: String,
    pub detail: String,
    pub tone: Tone,
    /// Mostra "Ver notas" clicável?
    pub link: bool,
    /// Está mostrando progresso (download/instalação)?
    pub progress: bool,
}

/// Botão owner-drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ButtonView {
    pub label: String,
    pub action: Action,
    pub enabled: bool,
}

/// Verificação exibida no painel de diagnóstico.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckView {
    pub label: String,
    pub detail: String,
    pub ok: bool,
}

/// Tudo o que a pintura precisa saber.
#[derive(Debug, Clone)]
pub struct View {
    pub body: Body,
    pub accent: Color,
    pub title: String,
    pub tagline: String,
    pub state_label: String,
    pub state_subtitle: String,
    pub rows: Vec<Row>,
    pub checks: Vec<CheckView>,
    pub primary: ButtonView,
    pub secondary: Option<ButtonView>,
    pub footer: String,
    pub dry_run: bool,
    pub banner: Option<Banner>,
    pub notice: Option<String>,
    pub tray: TrayState,
    pub diagnostics_note: Option<String>,
}

/// Entradas para montar a tela.
pub struct ViewInput<'a> {
    pub status: &'a StatusReport,
    pub gate: &'a UpdateGate,
    pub body: Body,
    pub diagnostics: Option<&'a DiagnosticsReport>,
    pub diagnostics_error: Option<&'a str>,
    pub notice: Option<&'a str>,
}

/// `245 ms` ou `—` quando não há medição.
pub fn format_rtt(rtt: Option<u32>) -> String {
    match rtt {
        Some(ms) if ms > 0 => format!("{ms} ms"),
        _ => "—".to_string(),
    }
}

/// Rodapé fixo: versão, natureza self-hosted e ausência de telemetria.
pub fn footer_text(version: &str) -> String {
    format!("v{version} · Self-hosted · Sem telemetria")
}

/// Texto do aviso discreto de modo simulado.
pub const DRY_RUN_LABEL: &str = "modo simulado";

/// Valor da linha "Servidor".
pub fn server_value(status: &StatusReport) -> String {
    let endpoint = status.server.endpoint.trim();
    if !status.service_running {
        return if endpoint.is_empty() {
            "Serviço parado".to_string()
        } else {
            format!("Serviço parado · {endpoint}")
        };
    }
    match (status.server.online, endpoint.is_empty()) {
        (true, false) => format!("Online · {endpoint}"),
        (true, true) => "Online".to_string(),
        (false, false) => format!("Offline · {endpoint}"),
        (false, true) => "Offline".to_string(),
    }
}

fn tone_for_route(kind: RouteKind) -> Tone {
    match kind {
        RouteKind::Direct => Tone::Ok,
        RouteKind::Relay => Tone::Warn,
        RouteKind::Blocked => Tone::Bad,
        RouteKind::Unknown => Tone::Neutral,
    }
}

/// Valor de uma linha de rota, procurando pelo nome entre as rotas reportadas.
pub fn route_value(status: &StatusReport, keys: &[&str]) -> String {
    for route in &status.routes {
        let name = route.name.to_ascii_lowercase();
        if keys.iter().any(|key| name.contains(key)) {
            return route.kind.label_pt().to_string();
        }
    }
    if status.relay_active {
        "Via relay".to_string()
    } else {
        "Rota direta".to_string()
    }
}

fn route_tone(status: &StatusReport, keys: &[&str]) -> Tone {
    for route in &status.routes {
        let name = route.name.to_ascii_lowercase();
        if keys.iter().any(|key| name.contains(key)) {
            return tone_for_route(route.kind);
        }
    }
    Tone::Neutral
}

/// As cinco linhas de status da tela principal.
pub fn status_rows(status: &StatusReport) -> Vec<Row> {
    let server_tone = if !status.service_running {
        Tone::Bad
    } else if status.server.online {
        Tone::Ok
    } else if status.server.endpoint.trim().is_empty() {
        Tone::Neutral
    } else {
        Tone::Bad
    };
    vec![
        Row {
            label: "Servidor".to_string(),
            value: server_value(status),
            tone: server_tone,
        },
        Row {
            label: "RTT".to_string(),
            value: format_rtt(status.server.rtt_ms),
            tone: Tone::Neutral,
        },
        Row {
            label: "Relay".to_string(),
            value: if status.relay_active {
                "Via relay".to_string()
            } else {
                "Inativo".to_string()
            },
            tone: if status.relay_active {
                Tone::Warn
            } else {
                Tone::Neutral
            },
        },
        Row {
            label: "Jogos".to_string(),
            value: route_value(status, &["jogo", "game"]),
            tone: route_tone(status, &["jogo", "game"]),
        },
        Row {
            label: "Internet".to_string(),
            value: route_value(status, &["internet"]),
            tone: route_tone(status, &["internet"]),
        },
    ]
}

/// Entradas para o texto do banner.
pub struct BannerInput<'a> {
    pub blocking: bool,
    pub latest: Option<&'a str>,
    pub reason: &'a str,
    pub notes: Option<&'a str>,
    pub has_link: bool,
    pub stage: Option<&'a str>,
    pub error: Option<&'a str>,
    pub ever_checked: bool,
}

/// Monta a faixa superior (ou nenhuma).
pub fn banner_for(input: &BannerInput<'_>) -> Option<Banner> {
    let version = input.latest.filter(|v| !v.is_empty());
    if input.blocking {
        let title = match version {
            Some(v) => format!("Atualização obrigatória v{v}"),
            None => "Atualização obrigatória".to_string(),
        };
        if let Some(stage) = input.stage {
            return Some(Banner {
                title: "Atualizando o Fio".to_string(),
                detail: stage.to_string(),
                tone: Tone::Warn,
                link: false,
                progress: true,
            });
        }
        if let Some(error) = input.error {
            return Some(Banner {
                title,
                detail: format!("A atualização falhou: {error}. Toque em Tentar novamente."),
                tone: Tone::Bad,
                link: false,
                progress: false,
            });
        }
        let mut detail = input.reason.to_string();
        if let Some(notes) = input.notes.map(str::trim).filter(|n| !n.is_empty()) {
            detail.push_str(" — ");
            detail.push_str(&fio_core::sanitize::truncate(notes, 90));
        }
        if input.error.is_some() {
            detail.push_str(" (sem conexão com o servidor de atualização)");
        }
        return Some(Banner {
            title,
            detail,
            tone: Tone::Warn,
            link: input.has_link,
            progress: false,
        });
    }

    // Sem bloqueio, mas a última checagem falhou e nunca houve sucesso:
    // aviso discreto, sem travar ninguém.
    if let Some(error) = input.error {
        if !input.ever_checked {
            return Some(Banner {
                title: "Não foi possível verificar atualizações".to_string(),
                detail: format!("{error} — você pode conectar normalmente."),
                tone: Tone::Neutral,
                link: false,
                progress: false,
            });
        }
    }
    None
}

/// Botão principal de acordo com o portão de atualização e o estado.
pub fn primary_button(gate: &UpdateGate, state: ConnectionState) -> ButtonView {
    if gate.installing {
        return ButtonView {
            label: "Atualizando…".to_string(),
            action: Action::None,
            enabled: false,
        };
    }
    if gate.blocking {
        let label = if gate.stage == Stage::Failed {
            "Tentar novamente"
        } else {
            "Atualizar agora"
        };
        return ButtonView {
            label: label.to_string(),
            action: Action::Update,
            enabled: true,
        };
    }
    if state.can_disconnect() {
        return ButtonView {
            label: "Desconectar".to_string(),
            action: Action::Disconnect,
            enabled: true,
        };
    }
    if state.can_connect() {
        return ButtonView {
            label: "Conectar".to_string(),
            action: Action::Connect,
            enabled: true,
        };
    }
    let label = match state {
        ConnectionState::Preparing => "Preparando…",
        ConnectionState::Connecting => "Conectando…",
        ConnectionState::Disconnecting => "Desconectando…",
        ConnectionState::Recovering => "Recuperando…",
        _ => "Aguarde…",
    };
    ButtonView {
        label: label.to_string(),
        action: Action::None,
        enabled: false,
    }
}

/// Estado da bandeja correspondente.
pub fn tray_state(gate: &UpdateGate, state: ConnectionState) -> TrayState {
    if gate.blocking {
        return TrayState::Error;
    }
    if gate.installing || gate.stage.is_busy() {
        return TrayState::Busy;
    }
    state.tray()
}

/// Idade legível a partir de um instante Unix.
pub fn format_age(seconds: i64) -> String {
    let seconds = seconds.max(0);
    if seconds < 60 {
        format!("há {seconds} s")
    } else if seconds < 3_600 {
        format!("há {} min", seconds / 60)
    } else if seconds < 86_400 {
        format!("há {} h", seconds / 3_600)
    } else {
        format!("há {} dias", seconds / 86_400)
    }
}

/// Quando a última verificação de atualização aconteceu.
pub fn last_update_check_text(checked_unix: Option<i64>, now_unix: i64) -> String {
    match checked_unix {
        Some(at) if at > 0 => format_age(now_unix.saturating_sub(at)),
        _ => "nunca verificada".to_string(),
    }
}

/// Linhas de resumo que complementam os checks vindos do serviço.
fn summary_checks(input: &ViewInput<'_>) -> Vec<CheckView> {
    let status = input.status;
    let engine_detail = match &status.engine.adapter {
        Some(adapter) if !adapter.is_empty() => format!("{} · {adapter}", engine_label(status)),
        _ => engine_label(status),
    };
    vec![
        CheckView {
            label: "Estado".to_string(),
            detail: status.state.label_pt().to_string(),
            ok: !matches!(status.state, ConnectionState::Error),
        },
        CheckView {
            label: "Motor".to_string(),
            detail: engine_detail,
            ok: status.engine.tunnel_up || !status.state.has_tunnel(),
        },
        CheckView {
            label: "Servidor".to_string(),
            detail: server_value(status),
            ok: status.server.online,
        },
        CheckView {
            label: "Rotas".to_string(),
            detail: if status.routes.is_empty() {
                "nenhuma rota reportada".to_string()
            } else {
                status
                    .routes
                    .iter()
                    .map(|route| format!("{}: {}", route.name, route.kind.label_pt()))
                    .collect::<Vec<_>>()
                    .join(" · ")
            },
            ok: !status.routes.is_empty(),
        },
        CheckView {
            label: "Última verificação".to_string(),
            detail: last_update_check_text(
                status.update.checked_unix,
                fio_core::events::now_unix(),
            ),
            ok: !status.update.required,
        },
    ]
}

fn engine_label(status: &StatusReport) -> String {
    if status.engine.kind.is_empty() {
        "motor desconhecido".to_string()
    } else {
        status.engine.kind.clone()
    }
}

fn diagnostic_checks(input: &ViewInput<'_>) -> Vec<CheckView> {
    let mut checks: Vec<CheckView> = input
        .diagnostics
        .map(|report| {
            report
                .checks
                .iter()
                .take(3)
                .map(|check| CheckView {
                    label: check.label.clone(),
                    detail: check.detail.clone(),
                    ok: check.ok,
                })
                .collect()
        })
        .unwrap_or_default();
    checks.extend(summary_checks(input));
    checks
}

/// Monta o modelo de apresentação completo.
pub fn build(input: &ViewInput<'_>) -> View {
    let status = input.status;
    let gate = input.gate;
    let blocking = gate.blocking;
    let accent = accent_for_state(status.state, blocking);

    let (state_label, state_subtitle) = if blocking {
        (
            ConnectionState::UpdateRequired.label_pt().to_string(),
            ConnectionState::UpdateRequired.subtitle_pt().to_string(),
        )
    } else {
        (
            status.state.label_pt().to_string(),
            status.state.subtitle_pt().to_string(),
        )
    };

    let required = gate.required_version();
    let banner = banner_for(&BannerInput {
        blocking,
        latest: required.as_deref().or(gate.status.latest.as_deref()),
        reason: &gate.reason(),
        notes: gate.status.notes.as_deref(),
        has_link: gate.status.changelog_url.is_some(),
        stage: gate.stage_text().as_deref(),
        error: gate.error.as_deref(),
        ever_checked: gate.ever_checked,
    });

    let mut view = View {
        body: input.body,
        accent,
        // O logotipo é minúsculo na especificação ("fio."); o nome comercial
        // (com maiúscula) fica no título da janela.
        title: "fio".to_string(),
        tagline: fio_core::APP_TAGLINE.to_string(),
        state_label,
        state_subtitle,
        rows: if input.body == Body::Main {
            status_rows(status)
        } else {
            Vec::new()
        },
        checks: Vec::new(),
        primary: primary_button(gate, status.state),
        secondary: None,
        footer: footer_text(&fio_core::version::short_version()),
        dry_run: status.dry_run,
        banner,
        notice: input.notice.map(str::to_string),
        tray: tray_state(gate, status.state),
        diagnostics_note: None,
    };

    if input.body == Body::Diagnostics {
        view.checks = diagnostic_checks(input);
        // Sem relatório do serviço, o resumo local continua útil; a nota
        // explica por que os checks do serviço faltam.
        view.diagnostics_note = input.diagnostics_error.map(str::to_string);
        view.primary = ButtonView {
            label: "Enviar relatório".to_string(),
            action: Action::SendReport,
            enabled: true,
        };
        view.secondary = Some(ButtonView {
            label: "Voltar".to_string(),
            action: Action::Back,
            enabled: true,
        });
    }

    view
}

#[cfg(test)]
mod tests {
    use super::*;
    use fio_core::config::UpdateEnforcement;
    use fio_core::ipc::{DiagnosticCheck, RouteStatus, UpdateStage, UpdateStatus};

    fn connected_status() -> StatusReport {
        let mut status = StatusReport {
            service_running: true,
            ..StatusReport::default()
        };
        status.state = ConnectionState::Connected;
        status.server.online = true;
        status.server.endpoint = "203.0.113.10:51820".into();
        status.server.rtt_ms = Some(245);
        status.relay_active = true;
        status.routes = vec![
            RouteStatus {
                name: "Jogos".into(),
                kind: RouteKind::Direct,
                detail: "Discord.exe".into(),
            },
            RouteStatus {
                name: "Internet".into(),
                kind: RouteKind::Direct,
                detail: "padrão".into(),
            },
        ];
        status
    }

    fn blocking_gate() -> UpdateGate {
        let mut gate = UpdateGate::new();
        gate.apply_decision(fio_update::UpdateDecision {
            current: "0.1.0".into(),
            latest: Some("0.2.0".into()),
            required: true,
            reason: "nova versão disponível: 0.2.0".into(),
            manifest: None,
            asset: None,
            enforcement: UpdateEnforcement::Hard,
            checked_unix: 1_700_000_000,
        });
        gate
    }

    fn view_for(status: &StatusReport, gate: &UpdateGate) -> View {
        build(&ViewInput {
            status,
            gate,
            body: Body::Main,
            diagnostics: None,
            diagnostics_error: None,
            notice: None,
        })
    }

    #[test]
    fn rtt_formatado_ou_travessao() {
        assert_eq!(format_rtt(Some(245)), "245 ms");
        assert_eq!(format_rtt(None), "—");
        assert_eq!(format_rtt(Some(0)), "—");
    }

    #[test]
    fn rodape_com_versao() {
        assert_eq!(
            footer_text("0.1.0"),
            "v0.1.0 · Self-hosted · Sem telemetria"
        );
        assert_eq!(DRY_RUN_LABEL, "modo simulado");
    }

    #[test]
    fn linhas_de_status_refletem_relatorio() {
        let status = connected_status();
        let rows = status_rows(&status);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].label, "Servidor");
        assert_eq!(rows[0].value, "Online · 203.0.113.10:51820");
        assert_eq!(rows[0].tone, Tone::Ok);
        assert_eq!(rows[1].value, "245 ms");
        assert_eq!(rows[2].value, "Via relay");
        assert_eq!(rows[3].value, "Rota direta");
        assert_eq!(rows[4].value, "Rota direta");
    }

    #[test]
    fn linhas_com_fallback_sem_rotas() {
        let mut status = StatusReport {
            service_running: true,
            ..StatusReport::default()
        };
        status.server.online = false;
        let rows = status_rows(&status);
        assert_eq!(rows[0].value, "Offline");
        assert_eq!(rows[1].value, "—");
        assert_eq!(rows[2].value, "Inativo");
        assert_eq!(rows[3].value, "Rota direta");
        assert_eq!(rows[4].value, "Rota direta");
    }

    #[test]
    fn servico_parado_aparece_na_linha_do_servidor() {
        let status = StatusReport::default();
        assert_eq!(server_value(&status), "Serviço parado");
    }

    #[test]
    fn estado_bloqueado_troca_rotulo_e_desabilita_conectar() {
        let status = StatusReport::default();
        let gate = blocking_gate();
        let view = view_for(&status, &gate);
        assert_eq!(view.state_label, "Atualização necessária");
        assert_eq!(view.primary.label, "Atualizar agora");
        assert_eq!(view.primary.action, Action::Update);
        assert_eq!(view.tray, TrayState::Error);
        let banner = view.banner.expect("banner de atualização");
        assert!(banner.title.contains("0.2.0"), "{}", banner.title);
        assert_eq!(banner.tone, Tone::Warn);
    }

    #[test]
    fn botao_muda_conforme_estado() {
        let gate = UpdateGate::new();
        let mut status = StatusReport::default();
        status.service_running = true;

        status.state = ConnectionState::Disconnected;
        let view = view_for(&status, &gate);
        assert_eq!(view.primary.label, "Conectar");
        assert!(view.primary.enabled);

        status.state = ConnectionState::Connected;
        let view = view_for(&status, &gate);
        assert_eq!(view.primary.label, "Desconectar");

        status.state = ConnectionState::Preparing;
        let view = view_for(&status, &gate);
        assert!(!view.primary.enabled, "preparando não permite ação");
        assert_eq!(view.primary.action, Action::None);

        status.state = ConnectionState::Error;
        let view = view_for(&status, &gate);
        assert_eq!(view.primary.label, "Conectar");
        assert!(view.primary.enabled);
    }

    #[test]
    fn banner_de_checagem_falha_sem_cache_e_discreto() {
        let input = BannerInput {
            blocking: false,
            latest: None,
            reason: "",
            notes: None,
            has_link: false,
            stage: None,
            error: Some("sem rede"),
            ever_checked: false,
        };
        let banner = banner_for(&input).expect("aviso discreto");
        assert_eq!(banner.tone, Tone::Neutral);
        assert!(banner.title.contains("verificar"));
        assert!(banner.detail.contains("conectar normalmente"));
    }

    #[test]
    fn banner_de_preferencia_em_falha_de_instalacao() {
        let mut gate = blocking_gate();
        gate.fail_install("HTTP 500");
        let banner = gate_banner(&gate);
        assert_eq!(banner.tone, Tone::Bad);
        assert!(banner.detail.contains("HTTP 500"));
        assert!(!gate.can_connect());
    }

    #[test]
    fn banner_mostra_progresso_durante_download() {
        let mut gate = blocking_gate();
        gate.begin_install();
        let banner = gate_banner(&gate);
        assert!(banner.progress);
        assert_eq!(banner.detail, "baixando…");
    }

    fn gate_banner(gate: &UpdateGate) -> Banner {
        let required = gate.required_version();
        banner_for(&BannerInput {
            blocking: gate.blocking,
            latest: required.as_deref(),
            reason: &gate.reason(),
            notes: gate.status.notes.as_deref(),
            has_link: false,
            stage: gate.stage_text().as_deref(),
            error: gate.error.as_deref(),
            ever_checked: gate.ever_checked,
        })
        .unwrap_or_else(|| Banner {
            title: "sem banner".into(),
            detail: String::new(),
            tone: Tone::Neutral,
            link: false,
            progress: false,
        })
    }

    #[test]
    fn sem_banner_quando_tudo_certo() {
        let mut gate = UpdateGate::new();
        gate.apply_decision(fio_update::UpdateDecision::up_to_date("0.1.0"));
        let status = connected_status();
        let view = view_for(&status, &gate);
        assert!(view.banner.is_none());
        assert!(!view.dry_run);
        assert_eq!(
            view.footer,
            footer_text(&fio_core::version::short_version())
        );
        assert!(view.footer.starts_with("v0.1.0"));
    }

    #[test]
    fn modo_simulado_marcado() {
        let mut status = connected_status();
        status.dry_run = true;
        let gate = UpdateGate::new();
        let view = view_for(&status, &gate);
        assert!(view.dry_run);
    }

    #[test]
    fn painel_de_diagnostico_lista_checks() {
        let status = connected_status();
        let gate = UpdateGate::new();
        let report = DiagnosticsReport {
            generated_unix: 1,
            status: status.clone(),
            checks: vec![
                DiagnosticCheck {
                    id: "svc".into(),
                    label: "Serviço".into(),
                    ok: true,
                    detail: "em execução".into(),
                },
                DiagnosticCheck {
                    id: "net".into(),
                    label: "Internet".into(),
                    ok: false,
                    detail: "sem rota".into(),
                },
            ],
            log_tail: Vec::new(),
            platform: Default::default(),
            notes: Vec::new(),
        };
        let view = build(&ViewInput {
            status: &status,
            gate: &gate,
            body: Body::Diagnostics,
            diagnostics: Some(&report),
            diagnostics_error: None,
            notice: None,
        });
        // 2 checagens do serviço + 5 linhas de resumo local.
        assert_eq!(view.checks.len(), 7);
        assert!(view.checks[0].ok);
        assert!(!view.checks[1].ok);
        assert_eq!(view.checks[2].label, "Estado");
        assert_eq!(view.checks[2].detail, "Conectado");
        assert_eq!(view.primary.action, Action::SendReport);
        assert_eq!(view.secondary.map(|b| b.action), Some(Action::Back));
        assert!(view.rows.is_empty());
    }

    #[test]
    fn idade_legivel() {
        assert_eq!(format_age(5), "há 5 s");
        assert_eq!(format_age(120), "há 2 min");
        assert_eq!(format_age(7_200), "há 2 h");
        assert_eq!(format_age(180_000), "há 2 dias");
        assert_eq!(format_age(-10), "há 0 s");
    }

    #[test]
    fn ultima_verificacao_de_atualizacao() {
        assert_eq!(last_update_check_text(None, 1_000), "nunca verificada");
        assert_eq!(last_update_check_text(Some(0), 1_000), "nunca verificada");
        assert_eq!(last_update_check_text(Some(940), 1_000), "há 1 min");
    }

    #[test]
    fn resumo_do_diagnostico_reflete_o_estado() {
        let status = connected_status();
        let gate = UpdateGate::new();
        let view = build(&ViewInput {
            status: &status,
            gate: &gate,
            body: Body::Diagnostics,
            diagnostics: None,
            diagnostics_error: Some("Serviço do Fio não está rodando"),
            notice: None,
        });
        assert_eq!(view.checks.len(), 5);
        let estado = view
            .checks
            .iter()
            .find(|c| c.label == "Estado")
            .expect("linha de estado");
        assert_eq!(estado.detail, "Conectado");
        assert!(estado.ok);
        assert_eq!(
            view.diagnostics_note.as_deref(),
            Some("Serviço do Fio não está rodando")
        );
    }

    #[test]
    fn preview_state_aceita_apelidos() {
        assert_eq!(
            PreviewState::parse("disconnected"),
            Some(PreviewState::Disconnected)
        );
        assert_eq!(
            PreviewState::parse("Conectado"),
            Some(PreviewState::Connected)
        );
        assert_eq!(PreviewState::parse("update"), Some(PreviewState::Update));
        assert_eq!(PreviewState::parse("???"), None);
        for state in [
            PreviewState::Disconnected,
            PreviewState::Connected,
            PreviewState::Update,
            PreviewState::Error,
            PreviewState::Degraded,
            PreviewState::Busy,
            PreviewState::Diagnostics,
        ] {
            assert_eq!(PreviewState::parse(state.as_str()), Some(state));
        }
    }

    #[test]
    fn update_status_para_ui_marca_estagio() {
        let mut gate = blocking_gate();
        gate.set_stage(Stage::Downloading);
        assert_eq!(gate.status.stage, UpdateStage::Downloading);
        let status = UpdateStatus::default();
        assert_eq!(status.current, fio_core::version::VERSION);
    }
}
