//! Modelo de apresentação (view-model) da tela.
//!
//! Este módulo não toca em Win32: transforma `StatusReport` + `UpdateGate` em
//! textos e decisões de interface. Por isso todo o "o que aparece na tela" é
//! testável sem janela, sem serviço e sem rede.

use fio_core::ipc::StatusReport;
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
    SaveReport,
    Diagnostics,
    Back,
    None,
}

/// Intenção visual de uma linha (cor do LED/valor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Warn,
    Bad,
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
    pub ok: Option<bool>,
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
    pub diagnostics_error: Option<&'a str>,
    pub notice: Option<&'a str>,
    pub components_available: bool,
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
    format!("v{version}")
}

/// Texto do aviso discreto de modo simulado.
pub const DRY_RUN_LABEL: &str = "modo simulado";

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
                title: "Atualizando o desjanjador".to_string(),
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
            label: "PARAR".to_string(),
            action: Action::Disconnect,
            enabled: true,
        };
    }
    if state.can_connect() {
        return ButtonView {
            label: "INICIAR".to_string(),
            action: Action::Connect,
            enabled: true,
        };
    }
    let label = if state == ConnectionState::Disconnecting {
        "PARAR"
    } else {
        "INICIAR"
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

fn diagnostic_checks(input: &ViewInput<'_>) -> Vec<CheckView> {
    let status = input.status;
    let connection = match status.state {
        ConnectionState::Error | ConnectionState::Degraded => ("Precisa de atenção", Some(false)),
        ConnectionState::Connected if status.server.online => ("Em funcionamento", Some(true)),
        ConnectionState::Connecting | ConnectionState::Preparing | ConnectionState::Connected => {
            ("Aguardando resposta", None)
        }
        _ => ("Ainda não iniciada", None),
    };
    let components = if input.components_available {
        ("Incluída no aplicativo", true)
    } else {
        ("Reabra o arquivo baixado", false)
    };
    let mut checks = vec![
        CheckView {
            label: "Aplicativo".into(),
            detail: if status.service_running {
                "Pronto"
            } else {
                "Reabra o desjanjador"
            }
            .into(),
            ok: Some(status.service_running),
        },
        CheckView {
            label: "Preparação do Windows".into(),
            detail: components.0.into(),
            ok: Some(components.1),
        },
        CheckView {
            label: "Conexão".into(),
            detail: connection.0.into(),
            ok: connection.1,
        },
    ];
    if status.server.rtt_ms.is_some_and(|ms| ms > 0) && status.server.online {
        checks.push(CheckView {
            label: "Tempo de resposta".into(),
            detail: format_rtt(status.server.rtt_ms),
            ok: None,
        });
    }
    checks
}

/// Monta o modelo de apresentação completo.
pub fn build(input: &ViewInput<'_>) -> View {
    let status = input.status;
    let gate = input.gate;
    let blocking = gate.blocking;
    let accent = accent_for_state(status.state, blocking);

    let (state_label, state_subtitle) = match status.state {
        _ if blocking => ("Atualização disponível", "Atualize para continuar."),
        _ if !status.service_running => (
            "Aplicativo indisponível",
            "Feche e abra o desjanjador novamente.",
        ),
        ConnectionState::Connected if status.server.online => {
            ("Conexão ativa", "Você pode parar quando quiser.")
        }
        ConnectionState::Connected | ConnectionState::Preparing | ConnectionState::Connecting => {
            ("Iniciando", "Aguarde a confirmação da conexão.")
        }
        ConnectionState::Disconnecting => ("Parando", "Restaurando sua conexão normal."),
        ConnectionState::Recovering => {
            ("Restaurando a conexão", "Isso pode levar alguns segundos.")
        }
        ConnectionState::Degraded | ConnectionState::Error => {
            ("Conexão instável", "Abra o diagnóstico para conferir.")
        }
        _ => (
            "Conexão parada",
            "Clique em Iniciar para usar o desjanjador.",
        ),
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
        title: "desjanjador".to_string(),
        tagline: String::new(),
        state_label: state_label.into(),
        state_subtitle: state_subtitle.into(),
        checks: Vec::new(),
        primary: {
            let mut button = primary_button(gate, status.state);
            if button.action == Action::Connect && !status.service_running {
                button.enabled = false;
            }
            button
        },
        secondary: Some(ButtonView {
            label: "Diagnóstico".into(),
            action: Action::Diagnostics,
            enabled: true,
        }),
        footer: footer_text(env!("CARGO_PKG_VERSION")),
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
        view.diagnostics_note = input
            .diagnostics_error
            .map(|_| "Não foi possível concluir a verificação.".to_string());
        view.primary = ButtonView {
            label: "Salvar relatório".to_string(),
            action: Action::SaveReport,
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
    use fio_core::ipc::{RouteKind, RouteStatus, UpdateStage, UpdateStatus};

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
            recommended: false,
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
            diagnostics_error: None,
            components_available: true,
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
        assert_eq!(footer_text("0.1.0"), "v0.1.0");
        assert_eq!(DRY_RUN_LABEL, "modo simulado");
    }

    #[test]
    fn estado_bloqueado_troca_rotulo_e_desabilita_conectar() {
        let status = StatusReport::default();
        let gate = blocking_gate();
        let view = view_for(&status, &gate);
        assert_eq!(view.state_label, "Atualização disponível");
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
        assert_eq!(view.primary.label, "INICIAR");
        assert!(view.primary.enabled);

        status.state = ConnectionState::Connected;
        let view = view_for(&status, &gate);
        assert_eq!(view.primary.label, "PARAR");

        status.state = ConnectionState::Preparing;
        let view = view_for(&status, &gate);
        assert!(!view.primary.enabled, "preparando não permite ação");
        assert_eq!(view.primary.action, Action::None);

        status.state = ConnectionState::Error;
        let view = view_for(&status, &gate);
        assert_eq!(view.primary.label, "INICIAR");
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
        assert_eq!(view.footer, footer_text(env!("CARGO_PKG_VERSION")));
        assert!(view
            .footer
            .starts_with(&format!("v{}", env!("CARGO_PKG_VERSION"))));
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
    fn diagnostico_trata_conexao_parada_como_normal() {
        let gate = UpdateGate::new();
        let status = StatusReport {
            service_running: true,
            ..StatusReport::default()
        };
        let view = build(&ViewInput {
            status: &status,
            gate: &gate,
            body: Body::Diagnostics,
            diagnostics_error: None,
            components_available: true,
            notice: None,
        });
        assert_eq!(view.checks.len(), 3);
        assert_eq!(view.checks[1].detail, "Incluída no aplicativo");
        assert_eq!(view.checks[2].ok, None);
        assert_eq!(view.primary.action, Action::SaveReport);
        assert_eq!(
            view.secondary.map(|button| button.action),
            Some(Action::Back)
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
