//! # desjanjador — interface nativa
//!
//! Binário Win32 puro (GDI, sem runtime extra) que mostra o estado da conexão,
//! conversa com `desjanjador-service.exe` por Named Pipe e cuida da atualização
//! obrigatória.
//!
//! Modos de uso (CLI):
//! * sem argumentos: abre a janela;
//! * `--render-preview <arquivo.bmp> [--preview-state ...]`: desenha a tela num
//!   BMP sem abrir janela (inspeção visual em CI);
//! * `--bench-startup`: mede criação + primeira pintura e imprime `startup_ms=`;
//! * `--report [nota]`: monta e envia o relatório de diagnóstico;
//! * `--debug-ipc`: registra o tráfego JSON do pipe em stderr.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};

mod activation_dialog;
mod ipc;
mod layout;
mod paint;
mod portable;
mod preview;
mod settings;
mod theme;
mod tray;
mod update_gate;
mod view;
mod window;

use std::process::ExitCode;

use clap::Parser;

use fio_core::ipc::{DiagnosticsReport, IpcResult, Request, Response, StatusReport};
use fio_telemetry::sender::SendOutcome;

use crate::preview::{DEFAULT_HEIGHT, DEFAULT_WIDTH};
use crate::view::PreviewState;

/// Interface do desjanjador.
#[derive(Debug, Parser)]
#[command(
    name = "desjanjador",
    version = env!("CARGO_PKG_VERSION"),
    about = "desjanjador — Private Network Relay (interface nativa)",
    long_about = None
)]
struct Cli {
    /// Desenha a tela num arquivo BMP 32 bpp e sai (não abre janela).
    #[arg(long, value_name = "ARQUIVO")]
    render_preview: Option<PathBuf>,

    /// Estado simulado no BMP: disconnected|connected|update|error|degraded|busy|diagnostics.
    #[arg(long, value_name = "ESTADO", default_value = "disconnected")]
    preview_state: String,

    /// Largura do BMP de pré-visualização (padrão 640).
    #[arg(long, value_name = "N")]
    preview_width: Option<i32>,

    /// Altura do BMP de pré-visualização (padrão 440).
    #[arg(long, value_name = "N")]
    preview_height: Option<i32>,

    /// Cria a janela, força a primeira pintura, imprime `startup_ms=` e sai.
    #[arg(long)]
    bench_startup: bool,

    /// Monta o relatório de diagnóstico. **Grava sempre em arquivo local**; só
    /// envia pela rede se um endpoint estiver configurado ou via `--webhook`.
    #[arg(long, value_name = "NOTA", num_args = 0..=1, default_missing_value = "")]
    report: Option<String>,

    /// Destino do relatório local (padrão: reports/desjanjador-report.json).
    #[arg(
        long,
        value_name = "ARQUIVO",
        default_value = "reports/desjanjador-report.json"
    )]
    report_out: PathBuf,

    /// Envia o relatório a este webhook. Sem esta opção (e sem
    /// `[telemetry] endpoint` na config) nada sai da máquina.
    #[arg(long, value_name = "URL")]
    webhook: Option<String>,

    /// Registra o tráfego JSON do Named Pipe em stderr.
    #[arg(long)]
    debug_ipc: bool,

    /// Ativa o perfil com o código lido da entrada padrão.
    #[arg(long)]
    activate_stdin: bool,

    /// Prepara os componentes incluídos no executável portátil.
    #[arg(long, hide = true)]
    prepare_portable: Option<String>,

    /// Exibe as licenças do aplicativo e dos componentes redistribuídos.
    #[arg(long)]
    licenses: bool,
}

fn init_tracing(debug: bool) {
    use tracing_subscriber::EnvFilter;
    let fallback = if debug { "info" } else { "warn" };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{fallback},fio_app=debug")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() -> ExitCode {
    // Em release o binário é windows_subsystem = "windows" (sem console). Os
    // modos de CLI (--render-preview, --bench-startup, --report) precisam
    // escrever em stdout, então anexamos ao console do processo pai quando
    // existe algum argumento. Em debug já há console e AttachConsole falha sem
    // efeito (erro ignorado de propósito).
    #[cfg(windows)]
    if std::env::args_os().len() > 1 {
        // Só anexa se a saída não estiver redirecionada: se o pai já passou um
        // arquivo/pipe em STDOUT, mexer aqui quebraria desjanjador.exe --version > x.
        // SAFETY: GetStdHandle/AttachConsole não transferem ownership; handles
        // inválidos são tratados explicitamente.
        unsafe {
            use windows_sys::Win32::System::Console::{
                AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
            };
            let stdout = GetStdHandle(STD_OUTPUT_HANDLE);
            if stdout.is_null() || stdout == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                AttachConsole(ATTACH_PARENT_PROCESS);
            }
        }
    }

    let cli = Cli::parse();
    init_tracing(cli.debug_ipc);

    if cli.licenses {
        portable::licenses();
        return ExitCode::SUCCESS;
    }
    if let Some(owner) = &cli.prepare_portable {
        return portable_result(portable::prepare(owner));
    }
    if cli.activate_stdin {
        if portable::embedded() {
            if let Err(error) = portable::ensure_service() {
                return portable_result(Err(error));
            }
        }
        return portable_result(portable::activate_stdin());
    }
    if let Some(path) = cli.render_preview.clone() {
        return run_preview(&cli, &path);
    }
    if cli.bench_startup {
        let _ = window::run(cli.debug_ipc, true);
        return ExitCode::SUCCESS;
    }
    if let Some(note) = cli.report.clone() {
        return run_report(&note, &cli.report_out, cli.webhook.as_deref());
    }

    let mut activated = portable::status().is_ok_and(|status| portable::is_activated(&status));
    if activated && portable::embedded() {
        match portable::ensure_service() {
            Ok(status) => activated = portable::is_activated(&status),
            Err(message) => {
                portable::notify(std::ptr::null_mut(), &message);
                return ExitCode::FAILURE;
            }
        }
    }
    if !activated {
        match activation_dialog::run() {
            Ok(activation_dialog::Outcome::Activated) => {}
            Ok(activation_dialog::Outcome::Closed) => return ExitCode::SUCCESS,
            Err(message) => {
                portable::notify(std::ptr::null_mut(), message);
                return ExitCode::FAILURE;
            }
        }
    }
    let code = window::run(cli.debug_ipc, false);
    ExitCode::from((code & 0xFF) as u8)
}

fn portable_result(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("desjanjador: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_preview(cli: &Cli, path: &Path) -> ExitCode {
    let Some(state) = PreviewState::parse(&cli.preview_state) else {
        eprintln!(
            "desjanjador: estado inválido {:?} — use disconnected, connected, update, error, degraded, busy ou diagnostics",
            cli.preview_state
        );
        return ExitCode::from(2);
    };
    let width = cli.preview_width.unwrap_or(DEFAULT_WIDTH);
    let height = cli.preview_height.unwrap_or(DEFAULT_HEIGHT);
    match preview::render_to_file(path, state, width, height) {
        Ok(info) => {
            println!(
                "preview={} state={} {}x{} bytes={}",
                info.path,
                state.as_str(),
                info.width,
                info.height,
                info.bytes
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("desjanjador: {err}");
            ExitCode::from(1)
        }
    }
}

/// Lê as últimas `max` linhas do log do serviço (para o relatório manual).
fn read_service_log_tail(max: usize) -> Vec<String> {
    let path = fio_core::paths::service_log_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max);
    lines[start..]
        .iter()
        .map(|line| fio_core::sanitize::clean(line))
        .collect()
}

fn run_report(note: &str, report_out: &Path, webhook: Option<&str>) -> ExitCode {
    let cfg =
        fio_core::config::Config::load_lenient(fio_core::paths::config_path()).unwrap_or_default();

    // Tenta o caminho normal: pedir o diagnóstico ao serviço.
    let mut diagnostics: Option<DiagnosticsReport> = None;
    let mut service_error: Option<String> = None;
    match ipc::PipeClient::connect(ipc::CONNECT_TIMEOUT_MS) {
        Ok(mut client) => {
            let hello = Request::Hello {
                build: fio_core::version::build_info(),
                pid: std::process::id(),
            };
            if let Err(err) = client.request(0, &hello) {
                service_error = Some(err.message);
            } else {
                match client.request(1, &Request::Diagnostics { include_logs: true }) {
                    Ok(envelope) => match envelope.res {
                        IpcResult::Ok(Response::Diagnostics(report)) => {
                            diagnostics = Some(*report);
                        }
                        IpcResult::Err(err) => service_error = Some(err.message),
                        IpcResult::Ok(_) => {
                            service_error = Some("resposta inesperada do serviço".to_string())
                        }
                    },
                    Err(err) => service_error = Some(err.message),
                }
            }
        }
        Err(err) => service_error = Some(err.message),
    }

    let service_online = diagnostics.is_some();
    let (status, checks, logs) = match diagnostics {
        Some(report) => (
            report.status.clone(),
            report.checks.clone(),
            report.log_tail.clone(),
        ),
        None => {
            let mut status = StatusReport::default();
            status.service_running = false;
            status.state_reason = service_error
                .clone()
                .unwrap_or_else(|| "serviço indisponível".to_string());
            let checks = vec![
                fio_core::ipc::DiagnosticCheck {
                    id: "service".to_string(),
                    label: "Serviço do desjanjador".to_string(),
                    ok: false,
                    detail: service_error
                        .clone()
                        .unwrap_or_else(|| "não foi possível conectar ao pipe".to_string()),
                },
                fio_core::ipc::DiagnosticCheck {
                    id: "config".to_string(),
                    label: "Configuração".to_string(),
                    ok: fio_core::paths::config_path().exists(),
                    detail: "config.toml".to_string(),
                },
                fio_core::ipc::DiagnosticCheck {
                    id: "profile".to_string(),
                    label: "Perfil importado".to_string(),
                    ok: cfg.profile.is_some(),
                    detail: "perfil de acesso".to_string(),
                },
            ];
            (
                status,
                checks,
                read_service_log_tail(fio_core::ipc::MAX_LOG_LINES),
            )
        }
    };

    // Privacidade: o relatório é SEMPRE gravado em arquivo local; rede só com
    // endpoint configurado pelo dono ou `--webhook` explícito na linha de comando.
    let mut telemetry_cfg = cfg.telemetry.clone();
    if let Some(url) = webhook {
        telemetry_cfg.endpoint = url.to_string();
        telemetry_cfg.enabled = true;
    }
    let reporter = fio_telemetry::Reporter::new(&telemetry_cfg);

    let report = fio_telemetry::Report::diagnostic(&status, note)
        .with_checks(checks)
        .with_logs(logs)
        .with_extra("origem", "desjanjador.exe --report")
        .with_extra(
            "servico",
            if service_online {
                "online".to_string()
            } else {
                "offline".to_string()
            },
        );

    // 1) arquivo local (sempre; é o que o suporte/você vai ler).
    // Mesmas regras de privacidade do envio: sem identidade por padrão, tanto no
    // arquivo quanto na rede (achado na verificação: o arquivo local vazava
    // hostname/usuário mesmo com include_identity = false).
    let mut local_report = report.clone();
    if !cfg.telemetry.include_identity {
        local_report.strip_identity();
    }
    if !cfg.telemetry.include_system_info {
        local_report.strip_system_info();
    }
    let json = local_report.to_json();
    if let Some(parent) = report_out.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::write(report_out, json.as_bytes()) {
        Ok(()) => println!("relatório local: {}", report_out.display()),
        Err(err) => {
            eprintln!("não foi possível gravar {}: {err}", report_out.display());
            return ExitCode::from(4);
        }
    }

    // 2) rede: apenas se explicitamente habilitada
    if !reporter.is_enabled() {
        println!("sem endpoint configurado: nada foi enviado pela rede (relatório só local)");
        return ExitCode::SUCCESS;
    }
    match reporter.send_or_queue(&local_report) {
        SendOutcome::Sent { bytes, status } => {
            println!("relatório enviado: {bytes} bytes (HTTP {status})");
            ExitCode::SUCCESS
        }
        SendOutcome::Queued { reason } => {
            println!("sem rede: relatório guardado na fila ({reason})");
            ExitCode::SUCCESS
        }
        SendOutcome::Disabled => {
            println!("telemetria desligada nas configurações; relatório não enviado");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_valida() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn cli_aceita_os_modos_documentados() {
        // `try_parse_from` não abre janela: só valida os argumentos.
        let cli = Cli::try_parse_from([
            "desjanjador",
            "--render-preview",
            "reports/ui.bmp",
            "--preview-state",
            "update",
            "--preview-width",
            "640",
            "--preview-height",
            "440",
        ])
        .expect("argumentos válidos");
        assert_eq!(cli.preview_state, "update");
        assert_eq!(cli.preview_width, Some(640));
        assert!(!cli.bench_startup);

        let cli = Cli::try_parse_from(["desjanjador", "--bench-startup"]).expect("bench válido");
        assert!(cli.bench_startup);
        assert!(cli.render_preview.is_none());

        let cli =
            Cli::try_parse_from(["desjanjador", "--report", "nota com espaços"]).expect("nota");
        assert_eq!(cli.report.as_deref(), Some("nota com espaços"));
        let cli = Cli::try_parse_from(["desjanjador", "--report"]).expect("nota implícita");
        assert_eq!(cli.report.as_deref(), Some(""));
        let cli = Cli::try_parse_from(["desjanjador"]).expect("sem argumentos");
        assert!(cli.render_preview.is_none() && cli.report.is_none() && !cli.bench_startup);
    }
}
