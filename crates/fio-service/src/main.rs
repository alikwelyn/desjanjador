//! `desjanjador-service.exe` — serviço privilegiado do desjanjador.
//!
//! Modos de execução:
//!
//! | invocação | o que faz |
//! |---|---|
//! | *(sem argumentos, disparado pelo SCM)* | registra o `ServiceMain`, roda o runtime como serviço |
//! | `--console` | mesmo runtime, sem SCM (para depurar) |
//! | `--selftest` | roteiro de validação sem privilégio; imprime JSON e sai com 0/1 |
//! | `--install-service` / `--uninstall-service` | registra/remove no SCM (precisa de Administrador) |
//! | `--dry-run` | força motor mock + política noop: nunca toca na rede |
//! | `--engine auto|wireguard|mock` | escolhe o transporte |
//! | `--data-dir <path>` | muda a raiz de dados (equivale a `DESJANJADOR_DATA_DIR`) |
//! | `--log-level <nivel>` | `trace`, `debug`, `info`, `warn`, `error` |
//!
//! ## Ordem de inicialização do runtime
//!
//! 1. `paths::ensure_layout()` (pastas de dados);
//! 2. [`lifecycle::Lifecycle`] — que reconcilia a rede se a execução anterior
//!    deixou estado sujo;
//! 3. servidor IPC no named pipe com ACL restrita;
//! 4. thread do watchdog (handshake/queda/reconexão);
//! 5. loop principal até `Shutdown` (IPC) ou evento do SCM.
//!
//! ## Limitações reais
//!
//! * Sem `--console`, o serviço roda como `LocalSystem` e o log vai para
//!   `%ProgramData%\desjanjador\logs\fio-service.log`; em `--console` vai para o stdout.
//! * `Ctrl+C` no modo console encerra de forma graciosa (desconecta e restaura).
//! * Não há hot reload de configuração: `SetConfig` é aplicado na hora, mas
//!   mudanças de motor exigem reiniciar o serviço.

mod audit;
mod dispatch;
mod enrollment;
mod ipc_client;
mod ipc_server;
mod lifecycle;
mod reporter;
mod selftest;
mod service_ctl;
mod update_gate;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use fio_core::events::EventKind;
use fio_network::EngineKind;

use crate::lifecycle::{Lifecycle, LifecycleOptions, WatchdogAction};
use crate::service_ctl::ServiceRunOptions;

/// Serviço privilegiado do desjanjador: túnel WireGuard + política de rotas.
#[derive(Debug, Parser)]
#[command(
    name = "DesjanjadorService",
    version,
    about = "desjanjador network service — túnel WireGuard e roteamento seletivo",
    long_about = None
)]
struct Cli {
    /// Roda em primeiro plano (sem SCM), com log no console.
    #[arg(long)]
    console: bool,

    /// Motor de rede: auto, wireguard ou mock.
    #[arg(long, value_name = "auto|wireguard|mock")]
    engine: Option<String>,

    /// Raiz de dados alternativa (equivale à variável DESJANJADOR_DATA_DIR).
    #[arg(long, value_name = "PATH")]
    data_dir: Option<PathBuf>,

    /// Nunca toca na rede: força motor mock e política noop.
    #[arg(long)]
    dry_run: bool,

    /// Executa o roteiro de validação e imprime um JSON.
    #[arg(long)]
    selftest: bool,

    /// Registra o serviço no SCM (precisa de Administrador).
    #[arg(long = "install-service")]
    install_service: bool,

    /// Remove o serviço do SCM (precisa de Administrador).
    #[arg(long = "uninstall-service")]
    uninstall_service: bool,

    /// Nível de log: trace, debug, info, warn, error.
    #[arg(long, value_name = "LEVEL")]
    log_level: Option<String>,

    /// Consulta o serviço em execução e sai com 0 (ok), 1 (precisa de ação) ou
    /// 2 (serviço inacessível). Feito para monitoramento/health check externo.
    #[arg(long)]
    healthcheck: bool,

    /// Com --healthcheck, imprime o StatusReport completo em JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // `--data-dir` precisa valer antes de qualquer acesso a caminhos.
    if let Some(dir) = &cli.data_dir {
        std::env::set_var("DESJANJADOR_DATA_DIR", dir);
    }

    let level = cli.log_level.clone().unwrap_or_else(|| "info".to_string());
    init_logging(&level, cli.console || cli.selftest);

    if cli.selftest {
        return run_selftest();
    }
    if cli.healthcheck {
        return run_healthcheck(cli.json);
    }
    if cli.install_service {
        return run_install();
    }
    if cli.uninstall_service {
        return run_uninstall();
    }

    let engine = match cli.engine.as_deref() {
        Some(value) => match EngineKind::parse(value) {
            Ok(kind) => kind,
            Err(err) => {
                eprintln!("motor inválido: {err}");
                return ExitCode::from(2);
            }
        },
        None => EngineKind::Auto,
    };

    if cli.console {
        run_console(engine, cli.dry_run)
    } else {
        run_service(engine, cli.dry_run)
    }
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

/// Escreve em um arquivo compartilhado (`MakeWriter` para o tracing).
#[derive(Clone)]
struct FileAppender {
    file: Arc<Mutex<std::fs::File>>,
}

impl Write for FileAppender {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.file.lock() {
            Ok(mut file) => file.write(buf),
            Err(_) => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.file.lock() {
            Ok(mut file) => file.flush(),
            Err(_) => Ok(()),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FileAppender {
    type Writer = FileAppender;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn init_logging(level: &str, to_console: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));

    if to_console {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
        return;
    }

    // Modo serviço: tenta o arquivo de log; cai para stdout se não der.
    let path = fio_core::paths::service_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        Ok(file) => {
            let appender = FileAppender {
                file: Arc::new(Mutex::new(file)),
            };
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_ansi(false)
                .with_writer(appender)
                .try_init();
        }
        Err(_) => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .try_init();
        }
    }
}

// ---------------------------------------------------------------------------
// Modos
// ---------------------------------------------------------------------------

/// Health check externo (Task Scheduler, Zabbix, Prometheus textfile, etc.).
///
/// Códigos de saída: 0 = serviço saudável, 1 = responde mas precisa de ação
/// (estado Error ou atualização obrigatória), 2 = serviço inacessível.
fn run_healthcheck(json: bool) -> ExitCode {
    use fio_core::ipc::{IpcResult, Request, Response};

    let mut client =
        match crate::ipc_client::IpcClient::connect_path_with_timeout(fio_core::PIPE_NAME, 2_000) {
            Ok(client) => client,
            Err(err) => {
                let detail = fio_core::sanitize::clean(&err.to_string());
                if json {
                    println!(
                        "{{\"ok\":false,\"exit\":2,\"error\":\"{}\"}}",
                        detail.replace('"', "'")
                    );
                } else {
                    eprintln!("desjanjador-service: inacessível ({detail})");
                }
                return ExitCode::from(2);
            }
        };

    if let Err(err) = client.hello() {
        if json {
            println!(
                "{{\"ok\":false,\"exit\":2,\"error\":\"hello falhou: {}\"}}",
                fio_core::sanitize::clean(&err.to_string()).replace('"', "'")
            );
        }
        return ExitCode::from(2);
    }

    let status = match client.call(Request::Status) {
        Ok(envelope) => match envelope.res {
            IpcResult::Ok(Response::Status(status)) => *status,
            IpcResult::Ok(other) => {
                eprintln!("desjanjador-service: resposta inesperada ({other:?})");
                return ExitCode::from(2);
            }
            IpcResult::Err(err) => {
                eprintln!(
                    "desjanjador-service: erro do serviço ({}: {})",
                    err.code, err.message
                );
                return ExitCode::from(1);
            }
        },
        Err(err) => {
            eprintln!(
                "desjanjador-service: falha ao consultar status ({})",
                fio_core::sanitize::clean(&err.to_string())
            );
            return ExitCode::from(2);
        }
    };

    let code = match status.state {
        fio_core::state::ConnectionState::Error
        | fio_core::state::ConnectionState::UpdateRequired => 1,
        _ => 0,
    };

    if json {
        match serde_json::to_string_pretty(&status) {
            Ok(text) => println!("{text}"),
            Err(_) => println!("{{\"ok\":{},\"exit\":{}}}", code == 0, code),
        }
    } else {
        println!(
            "ok={} state={} reason=\"{}\" relay_active={} rtt_ms={} update_required={}",
            code == 0,
            status.state.code(),
            fio_core::sanitize::truncate(&status.state_reason, 80),
            status.relay_active,
            status
                .server
                .rtt_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".into()),
            status.update.required
        );
    }

    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

fn run_selftest() -> ExitCode {
    match selftest::run(None) {
        Ok(report) => {
            // Linha 1: o JSON contratual. Linha 2 (stderr): leitura humana.
            println!("{}", report.to_json());
            eprintln!("{}", report.to_pretty_json());
            if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            let failure = format!(
                "{{\"selftest\":\"fail\",\"steps\":[{{\"name\":\"bootstrap\",\"ok\":false,\"detail\":{}}}],\"state_final\":\"unknown\",\"audit_events\":0,\"elapsed_ms\":0}}",
                escape_json(&fio_core::sanitize::clean(&err.to_string()))
            );
            println!("{failure}");
            eprintln!("selftest não pôde ser executado: {err}");
            ExitCode::from(1)
        }
    }
}

fn escape_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn run_install() -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            eprintln!("não foi possível descobrir o caminho do executável: {err}");
            return ExitCode::from(1);
        }
    };
    match service_ctl::install(&exe) {
        Ok(()) => {
            println!(
                "serviço '{}' registrado (executável: {})",
                fio_core::SERVICE_NAME,
                exe.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("falha ao registrar o serviço: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_uninstall() -> ExitCode {
    match service_ctl::uninstall() {
        Ok(()) => {
            println!("serviço '{}' removido", fio_core::SERVICE_NAME);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("falha ao remover o serviço: {err}");
            ExitCode::from(1)
        }
    }
}

fn lifecycle_options(engine: EngineKind, dry_run: bool) -> LifecycleOptions {
    LifecycleOptions {
        engine,
        dry_run,
        install_dir: fio_core::paths::install_dir(),
        audit_enabled: true,
    }
}

fn run_console(engine: EngineKind, dry_run: bool) -> ExitCode {
    let stop = install_ctrl_c_handler();
    match run_runtime(engine, dry_run, Some(stop)) {
        Ok(code) => ExitCode::from(code.as_u8()),
        Err(err) => {
            eprintln!("falha fatal: {err}");
            ExitCode::from(1)
        }
    }
}

fn run_service(engine: EngineKind, dry_run: bool) -> ExitCode {
    let result = service_ctl::run_as_service(ServiceRunOptions { dry_run }, move |_stop| {
        match run_runtime(engine, dry_run, None) {
            Ok(code) => code.as_i32(),
            Err(err) => {
                tracing::error!(erro = %fio_core::sanitize::clean(&err.to_string()), "runtime falhou");
                1
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeExit {
    Ok,
    Failed,
}

impl RuntimeExit {
    fn as_u8(self) -> u8 {
        match self {
            RuntimeExit::Ok => 0,
            RuntimeExit::Failed => 1,
        }
    }

    fn as_i32(self) -> i32 {
        i32::from(self.as_u8())
    }
}

/// Sobe o runtime completo e bloqueia até a parada.
fn run_runtime(
    engine: EngineKind,
    dry_run: bool,
    console_stop: Option<Arc<AtomicBool>>,
) -> fio_core::FioResult<RuntimeExit> {
    if let Err(err) = fio_core::paths::ensure_layout() {
        tracing::warn!(
            erro = %fio_core::sanitize::clean(&err.to_string()),
            "não foi possível criar o diretório de dados do serviço"
        );
    }

    let lifecycle = Arc::new(Lifecycle::new(lifecycle_options(engine, dry_run))?);
    lifecycle.audit().record_kind(
        EventKind::ServiceStart,
        format!(
            "runtime pronto (motor={}, dry_run={}, dados={})",
            engine.as_str(),
            dry_run,
            fio_core::paths::program_data_dir().display()
        ),
    );

    // Dono do IPC: grava o SID do usuário atual apenas se ainda não existir.
    match fio_security::read_owner_sid() {
        Ok(None) => match fio_security::current_user_sid() {
            Ok(sid) => {
                if let Err(err) = fio_security::record_owner_sid(&sid) {
                    tracing::warn!(
                        erro = %fio_core::sanitize::clean(&err.to_string()),
                        "não foi possível registrar owner.sid"
                    );
                }
            }
            Err(err) => tracing::warn!(
                erro = %fio_core::sanitize::clean(&err.to_string()),
                "não foi possível descobrir o SID do usuário atual"
            ),
        },
        Ok(Some(_)) => {}
        Err(err) => tracing::warn!(
            erro = %fio_core::sanitize::clean(&err.to_string()),
            "owner.sid ilegível"
        ),
    }

    let server = match ipc_server::start(lifecycle.clone(), ipc_server::IpcServerOptions::default())
    {
        Ok(server) => server,
        Err(err) => {
            lifecycle.audit().record_kind(
                EventKind::ServiceStop,
                format!("não foi possível abrir o pipe: {err}"),
            );
            return Err(err);
        }
    };
    lifecycle.audit().record_kind(
        EventKind::IpcAccepted,
        format!("servidor IPC ouvindo em {}", server.pipe_path()),
    );

    let watchdog = spawn_watchdog(lifecycle.clone());

    // Loop principal: dorme até parada pedida por IPC, SCM ou Ctrl+C.
    let mut exit = RuntimeExit::Ok;
    loop {
        if lifecycle.should_stop() {
            break;
        }
        if service_ctl::stop_requested() {
            lifecycle
                .audit()
                .record_kind(EventKind::ServiceStop, "parada solicitada pelo SCM");
            break;
        }
        if let Some(stop) = &console_stop {
            if stop.load(Ordering::SeqCst) {
                lifecycle
                    .audit()
                    .record_kind(EventKind::ServiceStop, "Ctrl+C no modo console");
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if let Err(err) = lifecycle.shutdown() {
        tracing::warn!(
            erro = %fio_core::sanitize::clean(&err.to_string()),
            "falha ao encerrar o lifecycle"
        );
        exit = RuntimeExit::Failed;
    }
    server.join();
    let _ = watchdog.join();
    lifecycle
        .audit()
        .record_kind(EventKind::ServiceStop, "serviço encerrado");
    Ok(exit)
}

/// Thread do watchdog: handshake, queda de túnel, reconexão com backoff.
fn spawn_watchdog(lifecycle: Arc<Lifecycle>) -> std::thread::JoinHandle<()> {
    let interval = lifecycle.health_interval();
    std::thread::Builder::new()
        .name("fio-watchdog".into())
        .spawn(move || {
            loop {
                if lifecycle.should_stop() {
                    break;
                }
                // Dorme em fatias curtas para que o shutdown não fique preso
                // esperando o intervalo inteiro de saúde (até 30 s).
                if !sleep_interruptible(&lifecycle, interval) {
                    break;
                }
                match lifecycle.watchdog_tick() {
                    WatchdogAction::Nothing | WatchdogAction::Degraded { .. } => {}
                    WatchdogAction::Recovered => {
                        tracing::info!("watchdog: conexão recuperou o handshake");
                    }
                    WatchdogAction::Reconnect { attempt, delay } => {
                        tracing::warn!(
                            tentativa = attempt,
                            espera_ms = delay.as_millis() as u64,
                            "watchdog: reconectando"
                        );
                        if !sleep_interruptible(&lifecycle, delay) {
                            break;
                        }
                        if let Err(err) = lifecycle.try_reconnect() {
                            tracing::warn!(
                                erro = %fio_core::sanitize::clean(&err.to_string()),
                                "watchdog: tentativa de reconexão falhou"
                            );
                        }
                    }
                    WatchdogAction::GaveUp { reason } => {
                        tracing::error!(
                            motivo = %fio_core::sanitize::clean(&reason),
                            "watchdog desistiu"
                        );
                    }
                }
            }
        })
        .unwrap_or_else(|_| {
            // Thread não pôde ser criada: devolve um handle que termina já.
            std::thread::spawn(|| {})
        })
}

/// Dorme `total` em fatias de 250 ms; devolve `false` se pediram parada.
fn sleep_interruptible(lifecycle: &Lifecycle, total: Duration) -> bool {
    const SLICE: Duration = Duration::from_millis(250);
    let mut remaining = total;
    while !remaining.is_zero() {
        if lifecycle.should_stop() {
            return false;
        }
        let step = remaining.min(SLICE);
        std::thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
    !lifecycle.should_stop()
}

/// `Ctrl+C` no modo console pede parada graciosa.
fn install_ctrl_c_handler() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        static FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
        let _ = FLAG.set(flag.clone());
        extern "system" fn handler(_ctrl_type: u32) -> i32 {
            if let Some(flag) = FLAG.get() {
                flag.store(true, Ordering::SeqCst);
            }
            1 // tratado
        }
        // SAFETY: handler é uma função `extern "system"` válida; registrar uma
        // vez no processo é a forma documentada de capturar Ctrl+C.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1);
        }
    }
    flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parseia_os_modos() {
        let cli = Cli::try_parse_from([
            "DesjanjadorService",
            "--console",
            "--engine",
            "mock",
            "--dry-run",
            "--log-level",
            "debug",
        ])
        .expect("parse");
        assert!(cli.console);
        assert_eq!(cli.engine.as_deref(), Some("mock"));
        assert!(cli.dry_run);
        assert_eq!(cli.log_level.as_deref(), Some("debug"));

        let cli = Cli::try_parse_from(["DesjanjadorService", "--selftest"]).expect("parse");
        assert!(cli.selftest);
        assert!(!cli.install_service);
    }

    #[test]
    fn cli_aceita_instalacao_e_remocao() {
        let cli =
            Cli::try_parse_from(["DesjanjadorService", "--install-service"]).expect("install");
        assert!(cli.install_service);
        let cli =
            Cli::try_parse_from(["DesjanjadorService", "--uninstall-service"]).expect("uninstall");
        assert!(cli.uninstall_service);
    }

    #[test]
    fn escape_json_do_bootstrap() {
        assert_eq!(escape_json("a\"b"), "\"a\\\"b\"");
        assert_eq!(escape_json("linha\n"), "\"linha\\n\"");
    }

    #[test]
    fn opcoes_de_lifecycle_refletem_a_cli() {
        let options = lifecycle_options(EngineKind::Mock, true);
        assert_eq!(options.engine, EngineKind::Mock);
        assert!(options.dry_run);
        assert!(options.audit_enabled);
    }
}
