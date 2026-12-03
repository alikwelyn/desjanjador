//! `--selftest`: prova de ponta a ponta sem privilégio de Administrador.
//!
//! O roteiro (exatamente o pedido no plano do produto):
//!
//! 1. sobe o runtime em memória com **motor mock + `--dry-run`** e
//!    `DESJANJADOR_DATA_DIR` temporário (nada de `%ProgramData%`, nada de rede real);
//! 2. abre o servidor named pipe em um **nome exclusivo**
//!    (`desjanjador-service-v1-selftest-<pid>`) para nunca disputar com o serviço
//!    instalado;
//! 3. conecta como cliente pelo mesmo protocolo (`Hello` → `Status` →
//!    `Connect` → aguarda `Connected` → `Status` → `Diagnostics` →
//!    `Disconnect` → `Status` → `Shutdown`);
//! 4. imprime **um JSON** no stdout e devolve exit code 0 só se tudo passou.
//!
//! ## Limitações reais
//!
//! * Não valida WireGuard real, ACL endurecida em `ProgramData` nem o SCM —
//!   isso exige Administrador. Valida o protocolo IPC, o lifecycle, a máquina
//!   de estados, a auditoria e a política Noop.
//! * Usa `String` de status sanitizada; nada de segredo é impresso.
//! * O `Shutdown` do roteiro encerra o runtime *desta* execução. Se um
//!   `DesjanjadorService` real estiver rodando na máquina, ele não é afetado (pipe
//!   diferente).

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fio_core::ipc::{IpcResult, Request, Response};
use fio_core::state::ConnectionState;
use fio_core::FioResult;

use crate::ipc_client::IpcClient;
use crate::ipc_server::{self, IpcServerOptions};
use crate::lifecycle::{Lifecycle, LifecycleOptions, LifecyclePaths};

/// Resultado de um passo do roteiro.
#[derive(Debug, Clone)]
pub struct Step {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl Step {
    fn ok(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            ok: true,
            detail: detail.into(),
        }
    }

    fn fail(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            ok: false,
            detail: fio_core::sanitize::clean(&detail.into()),
        }
    }

    fn to_json(&self) -> String {
        format!(
            "{{\"name\":{},\"ok\":{},\"detail\":{}}}",
            json_string(&self.name),
            self.ok,
            json_string(&self.detail)
        )
    }
}

/// Relatório do autoteste.
#[derive(Debug, Clone)]
pub struct SelfTestReport {
    pub steps: Vec<Step>,
    pub state_final: String,
    pub audit_events: u64,
    pub elapsed_ms: u128,
    pub data_dir: PathBuf,
    pub pipe: String,
}

impl SelfTestReport {
    pub fn passed(&self) -> bool {
        self.steps.iter().all(|step| step.ok)
    }

    /// JSON de uma linha, exatamente no formato combinado.
    pub fn to_json(&self) -> String {
        let steps = self
            .steps
            .iter()
            .map(Step::to_json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"selftest\":\"{}\",\"steps\":[{}],\"state_final\":\"{}\",\"audit_events\":{},\"elapsed_ms\":{}}}",
            if self.passed() { "pass" } else { "fail" },
            steps,
            self.state_final,
            self.audit_events,
            self.elapsed_ms
        )
    }

    /// JSON "bonito" para leitura humana (não é o que o roteiro imprime).
    pub fn to_pretty_json(&self) -> String {
        let mut out = String::from("{\"selftest\":\"");
        out.push_str(if self.passed() { "pass" } else { "fail" });
        out.push_str("\",\"steps\":[\n");
        for (index, step) in self.steps.iter().enumerate() {
            out.push_str("  {\"name\":");
            out.push_str(&json_string(&step.name));
            out.push_str(",\"ok\":");
            out.push_str(if step.ok { "true" } else { "false" });
            out.push_str(",\"detail\":");
            out.push_str(&json_string(&step.detail));
            out.push('}');
            if index + 1 < self.steps.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "],\"state_final\":\"{}\",\"audit_events\":{},\"elapsed_ms\":{},\"data_dir\":{},\"pipe\":{}}}\n",
            state_final_code(&self.state_final),
            self.audit_events,
            self.elapsed_ms,
            json_string(&self.data_dir.to_string_lossy()),
            json_string(&self.pipe)
        ));
        out
    }
}

fn state_final_code(code: &str) -> &str {
    code
}

fn json_string(value: &str) -> String {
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

/// Executa o autoteste completo.
///
/// `data_dir` explícito é opcional; sem ele, usa
/// `%TEMP%\fio-selftest-<pid>-<epoch>` e apaga no fim (em caso de falha,
/// preserva para investigação).
pub fn run(data_dir: Option<PathBuf>) -> FioResult<SelfTestReport> {
    let started = Instant::now();
    let mut steps: Vec<Step> = Vec::new();

    let dir = match data_dir {
        Some(dir) => dir,
        None => std::env::temp_dir().join(format!(
            "fio-selftest-{}-{}",
            std::process::id(),
            fio_core::events::now_unix()
        )),
    };
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    // Isola também os caminhos globais (`owner.sid`, cofre, logs): este é um
    // processo de CLI dedicado ao teste, então a variável de ambiente é o
    // mecanismo certo e não afeta nada mais.
    std::env::set_var("DESJANJADOR_DATA_DIR", &dir);

    // Todo o runtime deste teste usa caminhos explícitos: nada em ProgramData.
    let paths = LifecyclePaths::under(&dir);

    let mut config = crate::lifecycle::demo_profile_config("selftest");
    // O selftest roda em CI: nada de rede para o webhook.
    config.telemetry.enabled = false;
    config.save(&paths.config)?;

    let lifecycle = match Lifecycle::with_paths(
        LifecycleOptions {
            engine: fio_network::EngineKind::Mock,
            dry_run: true,
            install_dir: dir.clone(),
            audit_enabled: true,
        },
        paths.clone(),
    ) {
        Ok(lifecycle) => lifecycle,
        Err(err) => {
            steps.push(Step::fail("lifecycle_start", err.to_string()));
            return Ok(finish(steps, dir, String::new(), started));
        }
    };

    // Perfil de demonstração + segredo (a chave de exemplo do `fio-core`).
    let profile_id = "selftest";
    steps.push(match seed_demo_profile(&lifecycle, profile_id) {
        Ok(detail) => Step::ok("seed_profile", detail),
        Err(err) => Step::fail("seed_profile", err.to_string()),
    });

    let lifecycle = Arc::new(lifecycle);
    let pipe_name = format!(
        "{}-selftest-{}",
        fio_core::PIPE_NAME_LOCAL,
        std::process::id()
    );
    let server = match ipc_server::start(
        lifecycle.clone(),
        IpcServerOptions {
            pipe_name: pipe_name.clone(),
            ..IpcServerOptions::default()
        },
    ) {
        Ok(server) => server,
        Err(err) => {
            steps.push(Step::fail("ipc_server_start", err.to_string()));
            return Ok(finish_with_lifecycle(
                steps, dir, pipe_name, &lifecycle, started,
            ));
        }
    };
    steps.push(Step::ok(
        "ipc_server_start",
        format!("pipe {}", server.pipe_path()),
    ));

    let mut client = match IpcClient::connect_path_with_timeout(&server.pipe_path(), 5_000) {
        Ok(client) => client,
        Err(err) => {
            steps.push(Step::fail("ipc_connect", err.to_string()));
            drop(server);
            return Ok(finish_with_lifecycle(
                steps, dir, pipe_name, &lifecycle, started,
            ));
        }
    };
    steps.push(Step::ok("ipc_connect", "cliente conectado ao pipe"));

    // ---- Hello ----
    match call(
        &mut client,
        Request::Hello {
            build: fio_core::version::build_info(),
            pid: std::process::id(),
        },
    ) {
        Ok(Response::Hello {
            build, owner_sid, ..
        }) => steps.push(Step::ok(
            "hello",
            format!("serviço v{} · dono {}", build.version, owner_sid),
        )),
        Ok(other) => steps.push(Step::fail(
            "hello",
            format!("resposta inesperada: {other:?}"),
        )),
        Err(err) => steps.push(Step::fail("hello", err.to_string())),
    }

    // ---- Status inicial ----
    match call(&mut client, Request::Status) {
        Ok(Response::Status(status)) => steps.push(Step::ok(
            "status_inicial",
            format!(
                "estado {} · up {}",
                status.state.code(),
                status.engine.tunnel_up
            ),
        )),
        Ok(other) => steps.push(Step::fail("status_inicial", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("status_inicial", err.to_string())),
    }

    // ---- Connect ----
    match call(&mut client, Request::Connect { profile_id: None }) {
        Ok(Response::Status(status)) => steps.push(Step::ok(
            "connect",
            format!(
                "estado {} (motivo: {})",
                status.state.code(),
                status.state_reason
            ),
        )),
        Ok(other) => steps.push(Step::fail("connect", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("connect", err.to_string())),
    }

    // ---- Aguarda Connected ----
    steps.push(wait_for_state(
        &mut client,
        ConnectionState::Connected,
        5_000,
    ));

    // ---- Status conectado ----
    match call(&mut client, Request::Status) {
        Ok(Response::Status(status)) => {
            let ok = status.state == ConnectionState::Connected && status.engine.tunnel_up;
            let detail = format!(
                "estado {} · motor {} · dry_run={}",
                status.state.code(),
                status.engine.kind,
                status.dry_run
            );
            if ok {
                steps.push(Step::ok("status_conectado", detail));
            } else {
                steps.push(Step::fail("status_conectado", detail));
            }
        }
        Ok(other) => steps.push(Step::fail("status_conectado", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("status_conectado", err.to_string())),
    }

    // ---- Diagnostics ----
    match call(&mut client, Request::Diagnostics { include_logs: true }) {
        Ok(Response::Diagnostics(report)) => {
            let failed = report.checks.iter().filter(|c| !c.ok).count();
            let detail = format!(
                "{} check(s), {} com falha, {} linha(s) de log",
                report.checks.len(),
                failed,
                report.log_tail.len()
            );
            // No modo mock alguns checks de rede falham por definição; o
            // autoteste aceita desde que o relatório seja coerente.
            if report.checks.is_empty() {
                steps.push(Step::fail("diagnostics", detail));
            } else {
                steps.push(Step::ok("diagnostics", detail));
            }
        }
        Ok(other) => steps.push(Step::fail("diagnostics", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("diagnostics", err.to_string())),
    }

    // ---- Disconnect ----
    match call(&mut client, Request::Disconnect) {
        Ok(Response::Status(status)) => {
            let ok = status.state == ConnectionState::Disconnected;
            if ok {
                steps.push(Step::ok(
                    "disconnect",
                    format!("estado {}", status.state.code()),
                ));
            } else {
                steps.push(Step::fail(
                    "disconnect",
                    format!("estado inesperado: {}", status.state.code()),
                ));
            }
        }
        Ok(other) => steps.push(Step::fail("disconnect", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("disconnect", err.to_string())),
    }

    // ---- Status final ----
    match call(&mut client, Request::Status) {
        Ok(Response::Status(status)) => {
            let ok = status.state == ConnectionState::Disconnected;
            if ok {
                steps.push(Step::ok("status_final", "desconectado"));
            } else {
                steps.push(Step::fail(
                    "status_final",
                    format!("estado {}", status.state.code()),
                ));
            }
        }
        Ok(other) => steps.push(Step::fail("status_final", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("status_final", err.to_string())),
    }

    // ---- Shutdown ----
    match call(&mut client, Request::Shutdown) {
        Ok(Response::Bye) => steps.push(Step::ok("shutdown", "serviço encerrou")),
        Ok(other) => steps.push(Step::fail("shutdown", format!("{other:?}"))),
        Err(err) => steps.push(Step::fail("shutdown", err.to_string())),
    }

    let _ = lifecycle.stop_flag().swap(true, Ordering::SeqCst);
    drop(client);
    drop(server);

    Ok(finish_with_lifecycle(
        steps, dir, pipe_name, &lifecycle, started,
    ))
}

fn seed_demo_profile(lifecycle: &Lifecycle, profile_id: &str) -> FioResult<String> {
    let conf = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1420\n\n\
         [Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n\
         AllowedIPs = 192.0.2.0/24\nEndpoint = 203.0.113.10:51820\nPersistentKeepalive = 25\n",
        crate::lifecycle::DEMO_PRIVATE_KEY
    );
    lifecycle.import_profile(&conf, profile_id)?;
    Ok(format!(
        "perfil '{profile_id}' importado (segredo no cofre DPAPI de teste)"
    ))
}

fn call(client: &mut IpcClient, request: Request) -> FioResult<Response> {
    let envelope = client.call(request)?;
    match envelope.res {
        IpcResult::Ok(response) => Ok(response),
        IpcResult::Err(error) => Err(fio_core::FioError::Ipc(format!(
            "{}: {}",
            error.code, error.message
        ))),
    }
}

fn wait_for_state(client: &mut IpcClient, want: ConnectionState, timeout_ms: u64) -> Step {
    let started = Instant::now();
    let mut last = String::from("sem resposta");
    while started.elapsed().as_millis() < u128::from(timeout_ms) {
        match call(client, Request::Status) {
            Ok(Response::Status(status)) => {
                last = format!("estado {}", status.state.code());
                if status.state == want {
                    return Step::ok(
                        "wait_connected",
                        format!("{} em {} ms", want.code(), started.elapsed().as_millis()),
                    );
                }
            }
            Ok(other) => last = format!("resposta inesperada: {other:?}"),
            Err(err) => last = fio_core::sanitize::clean(&err.to_string()),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Step::fail(
        "wait_connected",
        format!("tempo esgotado esperando {} ({last})", want.code()),
    )
}

fn finish(steps: Vec<Step>, data_dir: PathBuf, pipe: String, started: Instant) -> SelfTestReport {
    SelfTestReport {
        steps,
        state_final: "unknown".into(),
        audit_events: 0,
        elapsed_ms: started.elapsed().as_millis(),
        data_dir,
        pipe,
    }
}

fn finish_with_lifecycle(
    mut steps: Vec<Step>,
    data_dir: PathBuf,
    pipe: String,
    lifecycle: &Arc<Lifecycle>,
    started: Instant,
) -> SelfTestReport {
    let state = lifecycle.state();
    // A auditoria precisa conter pelo menos o start e o shutdown.
    let audit_events = lifecycle.audit().count();
    if audit_events == 0 {
        steps.push(Step::fail("audit", "nenhum evento de auditoria gravado"));
    } else {
        steps.push(Step::ok("audit", format!("{audit_events} evento(s)")));
    }
    let report = SelfTestReport {
        steps,
        state_final: state.code().to_string(),
        audit_events,
        elapsed_ms: started.elapsed().as_millis(),
        data_dir: data_dir.clone(),
        pipe,
    };
    if report.passed() {
        let _ = std::fs::remove_dir_all(&data_dir);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_do_relatorio_tem_o_formato_combinado() {
        let report = SelfTestReport {
            steps: vec![
                Step::ok("hello", "ok"),
                Step::fail("connect", "falhou \"aqui\""),
            ],
            state_final: "disconnected".into(),
            audit_events: 7,
            elapsed_ms: 42,
            data_dir: PathBuf::from(r"C:\temp\fio"),
            pipe: "desjanjador-service-v1-selftest-1".into(),
        };
        let json = report.to_json();
        assert!(json.starts_with("{\"selftest\":\"fail\""));
        assert!(json.contains("\"state_final\":\"disconnected\""));
        assert!(json.contains("\"audit_events\":7"));
        assert!(json.contains("\"elapsed_ms\":42"));
        assert!(
            json.contains("\\\"aqui\\\""),
            "aspas devem ser escapadas: {json}"
        );
        assert!(!report.passed());
    }

    #[test]
    fn escapa_caracteres_de_controle() {
        let text = json_string("linha\ncom\ttab \"aspas\" \\ barra");
        assert!(!text.contains('\n'));
        assert!(text.contains("\\n"));
        assert!(text.contains("\\t"));
    }

    #[test]
    fn relatorio_que_passa() {
        let report = SelfTestReport {
            steps: vec![Step::ok("a", "1")],
            state_final: "disconnected".into(),
            audit_events: 1,
            elapsed_ms: 1,
            data_dir: PathBuf::from("x"),
            pipe: "p".into(),
        };
        assert!(report.passed());
        assert!(report.to_json().contains("\"selftest\":\"pass\""));
    }

    #[cfg(windows)]
    #[test]
    fn selftest_completo_passa() {
        let dir = std::env::temp_dir().join(format!(
            "fio-selftest-unit-{}-{}",
            std::process::id(),
            fio_core::events::now_unix()
        ));
        let report = run(Some(dir.clone())).expect("rodar selftest");
        let json = report.to_json();
        assert!(report.passed(), "selftest falhou: {json}");
        assert!(report.audit_events > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
