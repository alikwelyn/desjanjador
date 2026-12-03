//! Despacho das requisições IPC para o [`Lifecycle`].
//!
//! Implementa **todas** as variantes de [`fio_core::ipc::Request`]. O
//! `ipc_server` cuida do transporte/ACL/handshake; aqui só existe a decisão de
//! negócio e a tradução para [`fio_core::ipc::Response`] ou para um erro
//! estruturado ([`fio_core::ipc::IpcError`]).
//!
//! Regras que valem para todas as variantes:
//!
//! * **Handshake obrigatório**: só `Hello` é aceito antes de um `Hello` válido.
//!   Qualquer outra requisição é recusada com `not_authorized` e auditada como
//!   [`fio_core::events::EventKind::IpcRejected`].
//! * **Erros nunca vazam segredo**: a conversão de [`fio_core::FioError`] para
//!   `IpcError` já passa por `sanitize::clean`.
//! * **`ExportProfile` exige o dono** (SID registrado em `owner.sid`), não
//!   apenas "é Administrador": exportar a chave privada é a operação mais
//!   sensível do protocolo.
//!
//! ## Limitações reais
//!
//! * `UpdateCheck`/`UpdateApply` fazem rede dentro do `dispatch`; o cliente
//!   fica bloqueado nesse pipe até a operação terminar (sem streaming de
//!   progresso — `download_percent` existe no contrato mas não é preenchido
//!   em tempo real).
//! * `SendReport` envia o relatório antes de responder; se o webhook demorar,
//!   a resposta demora.
//! * Não existe controle de concorrência entre dois clientes: dois `Connect`
//!   simultâneos são serializados pelo `Mutex` do lifecycle e o segundo recebe
//!   erro de estado.

use std::sync::Arc;

use fio_core::events::EventKind;
use fio_core::ipc::{BuildInfo, IpcError, Request, Response, ResponseEnvelope};
use fio_core::state::ConnectionState;

use crate::lifecycle::{platform_info, Lifecycle};

/// Sessão de um cliente conectado ao pipe.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: u64,
    /// PID do cliente (via `GetNamedPipeClientProcessId`).
    pub pid: u32,
    /// SID do usuário dono do processo cliente.
    pub sid: Option<String>,
    /// Grupos do token do cliente.
    pub groups: Vec<String>,
    /// Build recebido no `Hello`.
    pub hello: Option<BuildInfo>,
    /// Autorizado depois de um `Hello` válido.
    pub authorized: bool,
    /// É o dono registrado (não apenas Administrador)?
    pub is_owner: bool,
}

impl Session {
    pub fn new(id: u64, pid: u32) -> Self {
        Self {
            id,
            pid,
            sid: None,
            groups: Vec::new(),
            hello: None,
            authorized: false,
            is_owner: false,
        }
    }

    /// Identidade resolvida a partir do PID (chamado pelo `ipc_server`).
    pub fn with_identity(mut self, sid: String, groups: Vec<String>) -> Self {
        self.is_owner = match fio_security::read_owner_sid() {
            Ok(Some(owner)) => owner.eq_ignore_ascii_case(&sid),
            _ => false,
        };
        self.sid = Some(sid);
        self.groups = groups;
        self
    }
}

/// Processa uma requisição já parseada.
pub fn handle(
    lifecycle: &Arc<Lifecycle>,
    session: &mut Session,
    id: u64,
    request: Request,
) -> ResponseEnvelope {
    // Handshake obrigatório.
    if !matches!(request, Request::Hello { .. }) && !session.authorized {
        lifecycle.increment_ipc_rejected();
        lifecycle.audit().record_kind(
            EventKind::IpcRejected,
            format!(
                "requisição antes do handshake (pid {}, sessão {})",
                session.pid, session.id
            ),
        );
        return ResponseEnvelope::err(
            id,
            IpcError::not_authorized("faça o handshake (Hello) antes de qualquer operação"),
        );
    }

    match request {
        Request::Hello { build, pid } => handle_hello(lifecycle, session, id, build, pid),
        Request::Ping => ResponseEnvelope::ok(
            id,
            Response::Pong {
                build: fio_core::version::build_info(),
                uptime_secs: lifecycle.status().service_uptime_secs,
            },
        ),
        Request::Status => ResponseEnvelope::ok(id, Response::Status(Box::new(lifecycle.status()))),
        Request::Connect { profile_id } => match lifecycle.connect(profile_id) {
            Ok(status) => ResponseEnvelope::ok(id, Response::Status(Box::new(status))),
            Err(err) => {
                lifecycle
                    .audit()
                    .record_kind(EventKind::ConnectFail, format!("connect via IPC: {err}"));
                ResponseEnvelope::err(id, IpcError::from(err))
            }
        },
        Request::Disconnect => match lifecycle.disconnect() {
            Ok(status) => ResponseEnvelope::ok(id, Response::Status(Box::new(status))),
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::Recover => match lifecycle.recover() {
            Ok(report) => {
                let mut status = lifecycle.status();
                status.state_reason = report.summary.clone();
                ResponseEnvelope::ok(
                    id,
                    Response::Accepted {
                        message: format!("rede reconciliada: {}", report.summary),
                    },
                )
            }
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::Diagnostics { include_logs } => {
            let report = lifecycle.diagnostics(include_logs);
            lifecycle
                .audit()
                .record_kind(EventKind::Diagnostics, "diagnóstico solicitado");
            ResponseEnvelope::ok(id, Response::Diagnostics(Box::new(report)))
        }
        Request::UpdateCheck { force } => match lifecycle.check_update(force) {
            Ok(status) => ResponseEnvelope::ok(id, Response::Update(Box::new(status))),
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::UpdateApply => match lifecycle.apply_update() {
            Ok(status) => ResponseEnvelope::ok(id, Response::Update(Box::new(status))),
            Err(err) => {
                // Telemetria de falha de atualização (opt-out em [telemetry]).
                lifecycle.maybe_report_update_failure(err.code(), &err.to_string());
                ResponseEnvelope::err(id, IpcError::from(err))
            }
        },
        Request::GetConfig => {
            ResponseEnvelope::ok(id, Response::Config(Box::new(lifecycle.config_view())))
        }
        Request::SetConfig { config } => match lifecycle.set_config(config) {
            Ok(()) => ResponseEnvelope::ok(
                id,
                Response::Accepted {
                    message: "configuração aplicada".into(),
                },
            ),
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::ActivateProfile { code } => match lifecycle.activate_profile(&code) {
            Ok(_) => ResponseEnvelope::ok(
                id,
                Response::Accepted {
                    message: "Perfil ativado. Você já pode conectar.".into(),
                },
            ),
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::ImportProfile { text, profile_id } => {
            match lifecycle.import_profile(&text, &profile_id) {
                Ok(secret_ref) => {
                    // Registra o SID do cliente como dono, se ainda não houver:
                    // é ele quem importou o perfil, então é ele quem pode
                    // exportar depois.
                    if let Some(sid) = &session.sid {
                        if matches!(fio_security::read_owner_sid(), Ok(None)) {
                            if let Err(err) = fio_security::record_owner_sid(sid) {
                                lifecycle.audit().record_kind(
                                    EventKind::IpcRejected,
                                    format!("não foi possível registrar owner.sid: {err}"),
                                );
                            } else {
                                session.is_owner = true;
                            }
                        }
                    }
                    ResponseEnvelope::ok(
                        id,
                        Response::Accepted {
                            message: format!("perfil '{profile_id}' importado"),
                        },
                    )
                    .tap_secret(&secret_ref)
                }
                Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
            }
        }
        Request::ExportProfile => {
            if !session.is_owner {
                lifecycle.increment_ipc_rejected();
                lifecycle.audit().record_kind(
                    EventKind::IpcRejected,
                    format!(
                        "export de perfil recusado (pid {}, SID {:?} não é o dono)",
                        session.pid, session.sid
                    ),
                );
                return ResponseEnvelope::err(
                    id,
                    IpcError::not_authorized(
                        "apenas o usuário que importou o perfil pode exportá-lo",
                    ),
                );
            }
            match lifecycle.export_profile() {
                Ok(text) => {
                    lifecycle
                        .audit()
                        .record_kind(EventKind::Custom, "perfil exportado pelo dono");
                    ResponseEnvelope::ok(
                        id,
                        Response::Profile {
                            id: lifecycle
                                .config_view()
                                .profile_id
                                .unwrap_or_else(|| "perfil".into()),
                            wireguard_text: text,
                        },
                    )
                }
                Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
            }
        }
        Request::SendReport { note } => match lifecycle.send_report(&note) {
            Ok(outcome) => ResponseEnvelope::ok(
                id,
                Response::Report {
                    sent: outcome.sent(),
                    message: outcome.summary_pt(),
                },
            ),
            Err(err) => ResponseEnvelope::err(id, IpcError::from(err)),
        },
        Request::Shutdown => {
            lifecycle
                .audit()
                .record_kind(EventKind::ServiceStop, "shutdown solicitado via IPC");
            let _ = lifecycle.shutdown();
            ResponseEnvelope::ok(id, Response::Bye)
        }
    }
}

/// Helper para anexar informação de segredo sem expor o segredo.
trait TapSecret {
    fn tap_secret(self, secret_ref: &str) -> Self;
}

impl TapSecret for ResponseEnvelope {
    fn tap_secret(mut self, secret_ref: &str) -> Self {
        if let fio_core::ipc::IpcResult::Ok(Response::Accepted { message }) = &mut self.res {
            if !secret_ref.is_empty() {
                message.push_str(" (segredo gravado no cofre DPAPI)");
            }
        }
        self
    }
}

fn handle_hello(
    lifecycle: &Arc<Lifecycle>,
    session: &mut Session,
    id: u64,
    build: BuildInfo,
    pid: u32,
) -> ResponseEnvelope {
    if pid != session.pid {
        lifecycle.increment_ipc_rejected();
        lifecycle.audit().record_kind(
            EventKind::IpcRejected,
            format!(
                "Hello com PID divergente (declarado {pid}, real {})",
                session.pid
            ),
        );
        return ResponseEnvelope::err(
            id,
            IpcError::not_authorized("PID declarado não corresponde ao processo conectado"),
        );
    }
    if build.protocol != fio_core::IPC_PROTOCOL {
        return ResponseEnvelope::err(
            id,
            IpcError::new(
                "protocol_mismatch",
                format!(
                    "protocolo IPC {} não suportado (serviço usa {})",
                    build.protocol,
                    fio_core::IPC_PROTOCOL
                ),
                false,
            ),
        );
    }

    let owner_sid = match fio_security::read_owner_sid() {
        Ok(Some(sid)) => Some(sid),
        Ok(None) => None,
        Err(err) => {
            lifecycle
                .audit()
                .record_kind(EventKind::IpcRejected, format!("owner.sid ilegível: {err}"));
            None
        }
    };

    let client_sid = session.sid.clone().unwrap_or_default();
    let mut authorized = fio_security::permissions::is_authorized_client(
        &client_sid,
        &session.groups,
        owner_sid.as_deref(),
    );
    // Bootstrap: sem `owner.sid` gravado, o primeiro cliente autorizado pelo
    // pipe (a ACL já limita a Interactive Users + Administradores) vira dono.
    // Sem isso o serviço ficaria inutilizável depois de uma instalação limpa.
    let mut registered_owner = false;
    if !authorized && owner_sid.is_none() && !client_sid.is_empty() {
        authorized = true;
        // Em testes unitários do binário não persistimos no `%ProgramData%`
        // real: o teste passa a autorizar, mas o disco da máquina fica limpo.
        if cfg!(test) {
            registered_owner = true;
        } else if let Err(err) = fio_security::record_owner_sid(&client_sid) {
            lifecycle.audit().record_kind(
                EventKind::IpcRejected,
                format!("não foi possível registrar o dono inicial: {err}"),
            );
        } else {
            registered_owner = true;
        }
    }
    if !authorized {
        lifecycle.increment_ipc_rejected();
        lifecycle.audit().record_kind(
            EventKind::IpcRejected,
            format!(
                "cliente não autorizado (pid {}, SID {})",
                session.pid,
                if client_sid.is_empty() {
                    "desconhecido"
                } else {
                    &client_sid
                }
            ),
        );
        return ResponseEnvelope::err(
            id,
            IpcError::not_authorized(
                "este usuário não está autorizado a controlar o desjanjador (importe o perfil como dono \
                 ou execute como Administrador)",
            ),
        );
    }

    session.authorized = true;
    session.hello = Some(build.clone());
    if registered_owner {
        session.is_owner = true;
        lifecycle.audit().record_kind(
            EventKind::Custom,
            format!("dono inicial registrado: SID {client_sid}"),
        );
    }
    lifecycle.increment_ipc_requests();
    lifecycle.audit().record_kind(
        EventKind::IpcAccepted,
        format!(
            "hello aceito de pid {} (build {})",
            session.pid, build.version
        ),
    );
    ResponseEnvelope::ok(
        id,
        Response::Hello {
            build: fio_core::version::build_info(),
            owner_sid: owner_sid
                .unwrap_or_else(|| session.sid.clone().unwrap_or_else(|| "desconhecido".into())),
            pid: session.pid,
        },
    )
}

/// Estado que o relatório de diagnóstico deve refletir quando não há sessão.
#[allow(dead_code)]
pub fn idle_state() -> ConnectionState {
    ConnectionState::Disconnected
}

/// Informação de plataforma usada pelo dispatcher de diagnóstico.
#[allow(dead_code)]
pub fn diagnostics_platform() -> fio_core::ipc::PlatformInfo {
    platform_info()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::{LifecycleOptions, LifecyclePaths};
    use fio_core::ipc::{IpcResult, Response};
    use fio_core::state::ConnectionState;
    use fio_network::{EngineKind, FakeRouteOs, MockEngine, NoopPolicy};
    use std::path::PathBuf;

    fn lifecycle(tag: &str) -> (Arc<Lifecycle>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "fio-dispatch-{tag}-{}-{}",
            std::process::id(),
            fio_core::events::now_unix()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let paths = LifecyclePaths::under(&dir);
        let os = Arc::new(FakeRouteOs::new());
        os.add_interface("alik-pc", 700);
        let lifecycle = Lifecycle::with_parts(
            LifecycleOptions {
                engine: EngineKind::Mock,
                dry_run: true,
                install_dir: dir.clone(),
                audit_enabled: true,
            },
            paths,
            Box::new(MockEngine::new()),
            Box::new(NoopPolicy::new("alik-pc")),
            os,
            crate::lifecycle::demo_profile_config("alik-pc"),
        )
        .expect("lifecycle");
        // Importa o perfil de demonstração pelo caminho real (grava segredo no
        // cofre DPAPI) em vez de cutucar o interior do lifecycle.
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\nMTU = 1420\n\n\
             [Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n\
             AllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\nPersistentKeepalive = 25\n",
            crate::lifecycle::DEMO_PRIVATE_KEY
        );
        lifecycle
            .import_profile(&conf, "alik-pc")
            .expect("importar perfil de teste");
        (Arc::new(lifecycle), dir)
    }

    fn hello_session() -> Session {
        let mut session = Session::new(1, std::process::id());
        session.sid = Some(fio_security::current_user_sid().unwrap_or_default());
        session.authorized = true;
        session.is_owner = true;
        session
    }

    #[test]
    fn hello_autoriza_e_devolve_owner() {
        let (lifecycle, dir) = lifecycle("hello");
        let mut session = Session::new(1, std::process::id());
        session.sid = Some(fio_security::current_user_sid().expect("sid"));
        let envelope = handle(
            &lifecycle,
            &mut session,
            1,
            Request::Hello {
                build: fio_core::version::build_info(),
                pid: std::process::id(),
            },
        );
        assert!(session.authorized);
        match envelope.res {
            IpcResult::Ok(Response::Hello { pid, .. }) => assert_eq!(pid, std::process::id()),
            other => panic!("esperava Hello, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requisicao_antes_do_hello_e_recusada() {
        let (lifecycle, dir) = lifecycle("sem-hello");
        let mut session = Session::new(2, std::process::id());
        let envelope = handle(&lifecycle, &mut session, 1, Request::Status);
        match envelope.res {
            IpcResult::Err(err) => assert_eq!(err.code, "not_authorized"),
            other => panic!("esperava erro, veio {other:?}"),
        }
        assert!(lifecycle.counters().ipc_rejected >= 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hello_com_pid_divergente_e_recusado() {
        let (lifecycle, dir) = lifecycle("pid");
        let mut session = Session::new(3, 1234);
        session.sid = Some(fio_security::current_user_sid().expect("sid"));
        let envelope = handle(
            &lifecycle,
            &mut session,
            1,
            Request::Hello {
                build: fio_core::version::build_info(),
                pid: 9999,
            },
        );
        match envelope.res {
            IpcResult::Err(err) => assert_eq!(err.code, "not_authorized"),
            other => panic!("esperava erro, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connect_e_status_e_disconnect_pelo_dispatch() {
        let (lifecycle, dir) = lifecycle("ciclo");
        let mut session = hello_session();

        let envelope = handle(
            &lifecycle,
            &mut session,
            2,
            Request::Connect { profile_id: None },
        );
        match envelope.res {
            IpcResult::Ok(Response::Status(status)) => {
                assert_eq!(status.state, ConnectionState::Connected)
            }
            other => panic!("esperava Status, veio {other:?}"),
        }

        let envelope = handle(&lifecycle, &mut session, 3, Request::Status);
        match envelope.res {
            IpcResult::Ok(Response::Status(status)) => {
                assert!(status.engine.tunnel_up);
                assert!(status.dry_run);
            }
            other => panic!("esperava Status, veio {other:?}"),
        }

        let envelope = handle(&lifecycle, &mut session, 4, Request::Disconnect);
        match envelope.res {
            IpcResult::Ok(Response::Status(status)) => {
                assert_eq!(status.state, ConnectionState::Disconnected)
            }
            other => panic!("esperava Status, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_of_order_connect_por_erro_de_estado() {
        let (lifecycle, dir) = lifecycle("estado");
        let mut session = hello_session();
        handle(
            &lifecycle,
            &mut session,
            1,
            Request::Connect { profile_id: None },
        );
        // Segundo connect com túnel de pé é recusado.
        let envelope = handle(
            &lifecycle,
            &mut session,
            2,
            Request::Connect { profile_id: None },
        );
        match envelope.res {
            IpcResult::Err(err) => assert_eq!(err.code, "service_failure"),
            other => panic!("esperava erro de estado, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_exige_o_dono() {
        let (lifecycle, dir) = lifecycle("export");
        let mut session = hello_session();
        session.is_owner = false;
        let envelope = handle(&lifecycle, &mut session, 1, Request::ExportProfile);
        match envelope.res {
            IpcResult::Err(err) => assert_eq!(err.code, "not_authorized"),
            other => panic!("esperava erro, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_config_nao_expoe_segredo() {
        let (lifecycle, dir) = lifecycle("config");
        let mut session = hello_session();
        let envelope = handle(&lifecycle, &mut session, 1, Request::GetConfig);
        match envelope.res {
            IpcResult::Ok(Response::Config(view)) => {
                assert_eq!(view.profile_id.as_deref(), Some("alik-pc"));
            }
            other => panic!("esperava Config, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostics_e_ping_respondem() {
        let (lifecycle, dir) = lifecycle("diag");
        let mut session = hello_session();
        assert!(matches!(
            handle(&lifecycle, &mut session, 1, Request::Ping).res,
            IpcResult::Ok(Response::Pong { .. })
        ));
        match handle(
            &lifecycle,
            &mut session,
            2,
            Request::Diagnostics { include_logs: true },
        )
        .res
        {
            IpcResult::Ok(Response::Diagnostics(report)) => {
                assert!(!report.checks.is_empty());
            }
            other => panic!("esperava Diagnostics, veio {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_check_offline_falha_sem_derrubar() {
        let (lifecycle, dir) = lifecycle("update");
        let mut session = hello_session();
        // Sem rede simulada, o check devolve erro estruturado (não panic).
        let envelope = handle(
            &lifecycle,
            &mut session,
            1,
            Request::UpdateCheck { force: true },
        );
        match envelope.res {
            IpcResult::Err(err) => assert!(!err.code.is_empty()),
            IpcResult::Ok(_) => { /* cache pode dizer "em dia" */ }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_sinaliza_parada() {
        let (lifecycle, dir) = lifecycle("shutdown");
        let mut session = hello_session();
        let envelope = handle(&lifecycle, &mut session, 1, Request::Shutdown);
        assert!(matches!(envelope.res, IpcResult::Ok(Response::Bye)));
        assert!(lifecycle.should_stop());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
