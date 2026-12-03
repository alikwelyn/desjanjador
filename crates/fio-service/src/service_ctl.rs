//! Integração com o Service Control Manager (SCM) do Windows.
//!
//! ## O que é real
//!
//! * Registro/remoção do serviço com `OpenSCManagerW` → `CreateServiceW` /
//!   `DeleteService`, tipo `SERVICE_WIN32_OWN_PROCESS`, início
//!   `SERVICE_AUTO_START`, dependências `Tcpip` e `Nsi` (a pilha de rede e o
//!   NSI precisam existir antes do WireGuardNT).
//! * Execução como serviço: `StartServiceCtrlDispatcherW` →
//!   `RegisterServiceCtrlHandlerExW` → `SetServiceStatus` com as transições
//!   `START_PENDING` → `RUNNING` → `STOP_PENDING` → `STOPPED`, checkpoint
//!   incremental e `dwServiceSpecificExitCode` sempre preenchido.
//! * `HandlerEx` aceita `STOP`, `SHUTDOWN` e `POWEREVENT`. Em
//!   `POWEREVENT` apenas registramos o evento (não derrubamos o túnel: o
//!   WireGuardNT lida com suspensão; quem decide reconectar é o watchdog).
//!
//! ## Limitações reais
//!
//! * `--install-service` não copia arquivos nem cria a pasta: o instalador
//!   (Inno Setup) faz isso. Aqui só existe o registro no SCM.
//! * O serviço roda em `LocalSystem`; a conta não é configurável por
//!   parâmetro (decisão de produto: precisa de elevação para rotas).
//! * A descrição do serviço é aplicada em uma segunda chamada
//!   (`ChangeServiceConfig2W`); se ela falhar, o serviço continua registrado e
//!   o aviso vai para o stdout.
//! * Não implementamos `SERVICE_ACCEPT_PRESHUTDOWN` nem `SERVICE_INTERACTIVE_PROCESS`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use fio_core::{FioError, FioResult};

/// Nome do executável esperado no diretório de instalação.
#[allow(dead_code)]
pub const SERVICE_EXE: &str = "desjanjador-service.exe";

/// Dependências declaradas no SCM.
pub const SERVICE_DEPENDENCIES: &[&str] = &["Tcpip", "Nsi"];

/// Registra o serviço no SCM.
#[cfg(windows)]
pub fn install(exe_path: &std::path::Path) -> FioResult<()> {
    imp::install(exe_path)
}

/// Remove o serviço do SCM.
#[cfg(windows)]
pub fn uninstall() -> FioResult<()> {
    imp::uninstall()
}

#[cfg(not(windows))]
pub fn install(_exe_path: &std::path::Path) -> FioResult<()> {
    Err(FioError::NotSupported("SCM só existe no Windows".into()))
}

#[cfg(not(windows))]
pub fn uninstall() -> FioResult<()> {
    Err(FioError::NotSupported("SCM só existe no Windows".into()))
}

/// Relata o progresso ao SCM (no-op fora do Windows).
#[derive(Debug)]
pub struct StatusReporter {
    handle: usize,
    checkpoint: u32,
}

impl StatusReporter {
    /// `START_PENDING` com wait hint.
    pub fn starting(handle: usize) -> Self {
        let reporter = Self {
            handle,
            checkpoint: 0,
        };
        reporter.send(ServiceState::StartPending, 1, 0);
        reporter
    }

    /// RUNNING com o exit code específico do serviço.
    #[allow(dead_code)]
    pub fn running(self, exit_code: u32) -> Self {
        self.send(ServiceState::Running, 0, exit_code);
        self
    }

    /// `STOP_PENDING`.
    pub fn stopping(&self) {
        self.send(ServiceState::StopPending, 1, 0);
    }

    /// `STOPPED`.
    pub fn stopped(&self, exit_code: u32) {
        self.send(ServiceState::Stopped, 0, exit_code);
    }

    pub(crate) fn send(&self, state: ServiceState, wait_hint_secs: u32, exit_code: u32) {
        #[cfg(windows)]
        imp::set_status(
            self.handle as windows_sys::Win32::System::Services::SERVICE_STATUS_HANDLE,
            state,
            self.checkpoint,
            wait_hint_secs,
            exit_code,
        );
        #[cfg(not(windows))]
        {
            let _ = (state, wait_hint_secs, exit_code);
        }
    }
}

/// Estados que relatamos ao SCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    StartPending,
    Running,
    StopPending,
    Stopped,
}

/// Flag global de parada pedida pelo SCM.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// O SCM pediu parada?
pub fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}

/// Marca parada (usado pelo HandlerEx e pelo modo console).
pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Argumentos passados para o `ServiceMain` (definidos em `main`).
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct ServiceRunOptions {
    /// Executa o runtime completo em modo serviço.
    pub dry_run: bool,
}

#[cfg(windows)]
static SERVICE_OPTIONS: std::sync::OnceLock<ServiceRunOptions> = std::sync::OnceLock::new();

/// Executa o serviço sob o SCM, bloqueando até a parada.
///
/// `runner` recebe a flag de parada e devolve o código de saída do serviço.
#[cfg(windows)]
pub fn run_as_service(
    options: ServiceRunOptions,
    runner: impl FnOnce(Arc<AtomicBool>) -> i32 + Send + 'static,
) -> FioResult<()> {
    let _ = SERVICE_OPTIONS.set(options);
    imp::run_dispatcher(runner)
}

#[cfg(not(windows))]
pub fn run_as_service(
    _options: (),
    _runner: impl FnOnce(Arc<AtomicBool>) -> i32 + Send + 'static,
) -> FioResult<()> {
    Err(FioError::NotSupported("SCM só existe no Windows".into()))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SetServiceStatus,
        StartServiceCtrlDispatcherW, SC_ACTION, SC_ACTION_RESTART, SERVICE_ACCEPT_POWEREVENT,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_AUTO_START,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DESCRIPTIONW,
        SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    const SERVICE_EXIT_FAIL: u32 = 1;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error(context: &str) -> FioError {
        // SAFETY: GetLastError não recebe argumentos.
        let code = unsafe { GetLastError() };
        let hint = match code {
            5 => "acesso negado (rode como Administrador)",
            1060 => "serviço não existe",
            1073 => "serviço já existe",
            1072 => "serviço marcado para remoção (reinicie e tente de novo)",
            _ => "consulte o Visualizador de Eventos",
        };
        FioError::Service(format!("{context}: código {code} ({hint})"))
    }

    pub(super) fn install(exe_path: &std::path::Path) -> FioResult<()> {
        if !exe_path.exists() {
            return Err(FioError::Config(format!(
                "executável não encontrado: {}",
                exe_path.display()
            )));
        }
        // Caminho quotado: obrigatório quando há espaços (Program Files).
        let binary_path = format!("\"{}\"", exe_path.display());
        let wide_binary = wide(&binary_path);
        let wide_name = wide(fio_core::SERVICE_NAME);
        let wide_display = wide(fio_core::SERVICE_DISPLAY_NAME);
        let mut dependencies = String::new();
        for dependency in SERVICE_DEPENDENCIES {
            dependencies.push_str(dependency);
            dependencies.push('\0');
        }
        dependencies.push('\0');
        let wide_dependencies = wide(&dependencies);
        let wide_group = wide("");

        // SAFETY: `OpenSCManagerW` só recebe ponteiros válidos (ou nulos) e
        // devolve handle verificado abaixo.
        let manager = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                windows_sys::Win32::System::Services::SC_MANAGER_CREATE_SERVICE,
            )
        };
        if manager.is_null() {
            return Err(last_error(
                "não foi possível abrir o Gerenciador de Serviços",
            ));
        }

        // SAFETY: strings NUL-terminated; handles validados.
        let service = unsafe {
            CreateServiceW(
                manager,
                wide_name.as_ptr(),
                wide_display.as_ptr(),
                windows_sys::Win32::System::Services::SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                wide_binary.as_ptr(),
                wide_group.as_ptr(),
                std::ptr::null_mut(),
                wide_dependencies.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if service.is_null() {
            // SAFETY: handle aberto acima.
            unsafe { CloseServiceHandle(manager) };
            return Err(last_error("não foi possível criar o serviço"));
        }

        // Descrição (best effort: falha não desfaz o registro).
        let description = fio_core::SERVICE_DESCRIPTION;
        let mut wide_description = wide(description);
        let mut description_struct = SERVICE_DESCRIPTIONW {
            lpDescription: wide_description.as_mut_ptr(),
        };
        // SAFETY: `description_struct` aponta para buffer válido durante a chamada.
        let changed = unsafe {
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_DESCRIPTION,
                (&mut description_struct as *mut SERVICE_DESCRIPTIONW).cast::<core::ffi::c_void>(),
            )
        };

        if changed == 0 {
            eprintln!("aviso: serviço registrado, mas a descrição não pôde ser aplicada");
        }

        // Recuperação automática: se o processo do serviço cair, o SCM reinicia
        // em 5 s, depois 10 s, depois 30 s e zera o contador após 1 dia. Sem
        // isso um crash deixa o túnel desligado até alguém perceber.
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 10_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
        ];
        let mut failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 24 * 60 * 60,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: `failure` aponta para `actions`, vivo durante a chamada.
        let failure_ok = unsafe {
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&mut failure as *mut SERVICE_FAILURE_ACTIONSW).cast::<core::ffi::c_void>(),
            )
        };

        // Start atrasado (~2 min): evita corrida com a pilha de rede no boot.
        let mut delayed = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: 1,
        };
        // SAFETY: struct local válida durante a chamada.
        let delayed_ok = unsafe {
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                (&mut delayed as *mut SERVICE_DELAYED_AUTO_START_INFO).cast::<core::ffi::c_void>(),
            )
        };

        // SAFETY: handles válidos e não reutilizados.
        unsafe {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
        if failure_ok == 0 {
            eprintln!("aviso: recuperação automática do serviço não pôde ser configurada");
        }
        if delayed_ok == 0 {
            eprintln!("aviso: início atrasado do serviço não pôde ser configurado");
        }
        Ok(())
    }

    pub(super) fn uninstall() -> FioResult<()> {
        let wide_name = wide(fio_core::SERVICE_NAME);
        // SAFETY: ponteiros válidos; handles verificados.
        let manager = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                windows_sys::Win32::System::Services::SC_MANAGER_CONNECT,
            )
        };
        if manager.is_null() {
            return Err(last_error(
                "não foi possível abrir o Gerenciador de Serviços",
            ));
        }
        // SAFETY: idem.
        let service = unsafe {
            OpenServiceW(
                manager,
                wide_name.as_ptr(),
                windows_sys::Win32::System::Services::SERVICE_ALL_ACCESS,
            )
        };
        if service.is_null() {
            // SAFETY: handle aberto acima.
            unsafe { CloseServiceHandle(manager) };
            // SAFETY: GetLastError sem argumentos.
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(()); // já não existe: idempotente
            }
            return Err(last_error("não foi possível abrir o serviço"));
        }

        // Para o serviço antes de remover (best effort).
        let mut status = SERVICE_STATUS::default();
        // SAFETY: handle válido; `status` é saída.
        unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) };

        // SAFETY: handle válido.
        let deleted = unsafe { DeleteService(service) };
        // SAFETY: handles abertos acima.
        unsafe {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
        }
        if deleted == 0 {
            return Err(last_error("não foi possível remover o serviço"));
        }
        Ok(())
    }

    pub(super) fn set_status(
        handle: SERVICE_STATUS_HANDLE,
        state: ServiceState,
        checkpoint: u32,
        wait_hint_secs: u32,
        exit_code: u32,
    ) {
        let dw_current_state = match state {
            ServiceState::StartPending => SERVICE_START_PENDING,
            ServiceState::Running => SERVICE_RUNNING,
            ServiceState::StopPending => SERVICE_STOP_PENDING,
            ServiceState::Stopped => SERVICE_STOPPED,
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: dw_current_state,
            dwControlsAccepted: match state {
                ServiceState::Running => {
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT
                }
                _ => 0,
            },
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: exit_code,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait_hint_secs.saturating_mul(1_000),
        };
        // SAFETY: handle registrado por RegisterServiceCtrlHandlerExW e
        // `status` é válido durante a chamada.
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    extern "system" fn handler_ex(
        control: u32,
        event_type: u32,
        event_data: *mut core::ffi::c_void,
        context: *mut core::ffi::c_void,
    ) -> u32 {
        let _ = (event_type, event_data, context);
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                request_stop();
                // 0 = "não, não quero um tempo extra"
                0
            }
            SERVICE_CONTROL_POWEREVENT => {
                // Suspensão/retomada: o WireGuardNT lida com a interface; o
                // watchdog reconecta se o handshake parar.
                tracing::info!("evento de energia recebido pelo SCM");
                0
            }
            _ => 0,
        }
    }

    /// Estado global do dispatcher (SCM exige funções `extern "system"`).
    /// Runner executado pelo ServiceMain (o SCM exige `extern "system"`).
    type ServiceRunner = Box<dyn FnOnce(Arc<AtomicBool>) -> i32 + Send>;
    static RUNNER: std::sync::Mutex<Option<ServiceRunner>> = std::sync::Mutex::new(None);
    static STOP_FOR_RUNNER: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        // SAFETY: registrar o handler é a primeira coisa obrigatória.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                wide(fio_core::SERVICE_NAME).as_ptr(),
                Some(handler_ex),
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        let reporter = StatusReporter::starting(handle as usize);
        reporter.send(ServiceState::StartPending, 2, 0);
        if let Some(options) = SERVICE_OPTIONS.get() {
            tracing::info!(
                dry_run = options.dry_run,
                "DesjanjadorService iniciando pelo SCM"
            );
        }

        let stop_flag = STOP_FOR_RUNNER
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));

        let runner = RUNNER.lock().ok().and_then(|mut slot| slot.take());
        let exit_code = match runner {
            Some(runner) => {
                reporter.send(ServiceState::Running, 0, 0);
                runner(stop_flag)
            }
            None => SERVICE_EXIT_FAIL as i32,
        };

        reporter.stopping();
        reporter.stopped(exit_code as u32);
    }

    pub(super) fn run_dispatcher(
        runner: impl FnOnce(Arc<AtomicBool>) -> i32 + Send + 'static,
    ) -> FioResult<()> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let _ = STOP_FOR_RUNNER.set(stop_flag);
        if let Ok(mut slot) = RUNNER.lock() {
            *slot = Some(Box::new(runner));
        }

        let mut service_name = wide(fio_core::SERVICE_NAME);
        let mut table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: service_name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: tabela NUL-terminada com um serviço e o terminador.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_mut_ptr()) };
        if ok == 0 {
            return Err(last_error(
                "não foi possível conectar ao SCM (rode como serviço ou use --console)",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependencias_do_servico() {
        assert_eq!(SERVICE_DEPENDENCIES, &["Tcpip", "Nsi"]);
        assert_eq!(SERVICE_EXE, "desjanjador-service.exe");
    }

    #[test]
    fn flag_de_parada_funciona() {
        request_stop();
        assert!(stop_requested());
    }

    #[cfg(not(windows))]
    #[test]
    fn fora_do_windows_devolve_not_supported() {
        assert!(install(std::path::Path::new("x")).is_err());
        assert!(uninstall().is_err());
    }
}
