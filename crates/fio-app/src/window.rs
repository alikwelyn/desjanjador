//! Janela única do desjanjador: criação, `WndProc`, timers, interação e bandeja.
//!
//! A janela é owner-drawn (tudo pintado em GDI, com double buffering) e fala
//! com o serviço por um cliente de IPC assíncrono ([`crate::ipc`]). Nada aqui
//! bloqueia a thread da interface: rede, download e conversa com o serviço
//! acontecem em threads próprias que devolvem eventos por `PostMessage`.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EndPaint, InvalidateRect, SelectObject, UpdateWindow, HGDIOBJ, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForSystem, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{ReleaseCapture, SetCapture};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW,
    PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow,
    SetProcessDPIAware, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage,
    CREATESTRUCTW, CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, HICON,
    ICON_BIG, ICON_SMALL, IDC_ARROW, MINMAXINFO, MSG, SC_MINIMIZE, SM_CXSMICON, SWP_NOACTIVATE,
    SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, WM_APP, WM_CLOSE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEMOVE, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_RBUTTONUP, WM_SETICON, WM_SYSCOMMAND,
    WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_SYSMENU,
};

use fio_core::ipc::{DiagnosticsReport, IpcResult, Request, Response, StatusReport};
use fio_core::state::ConnectionState;

use crate::activation_dialog;
use crate::ipc::{self, IpcEvent, IpcSender};
use crate::layout::{compute, Body, HitArea, Layout};
use crate::paint::{draw, Canvas, PaintState};
use crate::settings::{self, Preferences, Source};
use crate::theme::{Fonts, Metrics, PALETTE};
use crate::tray::{self, MenuCommand, TrayIcon};
use crate::update_gate::{self, UpdateEvent, UpdateGate};
use crate::view::{build, Action, View, ViewInput};

/// Nome da classe de janela.
pub const CLASS_NAME: &str = "DesjanjadorMainWindow";
/// Identificador do timer de status (1,5 s).
const TIMER_ID: usize = 1;
/// Período do timer de atualização de status.
const TICK_MS: u32 = 1_500;
/// Mensagem própria: há eventos de IPC/atualização na fila.
const WM_DESJANJADOR_EVENT: u32 = WM_APP + 2;

/// Ponteiro do `App` guardado até o laço de mensagens terminar.
///
/// Liberar a struct dentro do próprio `WndProc` (durante o `DestroyWindow`,
/// que envia mensagens de forma síncrona) deixaria referências pendentes em
/// frames superiores; por isso o `App` só é destruído depois que o laço de
/// mensagens sai.
static APP_PTR: AtomicIsize = AtomicIsize::new(0);
/// Largura lógica da janela.
pub const WINDOW_WIDTH: i32 = 640;
/// Altura lógica da janela.
pub const WINDOW_HEIGHT: i32 = 440;
/// Intervalo mínimo entre tentativas de checagem de atualização.
const UPDATE_RETRY_INTERVAL: Duration = Duration::from_secs(300);
/// Tempo que um aviso fica na tela.
const NOTICE_TTL: Duration = Duration::from_secs(8);

// Teclas virtuais usadas aqui (evita depender do módulo de teclado).
const VK_ESCAPE: usize = 0x1B;
const VK_RETURN: usize = 0x0D;
const VK_SPACE: usize = 0x20;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Eventos que chegam de threads de trabalho para a thread da interface.
#[derive(Debug, Clone)]
pub enum UiEvent {
    Ipc(IpcEvent),
    Update(UpdateEvent),
    Activate(activation_dialog::Invite),
    /// Texto pronto para a faixa de avisos.
    Notice(String),
}

/// Fila de eventos + janela de destino.
#[derive(Debug)]
pub struct EventBus {
    queue: Mutex<Vec<UiEvent>>,
    hwnd: AtomicIsize,
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            queue: Mutex::new(Vec::new()),
            hwnd: AtomicIsize::new(0),
        }
    }

    /// Liga a fila a uma janela (chamado no `WM_NCCREATE`).
    pub fn attach(&self, hwnd: HWND) {
        self.hwnd.store(hwnd as isize, Ordering::SeqCst);
    }

    /// Enfileira um evento e acorda a janela.
    pub fn push(&self, event: UiEvent) {
        if let Ok(mut queue) = self.queue.lock() {
            if queue.len() < 512 {
                queue.push(event);
            }
        }
        let hwnd = self.hwnd.load(Ordering::SeqCst);
        if hwnd != 0 {
            // SAFETY: `hwnd` foi registrado por `attach` a partir de uma janela
            // viva. Se ela já morreu, `PostMessageW` simplesmente falha.
            unsafe {
                PostMessageW(hwnd as HWND, WM_DESJANJADOR_EVENT, 0, 0);
            }
        }
    }

    pub(crate) fn drain(&self) -> Vec<UiEvent> {
        match self.queue.lock() {
            Ok(mut queue) => std::mem::take(&mut *queue),
            Err(poisoned) => poisoned.into_inner().drain(..).collect(),
        }
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

/// Parâmetros passados do `main` para o `WndProc` na criação da janela.
struct CreateParams {
    bus: Arc<EventBus>,
    debug_ipc: bool,
}

/// Habilita consciência de DPI por monitor, com os fallbacks disponíveis.
pub fn enable_dpi_awareness() {
    // SAFETY: chamadas de configuração de processo, sem parâmetros ponteiro.
    unsafe {
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            SetProcessDPIAware();
        }
    }
}

/// Estado completo da interface.
pub struct App {
    hwnd: HWND,
    bus: Arc<EventBus>,
    cfg: fio_core::Config,
    prefs: Preferences,
    metrics: Metrics,
    fonts: Option<Fonts>,
    status: StatusReport,
    gate: UpdateGate,
    ipc: Option<IpcSender>,
    debug_ipc: bool,
    body: Body,
    diagnostics: Option<DiagnosticsReport>,
    diagnostics_error: Option<String>,
    notice: Option<(String, Instant)>,
    service_error: Option<String>,
    hover: Option<HitArea>,
    pressed: Option<HitArea>,
    tray: Option<TrayIcon>,
    window_icons: Vec<HICON>,
    timer_active: bool,
    status_pending: bool,
    activation_prompted: bool,
    activation_pending: bool,
    last_check_attempt: Option<Instant>,
    quitting: bool,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("body", &self.body)
            .field("state", &self.status.state)
            .field("blocking", &self.gate.blocking)
            .finish_non_exhaustive()
    }
}

impl App {
    fn new(hwnd: HWND, params: CreateParams) -> Box<Self> {
        let dpi = dpi_for_window(hwnd);
        let metrics = Metrics::new(dpi);
        let fonts = Fonts::create(metrics).ok();
        let cfg = load_config();
        // Fonte de verdade é o config.toml; sem ele, valem as preferências
        // locais e, por último, os padrões (esconder na bandeja).
        let prefs = Preferences::load();
        let cache = fio_update::UpdateCache::load(fio_core::paths::update_cache_path());
        let gate = UpdateGate::from_cache(&cache);

        let mut status = StatusReport::default();
        status.build = fio_core::version::build_info();
        status.state = ConnectionState::Disconnected;

        let icon_size = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
        let tray = TrayIcon::new(hwnd, icon_size);
        let window_icons = create_window_icons(metrics);

        let mut app = Box::new(Self {
            hwnd,
            bus: Arc::clone(&params.bus),
            cfg,
            prefs,
            metrics,
            fonts,
            status,
            gate,
            ipc: None,
            debug_ipc: params.debug_ipc,
            body: Body::Main,
            diagnostics: None,
            diagnostics_error: None,
            notice: None,
            service_error: None,
            hover: None,
            pressed: None,
            tray: Some(tray),
            window_icons,
            timer_active: false,
            status_pending: false,
            activation_prompted: false,
            activation_pending: false,
            last_check_attempt: None,
            quitting: false,
        });

        app.bus.attach(hwnd);
        app.apply_window_icons();
        app.apply_dark_titlebar();
        app.sync_tray();
        app.start_timer();
        app.start_ipc();
        app.request_status();
        // Atualização: usa o cache primeiro (mostra bloqueio imediato) e
        // consulta o manifesto logo em seguida.
        if app.gate.should_recheck(
            fio_core::events::now_unix(),
            app.cfg.update.check_interval_secs,
        ) {
            app.start_update_check();
        }
        app
    }

    fn start_ipc(&mut self) {
        if self.ipc.is_some() {
            return;
        }
        let bus = Arc::clone(&self.bus);
        let sender = ipc::spawn(self.debug_ipc, move |event| bus.push(UiEvent::Ipc(event)));
        self.ipc = Some(sender);
    }

    fn start_timer(&mut self) {
        if self.timer_active {
            return;
        }
        // SAFETY: `hwnd` é a janela viva deste `App`; o callback de timer é nulo
        // (usamos `WM_TIMER`).
        let id = unsafe { SetTimer(self.hwnd, TIMER_ID, TICK_MS, None) };
        self.timer_active = id != 0;
    }

    fn stop_timer(&mut self) {
        if !self.timer_active {
            return;
        }
        // SAFETY: cancela o timer criado por `start_timer` na mesma janela.
        unsafe {
            KillTimer(self.hwnd, TIMER_ID);
        }
        self.timer_active = false;
    }

    fn apply_dark_titlebar(&self) {
        let enabled: i32 = 1;
        // SAFETY: atributo documentado do DWM; o ponteiro aponta para um i32
        // local do tamanho informado.
        unsafe {
            DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                &enabled as *const i32 as *const core::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }

    fn apply_window_icons(&mut self) {
        if self.window_icons.len() < 2 {
            return;
        }
        let small = self.window_icons[0];
        let big = self.window_icons[1];
        // SAFETY: ícones criados por `create_window_icons`; a janela passa a ser
        // dona deles enquanto viver.
        unsafe {
            SendMessageW(self.hwnd, WM_SETICON, ICON_SMALL as WPARAM, small as LPARAM);
            SendMessageW(self.hwnd, WM_SETICON, ICON_BIG as WPARAM, big as LPARAM);
        }
    }

    fn client_size(&self) -> (i32, i32) {
        let mut rect = RECT::default();
        // SAFETY: `rect` é local; a janela está viva.
        unsafe {
            GetClientRect(self.hwnd, &mut rect);
        }
        (
            (rect.right - rect.left).max(1),
            (rect.bottom - rect.top).max(1),
        )
    }

    fn invalidate(&self) {
        // SAFETY: pede repintura completa sem apagar o fundo (nós pintamos tudo).
        unsafe {
            InvalidateRect(self.hwnd, std::ptr::null(), 0);
        }
    }

    fn current_notice(&self) -> Option<String> {
        if let Some((text, at)) = &self.notice {
            if at.elapsed() < NOTICE_TTL {
                return Some(text.clone());
            }
        }
        self.service_error.clone()
    }

    fn view(&self) -> View {
        let notice = self.current_notice();
        let mut view = build(&ViewInput {
            status: &self.status,
            gate: &self.gate,
            body: self.body,
            diagnostics: self.diagnostics.as_ref(),
            diagnostics_error: self.diagnostics_error.as_deref(),
            notice: notice.as_deref(),
        });
        if view.primary.action == Action::Connect && crate::portable::needs_activation(&self.status)
        {
            view.primary.label = if self.activation_pending {
                "Ativando…"
            } else {
                "Inserir código"
            }
            .into();
            view.primary.enabled = !self.activation_pending;
        }
        view
    }

    fn layout_for(&self, view: &View) -> Layout {
        let (width, height) = self.client_size();
        compute(width, height, view.banner.is_some(), view.body)
    }

    fn hit_test(&self, x: i32, y: i32) -> HitArea {
        let view = self.view();
        let layout = self.layout_for(&view);
        for (rect, area) in layout.clickable() {
            if rect.contains(x, y) {
                return area;
            }
        }
        HitArea::None
    }

    fn show_notice(&mut self, text: &str) {
        let clean = fio_core::sanitize::clean(text);
        self.notice = Some((clean, Instant::now()));
        self.invalidate();
    }

    // -- IPC -------------------------------------------------------------

    fn request_status(&mut self) {
        if self.status_pending {
            return;
        }
        if let Some(ipc) = &self.ipc {
            // Não empilha pedidos se a conversa anterior ainda não voltou.
            if ipc.pending() > 2 {
                return;
            }
            if ipc.request(Request::Status) != 0 {
                self.status_pending = true;
            }
        }
    }

    fn send(&mut self, request: Request) {
        if let Some(ipc) = &self.ipc {
            ipc.request(request);
        }
    }

    fn handle_ipc_event(&mut self, event: IpcEvent) -> bool {
        match event {
            IpcEvent::Response { request, envelope } => {
                if matches!(request, Request::ActivateProfile { .. }) {
                    self.activation_pending = false;
                }
                if matches!(request, Request::Status) {
                    self.status_pending = false;
                }
                match envelope.res {
                    IpcResult::Ok(response) => self.handle_response(request, response),
                    IpcResult::Err(error) => {
                        let message = format!("{} ({})", error.message, error.code);
                        self.service_error = None;
                        self.show_notice(&message);
                        if error.code == "update_required" {
                            self.gate.blocking = true;
                            if let Some(version) = &error.required_version {
                                self.gate.status.latest = Some(version.clone());
                            }
                            self.sync_tray();
                        }
                        if error.code.starts_with("win32_") {
                            self.status.service_running = false;
                        }
                        true
                    }
                }
            }
            IpcEvent::Failed { request, error } => {
                if matches!(request, Request::ActivateProfile { .. }) {
                    self.activation_pending = false;
                }
                if matches!(request, Request::Status) {
                    self.status_pending = false;
                }
                let already_reported = !self.status.service_running
                    && self.service_error.as_deref() == Some(error.message.as_str());
                self.status.service_running = false;
                self.service_error = Some(error.message.clone());
                if already_reported {
                    return false;
                }
                self.show_notice(&error.message);
                self.sync_tray();
                true
            }
        }
    }

    fn handle_response(&mut self, request: Request, response: Response) -> bool {
        match response {
            Response::Status(report) => {
                self.status = *report;
                self.service_error = None;
                self.gate.apply_service_status(&self.status.update);
                if !self.activation_prompted
                    && self.status.state.can_connect()
                    && !self.gate.blocking
                    && crate::portable::needs_activation(&self.status)
                {
                    self.open_activation();
                }
                self.sync_tray();
                true
            }
            Response::Diagnostics(report) => {
                self.diagnostics = Some(*report);
                self.diagnostics_error = None;
                true
            }
            Response::Report { sent, message } => {
                let text = if sent {
                    "Relatório enviado.".to_string()
                } else {
                    format!("Relatório não enviado: {message}")
                };
                self.show_notice(&text);
                true
            }
            Response::Accepted { message } => {
                self.show_notice(&message);
                if matches!(
                    request,
                    Request::Connect { .. } | Request::Disconnect | Request::ActivateProfile { .. }
                ) {
                    self.request_status();
                }
                true
            }
            Response::Bye => {
                self.status.service_running = false;
                self.service_error =
                    Some("O serviço do desjanjador encerrou a conexão".to_string());
                true
            }
            Response::Update(status) => {
                self.gate.apply_service_status(&status);
                true
            }
            Response::Hello { .. } | Response::Pong { .. } | Response::StateChanged { .. } => false,
            Response::Profile { .. } => {
                self.show_notice("Perfil importado pelo serviço.");
                self.request_status();
                true
            }
            Response::Config(_) => true,
        }
    }

    // -- Atualização -----------------------------------------------------

    fn start_update_check(&mut self) {
        if self.gate.stage.is_busy() {
            return;
        }
        if let Some(last) = self.last_check_attempt {
            if last.elapsed() < UPDATE_RETRY_INTERVAL {
                return;
            }
        }
        self.last_check_attempt = Some(Instant::now());
        self.gate.note_check_started();
        let bus = Arc::clone(&self.bus);
        update_gate::spawn_check(self.cfg.update.clone(), move |event| {
            bus.push(UiEvent::Update(event));
        });
        self.invalidate();
    }

    fn begin_install(&mut self) {
        if self.gate.installing || self.gate.stage.is_busy() {
            return;
        }
        let Some(decision) = self.gate.decision.clone() else {
            self.show_notice("Nenhuma atualização confirmada; verificando de novo…");
            self.last_check_attempt = None;
            self.start_update_check();
            return;
        };
        self.gate.begin_install();
        self.invalidate();
        let bus = Arc::clone(&self.bus);
        update_gate::spawn_install(self.cfg.update.clone(), decision, move |event| {
            bus.push(UiEvent::Update(event));
        });
    }

    fn handle_update_event(&mut self, event: UpdateEvent) -> bool {
        match event {
            UpdateEvent::Checking => {
                self.gate.note_check_started();
                true
            }
            UpdateEvent::Decision(decision) => {
                self.gate.apply_decision(*decision);
                self.sync_tray();
                true
            }
            UpdateEvent::CheckFailed(message) => {
                self.gate.note_check_failed(message);
                self.sync_tray();
                true
            }
            UpdateEvent::Stage(stage) => {
                self.gate.set_stage(stage);
                true
            }
            UpdateEvent::InstallerLaunched => {
                self.gate.installer_launched();
                self.quit();
                false
            }
            UpdateEvent::InstallFailed(message) => {
                self.gate.fail_install(message);
                self.show_notice("A atualização falhou. Veja a faixa superior.");
                self.sync_tray();
                true
            }
        }
    }

    // -- Ações -----------------------------------------------------------

    fn do_action(&mut self, action: Action) {
        match action {
            Action::Connect => {
                if !self.gate.can_connect() {
                    self.show_notice("Atualize o desjanjador antes de conectar.");
                    return;
                }
                if crate::portable::needs_activation(&self.status) {
                    self.open_activation();
                    return;
                }
                self.send(Request::Connect { profile_id: None });
                self.status.state = ConnectionState::Preparing;
                self.invalidate();
            }
            Action::Disconnect => {
                self.send(Request::Disconnect);
                self.status.state = ConnectionState::Disconnecting;
                self.invalidate();
            }
            Action::Update => self.begin_install(),
            Action::SendReport => self.send_report(),
            Action::Back => {
                self.body = Body::Main;
                self.invalidate();
            }
            Action::None => {}
        }
    }

    fn open_activation(&mut self) {
        self.activation_prompted = true;
        if !self.activation_pending {
            if let Err(message) = activation_dialog::open(self.hwnd, Arc::clone(&self.bus)) {
                self.show_notice(message);
            }
        }
    }

    fn open_diagnostics(&mut self) {
        self.body = Body::Diagnostics;
        self.diagnostics = None;
        self.diagnostics_error = None;
        self.send(Request::Diagnostics {
            include_logs: false,
        });
        self.invalidate();
    }

    /// Relatório local (usado quando o serviço não está disponível).
    fn local_checks(&self) -> Vec<fio_core::ipc::DiagnosticCheck> {
        let config_ok = fio_core::paths::config_path().exists();
        vec![
            fio_core::ipc::DiagnosticCheck {
                id: "service".to_string(),
                label: "Serviço do desjanjador".to_string(),
                ok: self.status.service_running,
                detail: if self.status.service_running {
                    "respondendo".to_string()
                } else {
                    "parado".to_string()
                },
            },
            fio_core::ipc::DiagnosticCheck {
                id: "config".to_string(),
                label: "Configuração".to_string(),
                ok: config_ok,
                detail: "config.toml".to_string(),
            },
            fio_core::ipc::DiagnosticCheck {
                id: "profile".to_string(),
                label: "Perfil importado".to_string(),
                ok: self.cfg.profile.is_some(),
                detail: "perfil de acesso".to_string(),
            },
            fio_core::ipc::DiagnosticCheck {
                id: "update".to_string(),
                label: "Atualização".to_string(),
                ok: !self.gate.blocking,
                detail: if self.gate.blocking {
                    "obrigatória".to_string()
                } else {
                    "em dia".to_string()
                },
            },
            fio_core::ipc::DiagnosticCheck {
                id: "font".to_string(),
                label: "Fonte da interface".to_string(),
                ok: self.fonts.is_some(),
                detail: self
                    .fonts
                    .as_ref()
                    .map(|f| f.face().to_string())
                    .unwrap_or_else(|| "indisponível".to_string()),
            },
        ]
    }

    fn send_report(&mut self) {
        if self.status.service_running {
            self.send(Request::SendReport {
                note: "relatório manual da interface".to_string(),
            });
            self.show_notice("Pedindo relatório ao serviço…");
            return;
        }

        // Serviço parado: monta o relatório aqui e manda direto pelo reporter.
        let status = self.status.clone();
        let telemetry = self.cfg.telemetry.clone();
        let checks = self.local_checks();
        let bus = Arc::clone(&self.bus);
        self.show_notice("Enviando relatório…");
        let spawned = std::thread::Builder::new()
            .name("fio-report".into())
            .spawn(move || {
                let reporter = fio_telemetry::Reporter::new(&telemetry);
                let report = fio_telemetry::Report::diagnostic(&status, "relatório manual")
                    .with_checks(checks);
                let outcome = reporter.send_or_queue(&report);
                let message = match outcome {
                    fio_telemetry::sender::SendOutcome::Sent { bytes, .. } => {
                        format!("Relatório enviado ({bytes} bytes).")
                    }
                    fio_telemetry::sender::SendOutcome::Queued { reason } => {
                        format!("Sem rede: relatório guardado na fila ({reason}).")
                    }
                    fio_telemetry::sender::SendOutcome::Disabled => {
                        "Telemetria desligada nas configurações.".to_string()
                    }
                };
                bus.push(UiEvent::Notice(message));
            });
        if spawned.is_err() {
            self.show_notice("Não foi possível iniciar o envio do relatório.");
        }
    }

    fn import_profile(&mut self) {
        let Some(path) = pick_profile_file(self.hwnd) else {
            return;
        };
        match settings::read_profile_file(&path) {
            Ok(text) => {
                let profile_id = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .map(|stem| {
                        stem.chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .collect::<String>()
                            .to_ascii_lowercase()
                    })
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| "perfil".to_string());
                // O texto contém a chave privada: não passa por log nenhum.
                self.send(Request::ImportProfile { text, profile_id });
                self.show_notice("Perfil enviado ao serviço para importação.");
            }
            Err(message) => self.show_notice(&message),
        }
    }

    // -- Janela ----------------------------------------------------------

    fn sync_tray(&mut self) {
        let view = self.view();
        if let Some(tray) = self.tray.as_mut() {
            tray.set_state(view.tray);
        }
    }

    fn show_window(&mut self) {
        // SAFETY: restaurar/mostrar a janela desta instância.
        unsafe {
            ShowWindow(self.hwnd, SW_RESTORE);
            ShowWindow(self.hwnd, SW_SHOW);
            SetForegroundWindow(self.hwnd);
        }
        self.start_timer();
        self.request_status();
        self.invalidate();
    }

    fn hide_to_tray(&mut self) {
        self.stop_timer();
        // SAFETY: esconder a própria janela; o processo continua na bandeja.
        unsafe {
            ShowWindow(self.hwnd, SW_HIDE);
        }
    }

    fn quit(&mut self) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        // Sem acesso ao config.toml do serviço, guarda as preferências
        // efetivas no arquivo local para a próxima abertura.
        if self.prefs.source != Source::Config {
            if let Err(err) = self.prefs.save_local() {
                tracing::debug!(
                    "não foi possível salvar as preferências locais: {}",
                    fio_core::sanitize::clean(&err)
                );
            }
        }
        self.stop_timer();
        if let Some(mut tray) = self.tray.take() {
            tray.remove();
        }
        // SAFETY: destrói a própria janela; o laço de mensagens encerra no
        // `WM_DESTROY`.
        unsafe {
            DestroyWindow(self.hwnd);
        }
    }

    fn handle_menu(&mut self, command: MenuCommand) {
        match command {
            MenuCommand::Open => self.show_window(),
            MenuCommand::ToggleConnection => {
                if self.gate.blocking {
                    self.show_window();
                    self.begin_install();
                    return;
                }
                let action = if self.status.state.can_disconnect() {
                    Action::Disconnect
                } else {
                    Action::Connect
                };
                self.do_action(action);
            }
            MenuCommand::Diagnostics => {
                self.show_window();
                self.open_diagnostics();
            }
            MenuCommand::ImportProfile => {
                self.show_window();
                self.import_profile();
            }
            MenuCommand::ActivateProfile => {
                self.show_window();
                self.open_activation();
            }
            MenuCommand::Quit => self.quit(),
        }
    }

    // -- Pintura ---------------------------------------------------------

    fn paint(&self) {
        let mut ps = PAINTSTRUCT::default();
        // SAFETY: begin/end paint delimitam a pintura desta mensagem; os objetos
        // GDI criados abaixo são liberados antes de `EndPaint`.
        unsafe {
            let hdc = BeginPaint(self.hwnd, &mut ps);
            if hdc.is_null() {
                return;
            }
            let (width, height) = self.client_size();
            let memory = CreateCompatibleDC(hdc);
            if memory.is_null() {
                EndPaint(self.hwnd, &ps);
                return;
            }
            let bitmap = CreateCompatibleBitmap(hdc, width, height);
            let previous = SelectObject(memory, bitmap as HGDIOBJ);
            let canvas = Canvas::new(memory);
            let view = self.view();
            let layout = self.layout_for(&view);
            if let Some(fonts) = &self.fonts {
                draw(
                    &canvas,
                    &view,
                    &layout,
                    fonts,
                    self.metrics,
                    PaintState {
                        hover: self.hover,
                        pressed: self.pressed,
                    },
                );
            } else {
                canvas.fill_rect(
                    crate::layout::Rect::from_xywh(0, 0, width, height),
                    PALETTE.bg,
                );
            }
            BitBlt(hdc, 0, 0, width, height, memory, 0, 0, SRCCOPY);
            SelectObject(memory, previous);
            DeleteObject(bitmap as HGDIOBJ);
            DeleteDC(memory);
            EndPaint(self.hwnd, &ps);
        }
    }

    fn on_timer(&mut self) {
        self.poll_status();
        let now = fio_core::events::now_unix();
        if self
            .gate
            .should_recheck(now, self.cfg.update.check_interval_secs)
        {
            self.start_update_check();
        }
        if let Some((_, at)) = &self.notice {
            if at.elapsed() >= NOTICE_TTL {
                self.notice = None;
                self.invalidate();
            }
        }
        self.sync_tray();
    }

    fn poll_status(&mut self) {
        if self.gate.stage.is_busy() {
            return;
        }
        self.request_status();
    }

    fn on_mouse_move(&mut self, x: i32, y: i32) {
        let hover = Some(self.hit_test(x, y)).filter(|area| *area != HitArea::None);
        if hover != self.hover {
            self.hover = hover;
            self.invalidate();
        }
    }

    fn on_lbutton_down(&mut self, x: i32, y: i32) {
        let hit = self.hit_test(x, y);
        if hit != HitArea::None {
            self.pressed = Some(hit);
            // SAFETY: captura do mouse para receber o botão solto fora da área.
            unsafe {
                SetCapture(self.hwnd);
            }
            self.invalidate();
        }
    }

    fn on_lbutton_up(&mut self, x: i32, y: i32) {
        let pressed = self.pressed.take();
        // SAFETY: libera a captura feita em `on_lbutton_down`.
        unsafe {
            ReleaseCapture();
        }
        let hit = self.hit_test(x, y);
        if pressed != Some(hit) || hit == HitArea::None {
            self.invalidate();
            return;
        }
        match hit {
            HitArea::Primary => {
                let view = self.view();
                self.do_action(view.primary.action);
            }
            HitArea::Secondary => {
                let view = self.view();
                let action = view
                    .secondary
                    .map(|button| button.action)
                    .unwrap_or(Action::Back);
                self.do_action(action);
            }
            HitArea::BannerLink => self.open_release_notes(),
            HitArea::None => {}
        }
        self.invalidate();
    }

    fn open_release_notes(&mut self) {
        let Some(url) = self.gate.status.changelog_url.clone() else {
            return;
        };
        let operation = wide("open");
        let target = wide(&url);
        // SAFETY: strings UTF-16 vivas durante a chamada; abre o navegador
        // padrão sem bloquear.
        unsafe {
            ShellExecuteW(
                self.hwnd,
                operation.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOW,
            );
        }
    }

    fn on_key_down(&mut self, key: usize) {
        match key {
            VK_ESCAPE => {
                if self.body == Body::Diagnostics {
                    self.body = Body::Main;
                    self.invalidate();
                }
            }
            VK_RETURN | VK_SPACE => {
                let view = self.view();
                self.do_action(view.primary.action);
            }
            _ => {}
        }
    }

    fn on_dpi_changed(&mut self, wparam: WPARAM, lparam: LPARAM) {
        let dpi = (wparam & 0xFFFF) as u32;
        self.metrics = Metrics::new(dpi.max(96));
        self.fonts = Fonts::create(self.metrics).ok();
        // SAFETY: `lparam` aponta para o `RECT` sugerido pelo Windows.
        unsafe {
            let suggested = lparam as *const RECT;
            if !suggested.is_null() {
                let rect = *suggested;
                SetWindowPos(
                    self.hwnd,
                    std::ptr::null_mut(),
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
        self.window_icons = create_window_icons(self.metrics);
        self.apply_window_icons();
        self.sync_tray();
        self.invalidate();
    }

    fn on_get_min_max_info(&self, lparam: LPARAM) {
        let info = lparam as *mut MINMAXINFO;
        if info.is_null() {
            return;
        }
        let (width, height) = (self.metrics.s(WINDOW_WIDTH), self.metrics.s(WINDOW_HEIGHT));
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };
        // SAFETY: `rect` é local e `AdjustWindowRectEx` só escreve nele.
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        unsafe {
            AdjustWindowRectEx(&mut rect, style, 0, 0);
            (*info).ptMinTrackSize = POINT {
                x: rect.right - rect.left,
                y: rect.bottom - rect.top,
            };
            (*info).ptMaxTrackSize = POINT {
                x: rect.right - rect.left,
                y: rect.bottom - rect.top,
            };
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.stop_timer();
        if let Some(mut tray) = self.tray.take() {
            tray.remove();
        }
        for icon in self.window_icons.drain(..) {
            if !icon.is_null() {
                // SAFETY: ícones criados por `create_window_icons` e usados só
                // por esta janela.
                unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::DestroyIcon(icon);
                }
            }
        }
    }
}

fn load_config() -> fio_core::Config {
    fio_core::Config::load_lenient(fio_core::paths::config_path()).unwrap_or_default()
}

fn dpi_for_window(hwnd: HWND) -> u32 {
    // SAFETY: consulta simples do DPI da janela/monitor.
    unsafe {
        let dpi = if hwnd.is_null() {
            GetDpiForSystem()
        } else {
            GetDpiForWindow(hwnd)
        };
        dpi.max(96)
    }
}

fn create_window_icons(metrics: Metrics) -> Vec<HICON> {
    let small = tray::make_icon(
        metrics.s(tray::ICON_SMALL),
        fio_core::state::TrayState::Disconnected,
    );
    let big = tray::make_icon(
        metrics.s(tray::ICON_LARGE),
        fio_core::state::TrayState::Disconnected,
    );
    vec![
        small.unwrap_or(std::ptr::null_mut()),
        big.unwrap_or(std::ptr::null_mut()),
    ]
}

/// Diálogo nativo para escolher o arquivo do perfil WireGuard.
fn pick_profile_file(owner: HWND) -> Option<std::path::PathBuf> {
    let filter: Vec<u16> = "Perfis WireGuard (*.conf)\0*.conf\0Todos os arquivos (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wide("Importar perfil do desjanjador");
    let extension = wide("conf");
    let mut file_buffer = vec![0u16; 512];
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buffer.as_mut_ptr(),
        nMaxFile: file_buffer.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: std::ptr::null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_NOCHANGEDIR
            | OFN_HIDEREADONLY,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: extension.as_ptr(),
        lCustData: 0,
        lpfnHook: None,
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };
    // SAFETY: `dialog` aponta para os buffers vivos até a chamada terminar; o
    // Windows preenche `lpstrFile` com o caminho escolhido.
    let accepted = unsafe { GetOpenFileNameW(&mut dialog) };
    if accepted == 0 {
        return None;
    }
    let end = file_buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(file_buffer.len());
    let path = String::from_utf16_lossy(&file_buffer[..end]);
    if path.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(path))
    }
}

unsafe extern "system" fn wndproc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_NCCREATE {
        // SAFETY: `lparam` aponta para o `CREATESTRUCTW` da criação; o
        // `lpCreateParams` foi montado em `run` com `Box::into_raw`.
        unsafe {
            let create = lparam as *const CREATESTRUCTW;
            if create.is_null() || (*create).lpCreateParams.is_null() {
                return 0;
            }
            let params = Box::from_raw((*create).lpCreateParams as *mut CreateParams);
            let params = *params;
            let app = App::new(hwnd, params);
            let app_ptr = Box::into_raw(app);
            APP_PTR.store(app_ptr as isize, Ordering::SeqCst);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        }
        return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    }

    if message == WM_NCDESTROY {
        // SAFETY: o `App` continua vivo em `APP_PTR` e só é liberado por
        // `reclaim_app` depois que o laço de mensagens termina; aqui apenas
        // desligamos o ponteiro da janela.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            PostQuitMessage(0);
        }
        return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    }

    // SAFETY: o ponteiro só existe entre `WM_NCCREATE` e `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App };
    if raw.is_null() {
        return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    }
    // SAFETY: `raw` é único e válido nesta thread (interface single-thread).
    let app = unsafe { &mut *raw };

    match message {
        WM_PAINT => {
            app.paint();
            0
        }
        WM_ERASEBKGND => 1,
        WM_TIMER => {
            app.on_timer();
            0
        }
        WM_CLOSE => {
            if app.prefs.close_to_tray {
                app.hide_to_tray();
                0
            } else {
                app.quit();
                0
            }
        }
        WM_SYSCOMMAND => {
            if (wparam & 0xFFF0) == SC_MINIMIZE as usize && app.prefs.minimize_to_tray {
                app.hide_to_tray();
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
        }
        WM_DESTROY => {
            app.stop_timer();
            0
        }
        WM_DPICHANGED => {
            app.on_dpi_changed(wparam, lparam);
            0
        }
        WM_GETMINMAXINFO => {
            app.on_get_min_max_info(lparam);
            0
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            app.on_mouse_move(x, y);
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            app.on_lbutton_down(x, y);
            0
        }
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            app.on_lbutton_up(x, y);
            0
        }
        WM_KEYDOWN => {
            app.on_key_down(wparam);
            0
        }
        WM_DESJANJADOR_EVENT => {
            let events = app.bus.drain();
            let mut changed = false;
            for event in events {
                changed |= match event {
                    UiEvent::Ipc(event) => app.handle_ipc_event(event),
                    UiEvent::Update(event) => app.handle_update_event(event),
                    UiEvent::Activate(code) => {
                        app.activation_pending = true;
                        app.send(Request::ActivateProfile { code: code.0 });
                        app.show_notice("Ativando este computador…");
                        true
                    }
                    UiEvent::Notice(text) => {
                        app.show_notice(&text);
                        true
                    }
                };
            }
            if changed {
                app.invalidate();
            }
            0
        }
        tray::WM_TRAY => {
            let event = (lparam as u32) & 0xFFFF;
            match event {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => app.show_window(),
                WM_RBUTTONUP => {
                    if let Some(command) =
                        tray::show_menu(app.hwnd, app.status.state, app.gate.blocking)
                    {
                        app.handle_menu(command);
                    }
                }
                _ => {}
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

/// Libera o `App` guardado, uma única vez, após o laço de mensagens.
fn reclaim_app() {
    let raw = APP_PTR.swap(0, Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    // SAFETY: o ponteiro veio de `Box::into_raw` em `WM_NCCREATE` e não é mais
    // usado por nenhuma janela (o `GWLP_USERDATA` foi zerado no `WM_NCDESTROY`).
    unsafe {
        drop(Box::from_raw(raw as *mut App));
    }
}

/// Cria a janela, liga os subsistemas e roda o laço de mensagens.
///
/// Devolve o código de saída do processo.
pub fn run(debug_ipc: bool, bench: bool) -> i32 {
    let started = Instant::now();
    enable_dpi_awareness();

    // SAFETY: obtém o módulo do próprio executável (sem nome).
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    if instance.is_null() {
        eprintln!("fio: não foi possível obter o módulo do executável");
        return 1;
    }

    let class_name = wide(CLASS_NAME);
    let window_class = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: std::ptr::null_mut(),
        hCursor: {
            // SAFETY: cursor padrão do sistema.
            unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) }
        },
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    // SAFETY: a estrutura e a string de classe vivem até o fim da função.
    let registered = unsafe { RegisterClassExW(&window_class) };
    if registered == 0 {
        eprintln!("fio: não foi possível registrar a classe da janela");
        return 1;
    }

    let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    let dpi = {
        // SAFETY: consulta do DPI do sistema.
        unsafe { GetDpiForSystem().max(96) }
    };
    let metrics = Metrics::new(dpi);
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: metrics.s(WINDOW_WIDTH),
        bottom: metrics.s(WINDOW_HEIGHT),
    };
    // SAFETY: `rect` é local e só é lido/escrito pela chamada.
    unsafe {
        AdjustWindowRectEx(&mut rect, style, 0, 0);
    }
    let bus = Arc::new(EventBus::new());
    let params = Box::new(CreateParams { bus, debug_ipc });
    let title = wide("desjanjador");
    // SAFETY: `params` é liberado no `WM_NCCREATE` (ou após falha de criação).
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            Box::into_raw(params) as *const core::ffi::c_void,
        )
    };
    if hwnd.is_null() {
        eprintln!("fio: não foi possível criar a janela");
        return 1;
    }

    // SAFETY: janela recém-criada; `UpdateWindow` força a primeira pintura
    // (usado pelo `--bench-startup`).
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
    }

    if bench {
        let elapsed = started.elapsed().as_millis();
        println!("startup_ms={elapsed}");
        // SAFETY: destrói a janela criada acima.
        unsafe {
            DestroyWindow(hwnd);
        }
        reclaim_app();
        return 0;
    }

    let mut message = MSG::default();
    // SAFETY: laço de mensagens padrão; `GetMessageW` devolve > 0 para mensagem,
    // 0 para `WM_QUIT` e -1 em erro.
    loop {
        let result = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
        if result <= 0 {
            break;
        }
        if !activation_dialog::process_message(&message) {
            unsafe {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    reclaim_app();
    message.wParam as i32
}

/// Assinatura do laço de mensagens, mantida para documentação.
#[cfg(test)]
fn _message_loop_notes() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn janela_tem_tamanho_logico_da_especificacao() {
        assert_eq!((WINDOW_WIDTH, WINDOW_HEIGHT), (640, 440));
    }

    #[test]
    fn filtro_do_dialogo_e_duplo_nulo() {
        let filter: Vec<u16> =
            "Perfis WireGuard (*.conf)\0*.conf\0Todos os arquivos (*.*)\0*.*\0\0"
                .encode_utf16()
                .collect();
        assert_eq!(filter.last(), Some(&0));
        assert_eq!(filter.get(filter.len() - 2), Some(&0));
        assert!(filter.contains(&('*' as u16)));
    }

    #[test]
    fn bus_enfileira_sem_janela() {
        let bus = EventBus::new();
        bus.push(UiEvent::Notice("teste".into()));
        bus.push(UiEvent::Notice("teste 2".into()));
        let drained = bus.drain();
        assert_eq!(drained.len(), 2);
        assert!(bus.drain().is_empty());
    }

    #[test]
    fn teclas_virtuais_corretas() {
        assert_eq!(VK_ESCAPE, 0x1B);
        assert_eq!(VK_RETURN, 0x0D);
        assert_eq!(VK_SPACE, 0x20);
    }

    #[test]
    fn mensagens_proprias_nao_colidem() {
        // Verificacao em tempo de compilacao: mensagem propria comeca em WM_APP.
        const _: () = assert!(WM_DESJANJADOR_EVENT >= WM_APP);
        assert_ne!(WM_DESJANJADOR_EVENT, tray::WM_TRAY);
    }
}
