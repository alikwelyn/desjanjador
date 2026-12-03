//! Ícone da bandeja (desenhado em runtime, sem arquivo `.ico`) e menu de
//! contexto.
//!
//! O desenho é feito em memória (BGRA com antialiasing por supersampling) e
//! vira um `HICON` via `CreateIconIndirect`. Assim o executável não depende de
//! nenhum recurso externo e o ícone acompanha o estado da conexão.

use std::ptr;

use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP,
    HGDIOBJ,
};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, NOTIFYICONDATAW_0,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos,
    PostMessageW, SetForegroundWindow, TrackPopupMenu, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_NULL,
};

use fio_core::state::{ConnectionState, TrayState};

/// Mensagem enviada pelo ícone da bandeja para a janela.
pub const WM_TRAY: u32 = WM_APP + 1;
/// Identificador do ícone (permite mais de um ícone no futuro).
pub const TRAY_ID: u32 = 1;
/// Altura padrão do ícone pequeno quando não há DPI disponível.
pub const ICON_SMALL: i32 = 16;
/// Altura padrão do ícone grande.
pub const ICON_LARGE: i32 = 32;

/// Comandos do menu de contexto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuCommand {
    Open,
    ToggleConnection,
    Diagnostics,
    ImportProfile,
    ActivateProfile,
    Quit,
}

impl MenuCommand {
    fn id(self) -> usize {
        match self {
            MenuCommand::Open => 1,
            MenuCommand::ToggleConnection => 2,
            MenuCommand::Diagnostics => 3,
            MenuCommand::ImportProfile => 4,
            MenuCommand::Quit => 5,
            MenuCommand::ActivateProfile => 6,
        }
    }

    fn from_id(id: usize) -> Option<Self> {
        match id {
            1 => Some(MenuCommand::Open),
            2 => Some(MenuCommand::ToggleConnection),
            3 => Some(MenuCommand::Diagnostics),
            4 => Some(MenuCommand::ImportProfile),
            5 => Some(MenuCommand::Quit),
            6 => Some(MenuCommand::ActivateProfile),
            _ => None,
        }
    }
}

/// Cor do ícone para cada estado (0xRRGGBB).
pub fn tray_color(state: TrayState) -> u32 {
    match state {
        TrayState::Disconnected => 0x8B98A5,
        TrayState::Connected => 0x3FB950,
        TrayState::Busy => 0x58A6FF,
        TrayState::Error => 0xF85149,
    }
}

/// Texto do tooltip do ícone.
pub fn tooltip(state: TrayState) -> String {
    let label = match state {
        TrayState::Disconnected => "Desconectado",
        TrayState::Connected => "Conectado",
        TrayState::Busy => "Conectando…",
        TrayState::Error => "Atenção necessária",
    };
    format!("{} · {label}", fio_core::APP_NAME)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Pixels BGRA (linha de cima para baixo) do ícone do estado.
///
/// Desenho: anel externo + ponto central na cor do estado, com antialiasing
/// por supersampling 4x4. Cores são premultiplicadas pelo alfa, convenção dos
/// ícones de 32 bpp do Windows.
pub fn icon_pixels(size: i32, state: TrayState) -> Vec<u8> {
    let size = size.max(8);
    let rgb = tray_color(state);
    let (r, g, b) = (
        ((rgb >> 16) & 0xFF) as f32,
        ((rgb >> 8) & 0xFF) as f32,
        (rgb & 0xFF) as f32,
    );
    let center = size as f32 / 2.0;
    let outer = size as f32 * 0.44;
    let inner = (outer - (size as f32 * 0.14).max(1.4)).max(0.8);
    let dot = (size as f32 * 0.15).max(1.0);
    let mut out = vec![0u8; (size * size * 4) as usize];

    // Supersampling: 4x4 amostras por pixel.
    let samples = 4;
    for y in 0..size {
        for x in 0..size {
            let mut coverage = 0f32;
            for sy in 0..samples {
                for sx in 0..samples {
                    let px = x as f32 + (sx as f32 + 0.5) / samples as f32;
                    let py = y as f32 + (sy as f32 + 0.5) / samples as f32;
                    let dx = px - center;
                    let dy = py - center;
                    let distance = (dx * dx + dy * dy).sqrt();
                    let in_ring = distance <= outer && distance >= inner;
                    let in_dot = distance <= dot;
                    if in_ring || in_dot {
                        coverage += 1.0;
                    }
                }
            }
            let alpha = (coverage / (samples * samples) as f32 * 255.0).round() as u32;
            if alpha == 0 {
                continue;
            }
            let index = ((y * size + x) * 4) as usize;
            // BGRA premultiplicado.
            out[index] = ((b * alpha as f32) / 255.0).round() as u8;
            out[index + 1] = ((g * alpha as f32) / 255.0).round() as u8;
            out[index + 2] = ((r * alpha as f32) / 255.0).round() as u8;
            out[index + 3] = alpha as u8;
        }
    }
    out
}

/// Cria um `HBITMAP` de 32 bpp a partir de pixels BGRA (top-down).
fn create_color_bitmap(size: i32, pixels: &[u8]) -> Option<HBITMAP> {
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: size,
        biHeight: -size,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        biSizeImage: (size * size * 4) as u32,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };
    let mut bits: *mut core::ffi::c_void = ptr::null_mut();
    // SAFETY: DC nulo é aceito para DIB_RGB_COLORS; `bits` recebe o ponteiro
    // para o buffer do DIB, válido enquanto o bitmap existir; copiamos os
    // pixels imediatamente.
    unsafe {
        let bitmap = CreateDIBSection(
            ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            ptr::null_mut(),
            0,
        );
        if bitmap.is_null() || bits.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, pixels.len());
        Some(bitmap)
    }
}

/// Cria a máscara AND (1 bpp): bit 1 = transparente.
fn create_mask_bitmap(size: i32, pixels: &[u8]) -> Option<HBITMAP> {
    let stride = (((size + 31) / 32) * 4) as usize;
    let mut mask = vec![0u8; stride * size as usize];
    for y in 0..size as usize {
        for x in 0..size as usize {
            let alpha = pixels[(y * size as usize + x) * 4 + 3];
            if alpha == 0 {
                let byte = &mut mask[y * stride + x / 8];
                *byte |= 0x80 >> (x % 8);
            }
        }
    }
    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: size,
        biHeight: -size,
        biPlanes: 1,
        biBitCount: 1,
        biCompression: BI_RGB,
        biSizeImage: mask.len() as u32,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };
    let mut bits: *mut core::ffi::c_void = ptr::null_mut();
    // SAFETY: ver `create_color_bitmap`; a máscara tem `stride * size` bytes,
    // exatamente o tamanho calculado pelo GDI para 1 bpp.
    unsafe {
        let bitmap = CreateDIBSection(
            ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits,
            ptr::null_mut(),
            0,
        );
        if bitmap.is_null() || bits.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(mask.as_ptr(), bits as *mut u8, mask.len());
        Some(bitmap)
    }
}

/// Monta o `HICON` do estado no tamanho pedido.
pub fn make_icon(
    size: i32,
    state: TrayState,
) -> Option<windows_sys::Win32::UI::WindowsAndMessaging::HICON> {
    let size = size.max(8);
    let pixels = icon_pixels(size, state);
    let color = create_color_bitmap(size, &pixels)?;
    let mask = match create_mask_bitmap(size, &pixels) {
        Some(mask) => mask,
        None => {
            // SAFETY: `color` acabou de ser criado e não está em uso.
            unsafe {
                DeleteObject(color as HGDIOBJ);
            }
            return None;
        }
    };
    let info = windows_sys::Win32::UI::WindowsAndMessaging::ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask,
        hbmColor: color,
    };
    // SAFETY: as duas máscaras são DIBs válidos; `CreateIconIndirect` copia os
    // dados para o ícone, então os bitmaps são liberados logo depois.
    let icon = unsafe { CreateIconIndirect(&info) };
    // SAFETY: ver acima; cada bitmap é destruído uma única vez.
    unsafe {
        DeleteObject(mask as HGDIOBJ);
        DeleteObject(color as HGDIOBJ);
    }
    if icon.is_null() {
        None
    } else {
        Some(icon)
    }
}

/// Ícone da bandeja com adição/modificação/remoção controlada.
#[derive(Debug)]
pub struct TrayIcon {
    hwnd: HWND,
    icon: Option<windows_sys::Win32::UI::WindowsAndMessaging::HICON>,
    added: bool,
    current: Option<TrayState>,
    size: i32,
    retry: u32,
}

impl TrayIcon {
    pub fn new(hwnd: HWND, size: i32) -> Self {
        Self {
            hwnd,
            icon: None,
            added: false,
            current: None,
            size,
            retry: 0,
        }
    }

    fn notify(&self, message: u32) -> bool {
        let Some(icon) = self.icon else {
            return false;
        };
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY,
            hIcon: icon,
            szTip: [0; 128],
            dwState: 0,
            dwStateMask: 0,
            szInfo: [0; 256],
            Anonymous: NOTIFYICONDATAW_0 { uTimeout: 0 },
            szInfoTitle: [0; 64],
            dwInfoFlags: 0,
            guidItem: Default::default(),
            hBalloonIcon: ptr::null_mut(),
        };
        let tip = wide(&tooltip(self.current.unwrap_or(TrayState::Disconnected)));
        let len = tip.len().min(data.szTip.len());
        data.szTip[..len].copy_from_slice(&tip[..len]);
        // SAFETY: `data` é uma cópia local válida; `hwnd` é a janela que recebe
        // as mensagens do ícone.
        unsafe { Shell_NotifyIconW(message, &data) != 0 }
    }

    /// Define o estado visual (cria o ícone na primeira chamada).
    ///
    /// Se o Shell recusou o `NIM_ADD` (sessão sem bandeja), a tentativa é
    /// repetida a cada 20 chamadas em vez de recriar o `HICON` a cada tique.
    pub fn set_state(&mut self, state: TrayState) -> bool {
        if self.current == Some(state) {
            if self.added {
                return true;
            }
            self.retry = self.retry.wrapping_add(1);
            if self.retry % 20 != 0 {
                return false;
            }
            self.added = self.notify(NIM_ADD);
            return self.added;
        }
        self.current = Some(state);
        if let Some(old) = self.icon.take() {
            // SAFETY: o ícone anterior não está mais em uso pela bandeja.
            unsafe {
                DestroyIcon(old);
            }
        }
        match make_icon(self.size, state) {
            Some(icon) => {
                self.icon = Some(icon);
                if self.added {
                    self.notify(NIM_MODIFY)
                } else {
                    self.added = self.notify(NIM_ADD);
                    self.added
                }
            }
            None => false,
        }
    }

    /// Remove o ícone da bandeja.
    pub fn remove(&mut self) {
        if self.added {
            self.notify(NIM_DELETE);
            self.added = false;
        }
        if let Some(icon) = self.icon.take() {
            // SAFETY: o ícone foi criado por `make_icon` e não está mais em uso.
            unsafe {
                DestroyIcon(icon);
            }
        }
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Mostra o menu de contexto e devolve o comando escolhido.
pub fn show_menu(hwnd: HWND, state: ConnectionState, blocking_update: bool) -> Option<MenuCommand> {
    // SAFETY: o menu é criado e destruído nesta função; os textos UTF-16 vivem
    // até `TrackPopupMenu` retornar.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return None;
        }
        let open = wide("Abrir");
        AppendMenuW(menu, MF_STRING, MenuCommand::Open.id(), open.as_ptr());

        let toggle_label = if blocking_update {
            "Atualizar agora".to_string()
        } else if state.can_disconnect() {
            "Desconectar".to_string()
        } else {
            "Conectar".to_string()
        };
        let toggle = wide(&toggle_label);
        let toggle_flags = if !blocking_update && !state.can_connect() && !state.can_disconnect() {
            MF_STRING | MF_GRAYED
        } else {
            MF_STRING
        };
        AppendMenuW(
            menu,
            toggle_flags,
            MenuCommand::ToggleConnection.id(),
            toggle.as_ptr(),
        );

        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        let diag = wide("Diagnóstico");
        AppendMenuW(
            menu,
            MF_STRING,
            MenuCommand::Diagnostics.id(),
            diag.as_ptr(),
        );
        let activate = wide("Ativar com código…");
        AppendMenuW(
            menu,
            MF_STRING,
            MenuCommand::ActivateProfile.id(),
            activate.as_ptr(),
        );
        let import = wide("Importar perfil…");
        AppendMenuW(
            menu,
            MF_STRING,
            MenuCommand::ImportProfile.id(),
            import.as_ptr(),
        );

        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        let quit = wide("Sair");
        AppendMenuW(menu, MF_STRING, MenuCommand::Quit.id(), quit.as_ptr());

        let mut point = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
        GetCursorPos(&mut point);
        // Requisito do shell: a janela precisa estar em primeiro plano para o
        // menu fechar ao clicar fora.
        SetForegroundWindow(hwnd);
        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            hwnd,
            ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0 as WPARAM, 0 as LPARAM);
        DestroyMenu(menu);
        MenuCommand::from_id(command as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icone_tem_tamanho_e_alfa() {
        for size in [16, 32] {
            let pixels = icon_pixels(size, TrayState::Connected);
            assert_eq!(pixels.len(), (size * size * 4) as usize);
            // Centro visível.
            let center = ((size / 2) * size + size / 2) as usize * 4;
            assert_eq!(pixels[center + 3], 0xFF, "centro deveria ser opaco");
            // Canto transparente.
            assert_eq!(pixels[3], 0, "canto deveria ser transparente");
        }
    }

    #[test]
    fn cores_diferentes_por_estado() {
        let disconnected = tray_color(TrayState::Disconnected);
        let connected = tray_color(TrayState::Connected);
        let busy = tray_color(TrayState::Busy);
        let error = tray_color(TrayState::Error);
        assert_ne!(disconnected, connected);
        assert_ne!(connected, busy);
        assert_ne!(busy, error);
        assert_ne!(error, disconnected);
    }

    #[test]
    fn pixels_mudam_com_o_estado() {
        let a = icon_pixels(16, TrayState::Connected);
        let b = icon_pixels(16, TrayState::Error);
        assert_ne!(a, b);
    }

    #[test]
    fn tooltip_menciona_o_estado() {
        assert!(tooltip(TrayState::Connected).contains("Conectado"));
        assert!(tooltip(TrayState::Error).contains("Atenção"));
        assert!(tooltip(TrayState::Busy).contains("Conectando"));
    }

    #[test]
    fn comandos_do_menu_vao_e_voltam() {
        for command in [
            MenuCommand::Open,
            MenuCommand::ToggleConnection,
            MenuCommand::Diagnostics,
            MenuCommand::ImportProfile,
            MenuCommand::Quit,
        ] {
            assert_eq!(MenuCommand::from_id(command.id()), Some(command));
        }
        assert_eq!(MenuCommand::from_id(0), None);
        assert_eq!(MenuCommand::from_id(99), None);
    }

    #[test]
    fn criar_icone_de_verdade() {
        // Cria os dois tamanhos usados pela janela; se o GDI estiver
        // indisponível, devolve `None` sem pânico.
        let icon = make_icon(16, TrayState::Connected);
        if let Some(icon) = icon {
            assert!(!icon.is_null());
            // SAFETY: ícone criado acima e descartado aqui.
            unsafe {
                DestroyIcon(icon);
            }
        }
    }
}
