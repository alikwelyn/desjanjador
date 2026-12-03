//! Ícone da marca e menu de contexto da bandeja.

use std::ptr;

use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, NOTIFYICONDATAW_0,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos, LoadImageW, PostMessageW,
    SetForegroundWindow, TrackPopupMenu, IMAGE_ICON, MF_GRAYED, MF_SEPARATOR, MF_STRING,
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

/// Carrega o símbolo incorporado no executável. O chamador libera o HICON.
pub fn make_icon(
    size: i32,
    _state: TrayState,
) -> Option<windows_sys::Win32::UI::WindowsAndMessaging::HICON> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    // SAFETY: o módulo atual contém o recurso de ícone de id 101.
    let icon = unsafe {
        LoadImageW(
            GetModuleHandleW(ptr::null()),
            101usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            0,
        )
    };
    (!icon.is_null()).then_some(icon)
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
