//! Caixa nativa de ativação, integrada ao laço de mensagens da janela.

use std::{cell::Cell, ptr::null, sync::Arc};

use crate::window::{EventBus, UiEvent};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateDialogParamW, DestroyWindow, GetDlgItemTextW, GetWindowLongPtrW, IsDialogMessageW,
    SetDlgItemTextW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, IDCANCEL, IDOK, MSG,
    SW_SHOW, WM_CLOSE, WM_COMMAND, WM_INITDIALOG, WM_NCDESTROY,
};

const DIALOG_ID: usize = 102;
const CODE_FIELD: i32 = 1001;
const MESSAGE_FIELD: i32 = 1002;
const DIALOG_USER: i32 = (2 * size_of::<isize>()) as i32;

#[derive(Clone)]
pub struct Invite(pub String);

impl std::fmt::Debug for Invite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Invite([omitido])")
    }
}

thread_local! {
    static ACTIVE: Cell<HWND> = const { Cell::new(std::ptr::null_mut()) };
}

pub fn open(owner: HWND, bus: Arc<EventBus>) -> Result<(), &'static str> {
    let current = ACTIVE.get();
    if !current.is_null() {
        // SAFETY: a janela é retirada de ACTIVE no WM_NCDESTROY.
        unsafe { SetForegroundWindow(current) };
        return Ok(());
    }

    let dialog = create(owner, bus)?;
    ACTIVE.set(dialog);
    // SAFETY: o HWND acaba de ser criado.
    unsafe {
        ShowWindow(dialog, SW_SHOW);
        SetForegroundWindow(dialog);
    }
    Ok(())
}

fn create(owner: HWND, bus: Arc<EventBus>) -> Result<HWND, &'static str> {
    let mut state = Some(bus);
    // SAFETY: WM_INITDIALOG recebe o ponteiro durante a chamada síncrona e
    // transfere o Arc para o diálogo. O diálogo pertence à thread atual.
    let dialog = unsafe {
        CreateDialogParamW(
            GetModuleHandleW(null()),
            DIALOG_ID as *const u16,
            owner,
            Some(dialog_proc),
            &mut state as *mut Option<Arc<EventBus>> as LPARAM,
        )
    };
    if dialog.is_null() {
        return Err("Não foi possível abrir o campo de ativação.");
    }

    Ok(dialog)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindow, SendMessageW};

    #[test]
    fn native_field_keeps_invalid_input_open_then_submits_a_code() {
        let bus = Arc::new(EventBus::new());
        let dialog = create(std::ptr::null_mut(), Arc::clone(&bus)).expect("recurso do diálogo");
        let invalid: Vec<_> = "vps.codigo"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let code = "DJ2-1234567890abcdefghijklmnopqrstuv";
        let valid: Vec<_> = code.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: o teste usa um diálogo real da thread atual, sem exibi-lo.
        unsafe {
            assert_ne!(SetDlgItemTextW(dialog, CODE_FIELD, invalid.as_ptr()), 0);
            SendMessageW(dialog, WM_COMMAND, IDOK as WPARAM, 0);
            assert_ne!(IsWindow(dialog), 0);
            assert!(bus.drain().is_empty());
            assert_ne!(SetDlgItemTextW(dialog, CODE_FIELD, valid.as_ptr()), 0);
            SendMessageW(dialog, WM_COMMAND, IDOK as WPARAM, 0);
            assert_eq!(IsWindow(dialog), 0);
        }
        assert!(matches!(bus.drain().as_slice(), [UiEvent::Activate(invite)] if invite.0 == code));
    }
}

pub fn process_message(message: &MSG) -> bool {
    let dialog = ACTIVE.get();
    // SAFETY: o diálogo pertence à thread atual e é desregistrado ao destruir.
    !dialog.is_null() && unsafe { IsDialogMessageW(dialog, message) != 0 }
}

unsafe extern "system" fn dialog_proc(
    dialog: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: as mensagens e handles são fornecidos pelo gerenciador de diálogos.
    // O Arc é instalado uma vez no WM_INITDIALOG e recuperado no WM_NCDESTROY.
    unsafe {
        match message {
            WM_INITDIALOG => {
                let state = &mut *(lparam as *mut Option<Arc<EventBus>>);
                if let Some(bus) = state.take() {
                    SetWindowLongPtrW(dialog, DIALOG_USER, Arc::into_raw(bus) as isize);
                }
                1
            }
            WM_COMMAND if wparam as u16 as i32 == IDOK => {
                let mut buffer = [0u16; 160];
                let len =
                    GetDlgItemTextW(dialog, CODE_FIELD, buffer.as_mut_ptr(), buffer.len() as i32);
                let input = String::from_utf16_lossy(&buffer[..len as usize]);
                match fio_core::activation::invite_code(&input) {
                    Ok(code) => {
                        let bus = GetWindowLongPtrW(dialog, DIALOG_USER) as *const EventBus;
                        if !bus.is_null() {
                            (&*bus).push(UiEvent::Activate(Invite(code.to_owned())));
                        }
                        DestroyWindow(dialog);
                    }
                    Err(error) => {
                        let message = error.to_string();
                        let detail = message
                            .strip_prefix("configuração inválida: ")
                            .unwrap_or(&message);
                        let message: Vec<_> =
                            detail.encode_utf16().chain(std::iter::once(0)).collect();
                        SetDlgItemTextW(dialog, MESSAGE_FIELD, message.as_ptr());
                    }
                }
                1
            }
            WM_COMMAND if wparam as u16 as i32 == IDCANCEL => {
                DestroyWindow(dialog);
                1
            }
            WM_CLOSE => {
                DestroyWindow(dialog);
                1
            }
            WM_NCDESTROY => {
                ACTIVE.set(std::ptr::null_mut());
                let bus = GetWindowLongPtrW(dialog, DIALOG_USER) as *const EventBus;
                if !bus.is_null() {
                    SetWindowLongPtrW(dialog, DIALOG_USER, 0);
                    drop(Arc::from_raw(bus));
                }
                0
            }
            _ => 0,
        }
    }
}
