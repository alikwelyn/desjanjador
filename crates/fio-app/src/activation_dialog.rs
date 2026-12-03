//! A ativação antecede a criação da janela e da bandeja.
use std::{
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, TryRecvError},
};
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DialogBoxParamW, EndDialog, GetDlgItem, GetDlgItemTextW, GetWindowLongPtrW, KillTimer,
    SetDlgItemTextW, SetTimer, SetWindowLongPtrW, IDCANCEL, IDOK, WM_CLOSE, WM_COMMAND,
    WM_INITDIALOG, WM_TIMER,
};

use crate::portable::{self, ActivationError};

const DIALOG_ID: usize = 102;
const CODE_FIELD: i32 = 1001;
const MESSAGE_FIELD: i32 = 1002;
const LABEL_FIELD: i32 = 1003;
const DIALOG_USER: i32 = (2 * size_of::<isize>()) as i32;
const RESULT_TIMER: usize = 1;
const MAX_ATTEMPTS: u8 = 3;

type Verification = Result<(), ActivationError>;

struct Activation {
    remaining: u8,
    response: Option<Receiver<Verification>>,
    verify: fn(String) -> Verification,
}

impl Activation {
    fn new(verify: fn(String) -> Verification) -> Self {
        Self {
            remaining: MAX_ATTEMPTS,
            response: None,
            verify,
        }
    }

    fn record_invalid(&mut self) -> bool {
        self.remaining = self.remaining.saturating_sub(1);
        self.remaining == 0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Activated,
    Closed,
}

pub fn run() -> Result<Outcome, &'static str> {
    let mut activation = Activation::new(portable::activate_invite);
    // SAFETY: a chamada modal mantém a referência válida até o diálogo fechar.
    let result = unsafe {
        DialogBoxParamW(
            GetModuleHandleW(null()),
            DIALOG_ID as *const u16,
            null_mut(),
            Some(dialog_proc),
            &mut activation as *mut Activation as LPARAM,
        )
    };
    match result {
        -1 => Err("Não foi possível abrir a ativação."),
        value if value == IDOK as isize => Ok(Outcome::Activated),
        _ => Ok(Outcome::Closed),
    }
}

fn text(dialog: HWND, field: i32, value: &str) {
    let units: Vec<_> = value.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: o texto UTF-16 é válido até SetDlgItemTextW retornar.
    unsafe { SetDlgItemTextW(dialog, field, units.as_ptr()) };
}

fn busy(dialog: HWND, pending: bool) {
    // SAFETY: os controles pertencem ao diálogo que está processando a mensagem.
    unsafe {
        EnableWindow(GetDlgItem(dialog, CODE_FIELD), i32::from(!pending));
        EnableWindow(GetDlgItem(dialog, IDOK), i32::from(!pending));
    }
}

fn wrong(dialog: HWND, state: &mut Activation) {
    if state.record_invalid() {
        // SAFETY: encerra apenas o diálogo modal atual.
        unsafe { EndDialog(dialog, IDCANCEL as isize) };
    } else {
        let hint = if state.remaining == 1 {
            "Código inválido. Resta 1 tentativa.".into()
        } else {
            format!("Código inválido. Restam {} tentativas.", state.remaining)
        };
        text(dialog, MESSAGE_FIELD, &hint);
    }
}

unsafe extern "system" fn dialog_proc(
    dialog: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    // SAFETY: o estado vive na pilha de run durante todo o laço modal, e somente
    // a thread da interface o acessa. O worker devolve os resultados pelo canal.
    unsafe {
        if message == WM_INITDIALOG {
            SetWindowLongPtrW(dialog, DIALOG_USER, lparam);
            text(dialog, LABEL_FIELD, "Código de invite");
            return 1;
        }
        if message == WM_CLOSE || (message == WM_COMMAND && wparam as u16 as i32 == IDCANCEL) {
            KillTimer(dialog, RESULT_TIMER);
            EndDialog(dialog, IDCANCEL as isize);
            return 1;
        }
        let state = GetWindowLongPtrW(dialog, DIALOG_USER) as *mut Activation;
        let Some(state) = state.as_mut() else {
            return 0;
        };
        if message == WM_COMMAND && wparam as u16 as i32 == IDOK {
            if state.response.is_some() {
                return 1;
            }
            let mut buffer = [0u16; 160];
            let length =
                GetDlgItemTextW(dialog, CODE_FIELD, buffer.as_mut_ptr(), buffer.len() as i32);
            let input = String::from_utf16_lossy(&buffer[..length as usize]);
            match fio_core::activation::invite_code(&input) {
                Ok(code) => {
                    let code = code.to_owned();
                    let (sender, receiver) = mpsc::channel();
                    let verify = state.verify;
                    if SetTimer(dialog, RESULT_TIMER, 100, None) != 0 {
                        let worker = std::thread::Builder::new().spawn(move || {
                            let _ = sender.send(verify(code));
                        });
                        if worker.is_ok() {
                            state.response = Some(receiver);
                            busy(dialog, true);
                            text(dialog, MESSAGE_FIELD, "Preparando o desjanjador…");
                            return 1;
                        }
                        KillTimer(dialog, RESULT_TIMER);
                    }
                    text(
                        dialog,
                        MESSAGE_FIELD,
                        "Não foi possível iniciar. Tente novamente.",
                    );
                }
                Err(_) => wrong(dialog, state),
            }
            return 1;
        }
        if message == WM_TIMER && wparam == RESULT_TIMER {
            let Some(result) = state.response.as_ref().map(Receiver::try_recv) else {
                return 1;
            };
            if matches!(result, Err(TryRecvError::Empty)) {
                return 1;
            }
            state.response = None;
            KillTimer(dialog, RESULT_TIMER);
            busy(dialog, false);
            match result {
                Ok(Ok(())) => {
                    EndDialog(dialog, IDOK as isize);
                }
                Ok(Err(ActivationError::InvalidInvite)) => wrong(dialog, state),
                Ok(Err(ActivationError::Unavailable(message))) => {
                    text(dialog, MESSAGE_FIELD, &message)
                }
                Err(_) => text(
                    dialog,
                    MESSAGE_FIELD,
                    "A ativação foi interrompida. Tente novamente.",
                ),
            }
            return 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_after_exactly_three_wrong_attempts() {
        let mut state = Activation::new(|_| Ok(()));
        assert!(!state.record_invalid());
        assert!(!state.record_invalid());
        assert!(state.record_invalid());
    }
}
