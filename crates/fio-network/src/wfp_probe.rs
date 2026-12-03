//! Sonda de disponibilidade do Windows Filtering Platform (**PESQUISA**).
//!
//! Só responde "a WFP existe e o motor abre?" — **nenhum filtro é criado**.
//!
//! Carregamos `fwpuclnt.dll` em runtime (`LoadLibraryW` + `GetProcAddress`)
//! para não criar dependência de link com `fwpuclnt.lib`: se o Windows não
//! tiver a DLL, o desjanjador continua funcionando (só o diagnóstico reporta).
//!
//! `FwpmEngineOpen0` é chamado com sessão `NULL` (a API cria uma sessão
//! automática) e com `RPC_C_AUTHN_WINNT` (10), como nos exemplos do SDK.
//! Fechamos o handle imediatamente com `FwpmEngineClose0`.
//!
//! Limitação: abrir o engine não prova que os filtros por aplicativo vão
//! funcionar — só que o serviço pode falar com o gerenciador da WFP. A parte
//! de *redirecionar* um processo para o adaptador do túnel exigiria um callout
//! driver (não implementado e fora do escopo deste crate).

use crate::policy::WfpAvailability;

/// `RPC_C_AUTHN_WINNT`.
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Consulta a disponibilidade da WFP.
pub fn probe() -> WfpAvailability {
    imp::probe()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::CString;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type FwpmEngineOpen0Fn = unsafe extern "system" fn(
        *const core::ffi::c_void,
        u32,
        *const core::ffi::c_void,
        *const core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> u32;
    type FwpmEngineClose0Fn = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;

    pub(super) fn probe() -> WfpAvailability {
        let module_name: Vec<u16> = "fwpuclnt.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: string NUL-terminated; devolve HMODULE ou nulo.
        let module = unsafe { LoadLibraryW(module_name.as_ptr()) };
        if module.is_null() {
            return WfpAvailability {
                module_loaded: false,
                engine_opens: false,
                detail: "fwpuclnt.dll não carregou (WFP indisponível neste Windows)".into(),
            };
        }

        let mut detail = String::new();
        let mut engine_opens = false;
        if let Ok(name) = CString::new("FwpmEngineOpen0") {
            // SAFETY: `module` válido; `name` NUL-terminated.
            if let Some(symbol) = unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>()) } {
                // SAFETY: assinatura copiada de fwpmu.h (sessão NULL permitida).
                let open: FwpmEngineOpen0Fn = unsafe { std::mem::transmute(symbol) };
                let mut handle: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: parâmetros nulos são aceitos pela API (sessão default).
                let status = unsafe {
                    open(
                        std::ptr::null(),
                        RPC_C_AUTHN_WINNT,
                        std::ptr::null(),
                        std::ptr::null(),
                        &mut handle,
                    )
                };
                if status == 0 && !handle.is_null() {
                    engine_opens = true;
                    detail =
                        "WFP disponível: FwpmEngineOpen0 abriu sessão (nenhum filtro foi criado)"
                            .into();
                    if let Ok(close_name) = CString::new("FwpmEngineClose0") {
                        // SAFETY: mesmo módulo, nome válido.
                        if let Some(close_symbol) =
                            unsafe { GetProcAddress(module, close_name.as_ptr().cast::<u8>()) }
                        {
                            // SAFETY: handle veio de FwpmEngineOpen0.
                            let close: FwpmEngineClose0Fn =
                                unsafe { std::mem::transmute(close_symbol) };
                            // SAFETY: handle válido.
                            unsafe { close(handle) };
                        }
                    }
                } else {
                    detail = format!(
                        "fwpuclnt.dll presente, mas FwpmEngineOpen0 devolveu {status} \
                         (serviço sem privilégio suficiente?)"
                    );
                }
            } else {
                detail = "fwpuclnt.dll sem FwpmEngineOpen0".into();
            }
        }
        // SAFETY: módulo carregado acima e não usado depois.
        unsafe { FreeLibrary(module) };
        WfpAvailability {
            module_loaded: true,
            engine_opens,
            detail,
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub(super) fn probe() -> WfpAvailability {
        WfpAvailability {
            module_loaded: false,
            engine_opens: false,
            detail: "WFP só existe no Windows".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_nao_panica() {
        let availability = probe();
        // Em qualquer caso o texto precisa explicar o resultado.
        assert!(!availability.detail.is_empty());
        if !availability.engine_opens {
            assert!(!availability.detail.is_empty());
        }
    }
}
