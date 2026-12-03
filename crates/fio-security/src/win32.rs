//! Helpers internos de Win32 usados pelos módulos deste crate.
//!
//! Existe para que `unsafe`, conversão UTF-16 e tradução de código de erro
//! fiquem em um único lugar auditável. Nada aqui é API pública.

use fio_core::{FioError, FioResult};

/// Converte `&str` em string UTF-16 terminada por NUL.
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Lê uma string UTF-16 terminada por NUL.
///
/// # Safety
///
/// `ptr` precisa apontar para uma string UTF-16 válida e terminada por NUL,
/// ou ser nulo (retorna string vazia).
pub(crate) unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: o contrato exige NUL-terminated; paramos ao achar o NUL (com um
    // teto defensivo para o caso de o chamador mentir).
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
        if len > 32_768 {
            break;
        }
    }
    // SAFETY: lemos os `len` elementos UTF-16 confirmados acima.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

/// Último código de erro do thread atual.
pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError não recebe parâmetros e apenas lê TLS do thread.
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

/// Descrição curta em pt-BR para os códigos Win32 que realmente aparecem aqui.
pub(crate) fn error_text(code: u32) -> &'static str {
    match code {
        0 => "operação concluída",
        2 => "arquivo não encontrado",
        5 => "acesso negado (rode como Administrador/SYSTEM)",
        6 => "handle inválido",
        8 => "memória insuficiente",
        13 => "dados inválidos",
        14 => "memória insuficiente",
        32 => "arquivo em uso por outro processo",
        87 => "parâmetro inválido",
        122 => "buffer insuficiente",
        234 => "mais dados disponíveis",
        1008 => "referência a token inválida",
        1060 => "serviço não existe",
        1073 => "serviço já existe",
        1168 => "elemento não encontrado",
        1784 => "estrutura de segurança inválida",
        2202 => "parâmetro inválido para o provedor de criptografia",
        _ => "erro Win32",
    }
}

/// Erro de plataforma já formatado, sem qualquer conteúdo sensível.
pub(crate) fn win_error(context: &str, code: u32) -> FioError {
    FioError::Internal(format!("{context}: código {code} ({})", error_text(code)))
}

/// `true` quando a operação falhou (BOOL == FALSE), devolvendo o erro.
#[allow(dead_code)]
pub(crate) fn check_bool(result: i32, context: &str) -> FioResult<()> {
    if result == 0 {
        let code = last_error();
        return Err(win_error(context, code));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_roundtrip() {
        let w = to_wide("desjanjador ção");
        // SAFETY: `w` é um Vec<u16> válido e terminado por NUL.
        let back = unsafe { from_wide_ptr(w.as_ptr()) };
        assert_eq!(back, "desjanjador ção");
    }

    #[test]
    fn erro_tem_texto_em_portugues() {
        assert!(error_text(5).contains("acesso negado"));
        assert!(win_error("teste", 5).to_string().contains("código 5"));
    }

    #[test]
    fn ptr_nulo_vira_string_vazia() {
        // SAFETY: o contrato de from_wide_ptr aceita nulo.
        assert_eq!(unsafe { from_wide_ptr(std::ptr::null()) }, "");
    }
}
