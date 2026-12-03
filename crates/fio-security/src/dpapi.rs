//! DPAPI: proteção de blobs com a criptografia de dados do Windows.
//!
//! Usamos [`CryptProtectData`]/[`CryptUnprotectData`] com
//! `CRYPTPROTECT_UI_FORBIDDEN` (serviço não pode abrir diálogo) e, no escopo
//! de máquina, `CRYPTPROTECT_LOCAL_MACHINE` (qualquer serviço da máquina
//! desprotege; qualquer *outra* máquina não).
//!
//! Entropia padrão fixa `b"fio-v1"`: amarra o blob ao desjanjador. Não é segredo (está
//! no binário) — é separação de domínio, para que um blob do desjanjador não seja
//! aceito por outro produto que use DPAPI no mesmo perfil.
//!
//! ## Limitações reais
//!
//! * Escopo [`DpapiScope::User`] só desprotege no perfil do **mesmo** usuário
//!   que protegeu; um serviço rodando como `SYSTEM` não consegue ler blobs de
//!   usuário. Por isso o cofre do serviço usa [`DpapiScope::Machine`].
//! * A DPAPI depende do perfil carregado. Antes do logon do usuário, só o
//!   escopo de máquina é confiável.
//! * Não há proteção contra processo já elevado na mesma máquina.

use zeroize::Zeroizing;

use fio_core::{FioError, FioResult};

/// Entropia padrão do desjanjador (separação de domínio, não segredo).
pub const DEFAULT_ENTROPY: &[u8] = b"fio-v1";

/// Escopo de proteção da DPAPI.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DpapiScope {
    /// Só o usuário que protegeu desprotege (no mesmo perfil de usuário).
    User,
    /// Qualquer processo da máquina desprotege; nenhuma outra máquina.
    ///
    /// É o padrão: o serviço roda como SYSTEM e não depende de um perfil de
    /// usuário carregado.
    #[default]
    Machine,
}

impl DpapiScope {
    /// Nome estável em disco/JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            DpapiScope::User => "user",
            DpapiScope::Machine => "machine",
        }
    }

    pub fn parse(value: &str) -> FioResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "user" => Ok(DpapiScope::User),
            "machine" => Ok(DpapiScope::Machine),
            other => Err(FioError::Secret(format!(
                "escopo DPAPI desconhecido: {other}"
            ))),
        }
    }
}

/// Protege `data` com a DPAPI.
///
/// `entropy` `None` usa [`DEFAULT_ENTROPY`].
pub fn protect(data: &[u8], scope: DpapiScope, entropy: Option<&[u8]>) -> FioResult<Vec<u8>> {
    let entropy = entropy.unwrap_or(DEFAULT_ENTROPY);
    imp::protect(data, scope, entropy)
}

/// Desprotege um blob criado por [`protect`].
///
/// O resultado vem em [`Zeroizing`] para ser apagado da memória no drop.
pub fn unprotect(
    data: &[u8],
    scope: DpapiScope,
    entropy: Option<&[u8]>,
) -> FioResult<Zeroizing<Vec<u8>>> {
    let entropy = entropy.unwrap_or(DEFAULT_ENTROPY);
    imp::unprotect(data, scope, entropy)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win32::{last_error, win_error};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn flags(scope: DpapiScope) -> u32 {
        let base = CRYPTPROTECT_UI_FORBIDDEN;
        match scope {
            DpapiScope::Machine => base | CRYPTPROTECT_LOCAL_MACHINE,
            DpapiScope::User => base,
        }
    }

    /// Blob de entrada apontando para dados emprestados do chamador.
    fn blob_in(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    pub(super) fn protect(data: &[u8], scope: DpapiScope, entropy: &[u8]) -> FioResult<Vec<u8>> {
        if data.is_empty() {
            return Err(FioError::Secret("nada para proteger (blob vazio)".into()));
        }
        if data.len() > u32::MAX as usize {
            return Err(FioError::Secret("blob grande demais para a DPAPI".into()));
        }
        let in_blob = blob_in(data);
        let entropy_blob = blob_in(entropy);
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `in_blob`/`entropy_blob` apontam para slices válidos durante
        // a chamada; `out_blob` é escrito pelo Windows e liberado com
        // LocalFree logo abaixo. Nenhum ponteiro escapa desta função.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null(),
                std::ptr::null(),
                flags(scope),
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(win_error("DPAPI: falha ao proteger", last_error()));
        }

        // SAFETY: a DPAPI garantiu `out_blob.pbData` com `cbData` bytes alocados
        // por LocalAlloc; copiamos e liberamos imediatamente.
        let protected = unsafe {
            let len = out_blob.cbData as usize;
            let ptr = out_blob.pbData;
            let copy = if ptr.is_null() || len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(ptr, len).to_vec()
            };
            if !ptr.is_null() {
                windows_sys::Win32::Foundation::LocalFree(ptr as *mut core::ffi::c_void);
            }
            copy
        };
        if protected.is_empty() {
            return Err(FioError::Secret("DPAPI devolveu blob vazio".into()));
        }
        Ok(protected)
    }

    pub(super) fn unprotect(
        data: &[u8],
        scope: DpapiScope,
        entropy: &[u8],
    ) -> FioResult<Zeroizing<Vec<u8>>> {
        if data.is_empty() {
            return Err(FioError::Secret("segredo vazio no cofre".into()));
        }
        let in_blob = blob_in(data);
        let entropy_blob = blob_in(entropy);
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // SAFETY: mesma invariante de `protect`; a saída é copiada e liberada.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null(),
                std::ptr::null(),
                flags(scope),
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err(win_error(
                "DPAPI: falha ao desproteger (blob de outra máquina/usuário ou corrompido)",
                last_error(),
            ));
        }

        // SAFETY: idem `protect`.
        let plain = unsafe {
            let len = out_blob.cbData as usize;
            let ptr = out_blob.pbData;
            let copy = if ptr.is_null() || len == 0 {
                Zeroizing::new(Vec::new())
            } else {
                Zeroizing::new(std::slice::from_raw_parts(ptr, len).to_vec())
            };
            if !ptr.is_null() {
                // Apaga o buffer do Windows antes de devolvê-lo ao heap.
                std::ptr::write_bytes(ptr, 0, len);
                windows_sys::Win32::Foundation::LocalFree(ptr as *mut core::ffi::c_void);
            }
            copy
        };

        if plain.is_empty() {
            return Err(FioError::Secret(
                "DPAPI devolveu segredo vazio (blob adulterado?)".into(),
            ));
        }
        Ok(plain)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unsupported() -> FioError {
        FioError::NotSupported("DPAPI só existe no Windows".into())
    }

    pub(super) fn protect(_data: &[u8], _scope: DpapiScope, _entropy: &[u8]) -> FioResult<Vec<u8>> {
        Err(unsupported())
    }

    pub(super) fn unprotect(
        _data: &[u8],
        _scope: DpapiScope,
        _entropy: &[u8],
    ) -> FioResult<Zeroizing<Vec<u8>>> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escopo_roundtrip_texto() {
        assert_eq!(DpapiScope::parse("machine").unwrap(), DpapiScope::Machine);
        assert_eq!(DpapiScope::parse("USER").unwrap(), DpapiScope::User);
        assert!(DpapiScope::parse("planeta").is_err());
        assert_eq!(DpapiScope::default().as_str(), "machine");
    }

    #[cfg(windows)]
    #[test]
    fn roundtrip_machine_funciona_sem_admin() {
        let plain = b"chave-privada-de-teste-do-fio-0123456789";
        let sealed = protect(plain, DpapiScope::Machine, None).expect("proteger");
        assert_ne!(sealed.as_slice(), plain.as_slice());
        // O blob da DPAPI não contém o texto claro.
        assert!(!sealed.windows(plain.len()).any(|w| w == plain));
        let opened = unprotect(&sealed, DpapiScope::Machine, None).expect("desproteger");
        assert_eq!(opened.as_slice(), plain.as_slice());
    }

    #[cfg(windows)]
    #[test]
    fn roundtrip_user_funciona_no_proprio_perfil() {
        let plain = b"segredo-de-usuario";
        let sealed = protect(plain, DpapiScope::User, None).expect("proteger");
        let opened = unprotect(&sealed, DpapiScope::User, None).expect("desproteger");
        assert_eq!(opened.as_slice(), plain.as_slice());
    }

    #[cfg(windows)]
    #[test]
    fn entropia_errada_falha() {
        let plain = b"segredo";
        let sealed = protect(plain, DpapiScope::Machine, Some(b"fio-v1")).expect("proteger");
        let err = unprotect(&sealed, DpapiScope::Machine, Some(b"outra-entropia"));
        assert!(err.is_err(), "entropia diferente deveria falhar");
    }

    #[cfg(windows)]
    #[test]
    fn blob_adulterado_falha_sem_panico() {
        let plain = b"segredo";
        let mut sealed = protect(plain, DpapiScope::Machine, None).expect("proteger");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;
        assert!(unprotect(&sealed, DpapiScope::Machine, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn vazio_e_rejeitado() {
        assert!(protect(b"", DpapiScope::Machine, None).is_err());
        assert!(unprotect(b"", DpapiScope::Machine, None).is_err());
    }
}
