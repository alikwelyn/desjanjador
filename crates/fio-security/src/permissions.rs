//! Identidade, ACLs e "dono" da instalação.
//!
//! ## Responsabilidades
//!
//! * descobrir **quem** é o processo atual ([`current_user_sid`],
//!   [`current_user_name`], [`is_elevated`]) e **quem** é um cliente do IPC
//!   ([`process_user_sid`], [`process_token_groups`]);
//! * gerar o SDDL do named pipe ([`pipe_security_descriptor`]) e aplicá-lo em
//!   arquivos/diretórios ([`harden_file`], [`harden_dir`]);
//! * persistir o SID do dono em `%ProgramData%\desjanjador\owner.sid`
//!   ([`record_owner_sid`], [`read_owner_sid`]) — é esse SID que o serviço
//!   compara na autorização do IPC.
//!
//! ## SDDL do pipe
//!
//! ```text
//! D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)
//! ```
//!
//! `SY` = SYSTEM, `BA` = Administrators, ambos controle total; `IU` =
//! *Interactive Users* com `FILE_GENERIC_READ|FILE_GENERIC_WRITE`
//! (`0x12019b`). Não há `AN` (Anonymous) nem `NU` (Network): um cliente
//! remoto não abre o pipe. O `PIPE_REJECT_REMOTE_CLIENTS` do
//! `CreateNamedPipeW` é a segunda barreira.
//!
//! ## `harden_file` / `harden_dir`
//!
//! Reutilizam `ConvertStringSecurityDescriptorToSecurityDescriptorW` +
//! `SetNamedSecurityInfoW` com DACL protegida (`P`) contendo apenas `SY` e
//! `BA` com `FA`. A DACL **substitui** a herança: quem não é SYSTEM nem
//! Administrador deixa de ler `secrets.dat`. Em ambiente de desenvolvimento
//! não elevado a chamada pode falhar com "acesso negado" — nesse caso o cofre
//! registra o aviso em vez de mentir que endureceu.
//!
//! ## Limitações reais
//!
//! * `deny_network_access` é implementado como ACE de **negação** para o SID
//!   `NU` (Network, `S-1-5-2`) + rejeição de caminho UNC. O Windows não tem
//!   um bit de "arquivo local"; a negação de rede efetiva depende de o acesso
//!   remoto chegar como `NU`, o que é o caso de SMB.
//! * `is_elevated` reflete o token do processo atual; é `false` no serviço
//!   rodando como SYSTEM apenas se o token não tiver o grupo Administrators —
//!   por isso o serviço trata `SYSTEM` separadamente.

use fio_core::{FioError, FioResult};

/// SDDL do named pipe do serviço.
///
/// Somente SYSTEM e Administrators com controle total, usuários interativos
/// com leitura/escrita, nenhum SID de rede/anônimo.
pub const PIPE_SDDL: &str = "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";

/// DACL de arquivo/diretório: SYSTEM + Administrators com controle total.
pub const FILE_SDDL_HARDENED: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// SID de `NT AUTHORITY\SYSTEM`.
pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
/// SID de `BUILTIN\Administrators`.
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
/// SID de `BUILTIN\Users`.
pub const SID_USERS: &str = "S-1-5-32-545";

/// SDDL usado na criação do named pipe.
pub fn pipe_security_descriptor() -> String {
    PIPE_SDDL.to_string()
}

/// Endurecimento automático de DACL está ligado?
///
/// Testes, CI e o `--selftest` do serviço isolam os dados com `DESJANJADOR_DATA_DIR`.
/// Nesses casos não endurecemos a DACL automaticamente: um processo não
/// elevado perderia acesso ao próprio arquivo (é justamente o efeito
/// desejado em produção, onde quem grava é o `SYSTEM`). O endurecimento
/// explícito (`harden_file`/`harden_dir`) continua sempre disponível.
pub fn auto_hardening_enabled() -> bool {
    std::env::var_os("DESJANJADOR_DATA_DIR").is_none()
}

/// Caminho do arquivo que guarda o SID do dono da instalação.
pub fn owner_sid_path() -> std::path::PathBuf {
    fio_core::paths::program_data_dir().join(crate::OWNER_SID_FILE_NAME)
}

/// Grave o SID do dono em `owner.sid` (escrita atômica + DACL endurecida).
///
/// O arquivo contém apenas o SID em texto; nenhum dado de usuário além disso.
pub fn record_owner_sid(sid: &str) -> FioResult<()> {
    let sid = sid.trim();
    if !is_plausible_sid(sid) {
        return Err(FioError::NotAuthorized(format!(
            "SID inválido para registrar como dono: {}",
            fio_core::sanitize::truncate(sid, 32)
        )));
    }
    let path = owner_sid_path();
    if let Some(parent) = path.parent() {
        fio_core::paths::ensure_dir(parent)?;
    }
    let tmp = path.with_extension("sid.tmp");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(sid.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, &path)?;
    // Melhor esforço: se não der para endurecer agora, o SID ainda foi gravado.
    if auto_hardening_enabled() {
        if let Err(err) = harden_file(&path) {
            tracing::warn!(erro = %fio_core::sanitize::clean(&err.to_string()), "não foi possível endurecer owner.sid");
        }
    } else {
        tracing::debug!("endurecimento de DACL desativado (DESJANJADOR_DATA_DIR definido)");
    }
    Ok(())
}

/// Lê o SID do dono, se já registrado.
pub fn read_owner_sid() -> FioResult<Option<String>> {
    let path = owner_sid_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let sid = text.trim().to_string();
            if sid.is_empty() {
                Ok(None)
            } else if is_plausible_sid(&sid) {
                Ok(Some(sid))
            } else {
                Err(FioError::NotAuthorized(
                    "owner.sid contém um valor inválido".into(),
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// `true` quando o SID do cliente é administrativo (Administrators ou SYSTEM)
/// ou é exatamente o dono registrado.
pub fn is_authorized_client(client_sid: &str, groups: &[String], owner_sid: Option<&str>) -> bool {
    if client_sid.eq_ignore_ascii_case(SID_LOCAL_SYSTEM) {
        return true;
    }
    if let Some(owner) = owner_sid {
        if client_sid.eq_ignore_ascii_case(owner) {
            return true;
        }
    }
    groups
        .iter()
        .any(|g| g.eq_ignore_ascii_case(SID_ADMINISTRATORS))
}

/// Heurística de formato de SID (`S-1-...`, só dígitos e hífens).
pub fn is_plausible_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty() && sid.len() <= 184 && rest.chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// Caminho UNC (`\\servidor\share`)? Nada do desjanjador pode viver em rede.
pub fn is_network_path(path: impl AsRef<std::path::Path>) -> bool {
    let text = path.as_ref().to_string_lossy();
    text.starts_with(r"\\") && !text.starts_with(r"\\?\")
}

/// Rejeita caminhos de rede; devolve o caminho original quando local.
pub fn require_local_path(path: impl AsRef<std::path::Path>) -> FioResult<std::path::PathBuf> {
    let path = path.as_ref();
    if is_network_path(path) {
        return Err(FioError::Config(
            "o desjanjador não aceita caminhos de rede (UNC)".into(),
        ));
    }
    Ok(path.to_path_buf())
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win32::{from_wide_ptr, last_error, to_wide, win_error};
    use windows_sys::core::PWSTR;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetSecurityDescriptorDacl, GetTokenInformation,
        TokenGroups, TokenUser, WinBuiltinAdministratorsSid, ACL, DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken};
    use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

    /// `S-1-...` a partir de um PSID emprestado.
    ///
    /// # Safety
    ///
    /// `sid` deve ser um SID válido (de um token ou de um buffer do Windows).
    unsafe fn sid_to_string(sid: PSID) -> FioResult<String> {
        if sid.is_null() {
            return Err(FioError::Internal("SID nulo".into()));
        }
        let mut out: PWSTR = std::ptr::null_mut();
        // SAFETY: `sid` é válido por contrato; `out` é escrito pela API e
        // liberado com LocalFree logo abaixo.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut out) };
        if ok == 0 {
            return Err(win_error("não foi possível converter o SID", last_error()));
        }
        // SAFETY: `out` foi alocado por LocalAlloc, é NUL-terminated e só é
        // lido antes de ser liberado.
        unsafe {
            let text = from_wide_ptr(out);
            LocalFree(out as *mut core::ffi::c_void);
            Ok(text)
        }
    }

    /// # Safety
    ///
    /// `handle` deve ser um handle válido ou nulo.
    unsafe fn close_handle(handle: HANDLE) {
        if !handle.is_null() {
            // SAFETY: handle válido (ou nulo, já descartado acima).
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
        }
    }

    /// SID do usuário dono do token do processo.
    ///
    /// # Safety
    ///
    /// `token` deve ser um handle de token válido com `TOKEN_QUERY`.
    unsafe fn token_user_sid(token: HANDLE) -> FioResult<String> {
        let mut needed: u32 = 0;
        // SAFETY: primeira chamada só mede o buffer necessário (token válido,
        // saída nula é aceita pela API e devolve ERROR_INSUFFICIENT_BUFFER).
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(win_error(
                "não foi possível medir o token (TokenUser)",
                last_error(),
            ));
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: buffer dimensionado por `needed`; a API escreve até esse
        // tamanho e atualiza `needed` com o tamanho realmente usado.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut core::ffi::c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(win_error(
                "não foi possível ler o token (TokenUser)",
                last_error(),
            ));
        }
        // SAFETY: `buffer` contém um TOKEN_USER válido escrito pela API.
        let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        // SAFETY: `User.Sid` aponta para dentro do buffer, válido enquanto ele
        // existir.
        unsafe { sid_to_string(token_user.User.Sid) }
    }

    /// Lista de SIDs de grupo do token.
    ///
    /// # Safety
    ///
    /// `token` deve ser um handle de token válido com `TOKEN_QUERY`.
    unsafe fn token_groups(token: HANDLE) -> FioResult<Vec<String>> {
        let mut needed: u32 = 0;
        // SAFETY: idem `token_user_sid`.
        unsafe {
            GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: buffer dimensionado por `needed`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenGroups,
                buffer.as_mut_ptr() as *mut core::ffi::c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Ok(Vec::new());
        }
        // SAFETY: `buffer` contém um TOKEN_GROUPS válido escrito pela API.
        let groups = unsafe { &*(buffer.as_ptr() as *const TOKEN_GROUPS) };
        let count = groups.GroupCount as usize;
        let mut out = Vec::with_capacity(count);
        // SAFETY: `TOKEN_GROUPS.Groups` é um array flexível com `GroupCount`
        // elementos válidos dentro de `buffer`.
        let entries = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
        for entry in entries {
            // SAFETY: cada `Sid` aponta para dentro de `buffer`.
            if let Ok(sid) = unsafe { sid_to_string(entry.Sid) } {
                out.push(sid);
            }
        }
        Ok(out)
    }

    /// Cliente do IPC: abre o processo, lê token e devolve (SID, grupos).
    ///
    /// # Safety
    ///
    /// Nenhum parâmetro; abre handles próprios e os fecha.
    pub(super) fn process_identity(pid: u32) -> FioResult<(String, Vec<String>)> {
        if pid == 0 {
            return Err(FioError::NotAuthorized("PID do cliente inválido".into()));
        }
        // SAFETY: `OpenProcess` só precisa de um PID e devolve handle ou nulo.
        let process = unsafe {
            OpenProcess(
                windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if process.is_null() {
            return Err(win_error(
                "não foi possível abrir o processo do cliente",
                last_error(),
            ));
        }
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` é válido; `token` é fechado nos dois caminhos.
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        // SAFETY: handle aberto acima.
        unsafe { close_handle(process) };
        if ok == 0 {
            return Err(win_error(
                "não foi possível abrir o token do cliente",
                last_error(),
            ));
        }
        // SAFETY: `token` é válido até o close abaixo.
        let result = unsafe {
            let user = token_user_sid(token);
            let groups = token_groups(token).unwrap_or_default();
            match user {
                Ok(sid) => Ok((sid, groups)),
                Err(err) => Err(err),
            }
        };
        // SAFETY: handle aberto acima.
        unsafe { close_handle(token) };
        result
    }

    fn current_process_token() -> FioResult<HANDLE> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess devolve pseudo-handle válido.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(win_error(
                "não foi possível abrir o token do processo atual",
                last_error(),
            ));
        }
        Ok(token)
    }

    pub(super) fn current_user_sid() -> FioResult<String> {
        let token = current_process_token()?;
        // SAFETY: token válido até o close.
        let result = unsafe { token_user_sid(token) };
        // SAFETY: handle aberto acima.
        unsafe { close_handle(token) };
        result
    }

    pub(super) fn current_user_name() -> FioResult<String> {
        let mut size: u32 = 0;
        // SAFETY: primeira chamada mede o buffer (devolve 0 + ERROR_INSUFFICIENT_BUFFER).
        unsafe { GetUserNameW(std::ptr::null_mut(), &mut size) };
        if size == 0 {
            return Err(win_error(
                "não foi possível medir o nome do usuário",
                last_error(),
            ));
        }
        let mut buffer = vec![0u16; size as usize + 1];
        // SAFETY: buffer dimensionado por GetUserNameW.
        let ok = unsafe { GetUserNameW(buffer.as_mut_ptr(), &mut size) };
        if ok == 0 {
            return Err(win_error(
                "não foi possível ler o nome do usuário",
                last_error(),
            ));
        }
        // SAFETY: `buffer` foi preenchido por GetUserNameW como UTF-16 NUL-terminated.
        Ok(unsafe { from_wide_ptr(buffer.as_ptr()) })
    }

    pub(super) fn is_elevated() -> bool {
        let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: buffer do tamanho máximo de SID.
        let ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null_mut(),
                sid.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
            )
        };
        if ok == 0 {
            return false;
        }
        let mut is_member: i32 = 0;
        // SAFETY: `sid` é um SID válido; token nulo = token do processo atual.
        let ok = unsafe {
            CheckTokenMembership(
                std::ptr::null_mut(),
                sid.as_mut_ptr() as *mut core::ffi::c_void,
                &mut is_member,
            )
        };
        ok != 0 && is_member != 0
    }

    /// Troca a DACL do caminho pela DACL endurecida (SYSTEM+Administrators).
    pub(super) fn apply_hardened_dacl(path: &std::path::Path, is_dir: bool) -> FioResult<()> {
        let _ = is_dir;
        let wide_path = to_wide(&path.to_string_lossy());
        let sddl = to_wide(FILE_SDDL_HARDENED);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size: u32 = 0;
        // SAFETY: `sddl`/`sd` são válidos; `sd` é liberado abaixo.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 {
            return Err(win_error("SDDL inválido", last_error()));
        }
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: `sd` válido; `dacl` aponta para dentro de `sd`.
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            // SAFETY: `sd` alocado por LocalAlloc acima.
            unsafe { LocalFree(sd) };
            return Err(win_error("DACL inválida no SDDL", last_error()));
        }
        // SAFETY: `wide_path` é NUL-terminated e `dacl` vive dentro de `sd`,
        // que só é liberado depois da chamada.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        // SAFETY: `sd` alocado por LocalAlloc acima.
        unsafe { LocalFree(sd) };
        if status != ERROR_SUCCESS {
            return Err(win_error("não foi possível endurecer a DACL", status));
        }
        Ok(())
    }

    /// Verifica se o caminho tem exatamente a DACL endurecida (2 ACEs).
    pub(super) fn has_hardened_dacl(path: &std::path::Path) -> FioResult<bool> {
        let wide_path = to_wide(&path.to_string_lossy());
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: ponteiros de saída; `sd` liberado abaixo.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(win_error("não foi possível ler a DACL", status));
        }
        // SAFETY: `dacl` aponta para dentro de `sd`.
        let ace_count = unsafe {
            if dacl.is_null() {
                -1
            } else {
                (*dacl).AceCount as i64
            }
        };
        // SAFETY: `sd` alocado por GetNamedSecurityInfo.
        unsafe { LocalFree(sd) };
        Ok(ace_count == 2)
    }

    /// Restaura a DACL herdada (usado só em testes/limpeza).
    pub(super) fn restore_inherited_dacl(path: &std::path::Path) -> FioResult<()> {
        let wide_path = to_wide(&path.to_string_lossy());
        // SAFETY: passar DACL nula com UNPROTECTED_* restaura a herança.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(win_error(
                "não foi possível restaurar a DACL herdada",
                status,
            ));
        }
        Ok(())
    }

    /// Adiciona negação total ao SID de rede (`NU`, `S-1-5-2`).
    pub(super) fn deny_network_sid(path: &std::path::Path) -> FioResult<()> {
        let wide_path = to_wide(&path.to_string_lossy());
        let sddl = to_wide("D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(D;;FA;;;NU)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size: u32 = 0;
        // SAFETY: ponteiros válidos; `sd` liberado abaixo.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 {
            return Err(win_error("SDDL de negação de rede inválido", last_error()));
        }
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        // SAFETY: `sd` válido.
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 || dacl.is_null() {
            // SAFETY: `sd` alocado acima.
            unsafe { LocalFree(sd) };
            return Err(win_error("DACL de negação ausente", last_error()));
        }
        // SAFETY: `dacl` dentro de `sd`, liberado depois.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        // SAFETY: `sd` alocado acima.
        unsafe { LocalFree(sd) };
        if status != ERROR_SUCCESS {
            return Err(win_error("não foi possível negar acesso pela rede", status));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unsupported(what: &str) -> FioError {
        FioError::NotSupported(format!("{what} só existe no Windows"))
    }

    pub(super) fn process_identity(_pid: u32) -> FioResult<(String, Vec<String>)> {
        Err(unsupported("identidade de processo"))
    }

    pub(super) fn current_user_sid() -> FioResult<String> {
        Err(unsupported("SID do usuário"))
    }

    pub(super) fn current_user_name() -> FioResult<String> {
        Ok(std::env::var("USER").unwrap_or_else(|_| "desconhecido".into()))
    }

    pub(super) fn is_elevated() -> bool {
        false
    }

    pub(super) fn apply_hardened_dacl(_path: &std::path::Path, _is_dir: bool) -> FioResult<()> {
        Err(unsupported("DACL"))
    }

    pub(super) fn has_hardened_dacl(_path: &std::path::Path) -> FioResult<bool> {
        Ok(false)
    }

    pub(super) fn restore_inherited_dacl(_path: &std::path::Path) -> FioResult<()> {
        Ok(())
    }

    pub(super) fn deny_network_sid(_path: &std::path::Path) -> FioResult<()> {
        Err(unsupported("negação de rede"))
    }
}

/// SID do usuário dono do processo atual.
pub fn current_user_sid() -> FioResult<String> {
    imp::current_user_sid()
}

/// Nome do usuário do processo atual (`DOMÍNIO\usuário`).
pub fn current_user_name() -> FioResult<String> {
    imp::current_user_name()
}

/// O token atual tem o grupo `Administrators` habilitado?
pub fn is_elevated() -> bool {
    imp::is_elevated()
}

/// SID e grupos do processo `pid` (usado para autorizar o cliente do IPC).
pub fn process_identity(pid: u32) -> FioResult<(String, Vec<String>)> {
    imp::process_identity(pid)
}

/// SID do usuário dono do processo `pid`.
pub fn process_user_sid(pid: u32) -> FioResult<String> {
    imp::process_identity(pid).map(|(sid, _)| sid)
}

/// Grupos do token do processo `pid`.
pub fn process_token_groups(pid: u32) -> FioResult<Vec<String>> {
    imp::process_identity(pid).map(|(_, groups)| groups)
}

/// Aplica DACL `SYSTEM`+`Administrators` (controle total) em um arquivo.
///
/// Substitui a herança: nenhum outro principal mantém acesso. Falha com
/// "acesso negado" se o chamador não puder escrever a DACL.
pub fn harden_file(path: impl AsRef<std::path::Path>) -> FioResult<()> {
    let path = require_local_path(path)?;
    if !path.exists() {
        return Err(FioError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("arquivo inexistente: {}", path.display()),
        )));
    }
    imp::apply_hardened_dacl(&path, false)
}

/// Aplica DACL `SYSTEM`+`Administrators` em um diretório.
///
/// Diferente de [`harden_file`], mantém a herança para objetos novos
/// (`P` só no SDDL de arquivo); aqui usamos a mesma DACL para simplificar o
/// modelo: tudo que o serviço criar deve ser endurecido explicitamente.
pub fn harden_dir(path: impl AsRef<std::path::Path>) -> FioResult<()> {
    let path = require_local_path(path)?;
    if !path.is_dir() {
        return Err(FioError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("diretório inexistente: {}", path.display()),
        )));
    }
    imp::apply_hardened_dacl(&path, true)
}

/// Confere se o caminho já tem a DACL endurecida (2 ACEs: SY e BA).
pub fn is_hardened(path: impl AsRef<std::path::Path>) -> FioResult<bool> {
    imp::has_hardened_dacl(path.as_ref())
}

/// Restaura a DACL herdada do diretório pai (usado por testes e desinstalação).
pub fn restore_inherited_dacl(path: impl AsRef<std::path::Path>) -> FioResult<()> {
    imp::restore_inherited_dacl(path.as_ref())
}

/// Nega acesso ao SID de rede (`NU`) e recusa caminhos UNC.
///
/// Implementação real: DACL com ACE de negação para `S-1-5-2` mais checagem
/// de caminho UNC. Não existe API do Windows para "proibir acesso de rede" a
/// um arquivo local — o efeito prático é bloquear SMB/`\\servidor\share`.
pub fn deny_network_access(path: impl AsRef<std::path::Path>) -> FioResult<()> {
    let path = require_local_path(path)?;
    if !path.exists() {
        return Err(FioError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("caminho inexistente: {}", path.display()),
        )));
    }
    imp::deny_network_sid(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_do_pipe_tem_somente_sy_ba_iu_e_sem_rede() {
        let sddl = pipe_security_descriptor();
        assert!(sddl.contains(";;;SY"));
        assert!(sddl.contains(";;;BA"));
        assert!(sddl.contains(";;;IU"));
        assert!(!sddl.contains(";;;WD"), "não pode liberar Everyone");
        assert!(!sddl.contains(";;;AN"), "não pode liberar Anonymous");
        assert!(!sddl.contains(";;;NU"), "não pode liberar Network");
        assert_eq!(sddl, PIPE_SDDL);
    }

    #[test]
    fn sid_plausivel() {
        assert!(is_plausible_sid("S-1-5-21-1234-5678-90-1001"));
        assert!(is_plausible_sid("S-1-5-18"));
        assert!(!is_plausible_sid("S-1-"));
        assert!(!is_plausible_sid("administrador"));
        assert!(!is_plausible_sid("S-1-5-21; rm -rf"));
    }

    #[test]
    fn autorizacao_por_sid() {
        let owner = Some("S-1-5-21-1-2-3-1001");
        assert!(is_authorized_client("S-1-5-18", &[], owner));
        assert!(is_authorized_client("S-1-5-21-1-2-3-1001", &[], owner));
        assert!(is_authorized_client(
            "S-1-5-21-1-2-3-1002",
            &[SID_ADMINISTRATORS.to_string()],
            owner
        ));
        assert!(!is_authorized_client("S-1-5-21-1-2-3-1002", &[], owner));
        assert!(!is_authorized_client("S-1-5-21-1-2-3-1002", &[], None));
    }

    #[test]
    fn rede_e_rejeitada() {
        assert!(is_network_path(r"\\servidor\share\fio"));
        assert!(!is_network_path(r"\\?\C:\desjanjador"));
        assert!(!is_network_path(r"C:\ProgramData\desjanjador"));
        assert!(require_local_path(r"\\servidor\share").is_err());
        assert!(require_local_path(r"C:\desjanjador\a.txt").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn sid_e_nome_do_usuario_atual() {
        let sid = current_user_sid().expect("SID do usuário atual");
        assert!(is_plausible_sid(&sid), "SID inesperado: {sid}");
        let name = current_user_name().expect("nome do usuário");
        assert!(!name.is_empty());
        let (sid2, groups) = process_identity(std::process::id()).expect("identidade própria");
        assert_eq!(sid, sid2);
        // O processo sempre tem ao menos o grupo do usuário/Everyone.
        assert!(!groups.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn harden_file_troca_a_dacl_e_pode_ser_revertido() {
        let dir = std::env::temp_dir().join(format!("fio-sec-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("criar dir de teste");
        let file = dir.join("secrets-teste.dat");
        std::fs::write(&file, b"x").expect("criar arquivo");

        // O dono do arquivo sempre pode reescrever a DACL; se falhar aqui é
        // porque o ambiente não permite (documentado no relatório).
        harden_file(&file).expect("endurecer DACL de arquivo temporário");
        assert!(
            is_hardened(&file).expect("ler DACL"),
            "DACL deveria ter exatamente 2 ACEs após harden_file"
        );

        // Restaura a herança para poder apagar o arquivo no fim do teste.
        restore_inherited_dacl(&file).expect("restaurar DACL herdada");
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn owner_sid_roundtrip_em_diretorio_temporario() {
        let root = std::env::temp_dir().join(format!("fio-sec-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("criar dir");
        // `set_var` é inseguro no Rust 2024; aqui usamos 2021 e o teste roda
        // isolado do resto do crate por causa do diretório próprio.
        std::env::set_var("DESJANJADOR_DATA_DIR", &root);

        assert!(read_owner_sid()
            .expect("ler owner.sid inexistente")
            .is_none());
        let sid = current_user_sid().expect("sid");
        record_owner_sid(&sid).expect("gravar owner.sid");
        assert_eq!(
            read_owner_sid().expect("ler owner.sid").as_deref(),
            Some(sid.as_str())
        );
        assert!(record_owner_sid("lixo").is_err());

        std::env::remove_var("DESJANJADOR_DATA_DIR");
        let _ = std::fs::remove_dir_all(&root);
    }
}
