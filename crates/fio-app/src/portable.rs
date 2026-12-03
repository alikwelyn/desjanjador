use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use fio_core::ipc::{IpcResult, Request, Response, StatusReport};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, HWND, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, SHGetKnownFolderPath, ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDCANCEL, MB_ICONINFORMATION, MB_OK, MB_OKCANCEL, SW_HIDE,
};

use crate::ipc::PipeClient;

type Payload = (&'static [u8], &'static [u8], &'static str);
const PAYLOAD: Option<Payload> = include!(concat!(env!("OUT_DIR"), "/portable_payload.rs"));

pub fn embedded() -> bool {
    PAYLOAD.is_some()
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn notify(owner: HWND, message: &str) {
    // SAFETY: strings terminadas em NUL vivem até o retorno.
    unsafe {
        MessageBoxW(
            owner,
            wide(message).as_ptr(),
            wide("desjanjador").as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        )
    };
}

fn hello() -> Request {
    Request::Hello {
        build: fio_core::version::build_info(),
        pid: std::process::id(),
    }
}

fn call(client: &mut PipeClient, id: u64, request: &Request) -> Result<Response, String> {
    match client.request(id, request).map_err(|e| e.message)?.res {
        IpcResult::Ok(response) => Ok(response),
        IpcResult::Err(error) => Err(error.message),
    }
}

pub fn status() -> Result<Box<StatusReport>, String> {
    let mut client = PipeClient::connect(1000).map_err(|e| e.message)?;
    call(&mut client, 1, &hello())?;
    match call(&mut client, 2, &Request::Status)? {
        Response::Status(status) => Ok(status),
        _ => Err("Resposta inválida do serviço".into()),
    }
}

fn activate(code: String) -> Result<(), String> {
    fio_core::activation::invite_code(&code).map_err(|e| e.to_string())?;
    let mut client = PipeClient::connect(1500).map_err(|e| e.message)?;
    call(&mut client, 1, &hello())?;
    match call(&mut client, 2, &Request::ActivateProfile { code })? {
        Response::Accepted { .. } => Ok(()),
        _ => Err("O serviço não confirmou a ativação".into()),
    }
}

pub fn activate_stdin() -> Result<(), String> {
    let mut code = String::new();
    io::stdin()
        .take((fio_core::activation::MAX_CODE_BYTES + 3) as u64)
        .read_to_string(&mut code)
        .map_err(|_| "Não foi possível ler o código")?;
    activate(code)
}

pub fn clipboard_credential(owner: HWND) -> Result<Option<String>, String> {
    // SAFETY: strings NUL-terminated e HWND fornecido pela janela ou nulo.
    let answer = unsafe {
        MessageBoxW(owner,
            wide("Copie o código de ativação fornecido pelo administrador e clique em OK. O código é uma credencial pessoal.").as_ptr(),
            wide("Ativar desjanjador").as_ptr(), MB_OKCANCEL | MB_ICONINFORMATION)
    };
    if answer == IDCANCEL || answer == 0 {
        return Ok(None);
    }

    // SAFETY: a área de transferência fica aberta durante todo o acesso. O
    // tamanho do bloco limita a leitura e o aplicativo não toma posse do handle.
    let code = unsafe {
        if OpenClipboard(owner) == 0 {
            return Err("Área de transferência ocupada. Tente novamente.".into());
        }
        let handle = GetClipboardData(u32::from(CF_UNICODETEXT));
        let result = if handle.is_null() || GlobalSize(handle) > 16_384 {
            Err("Copie um código de ativação válido e tente novamente.".into())
        } else {
            let len = GlobalSize(handle) / 2;
            let ptr = GlobalLock(handle);
            if ptr.is_null() {
                Err("Não foi possível ler a área de transferência.".into())
            } else {
                let units = std::slice::from_raw_parts(ptr.cast::<u16>(), len);
                let end = units.iter().position(|&ch| ch == 0).unwrap_or(len);
                let text =
                    String::from_utf16(&units[..end]).map_err(|_| "Código inválido.".to_string());
                GlobalUnlock(handle);
                text
            }
        };
        CloseClipboard();
        result?
    };
    fio_core::activation::invite_code(&code).map_err(|e| e.to_string())?;
    Ok(Some(code))
}

pub fn first_run(initial: &StatusReport) -> Result<(), String> {
    let activated = initial
        .profile_id
        .as_deref()
        .and_then(|id| id.strip_prefix("pc-"))
        .is_some_and(|slot| slot.len() == 2 && matches!(slot.parse::<u8>(), Ok(1..=10)));
    if !activated {
        if let Some(code) = clipboard_credential(null_mut())? {
            activate(code)?;
            notify(
                null_mut(),
                "Perfil ativado. Clique em Conectar para iniciar o túnel.",
            );
        }
    }
    Ok(())
}

fn known_program_files() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

fn known_folder(folder: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    let mut dir = null_mut();
    // SAFETY: recebe uma string UTF-16 alocada pelo shell.
    if unsafe { SHGetKnownFolderPath(folder, 0, null_mut(), &mut dir) } < 0 || dir.is_null() {
        return Err(io::Error::other("Program Files indisponível"));
    }
    let path = unsafe {
        let len = (0..)
            .find(|&i| *dir.add(i) == 0)
            .expect("terminador da API");
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(dir, len)));
        CoTaskMemFree(dir.cast());
        path
    };
    Ok(path)
}

fn bootstrap_owner(data: &Path, owner: &str) -> io::Result<()> {
    if data != fio_core::paths::program_data_dir() {
        return Err(io::Error::other("Caminho de dados do serviço inválido"));
    }
    let path = wide(data);
    let sddl = wide("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut descriptor = null_mut();
    // SAFETY: o descritor é alocado pelo Windows e liberado após CreateDirectoryW.
    let created = unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = if CreateDirectoryW(path.as_ptr(), &attributes) != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        LocalFree(descriptor);
        result
    };
    if let Err(error) = created {
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
        let meta = fs::symlink_metadata(data)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("Diretório de dados existente inválido"));
        }
        let mut sid = null_mut();
        let mut security = null_mut();
        // SAFETY: os ponteiros de saída ficam válidos até liberar o descritor.
        let protected_owner = unsafe {
            let code = GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut security,
            );
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let trusted = IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0;
            LocalFree(security);
            trusted
        };
        if !protected_owner
            || !fio_security::permissions::is_hardened(data).map_err(io::Error::other)?
        {
            return Err(io::Error::other(
                "O diretório de dados existente não tem as permissões esperadas",
            ));
        }
    }
    match fio_security::read_owner_sid().map_err(io::Error::other)? {
        Some(existing) if !existing.eq_ignore_ascii_case(owner) => {
            Err(io::Error::other("Outro usuário é dono da instalação"))
        }
        Some(_) => Ok(()),
        None => fio_security::record_owner_sid(owner).map_err(io::Error::other),
    }
}

fn protected_dir(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                Ok(())
            } else {
                Err(io::Error::other("Diretório do runtime inválido"))
            }
        }
        Err(e) => Err(e),
    }
}

fn write_component(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(path);
                return Err(error);
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path)?;
            if meta.is_file()
                && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && meta.len() == bytes.len() as u64
                && fs::read(path)? == bytes
            {
                Ok(())
            } else {
                Err(io::Error::other(
                    "Componente portátil existente difere do pacote",
                ))
            }
        }
        Err(e) => Err(e),
    }
}

fn system_sc() -> io::Result<PathBuf> {
    let mut dir = [0u16; 260];
    // SAFETY: buffer de caracteres gravável com a capacidade informada.
    let len = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    if len == 0 || len >= dir.len() {
        return Err(io::Error::other("Diretório do sistema indisponível"));
    }
    Ok(PathBuf::from(OsString::from_wide(&dir[..len])).join("sc.exe"))
}

fn hidden_command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command
        .creation_flags(CREATE_NO_WINDOW)
        .env_remove("DESJANJADOR_DATA_DIR");
    if let Some(parent) = exe.parent() {
        command.current_dir(parent);
    }
    command
}

pub fn prepare(owner: &str) -> Result<(), String> {
    let (service, dll, _) = PAYLOAD.ok_or("Este executável não tem componentes portáteis")?;
    prepare_components(service, dll, owner)
        .map_err(|e| format!("Falha ao preparar o serviço portátil: {e}"))
}

fn prepare_components(service: &[u8], dll: &[u8], owner: &str) -> io::Result<()> {
    let sc = system_sc()?;
    let registered = hidden_command(&sc)
        .args(["query", fio_core::SERVICE_NAME])
        .output()?
        .status;
    if !registered.success() && registered.code() != Some(1060) {
        return Err(io::Error::other(
            "Não foi possível consultar o serviço do Windows",
        ));
    }
    let base = known_program_files()?.join("desjanjador-portable");
    let dir = base.join(env!("CARGO_PKG_VERSION"));
    let service_path = dir.join("desjanjador-service.exe");
    if !registered.success() {
        protected_dir(&base)?;
        protected_dir(&dir)?;
        write_component(&service_path, service)?;
        write_component(&dir.join("wireguard.dll"), dll)?;
        let data =
            known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData)?.join("desjanjador");
        bootstrap_owner(&data, owner)?;
        let installed = hidden_command(&service_path)
            .arg("--install-service")
            .output()?;
        if !installed.status.success() {
            return Err(io::Error::other("O registro do serviço falhou"));
        }
    } else {
        let registered_service = ServiceRegistration::open()?;
        let old_path = base.join("1.2.0").join("desjanjador-service.exe");
        let configured = registered_service.binary()?;
        if configured.eq_ignore_ascii_case(&format!("\"{}\"", old_path.display())) {
            if status().map_err(io::Error::other)?.state
                != fio_core::state::ConnectionState::Disconnected
            {
                return Err(io::Error::other("Desconecte o portátil antes de atualizar"));
            }
            protected_dir(&base)?;
            protected_dir(&dir)?;
            write_component(&service_path, service)?;
            write_component(&dir.join("wireguard.dll"), dll)?;
            registered_service.stop(&sc)?;
            if let Err(error) = registered_service
                .set_binary(&service_path)
                .and_then(|_| start_service(&sc))
            {
                registered_service.set_binary(&old_path)?;
                start_service(&sc)?;
                return Err(error);
            }
            return Ok(());
        }
    }
    start_service(&sc)
}

fn start_service(sc: &Path) -> io::Result<()> {
    let started = hidden_command(&sc)
        .args(["start", fio_core::SERVICE_NAME])
        .output()?
        .status;
    if !started.success() && started.code() != Some(1056) {
        return Err(io::Error::other("O serviço do Windows não iniciou"));
    }
    Ok(())
}

struct ServiceRegistration(windows_sys::Win32::System::Services::SC_HANDLE);

impl ServiceRegistration {
    fn open() -> io::Result<Self> {
        use windows_sys::Win32::System::Services::*;
        // SAFETY: a constante do serviço é UTF-16 terminada em NUL.
        unsafe {
            let manager = OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return Err(io::Error::last_os_error());
            }
            let service = OpenServiceW(
                manager,
                wide(fio_core::SERVICE_NAME).as_ptr(),
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG,
            );
            let result = if service.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(service))
            };
            CloseServiceHandle(manager);
            result
        }
    }

    fn binary(&self) -> io::Result<String> {
        use windows_sys::Win32::System::Services::*;
        let mut bytes = 0u32;
        // SAFETY: as duas chamadas da API calculam e preenchem um buffer alinhado.
        unsafe {
            QueryServiceConfigW(self.0, null_mut(), 0, &mut bytes);
            if bytes == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0u64; (bytes as usize).div_ceil(8)];
            let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            if QueryServiceConfigW(self.0, config, buffer.len() as u32 * 8, &mut bytes) == 0 {
                return Err(io::Error::last_os_error());
            }
            let path = (*config).lpBinaryPathName;
            let len = (0..)
                .find(|&i| *path.add(i) == 0)
                .expect("terminador do SCM");
            Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
                path, len,
            )))
        }
    }

    fn set_binary(&self, path: &Path) -> io::Result<()> {
        use windows_sys::Win32::System::Services::*;
        let name = wide(format!("\"{}\"", path.display()));
        // SAFETY: handle aberto e caminho UTF-16 válido. Os demais campos ficam intactos.
        if unsafe {
            ChangeServiceConfigW(
                self.0,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                name.as_ptr(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn stop(&self, sc: &Path) -> io::Result<()> {
        use windows_sys::Win32::System::Services::*;
        let outcome = hidden_command(sc)
            .args(["stop", fio_core::SERVICE_NAME])
            .output()?
            .status;
        if !outcome.success() && outcome.code() != Some(1062) {
            return Err(io::Error::other(
                "Não foi possível parar o serviço anterior",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut state = SERVICE_STATUS::default();
            // SAFETY: handle aberto e estrutura de saída inicializada.
            if unsafe { QueryServiceStatus(self.0, &mut state) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if state.dwCurrentState == SERVICE_STOPPED {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("O serviço anterior ainda não parou"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for ServiceRegistration {
    fn drop(&mut self) {
        // SAFETY: handle obtido em open e liberado uma vez.
        unsafe {
            windows_sys::Win32::System::Services::CloseServiceHandle(self.0);
        }
    }
}

pub fn ensure_service() -> Result<Box<StatusReport>, String> {
    if let Ok(status) = status() {
        if status.build.version != "1.2.0" || status.dry_run {
            return compatible(status);
        }
        if status.state != fio_core::state::ConnectionState::Disconnected {
            return Err("Desconecte o portátil 1.2.0 antes de atualizar.".into());
        }
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb = wide("runas");
    let path = wide(&exe);
    let owner = fio_security::current_user_sid().map_err(|e| e.to_string())?;
    let args = wide(format!("--prepare-portable {owner}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: path.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: strings válidas durante ShellExecuteExW. O handle retornado
    // pertence a esta função e é fechado depois de consultar o resultado.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err("A preparação do serviço precisa da autorização do Windows.".into());
        }
        let wait = WaitForSingleObject(info.hProcess, 45_000);
        let mut code = 1;
        let result = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        if wait != WAIT_OBJECT_0 || result == 0 || code != 0 {
            return Err("Não foi possível preparar o serviço portátil do Windows.".into());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(status) = status() {
            return compatible(status);
        }
        if Instant::now() >= deadline {
            return Err("O serviço do Windows não ficou disponível.".into());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn compatible(status: Box<StatusReport>) -> Result<Box<StatusReport>, String> {
    if status.build.version != env!("CARGO_PKG_VERSION") || status.dry_run {
        return Err("Há outra versão do serviço em execução. Desinstale a versão anterior antes de abrir o portátil.".into());
    }
    Ok(status)
}

pub fn licenses() {
    print!(
        "{}\n{}",
        include_str!("../../../LICENSE"),
        include_str!("../../../THIRD_PARTY_NOTICES.md")
    );
    if let Some((_, _, license)) = PAYLOAD {
        print!("\n{license}");
    }
}
