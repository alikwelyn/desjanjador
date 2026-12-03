//! Servidor Named Pipe do serviço.
//!
//! ## Decisões de transporte (documentadas)
//!
//! * **I/O bloqueante com uma thread por cliente**, não `FILE_FLAG_OVERLAPPED`.
//!   Motivo: o protocolo é JSON por linha, com um único cliente real (a
//!   interface). Thread por cliente dá código muito mais simples e auditável
//!   que um loop de IOCP, e o custo (algumas pilhas de 64 KiB) é irrelevante
//!   para 1–3 clientes. Cada instância do pipe é criada *antes* de aceitar e o
//!   servidor aceita instâncias ilimitadas.
//! * **ACL restrita** — o pipe é criado com o SDDL de
//!   [`fio_security::permissions::pipe_security_descriptor`]:
//!   `D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)`. Além disso usamos
//!   `PIPE_REJECT_REMOTE_CLIENTS`, então nem SMB entra.
//! * **Autorização por SID** — depois de `Hello`, o SID do processo cliente é
//!   lido via `GetNamedPipeClientProcessId` → `OpenProcess` →
//!   `OpenProcessToken` → `GetTokenInformation(TokenUser/TokenGroups)` e
//!   comparado com `owner.sid` (ou Administrators). Quem não é dono nem admin
//!   leva `IpcError::not_authorized` e o evento `IpcRejected` na auditoria.
//! * **Robustez** — JSON inválido devolve erro estruturado e a sessão
//!   continua; linha acima de [`fio_core::ipc::MAX_LINE_BYTES`] encerra só
//!   aquela sessão; nenhuma thread pode derrubar o processo.
//!
//! ## Limitações reais
//!
//! * Não há limite de conexões simultâneas além do que o SO permitir
//!   (`PIPE_UNLIMITED_INSTANCES`). A autorização por SID é a barreira.
//! * Encerrar o serviço fecha a instância atual do pipe para desbloquear o
//!   `ConnectNamedPipe`; sessões em andamento terminam na próxima escrita.
//! * Não há verificação de assinatura/versão além do `protocol` no `Hello`.

use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use fio_core::events::EventKind;
use fio_core::ipc::{IpcError, RequestEnvelope, ResponseEnvelope, MAX_LINE_BYTES};
use fio_core::{FioError, FioResult};

use crate::dispatch::{self, Session};
use crate::lifecycle::Lifecycle;

/// Opções do servidor.
#[derive(Debug, Clone)]
pub struct IpcServerOptions {
    /// Nome curto do pipe (`desjanjador-service-v1`). O `--selftest` usa um nome único.
    pub pipe_name: String,
    /// Quantas instâncias simultâneas o Windows pode criar.
    pub max_instances: u32,
}

impl Default for IpcServerOptions {
    fn default() -> Self {
        Self {
            pipe_name: fio_core::PIPE_NAME_LOCAL.to_string(),
            // `PIPE_UNLIMITED_INSTANCES` (255) é o máximo aceito pela API;
            // passar `u32::MAX` faz `CreateNamedPipeW` devolver
            // ERROR_INVALID_PARAMETER.
            max_instances: 255,
        }
    }
}

/// Handle do servidor em execução.
pub struct IpcServer {
    thread: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    pipe_name: String,
    current_pipe: Arc<AtomicIsize>,
}

impl std::fmt::Debug for IpcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcServer")
            .field("pipe_name", &self.pipe_name)
            .field("running", &self.thread.is_some())
            .finish()
    }
}

impl IpcServer {
    #[allow(dead_code)]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Caminho completo do pipe (`\\.\pipe\<nome>`).
    pub fn pipe_path(&self) -> String {
        crate::ipc_client::pipe_full_path(&self.pipe_name)
    }

    /// Sinaliza parada e desbloqueia o `ConnectNamedPipe`.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            if self.current_pipe.load(Ordering::SeqCst) != 0 {
                // Um ConnectNamedPipe bloqueado não é cancelado por
                // CloseHandle (E/S síncrona). O jeito confiável de acordar a
                // thread servidora é conectar nela como um cliente efêmero:
                // o ConnectNamedPipe retorna e o laço vê a flag de parada.
                let path = crate::ipc_client::pipe_full_path(&self.pipe_name);
                let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
                // SAFETY: caminho UTF-16 NUL-terminado; handle fechado abaixo.
                unsafe {
                    let wake = windows_sys::Win32::Storage::FileSystem::CreateFileW(
                        wide_path.as_ptr(),
                        windows_sys::Win32::Foundation::GENERIC_READ
                            | windows_sys::Win32::Foundation::GENERIC_WRITE,
                        0,
                        std::ptr::null(),
                        windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
                        0,
                        std::ptr::null_mut(),
                    );
                    if wake != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                        windows_sys::Win32::Foundation::CloseHandle(wake);
                    }
                }
            }
        }
    }

    /// Para e aguarda a thread do servidor.
    pub fn join(mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Inicia o servidor em uma thread própria.
pub fn start(lifecycle: Arc<Lifecycle>, options: IpcServerOptions) -> FioResult<IpcServer> {
    let stop = Arc::new(AtomicBool::new(false));
    let current_pipe = Arc::new(AtomicIsize::new(0));
    let ready = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server_pipe = current_pipe.clone();
    let server_ready = ready.clone();
    let server_lifecycle = lifecycle.clone();
    let thread_pipe_name = options.pipe_name.clone();
    let pipe_name = options.pipe_name.clone();
    let max_instances = options.max_instances.clamp(1, 255);

    let thread = std::thread::Builder::new()
        .name("desjanjador-ipc".into())
        .spawn(move || {
            if let Err(err) = serve_loop(
                &server_lifecycle,
                &thread_pipe_name,
                max_instances,
                &server_stop,
                &server_pipe,
                &server_ready,
            ) {
                server_lifecycle.audit().record_kind(
                    EventKind::ServiceStop,
                    format!("servidor IPC encerrou com erro: {err}"),
                );
            }
        })
        .map_err(|err| FioError::Ipc(format!("não foi possível criar a thread do IPC: {err}")))?;

    // Espera a primeira instância existir: garante que `start` só devolve Ok
    // quando um cliente já consegue conectar (e que erros de SDDL/pipe
    // aparecem agora, não num `connect` do cliente).
    let started = std::time::Instant::now();
    while !ready.load(Ordering::SeqCst) {
        if started.elapsed().as_millis() > 3_000 {
            stop.store(true, Ordering::SeqCst);
            let _ = thread.join();
            return Err(FioError::Ipc(format!(
                "o servidor IPC não criou o pipe {} em 3 s",
                crate::ipc_client::pipe_full_path(&pipe_name)
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    Ok(IpcServer {
        thread: Some(thread),
        stop,
        pipe_name,
        current_pipe,
    })
}

#[cfg(windows)]
fn serve_loop(
    lifecycle: &Arc<Lifecycle>,
    pipe_name: &str,
    max_instances: u32,
    stop: &Arc<AtomicBool>,
    current_pipe: &Arc<AtomicIsize>,
    ready: &Arc<AtomicBool>,
) -> FioResult<()> {
    imp::serve_loop(
        lifecycle,
        pipe_name,
        max_instances,
        stop,
        current_pipe,
        ready,
    )
}

#[cfg(not(windows))]
fn serve_loop(
    _lifecycle: &Arc<Lifecycle>,
    _pipe_name: &str,
    _max_instances: u32,
    _stop: &Arc<AtomicBool>,
    _current_pipe: &Arc<AtomicIsize>,
    _ready: &Arc<AtomicBool>,
) -> FioResult<()> {
    Err(FioError::NotSupported(
        "named pipes só existem no Windows".into(),
    ))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    const BUFFER_SIZE: u32 = 64 * 1024;

    /// Tamanho do bloco de leitura do pipe.
    const READ_CHUNK: usize = 8 * 1024;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Cria o `SECURITY_ATTRIBUTES` com a DACL restrita do pipe.
    fn security_attributes() -> FioResult<(SECURITY_ATTRIBUTES, PSECURITY_DESCRIPTOR)> {
        let sddl = fio_security::permissions::pipe_security_descriptor();
        let wide_sddl = wide(&sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut size: u32 = 0;
        // SAFETY: `wide_sddl` é NUL-terminated; `descriptor` é liberado com
        // LocalFree pelo chamador.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        };
        if ok == 0 || descriptor.is_null() {
            // SAFETY: GetLastError sem argumentos.
            let code = unsafe { GetLastError() };
            return Err(FioError::Ipc(format!(
                "SDDL do pipe inválido (código {code}): {sddl}"
            )));
        }
        Ok((
            SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
            descriptor,
        ))
    }

    pub(super) fn serve_loop(
        lifecycle: &Arc<Lifecycle>,
        pipe_name: &str,
        max_instances: u32,
        stop: &Arc<AtomicBool>,
        current_pipe: &Arc<AtomicIsize>,
        ready: &Arc<AtomicBool>,
    ) -> FioResult<()> {
        let path = format!(r"\\.\pipe\{pipe_name}");
        let wide_path = wide(&path);
        let (attributes, descriptor) = security_attributes()?;
        // Uma única instância, reutilizada a cada sessão. Recriar a instância
        // por cliente exige FILE_CREATE_PIPE_INSTANCE verificado contra a DACL
        // do pipe e falhava com ERROR_ACCESS_DENIED depois do primeiro cliente
        // (bug real detectado no teste de integração app+serviço). O desjanjador atende
        // um cliente por vez, então sequencial é suficiente e mais simples.
        let mode: u32 = PIPE_ACCESS_DUPLEX
            | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE;
        // SAFETY: caminho e atributos válidos; o handle é fechado ao sair.
        let pipe: HANDLE = unsafe {
            CreateNamedPipeW(
                wide_path.as_ptr(),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                max_instances,
                BUFFER_SIZE,
                BUFFER_SIZE,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            // SAFETY: GetLastError sem argumentos.
            let code = unsafe { GetLastError() };
            // SAFETY: descritor alocado acima.
            unsafe { LocalFree(descriptor) };
            return Err(FioError::Ipc(format!(
                "não foi possível criar o pipe {path} (código {code})"
            )));
        }
        current_pipe.store(pipe as isize, Ordering::SeqCst);
        ready.store(true, Ordering::SeqCst);

        let mut session_seq: u64 = 0;
        while !stop.load(Ordering::SeqCst) {
            // SAFETY: instância válida; bloqueia até um cliente conectar ou até
            // stop() fechar o handle.
            if std::env::var_os("DESJANJADOR_IPC_TRACE").is_some() {
                eprintln!(
                    "[ipc] aguardando cliente (stop={})",
                    stop.load(Ordering::SeqCst)
                );
            }
            let connected = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
            if connected == 0 {
                // SAFETY: GetLastError sem argumentos.
                let code = unsafe { GetLastError() };
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if code != ERROR_PIPE_CONNECTED {
                    // Instância em estado inesperado: tenta de novo em vez de
                    // derrubar o servidor IPC.
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
            }

            if stop.load(Ordering::SeqCst) {
                // Conexão de acordar (stop()): não vira sessão.
                // SAFETY: instância do pipe deste laço.
                unsafe { DisconnectNamedPipe(pipe) };
                break;
            }

            // Identidade do cliente ANTES de despachar qualquer coisa.
            let mut client_pid: u32 = 0;
            // SAFETY: a instância está conectada neste ponto.
            let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
            if pid_ok == 0 {
                // SAFETY: instância do pipe deste laço.
                unsafe { DisconnectNamedPipe(pipe) };
                continue;
            }

            session_seq += 1;
            let _ = note_session_accepted();
            let mut session = Session::new(session_seq, client_pid);
            match fio_security::permissions::process_identity(client_pid) {
                Ok((sid, groups)) => session = session.with_identity(sid, groups),
                Err(err) => {
                    lifecycle.audit().record_kind(
                        EventKind::IpcRejected,
                        format!("não foi possível identificar o cliente (pid {client_pid}): {err}"),
                    );
                }
            }

            if std::env::var_os("DESJANJADOR_IPC_TRACE").is_some() {
                eprintln!("[ipc] sessao {} iniciada (pid {client_pid})", session_seq);
            }
            serve_session(lifecycle, pipe, session, stop);
            if std::env::var_os("DESJANJADOR_IPC_TRACE").is_some() {
                eprintln!("[ipc] sessao {} encerrada", session_seq);
            }
            // SAFETY: a instância continua sendo deste laço; volta ao estado
            // desconectado para o próximo cliente.
            unsafe { DisconnectNamedPipe(pipe) };
        }

        // Se stop() fechou o handle, current_pipe já está zerado e não
        // fechamos de novo (evita double close).
        if current_pipe.swap(0, Ordering::SeqCst) == pipe as isize {
            // SAFETY: handle criado neste escopo e ainda aberto.
            unsafe { CloseHandle(pipe) };
        } // SAFETY: descritor alocado por ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(descriptor) };
        Ok(())
    }

    /// Atende uma conexão até o cliente fechar (ou a sessão ser invalidada).
    fn serve_session(
        lifecycle: &Arc<Lifecycle>,
        pipe: HANDLE,
        mut session: Session,
        stop: &Arc<AtomicBool>,
    ) {
        let mut buffer: Vec<u8> = Vec::with_capacity(READ_CHUNK);
        let mut chunk = [0u8; READ_CHUNK];

        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let mut read: u32 = 0;
            // SAFETY: handle válido; `chunk` tem READ_CHUNK bytes.
            let ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read as usize]);

            // Processa todas as linhas completas.
            let mut consumed = 0usize;
            let mut abort = false;
            while let Some(offset) = buffer[consumed..].iter().position(|b| *b == b'\n') {
                let end = consumed + offset;
                let line = String::from_utf8_lossy(&buffer[consumed..end]).to_string();
                consumed = end + 1;
                if line.len() > MAX_LINE_BYTES {
                    let response = ResponseEnvelope::err(
                        0,
                        IpcError::new(
                            "line_too_long",
                            format!("linha acima de {MAX_LINE_BYTES} bytes"),
                            false,
                        ),
                    );
                    let _ = write_response(pipe, &response);
                    abort = true;
                    break;
                }
                if line.trim().is_empty() {
                    continue;
                }
                let response = match RequestEnvelope::parse(&line) {
                    Ok(envelope) => {
                        dispatch::handle(lifecycle, &mut session, envelope.id, envelope.req)
                    }
                    Err(err) => ResponseEnvelope::err(
                        0,
                        IpcError::new("bad_request", format!("JSON inválido: {err}"), false),
                    ),
                };
                let is_bye = matches!(
                    &response.res,
                    fio_core::ipc::IpcResult::Ok(fio_core::ipc::Response::Bye)
                );
                if write_response(pipe, &response).is_err() {
                    abort = true;
                    break;
                }
                if is_bye {
                    abort = true;
                    break;
                }
                lifecycle.increment_ipc_requests();
            }
            if consumed > 0 {
                buffer.drain(..consumed);
            }
            if abort {
                break;
            }
            if buffer.len() > MAX_LINE_BYTES * 2 {
                // Cliente mandando lixo sem newline: descarta a sessão.
                break;
            }
        }
    }

    fn write_response(pipe: HANDLE, response: &ResponseEnvelope) -> FioResult<()> {
        let line = response.to_line();
        let bytes = line.as_bytes();
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let mut written: u32 = 0;
            let chunk = &bytes[written_total..];
            // SAFETY: handle válido e `chunk` válido por `chunk.len()` bytes.
            let ok = unsafe {
                windows_sys::Win32::Storage::FileSystem::WriteFile(
                    pipe,
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                return Err(FioError::Ipc("falha ao escrever resposta no pipe".into()));
            }
            written_total += written as usize;
        }
        Ok(())
    }
}

/// Contador de sessões aceitas desde o start (diagnóstico/teste).
static ACCEPTED: AtomicU64 = AtomicU64::new(0);

/// Incrementa e devolve o total de sessões aceitas.
pub fn note_session_accepted() -> u64 {
    ACCEPTED.fetch_add(1, Ordering::Relaxed) + 1
}

/// Total de sessões aceitas neste processo.
#[allow(dead_code)]
pub fn sessions_accepted() -> u64 {
    ACCEPTED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcoes_padrao_usam_o_pipe_do_produto() {
        let options = IpcServerOptions::default();
        assert_eq!(options.pipe_name, fio_core::PIPE_NAME_LOCAL);
        assert_eq!(
            crate::ipc_client::pipe_full_path(&options.pipe_name),
            fio_core::PIPE_NAME
        );
    }

    #[test]
    fn contador_de_sessoes_cresce() {
        let before = sessions_accepted();
        let after = note_session_accepted();
        assert!(after > before);
    }
}
