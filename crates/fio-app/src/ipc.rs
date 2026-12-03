//! Cliente do Named Pipe do serviço (`\\.\pipe\desjanjador-service-v1`).
//!
//! Protocolo: um objeto JSON por linha, com `id` de correlação — ver
//! [`fio_core::ipc`]. A regra de ouro aqui é **nunca bloquear a interface**:
//! todas as chamadas acontecem numa thread dedicada, que devolve o resultado
//! por um canal (`sink`). A thread da janela só enfileira pedidos.
//!
//! Se o pipe cai (serviço reiniciou), o próximo pedido reconecta sozinho.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;

use fio_core::ipc::{IpcError, Request, RequestEnvelope, ResponseEnvelope};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

/// Tempo máximo para conectar no pipe (millisegundos).
pub const CONNECT_TIMEOUT_MS: u32 = 1_500;

/// Tamanho máximo de uma resposta aceita (mesmo limite do serviço).
pub const MAX_RESPONSE_BYTES: usize = fio_core::ipc::MAX_LINE_BYTES;

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Mensagem amigável (pt-BR) para um código de erro do Win32.
pub fn friendly_message(code: u32) -> &'static str {
    match code {
        ERROR_FILE_NOT_FOUND => "Serviço do desjanjador não está rodando",
        ERROR_ACCESS_DENIED => "Sem permissão para falar com o serviço",
        ERROR_PIPE_BUSY => "O serviço do desjanjador está ocupado; tente novamente",
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA => {
            "A conexão com o serviço caiu"
        }
        ERROR_SEM_TIMEOUT => "O serviço do desjanjador não respondeu a tempo",
        _ => "Falha ao falar com o serviço do desjanjador",
    }
}

/// Converte um código do Win32 em `IpcError` pronto para a interface.
pub fn friendly_error(code: u32) -> IpcError {
    let message = friendly_message(code);
    let mut error = IpcError::new(&format!("win32_{code}"), message, true);
    error.required_version = None;
    error
}

/// Conector de baixo nível do pipe (API bloqueante, uso exclusivo da thread de
/// IPC).
pub struct PipeClient {
    handle: HANDLE,
    buffer: Vec<u8>,
}

impl PipeClient {
    /// Abre o pipe, esperando até `timeout_ms` se o serviço estiver ocupado.
    pub fn connect(timeout_ms: u32) -> Result<Self, IpcError> {
        let name = wide_null(fio_core::PIPE_NAME);
        let mut last_code = 0u32;
        for attempt in 0..2 {
            // SAFETY: `name` é UTF-16 terminado em NUL; os demais argumentos são
            // valores simples. O handle devolvido é fechado no `Drop`.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle,
                    buffer: Vec::with_capacity(8 * 1024),
                });
            }
            last_code = unsafe { GetLastError() };
            if last_code == ERROR_PIPE_BUSY && attempt == 0 {
                // SAFETY: `name` continua válido; o timeout é o argumento.
                unsafe {
                    WaitNamedPipeW(name.as_ptr(), timeout_ms);
                }
                continue;
            }
            break;
        }
        Err(friendly_error(last_code))
    }

    fn write_all(&self, bytes: &[u8]) -> Result<(), u32> {
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let mut written = 0u32;
            // SAFETY: `bytes` aponta para a parte não escrita; `written` é local;
            // o handle está aberto enquanto `self` vive.
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    bytes[written_total..].as_ptr(),
                    (bytes.len() - written_total) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            if written == 0 {
                return Err(ERROR_BROKEN_PIPE);
            }
            written_total += written as usize;
        }
        Ok(())
    }

    fn read_line(&mut self) -> Result<String, u32> {
        loop {
            if let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=position).collect();
                let text =
                    String::from_utf8_lossy(&line[..line.len().saturating_sub(1)]).to_string();
                if text.trim().is_empty() {
                    continue;
                }
                return Ok(text);
            }
            if self.buffer.len() > MAX_RESPONSE_BYTES {
                return Err(ERROR_NO_DATA);
            }
            let mut chunk = [0u8; 8192];
            let mut read = 0u32;
            // SAFETY: `chunk` é um buffer local do tamanho informado; `read`
            // recebe a contagem; o handle permanece aberto.
            let ok = unsafe {
                ReadFile(
                    self.handle,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            if read == 0 {
                return Err(ERROR_BROKEN_PIPE);
            }
            self.buffer.extend_from_slice(&chunk[..read as usize]);
        }
    }

    /// Envia um pedido e devolve a resposta correlacionada.
    pub fn request(&mut self, id: u64, request: &Request) -> Result<ResponseEnvelope, IpcError> {
        let line = RequestEnvelope::new(id, request.clone()).to_line();
        let raw = line.as_bytes();
        self.write_all(raw).map_err(friendly_error)?;
        let response_line = self.read_line().map_err(friendly_error)?;
        serde_json::from_str::<ResponseEnvelope>(&response_line).map_err(|err| {
            IpcError::new(
                "protocol",
                format!(
                    "resposta inválida do serviço: {}",
                    fio_core::sanitize::truncate(&err.to_string(), 120)
                ),
                true,
            )
        })
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: o handle foi criado em `connect` e é fechado uma única vez.
            unsafe {
                CloseHandle(self.handle);
            }
        }
        self.handle = INVALID_HANDLE_VALUE;
    }
}

/// Evento entregue à interface pela thread de IPC.
#[derive(Debug, Clone)]
pub enum IpcEvent {
    /// Resultado de um pedido.
    Response {
        request: Request,
        envelope: ResponseEnvelope,
    },
    /// Falha de transporte (serviço parado, pipe caiu, resposta inválida).
    Failed { request: Request, error: IpcError },
}

struct Job {
    id: u64,
    request: Request,
}

/// Alça usada pela interface para enfileirar pedidos.
#[derive(Debug, Clone)]
pub struct IpcSender {
    tx: Sender<Job>,
    next_id: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
}

impl IpcSender {
    /// Enfileira um pedido; devolve o `id` usado na correlação.
    pub fn request(&self, request: Request) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        if self.tx.send(Job { id, request }).is_ok() {
            self.pending.fetch_add(1, Ordering::Relaxed);
            id
        } else {
            0
        }
    }

    /// Pedidos ainda sem resposta (evita empilhar polling no serviço).
    pub fn pending(&self) -> u64 {
        self.pending.load(Ordering::Relaxed)
    }
}

/// Sobe a thread de IPC e devolve a alça para enfileirar pedidos.
///
/// `sink` recebe cada evento (a interface usa para atualizar o estado e
/// repintar). `debug` liga o log do tráfego JSON em stderr (`--debug-ipc`).
pub fn spawn<F>(debug: bool, sink: F) -> IpcSender
where
    F: Fn(IpcEvent) + Send + Sync + 'static,
{
    let (tx, rx): (Sender<Job>, Receiver<Job>) = mpsc::channel();
    let next_id = Arc::new(AtomicU64::new(0));
    let pending = Arc::new(AtomicU64::new(0));
    let connected = Arc::new(AtomicBool::new(false));
    let sink = Arc::new(sink);
    let pending_worker = Arc::clone(&pending);
    let connected_worker = Arc::clone(&connected);

    let spawned = std::thread::Builder::new()
        .name("desjanjador-ipc".into())
        .spawn(move || worker_loop(rx, sink, pending_worker, connected_worker, debug));

    if spawned.is_err() {
        tracing::error!("não foi possível iniciar a thread de IPC");
    }

    IpcSender {
        tx,
        next_id,
        pending,
    }
}

fn worker_loop<F>(
    rx: Receiver<Job>,
    sink: Arc<F>,
    pending: Arc<AtomicU64>,
    connected: Arc<AtomicBool>,
    debug: bool,
) where
    F: Fn(IpcEvent) + Send + Sync + 'static,
{
    let mut client: Option<PipeClient> = None;
    while let Ok(job) = rx.recv() {
        if client.is_none() {
            match PipeClient::connect(CONNECT_TIMEOUT_MS) {
                Ok(mut new_client) => {
                    let hello = Request::Hello {
                        build: fio_core::version::build_info(),
                        pid: std::process::id(),
                    };
                    if debug {
                        eprintln!("[ipc] -> Hello (pid {})", std::process::id());
                    }
                    match new_client.request(0, &hello) {
                        Ok(_) => {
                            connected.store(true, Ordering::Relaxed);
                            client = Some(new_client);
                        }
                        Err(error) => {
                            connected.store(false, Ordering::Relaxed);
                            pending.fetch_sub(1, Ordering::Relaxed);
                            sink(IpcEvent::Failed {
                                request: job.request,
                                error,
                            });
                            continue;
                        }
                    }
                }
                Err(error) => {
                    connected.store(false, Ordering::Relaxed);
                    pending.fetch_sub(1, Ordering::Relaxed);
                    sink(IpcEvent::Failed {
                        request: job.request,
                        error,
                    });
                    continue;
                }
            }
        }

        let Some(active) = client.as_mut() else {
            pending.fetch_sub(1, Ordering::Relaxed);
            continue;
        };
        if debug {
            if matches!(
                job.request,
                Request::ImportProfile { .. } | Request::ActivateProfile { .. }
            ) {
                eprintln!("[ipc] -> credencial de perfil omitida");
            } else {
                let line = RequestEnvelope::new(job.id, job.request.clone()).to_line();
                eprintln!("[ipc] -> {}", fio_core::sanitize::clean(line.trim_end()));
            }
        }
        match active.request(job.id, &job.request) {
            Ok(envelope) => {
                if debug {
                    let text = serde_json::to_string(&envelope).unwrap_or_default();
                    eprintln!("[ipc] <- {}", fio_core::sanitize::clean(&text));
                }
                sink(IpcEvent::Response {
                    request: job.request,
                    envelope,
                });
            }
            Err(error) => {
                client = None;
                connected.store(false, Ordering::Relaxed);
                sink(IpcEvent::Failed {
                    request: job.request,
                    error,
                });
            }
        }
        pending.fetch_sub(1, Ordering::Relaxed);
    }
    connected.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erros_viram_texto_amigavel() {
        assert_eq!(
            friendly_message(ERROR_FILE_NOT_FOUND),
            "Serviço do desjanjador não está rodando"
        );
        assert_eq!(
            friendly_message(ERROR_ACCESS_DENIED),
            "Sem permissão para falar com o serviço"
        );
        assert_eq!(
            friendly_message(ERROR_BROKEN_PIPE),
            "A conexão com o serviço caiu"
        );
        assert_eq!(
            friendly_message(ERROR_PIPE_NOT_CONNECTED),
            "A conexão com o serviço caiu"
        );
        assert!(friendly_message(1234).contains("Falha"));
    }

    #[test]
    fn erro_carrega_codigo_e_pode_repetir() {
        let error = friendly_error(ERROR_FILE_NOT_FOUND);
        assert_eq!(error.code, "win32_2");
        assert!(error.retryable);
        assert!(error.message.contains("não está rodando"));
    }

    #[test]
    fn sem_servico_a_conexao_falha_rapido() {
        // Sem serviço rodando (cenário dos testes), o connect devolve erro
        // amigável em vez de entrar em pânico ou travar.
        match PipeClient::connect(50) {
            Ok(_client) => { /* serviço presente: também é um resultado válido */ }
            Err(error) => {
                assert!(!error.message.is_empty());
                assert!(error.retryable);
            }
        }
    }

    #[test]
    fn nomes_wide_terminam_em_nul() {
        let wide = wide_null("desjanjador");
        let esperado: Vec<u16> = "desjanjador"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        assert_eq!(wide, esperado);
    }
}
