//! Cliente IPC mínimo — o mesmo protocolo que o `desjanjador.exe` usa.
//!
//! Existe para o `--selftest` provar o caminho completo (pipe → serviço →
//! lifecycle → rede simulada) **sem depender da interface gráfica**. Também
//! serve de referência de protocolo para quem for implementar o cliente da UI.
//!
//! Protocolo: Named Pipe `\\.\pipe\<nome>`, JSON por linha (`\n`), cada
//! requisição carrega um `id` que a resposta ecoa.
//!
//! ## Limitações reais
//!
//! * I/O bloqueante (`ReadFile`/`WriteFile`) com timeout do próprio pipe —
//!   suficiente para o autoteste; não é um cliente assíncrono.
//! * Não faz retry de reconexão durante uma sessão: se o serviço cair, a
//!   próxima escrita falha com erro claro.
//! * O cliente não valida o SID do servidor (não há impersonation no lado
//!   cliente). Quem garante a identidade do outro lado é a ACL do pipe,
//!   aplicada no servidor.

use fio_core::ipc::{Request, RequestEnvelope, ResponseEnvelope, MAX_LINE_BYTES};
use fio_core::{FioError, FioResult};

/// Nome completo do pipe a partir do nome curto (`desjanjador-service-v1`).
pub fn pipe_full_path(name: &str) -> String {
    if name.starts_with(r"\\") {
        name.to_string()
    } else {
        format!(r"\\.\pipe\{name}")
    }
}

impl IpcClient {
    /// Conecta ao pipe padrão do serviço.
    #[allow(dead_code)]
    pub fn connect() -> FioResult<Self> {
        Self::connect_named(fio_core::PIPE_NAME_LOCAL)
    }

    /// Conecta a um pipe pelo nome curto.
    #[allow(dead_code)]
    pub fn connect_named(name: &str) -> FioResult<Self> {
        Self::connect_path(&pipe_full_path(name))
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn win_error(context: &str, code: u32) -> FioError {
        FioError::Ipc(format!("{context}: código Win32 {code}"))
    }

    /// Cliente bloqueante de um named pipe duplex.
    #[derive(Debug)]
    pub struct Client {
        handle: HANDLE,
        buffer: Vec<u8>,
        next_id: u64,
    }

    impl Drop for Client {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: handle aberto por CreateFileW e usado só aqui.
                unsafe { CloseHandle(self.handle) };
            }
        }
    }

    impl Client {
        /// Abre o pipe, esperando até `wait_ms` se ele estiver ocupado.
        pub fn open(path: &str, wait_ms: u32) -> FioResult<Self> {
            let wide_path = wide(path);
            // SAFETY: `wide_path` é NUL-terminated; handle validado abaixo.
            let mut handle = unsafe {
                CreateFileW(
                    wide_path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                // SAFETY: GetLastError não recebe argumentos.
                let code = unsafe { GetLastError() };
                if code == ERROR_PIPE_BUSY {
                    // SAFETY: nome válido e timeout em ms.
                    let ok = unsafe { WaitNamedPipeW(wide_path.as_ptr(), wait_ms) };
                    if ok == 0 {
                        return Err(win_error("pipe ocupado e a espera expirou", code));
                    }
                    // SAFETY: idem acima.
                    handle = unsafe {
                        CreateFileW(
                            wide_path.as_ptr(),
                            GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            std::ptr::null(),
                            OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL,
                            std::ptr::null_mut(),
                        )
                    };
                }
                if handle == INVALID_HANDLE_VALUE {
                    return Err(win_error(
                        &format!("não foi possível abrir o pipe {path} (o serviço está rodando?)"),
                        code,
                    ));
                }
            }
            Ok(Self {
                handle,
                buffer: Vec::with_capacity(4096),
                next_id: 1,
            })
        }

        fn write_all(&mut self, bytes: &[u8]) -> FioResult<()> {
            let mut offset = 0usize;
            while offset < bytes.len() {
                let chunk = &bytes[offset..];
                let mut written: u32 = 0;
                // SAFETY: handle válido; `chunk` válido por `chunk.len()` bytes.
                let ok = unsafe {
                    WriteFile(
                        self.handle,
                        chunk.as_ptr(),
                        chunk.len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    // SAFETY: GetLastError sem argumentos.
                    let code = unsafe { GetLastError() };
                    return Err(win_error("falha ao escrever no pipe", code));
                }
                offset += written as usize;
            }
            Ok(())
        }

        /// Lê até encontrar uma linha completa (`\n`).
        fn read_line(&mut self) -> FioResult<String> {
            loop {
                if let Some(position) = self.buffer.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = self.buffer.drain(..=position).collect();
                    let text = String::from_utf8_lossy(&line[..line.len() - 1]).to_string();
                    return Ok(text);
                }
                if self.buffer.len() > MAX_LINE_BYTES {
                    return Err(FioError::Ipc(
                        "resposta do serviço excedeu o limite de linha".into(),
                    ));
                }
                let mut chunk = [0u8; 8192];
                let mut read: u32 = 0;
                // SAFETY: handle válido e buffer de 8 KiB.
                let ok = unsafe {
                    ReadFile(
                        self.handle,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    // SAFETY: GetLastError sem argumentos.
                    let code = unsafe { GetLastError() };
                    return Err(win_error("pipe fechado pelo serviço", code));
                }
                self.buffer.extend_from_slice(&chunk[..read as usize]);
            }
        }

        /// Envia uma requisição e espera a resposta correspondente.
        pub fn call(&mut self, request: Request) -> FioResult<ResponseEnvelope> {
            let id = self.next_id;
            self.next_id += 1;
            let line = RequestEnvelope::new(id, request).to_line();
            self.write_all(line.as_bytes())?;
            let response_line = self.read_line()?;
            match serde_json::from_str::<ResponseEnvelope>(&response_line) {
                Ok(envelope) => Ok(envelope),
                Err(err) => Err(FioError::Ipc(format!(
                    "resposta inválida do serviço: {err}"
                ))),
            }
        }

        /// Envia um Hello com os metadados de build e o PID do processo.
        #[allow(dead_code)]
        pub fn hello(&mut self) -> FioResult<ResponseEnvelope> {
            self.call(Request::Hello {
                build: fio_core::version::build_info(),
                pid: std::process::id(),
            })
        }

        /// Fecha explicitamente (o Drop faria o mesmo).
        #[allow(dead_code)]
        pub fn close(self) {}
    }
}

#[cfg(windows)]
pub use imp::Client as IpcClient;

#[cfg(not(windows))]
mod imp_stub {
    use super::*;

    /// Cliente inexistente em alvos não-Windows.
    #[derive(Debug)]
    pub struct Client;

    impl Client {
        pub fn open(_path: &str, _wait_ms: u32) -> FioResult<Self> {
            Err(FioError::NotSupported(
                "named pipes só existem no Windows".into(),
            ))
        }

        pub fn call(&mut self, _request: Request) -> FioResult<ResponseEnvelope> {
            Err(FioError::NotSupported("IPC só existe no Windows".into()))
        }

        pub fn hello(&mut self) -> FioResult<ResponseEnvelope> {
            self.call(Request::Ping)
        }

        pub fn close(self) {}
    }
}

#[cfg(not(windows))]
pub use imp_stub::Client as IpcClient;

impl IpcClient {
    /// Conecta a um pipe pelo caminho completo.
    #[allow(dead_code)]
    pub fn connect_path(path: &str) -> FioResult<Self> {
        Self::connect_path_with_timeout(path, 5_000)
    }

    /// Conecta com espera explícita (ms).
    pub fn connect_path_with_timeout(path: &str, wait_ms: u32) -> FioResult<Self> {
        #[cfg(windows)]
        {
            imp::Client::open(path, wait_ms)
        }
        #[cfg(not(windows))]
        {
            let _ = (path, wait_ms);
            imp_stub::Client::open(path, wait_ms)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caminho_do_pipe_e_montado() {
        assert_eq!(
            pipe_full_path("desjanjador-service-v1"),
            r"\\.\pipe\desjanjador-service-v1"
        );
        // Caminho já completo não é duplicado.
        assert_eq!(pipe_full_path(r"\\.\pipe\outro"), r"\\.\pipe\outro");
    }

    #[cfg(windows)]
    #[test]
    fn conectar_em_pipe_inexistente_falha_sem_panic() {
        let err = IpcClient::connect_path_with_timeout(r"\\.\pipe\fio-nao-existe-em-teste", 100)
            .unwrap_err();
        assert!(matches!(err, FioError::Ipc(_)));
    }

    /// Formato exato de cada requisição no fio.
    ///
    /// Documenta o protocolo para quem for implementar o cliente da interface e
    /// protege contra mudança acidental na serialização do `fio-core`.
    #[test]
    fn formato_de_cada_requisicao_no_fio() {
        use fio_core::ipc::{Request, RequestEnvelope};

        let cases: Vec<(Request, &str)> = vec![
            (Request::Ping, r#"{"id":1,"req":{"req":"ping"}}"#),
            (Request::Status, r#"{"id":1,"req":{"req":"status"}}"#),
            (
                Request::Disconnect,
                r#"{"id":1,"req":{"req":"disconnect"}}"#,
            ),
            (Request::Recover, r#"{"id":1,"req":{"req":"recover"}}"#),
            (
                Request::UpdateApply,
                r#"{"id":1,"req":{"req":"update_apply"}}"#,
            ),
            (Request::GetConfig, r#"{"id":1,"req":{"req":"get_config"}}"#),
            (
                Request::ExportProfile,
                r#"{"id":1,"req":{"req":"export_profile"}}"#,
            ),
            (Request::Shutdown, r#"{"id":1,"req":{"req":"shutdown"}}"#),
        ];
        for (request, expected) in cases {
            let line = RequestEnvelope::new(1, request.clone()).to_line();
            assert_eq!(line.trim_end(), expected, "formato de {request:?}");
            let parsed = RequestEnvelope::parse(line.trim_end()).expect("parse do fio");
            assert_eq!(parsed.req, request);
        }

        // Variantes com payload (o formato que um cliente externo precisa usar).
        for (request, label) in [
            (Request::Connect { profile_id: None }, "connect"),
            (Request::Diagnostics { include_logs: true }, "diagnostics"),
            (Request::UpdateCheck { force: true }, "update_check"),
        ] {
            let line = RequestEnvelope::new(4, request.clone()).to_line();
            println!("{label} no fio: {}", line.trim_end());
            assert!(RequestEnvelope::parse(line.trim_end()).is_ok());
        }
    }
}
