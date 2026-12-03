//! # fio-http
//!
//! Cliente HTTP mínimo usado por `fio-update` (manifesto e instalador) e por
//! `fio-telemetry` (relatório para o webhook do dono do projeto).
//!
//! Decisão de arquitetura: **não** embutimos `reqwest`/`rustls`/OpenSSL. No
//! Windows o stack TLS do sistema (Schannel, via WinHTTP) já é mantido e
//! auditado pelo SO, valida cadeias de certificado e respeita o proxy do
//! usuário. Isso mantém o instalador autocontido e o binário pequeno.
//!
//! Suporta `https://`, `http://` e `file://` (ou caminho local), o que permite
//! testar o fluxo de atualização de ponta a ponta sem servidor.

#![deny(unsafe_op_in_unsafe_fn)]

use fio_core::errors::{FioError, FioResult};

/// Resposta HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status HTTP (200, 404, ...). `0` quando a origem não é HTTP.
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    /// URL final (após redirecionamentos).
    pub final_url: String,
}

impl HttpResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// Parâmetros de uma requisição.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOptions {
    pub timeout_secs: u32,
    pub max_bytes: usize,
    pub follow_redirects: bool,
    pub user_agent: String,
    pub accept: String,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            timeout_secs: 20,
            max_bytes: 16 * 1024 * 1024,
            follow_redirects: true,
            user_agent: format!("desjanjador/{} (Windows)", fio_core::version::VERSION),
            accept: "application/json".to_string(),
        }
    }
}

/// GET de uma URL (`https`, `http`, `file`) ou caminho local.
pub fn get(url: &str, opts: &HttpOptions) -> FioResult<HttpResponse> {
    request("GET", url, None, opts)
}

/// POST com corpo `application/json`.
pub fn post_json(url: &str, body: &str, opts: &HttpOptions) -> FioResult<HttpResponse> {
    request(
        "POST",
        url,
        Some((body.as_bytes(), "application/json")),
        opts,
    )
}

/// GET e devolve texto UTF-8 (falha se o status não for 2xx).
pub fn get_text(url: &str, opts: &HttpOptions) -> FioResult<String> {
    let r = get(url, opts)?;
    if !r.is_success() {
        return Err(FioError::Network(format!(
            "GET {url} retornou HTTP {}",
            r.status
        )));
    }
    Ok(r.text())
}

/// POST JSON e devolve texto (falha se o status não for 2xx).
pub fn post_json_text(url: &str, body: &str, opts: &HttpOptions) -> FioResult<String> {
    let r = post_json(url, body, opts)?;
    if !r.is_success() {
        return Err(FioError::Network(format!(
            "POST {url} retornou HTTP {}: {}",
            r.status,
            fio_core::sanitize::truncate(&r.text(), 200)
        )));
    }
    Ok(r.text())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Local(String),
    Remote {
        secure: bool,
        host: String,
        port: u16,
        path: String,
    },
}

fn parse_target(url: &str) -> FioResult<Target> {
    let url = url.trim();
    if let Some(rest) = url.strip_prefix("file://") {
        // `file:///C:/x` no Windows e `file:///etc/x` no Unix.
        let bytes = rest.as_bytes();
        let path = if bytes.len() > 2 && bytes[0] == b'/' && bytes[2] == b':' {
            &rest[1..]
        } else {
            rest
        };
        return Ok(Target::Local(path.to_string()));
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return split_host(rest, true);
    }
    if let Some(rest) = url.strip_prefix("http://") {
        return split_host(rest, false);
    }
    if url.starts_with("//") {
        return Err(FioError::Network("URL sem esquema (use https://)".into()));
    }
    // Caminho local relativo/absoluto é aceito para testes e para o modo
    // "manifesto local" usado na demonstração de atualização obrigatória.
    Ok(Target::Local(url.to_string()))
}

fn split_host(rest: &str, secure: bool) -> FioResult<Target> {
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(FioError::Network("URL sem host".into()));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| FioError::Network(format!("porta inválida em {authority:?}")))?,
        ),
        None => (authority.to_string(), if secure { 443 } else { 80 }),
    };
    Ok(Target::Remote {
        secure: secure || port == 443,
        host,
        port,
        path: path.to_string(),
    })
}

fn request(
    method: &str,
    url: &str,
    body: Option<(&[u8], &str)>,
    opts: &HttpOptions,
) -> FioResult<HttpResponse> {
    match parse_target(url)? {
        Target::Local(path) => local_read(&path, opts),
        #[cfg(windows)]
        Target::Remote {
            secure,
            host,
            port,
            path,
        } => winhttp_request(method, &host, port, &path, secure, body, opts),
        #[cfg(not(windows))]
        Target::Remote { .. } => Err(FioError::NotSupported(
            "HTTP remoto só é suportado no Windows (WinHTTP)".into(),
        )),
    }
}

fn local_read(path: &str, opts: &HttpOptions) -> FioResult<HttpResponse> {
    let bytes = std::fs::read(path)?;
    if bytes.len() > opts.max_bytes {
        return Err(FioError::Network(format!(
            "arquivo local excede {} bytes",
            opts.max_bytes
        )));
    }
    Ok(HttpResponse {
        status: 200,
        body: bytes,
        headers: Vec::new(),
        final_url: format!("file://{path}"),
    })
}

#[cfg(windows)]
mod winhttp {
    //! Wrapper fino sobre WinHTTP.
    use super::{HttpOptions, HttpResponse};
    use fio_core::errors::{FioError, FioResult};
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp;

    pub struct Handle(*mut core::ffi::c_void);

    // SAFETY: um HINTERNET é um handle opaco do SO; seu uso concorrente não é
    // feito (cada requisição usa handles próprios e são fechados aqui).
    unsafe impl Send for Handle {}

    impl Handle {
        pub fn new(raw: *mut core::ffi::c_void) -> FioResult<Self> {
            if raw.is_null() {
                return Err(last_error("WinHttpOpen/Connect/OpenRequest"));
            }
            Ok(Self(raw))
        }
        pub fn raw(&self) -> *mut core::ffi::c_void {
            self.0
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle válido e ainda não fechado; CloseHandle do
                // WinHTTP libera a árvore de handles filhos.
                unsafe {
                    WinHttp::WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    pub fn last_error(what: &str) -> FioError {
        // SAFETY: GetLastError é thread-local e sempre seguro.
        let code = unsafe { GetLastError() };
        FioError::Network(format!(
            "{what} falhou (Win32 {code}: {})",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn request(
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        secure: bool,
        body: Option<(&[u8], &str)>,
        opts: &HttpOptions,
    ) -> FioResult<HttpResponse> {
        let agent = wide(&opts.user_agent);
        let access_type = WinHttp::WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
        // SAFETY: strings são NUL-terminadas e vivem até o fim da chamada.
        let session = unsafe {
            WinHttp::WinHttpOpen(
                agent.as_ptr(),
                access_type,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        let session = Handle::new(session)?;

        let ms = opts.timeout_secs.saturating_mul(1000).min(i32::MAX as u32) as i32;
        // SAFETY: session é handle válido.
        unsafe {
            WinHttp::WinHttpSetTimeouts(session.raw(), ms, ms, ms, ms);
        }
        if opts.follow_redirects {
            let policy: u32 = WinHttp::WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
            // SAFETY: ponteiro para u32 válido durante a chamada.
            unsafe {
                WinHttp::WinHttpSetOption(
                    session.raw(),
                    WinHttp::WINHTTP_OPTION_REDIRECT_POLICY,
                    &policy as *const u32 as *const core::ffi::c_void,
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }

        let host_w = wide(host);
        // SAFETY: host_w é NUL-terminado.
        let connect = unsafe { WinHttp::WinHttpConnect(session.raw(), host_w.as_ptr(), port, 0) };
        let connect = Handle::new(connect)?;

        let verb = wide(method);
        let object = wide(path);
        let mut flags = 0u32;
        if secure {
            flags |= WinHttp::WINHTTP_FLAG_SECURE;
        }
        // SAFETY: strings válidas; listas opcionais nulas são aceitas.
        let request = unsafe {
            WinHttp::WinHttpOpenRequest(
                connect.raw(),
                verb.as_ptr(),
                object.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                flags,
            )
        };
        let request = Handle::new(request)?;

        let headers_w;
        let (headers_ptr, headers_len) = match body {
            Some((_, content_type)) => {
                headers_w = wide(&format!("Content-Type: {content_type}\r\n"));
                (headers_w.as_ptr(), (headers_w.len() - 1) as u32)
            }
            None => (std::ptr::null(), 0),
        };
        let (body_ptr, body_len) = match body {
            Some((bytes, _)) => (bytes.as_ptr(), bytes.len() as u32),
            None => (std::ptr::null(), 0),
        };

        // SAFETY: ponteiros válidos para o tempo da chamada; corpo vazio é
        // representado por ponteiro nulo e tamanho 0 (documentado).
        let sent = unsafe {
            WinHttp::WinHttpSendRequest(
                request.raw(),
                headers_ptr,
                headers_len,
                body_ptr as *const core::ffi::c_void,
                body_len,
                body_len,
                0,
            )
        };
        if sent == 0 {
            return Err(last_error("WinHttpSendRequest"));
        }
        // SAFETY: handle de request válido.
        let received =
            unsafe { WinHttp::WinHttpReceiveResponse(request.raw(), std::ptr::null_mut()) };
        if received == 0 {
            return Err(last_error("WinHttpReceiveResponse"));
        }

        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        // SAFETY: buffer de u32 com tamanho correto; QUERY_FLAG_NUMBER pede
        // inteiro, não string.
        unsafe {
            WinHttp::WinHttpQueryHeaders(
                request.raw(),
                WinHttp::WINHTTP_QUERY_STATUS_CODE | WinHttp::WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut status as *mut u32 as *mut core::ffi::c_void,
                &mut len,
                std::ptr::null_mut(),
            );
        }

        let mut body_bytes: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let mut read: u32 = 0;
            // SAFETY: buffer e tamanho corretos.
            let ok = unsafe {
                WinHttp::WinHttpReadData(
                    request.raw(),
                    chunk.as_mut_ptr() as *mut core::ffi::c_void,
                    chunk.len() as u32,
                    &mut read,
                )
            };
            if ok == 0 {
                return Err(last_error("WinHttpReadData"));
            }
            if read == 0 {
                break;
            }
            body_bytes.extend_from_slice(&chunk[..read as usize]);
            if body_bytes.len() > opts.max_bytes {
                return Err(FioError::Network(format!(
                    "resposta excede o limite de {} bytes",
                    opts.max_bytes
                )));
            }
        }

        Ok(HttpResponse {
            status: status as u16,
            body: body_bytes,
            headers: Vec::new(),
            final_url: format!(
                "{}://{}{}",
                if secure { "https" } else { "http" },
                host,
                path
            ),
        })
    }
}

#[cfg(windows)]
fn winhttp_request(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    secure: bool,
    body: Option<(&[u8], &str)>,
    opts: &HttpOptions,
) -> FioResult<HttpResponse> {
    winhttp::request(method, host, port, path, secure, body, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parseia_urls() {
        match parse_target("https://raw.githubusercontent.com/a/b.json").unwrap() {
            Target::Remote {
                secure,
                host,
                port,
                path,
            } => {
                assert!(secure);
                assert_eq!(host, "raw.githubusercontent.com");
                assert_eq!(port, 443);
                assert_eq!(path, "/a/b.json");
            }
            other => panic!("esperado remote, veio {other:?}"),
        }
        match parse_target("http://127.0.0.1:8080/x?y=1").unwrap() {
            Target::Remote { port, path, .. } => {
                assert_eq!(port, 8080);
                assert_eq!(path, "/x?y=1");
            }
            other => panic!("esperado remote, veio {other:?}"),
        }
        assert!(matches!(
            parse_target("file:///C:/tmp/a.json").unwrap(),
            Target::Local(_)
        ));
        assert!(matches!(
            parse_target(r"D:\tmp\a.json").unwrap(),
            Target::Local(_)
        ));
        assert!(parse_target("//host/x").is_err());
    }

    #[test]
    fn le_arquivo_local() {
        let dir = std::env::temp_dir().join(format!("fio-http-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.json");
        std::fs::write(&path, br#"{"ok":true}"#).unwrap();
        let url = path.to_string_lossy().to_string();
        let r = get(&url, &HttpOptions::default()).unwrap();
        assert!(r.is_success());
        assert!(r.text().contains("ok"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn respeita_max_bytes() {
        let dir = std::env::temp_dir().join(format!("fio-http-max-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("big.bin");
        std::fs::write(&path, vec![0u8; 2048]).unwrap();
        let opts = HttpOptions {
            max_bytes: 16,
            ..Default::default()
        };
        let err = get(&path.to_string_lossy(), &opts).unwrap_err();
        assert!(err.to_string().contains("excede"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
