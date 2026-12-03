//! Resgate TLS de um convite e preparação de um perfil WireGuard individual.

use fio_core::profile::{base64_encode, ImportedProfile};
use fio_core::{FioError, FioResult};
use serde::Deserialize;

pub const DEVICE_SECRET: &str = "activation/device-private-key";
const SERVER: &str = "51.89.139.114";
pub const RELAY_RULE: &str = "1.0.0.1/32";

#[derive(Deserialize)]
struct Peer {
    id: String,
    address: String,
    public_key: String,
}

pub fn enroll(
    code: &str,
    private_key: &[u8; 32],
    data: &std::path::Path,
) -> FioResult<(String, ImportedProfile)> {
    let secret = x25519_dalek::StaticSecret::from(*private_key);
    let public_key = x25519_dalek::PublicKey::from(&secret);
    let request = serde_json::json!({
        "code": code,
        "public_key": base64_encode(public_key.as_bytes()),
    })
    .to_string();
    let peer = redeem(&request, data)?;
    let slot = peer
        .id
        .strip_prefix("pc-")
        .and_then(|id| id.parse::<u8>().ok());
    if !matches!(slot, Some(1..=10))
        || peer.address != format!("10.66.49.{}/32", slot.unwrap_or(0) + 1)
    {
        return Err(FioError::Service("Resposta de ativação inválida".into()));
    }
    let profile = ImportedProfile {
        private_key: base64_encode(private_key),
        address: peer.address,
        dns: None,
        mtu: 1380,
        peer_public_key: peer.public_key,
        allowed_ips: vec!["0.0.0.0/0".into()],
        endpoint: format!("{SERVER}:51820"),
        persistent_keepalive: 10,
    };
    profile.validate()?;
    Ok((peer.id, profile))
}

#[cfg(windows)]
fn redeem(request: &str, data: &std::path::Path) -> FioResult<Peer> {
    use std::{
        io::Write,
        os::windows::{ffi::OsStringExt, process::CommandExt},
        process::{Command, Stdio},
    };
    use windows_sys::Win32::System::{
        SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
    };

    let unavailable =
        || FioError::Service("Serviço de ativação indisponível. Tente novamente.".into());
    let mut system = [0u16; 260];
    // SAFETY: buffer gravável com a capacidade informada ao Win32.
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if length == 0 || length >= system.len() {
        return Err(unavailable());
    }
    let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&system[..length]));
    let ca = data.join("enrollment-ca.pem");
    std::fs::write(&ca, include_bytes!("enrollment-ca.pem")).map_err(|_| unavailable())?;

    // Usa o cURL do próprio Windows com a CA do serviço, sem proxy, arquivos
    // de configuração do usuário ou redirecionamentos. O código vai por stdin.
    let mut process = Command::new(system.join("curl.exe"))
        .current_dir(&system)
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-q",
            "--silent",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--connect-timeout",
            "4",
            "--max-time",
            "10",
            "--max-filesize",
            "4096",
            "--ssl-revoke-best-effort",
            "--cacert",
        ])
        .arg(ca)
        .args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            "--write-out",
            "\n%{http_code}",
            "https://51.89.139.114:8443/redeem",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| unavailable())?;
    let wrote = process
        .stdin
        .take()
        .ok_or_else(unavailable)?
        .write_all(request.as_bytes());
    let output = process.wait_with_output().map_err(|_| unavailable())?;
    wrote.map_err(|_| unavailable())?;
    if !output.status.success() {
        return Err(unavailable());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| unavailable())?;
    let (body, status) = text.rsplit_once('\n').ok_or_else(unavailable)?;
    match status {
        "200" => serde_json::from_str(body).map_err(|_| unavailable()),
        "404" | "400" => Err(FioError::Config(
            "Código não encontrado. Confira a linha que você recebeu.".into(),
        )),
        "409" => Err(FioError::Config(
            "Este código já foi resgatado ou este computador já tem uma vaga.".into(),
        )),
        _ => Err(unavailable()),
    }
}

#[cfg(not(windows))]
fn redeem(_: &str, _: &std::path::Path) -> FioResult<Peer> {
    Err(FioError::NotSupported(
        "A ativação do cliente exige Windows".into(),
    ))
}
