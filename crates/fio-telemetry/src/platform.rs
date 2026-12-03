//! Coleta de fatos da plataforma para o relatório.
//!
//! Tudo é tolerante a falha: se uma leitura não estiver disponível, o campo
//! vira `"indisponível"` e o relatório continua.

use serde::{Deserialize, Serialize};

use fio_core::sanitize;

/// Fatos observados na máquina no momento do relatório.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PlatformFacts {
    pub os: String,
    pub os_build: String,
    pub os_display_version: String,
    pub os_edition: String,
    pub arch: String,
    pub elevated: String,
    pub ram_total_mb: u64,
    pub ram_available_mb: u64,
    pub cpu: String,
    pub cpu_threads: u32,
    pub uptime_secs: u64,
    pub hostname: String,
    pub username: String,
    pub exe_path: String,
    pub exe_sha256: String,
    pub exe_size: u64,
    pub process_id: u32,
    pub working_set_kb: u64,
    pub private_kb: u64,
}

impl PlatformFacts {
    /// Coleta tudo o que for possível agora.
    pub fn collect() -> Self {
        let mut facts = PlatformFacts {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            ram_total_mb: 0,
            ram_available_mb: 0,
            cpu: "indisponível".into(),
            cpu_threads: 0,
            uptime_secs: 0,
            hostname: "indisponível".into(),
            username: sanitize::clean(
                &std::env::var("USERNAME").unwrap_or_else(|_| "indisponível".into()),
            ),
            exe_path: String::new(),
            exe_sha256: String::new(),
            exe_size: 0,
            process_id: std::process::id(),
            working_set_kb: 0,
            private_kb: 0,
            elevated: "desconhecido".into(),
            os_build: "indisponível".into(),
            os_display_version: String::new(),
            os_edition: String::new(),
        };

        if let Ok(exe) = std::env::current_exe() {
            facts.exe_path = sanitize::redact_path(&exe.to_string_lossy());
            if let Ok(meta) = std::fs::metadata(&exe) {
                facts.exe_size = meta.len();
            }
            if let Ok(bytes) = std::fs::read(&exe) {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(&bytes);
                facts.exe_sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            }
        }

        #[cfg(windows)]
        win::fill(&mut facts);

        facts
    }
}

#[cfg(windows)]
mod win {
    use super::PlatformFacts;
    use fio_core::sanitize;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW, GetTickCount64, GlobalMemoryStatusEx,
        MEMORYSTATUSEX,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_string(hive: HKEY, subkey: &str, value: &str) -> Option<String> {
        let sub = wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: chaves e buffers válidos durante a chamada; hkey fechado no fim.
        let rc = unsafe { RegOpenKeyExW(hive, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return None;
        }
        let name = wide(value);
        let mut buf = [0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        let mut ty = REG_SZ;
        // SAFETY: buffer com tamanho em bytes; ty/size são out-params válidos.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                name.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            )
        };
        // SAFETY: hkey válido obtido acima.
        unsafe { RegCloseKey(hkey) };
        if rc != 0 {
            return None;
        }
        let chars = (size as usize / 2).saturating_sub(1);
        Some(String::from_utf16_lossy(&buf[..chars.min(buf.len())]))
    }

    fn read_u32(hive: HKEY, subkey: &str, value: &str) -> Option<u32> {
        read_string(hive, subkey, value).and_then(|s| s.trim().parse().ok())
    }

    pub fn fill(facts: &mut PlatformFacts) {
        const CV: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        if let Some(product) = read_string(HKEY_LOCAL_MACHINE, CV, "ProductName") {
            facts.os = product;
        }
        if let Some(build) = read_string(HKEY_LOCAL_MACHINE, CV, "CurrentBuild") {
            let ubr = read_u32(HKEY_LOCAL_MACHINE, CV, "UBR").unwrap_or(0);
            facts.os_build = if ubr > 0 {
                format!("{build}.{ubr}")
            } else {
                build
            };
        }
        if let Some(disp) = read_string(HKEY_LOCAL_MACHINE, CV, "DisplayVersion") {
            facts.os_display_version = disp;
        }
        if let Some(ed) = read_string(HKEY_LOCAL_MACHINE, CV, "EditionID") {
            facts.os_edition = ed;
        }
        if let Some(cpu) = read_string(
            HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        ) {
            facts.cpu = sanitize::truncate(cpu.trim(), 96);
        }

        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: struct com dwLength correto e ponteiro válido.
        let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
        if ok != 0 {
            facts.ram_total_mb = mem.ullTotalPhys / (1024 * 1024);
            facts.ram_available_mb = mem.ullAvailPhys / (1024 * 1024);
        }
        facts.cpu_threads = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(0);
        // SAFETY: GetTickCount64 não recebe ponteiros.
        facts.uptime_secs = unsafe { GetTickCount64() } / 1000;

        let mut buf = [0u16; 256];
        let mut size = buf.len() as u32;
        // SAFETY: buffer e tamanho válidos.
        let ok =
            unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut size) };
        if ok != 0 {
            facts.hostname = sanitize::clean(&String::from_utf16_lossy(&buf[..size as usize]));
        }

        // Elevação do processo atual.
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: pseudo-handle do processo atual e out-param válidos.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok != 0 {
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret = 0u32;
            // SAFETY: token válido, buffer com tamanho informado.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenElevation,
                    &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret,
                )
            };
            if ok != 0 {
                facts.elevated = if elevation.TokenIsElevated != 0 {
                    "sim (administrador)".into()
                } else {
                    "não (usuário padrão)".into()
                };
            }
            // SAFETY: handle obtido por OpenProcessToken.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(token) };
        }

        // Memória do processo atual (meta de ≤25 MB no relatório).
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: struct com cb correto e handle do processo atual.
        let ok = unsafe {
            GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut counters,
                std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            )
        };
        if ok != 0 {
            facts.working_set_kb = counters.WorkingSetSize as u64 / 1024;
            facts.private_kb = counters.PagefileUsage as u64 / 1024;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coleta_sem_panico() {
        let f = PlatformFacts::collect();
        assert!(!f.exe_path.is_empty());
        assert_eq!(f.process_id, std::process::id());
        if cfg!(windows) {
            assert!(!f.os.is_empty());
            assert!(f.ram_total_mb > 0, "RAM total deveria ser lida");
            assert!(!f.hostname.is_empty());
        }
    }

    #[test]
    fn caminho_do_exe_nao_vaza_usuario() {
        let f = PlatformFacts::collect();
        assert!(!f.exe_path.contains("alikw") || f.exe_path.contains("%USER"));
    }
}
