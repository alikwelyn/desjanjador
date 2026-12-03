use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=DESJANJADOR_PORTABLE_PAYLOAD");
    let payload = match env::var_os("DESJANJADOR_PORTABLE_PAYLOAD") {
        Some(dir) => {
            let dir = fs::canonicalize(dir).expect("diretório dos componentes portáteis");
            let service = dir.join("desjanjador-service.exe");
            let dll = dir.join("wireguard.dll");
            let license = dir.join("WireGuardNT-LICENSE.txt");
            for file in [&service, &dll, &license] {
                assert!(
                    file.is_file(),
                    "componente portátil ausente: {}",
                    file.display()
                );
                println!("cargo:rerun-if-changed={}", file.display());
            }
            format!(
                "Some((include_bytes!({:?}), include_bytes!({:?}), include_str!({:?})))",
                service, dll, license
            )
        }
        None => "None".into(),
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("portable_payload.rs"), payload).expect("gerar referência ao payload");
}
