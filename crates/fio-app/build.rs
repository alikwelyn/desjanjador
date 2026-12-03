use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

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
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        compile_icon(&out);
    }
}

fn compile_icon(out: &Path) {
    let icon = Path::new("../../installer/resources/fio.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    let icon = fs::canonicalize(icon).expect("ícone do desjanjador");
    let path = icon
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");
    let rc = out.join("desjanjador.rc");
    let dialog = r#"
102 DIALOGEX 0, 0, 280, 98
STYLE 0x80C808C0
CAPTION "Ativar desjanjador"
FONT 9, "Segoe UI"
BEGIN
    LTEXT "Cole seu convite DJ2-:", -1, 10, 10, 260, 10
    EDITTEXT 1001, 10, 26, 260, 15, 0x50810080
    LTEXT "", 1002, 10, 48, 260, 22
    DEFPUSHBUTTON "Ativar", 1, 155, 76, 55, 14
    PUSHBUTTON "Cancelar", 2, 215, 76, 55, 14
END
"#;
    fs::write(&rc, format!("101 ICON \"{path}\"\n{dialog}")).expect("gerar recurso Windows");
    let msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    let resource = out.join(if msvc {
        "desjanjador.res"
    } else {
        "desjanjador-icon.o"
    });
    let status = if msvc {
        let sdk = env::var_os("ProgramFiles(x86)").and_then(|root| {
            let directories = fs::read_dir(PathBuf::from(root).join("Windows Kits/10/bin")).ok()?;
            directories
                .filter_map(Result::ok)
                .map(|entry| entry.path().join("x64/rc.exe"))
                .filter(|path| path.is_file())
                .max()
        });
        Command::new(sdk.unwrap_or_else(|| PathBuf::from("rc.exe")))
            .arg("/nologo")
            .arg("/fo")
            .arg(&resource)
            .arg(&rc)
            .status()
    } else {
        Command::new("x86_64-w64-mingw32-windres")
            .args(["-O", "coff", "-i"])
            .arg(&rc)
            .arg("-o")
            .arg(&resource)
            .status()
    }
    .expect("executar compilador de recursos do Windows");
    assert!(status.success(), "falha ao compilar o ícone");
    println!(
        "cargo:rustc-link-arg-bin=desjanjador={}",
        resource.display()
    );
}
