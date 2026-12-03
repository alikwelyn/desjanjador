//! Ferramenta de publicação: gera o par Ed25519 e assina o manifesto.
//!
//! A chave privada NUNCA entra no repositório nem no binário distribuído.
//!
//! Uso:
//!   cargo run -p fio-update --example sign_manifest -- keygen <seed-base64-32-bytes>
//!       → imprime `public=<base64>` e `private=<base64>`
//!   cargo run -p fio-update --example sign_manifest -- sign <chave-privada-b64> <manifesto.json>
//!       → reescreve o manifesto com `signature` e verifica com a pública embutida

use std::path::PathBuf;

use fio_update::manifest::Manifest;

fn decode32(text: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = fio_core::profile::base64_decode(text).ok_or(format!("{what} não é base64"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{what} precisa ter 32 bytes"))
}

fn keygen(seed_b64: &str) -> Result<(), String> {
    let seed = decode32(seed_b64, "seed")?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = fio_core::profile::base64_encode(signing.verifying_key().as_bytes());
    let private = fio_core::profile::base64_encode(&seed);
    println!("public={public}");
    println!("private={private}");
    println!("# guarde a privada FORA do repositório e configure como secret do CI");
    Ok(())
}

fn sign(private_b64: &str, manifest_path: &str) -> Result<(), String> {
    let private_key = decode32(private_b64, "chave privada")?;
    let path = PathBuf::from(manifest_path);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("ler manifesto: {e}"))?;
    let mut manifest = Manifest::parse(&text).map_err(|e| format!("manifesto inválido: {e}"))?;
    manifest.signature = None;
    fio_update::signing::sign_manifest(&mut manifest, &private_key)
        .map_err(|e| format!("assinar: {e}"))?;
    let signature = manifest.signature.clone().ok_or("assinatura não gerada")?;

    let mut value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("json: {e}"))?;
    value["signature"] = serde_json::Value::String(signature);
    let pretty = serde_json::to_string_pretty(&value).map_err(|e| format!("json: {e}"))?;
    std::fs::write(&path, pretty + "\n").map_err(|e| format!("gravar: {e}"))?;

    match fio_update::verify_manifest(&manifest).map_err(|e| format!("verificar: {e}"))? {
        fio_update::SignatureVerdict::Valid => {
            println!("manifesto assinado e verificado: {}", path.display());
            Ok(())
        }
        other => Err(format!("verificação falhou: {other:?}")),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("keygen") => keygen(args.get(1).ok_or("uso: keygen <seed-base64>")?),
        Some("sign") => {
            let key = args.get(1).ok_or("uso: sign <chave> <manifesto>")?;
            let manifest = args.get(2).ok_or("uso: sign <chave> <manifesto>")?;
            sign(key, manifest)
        }
        _ => Err("uso: keygen <seed-base64> | sign <chave> <manifesto>".to_string()),
    };
    result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })
}
