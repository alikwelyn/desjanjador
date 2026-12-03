//! Assinatura Ed25519 do manifesto de atualização.
//!
//! ## Por quê
//!
//! O hash do instalador publicado junto do próprio manifesto protege contra
//! corrupção e download parcial, **não** contra uma origem comprometida: quem
//! trocar o instalador troca o hash também. A assinatura resolve isso com uma
//! chave pública embutida no aplicativo e a privada fora do repositório.
//!
//! ## Desenho
//!
//! * A assinatura cobre o **payload canônico** do manifesto: o mesmo JSON com o
//!   campo `signature` removido, serializado de forma determinística
//!   ([`canonical_payload`]). Assinador e verificador usam esta função.
//! * A chave pública fica compilada ([`MANIFEST_PUBKEY_B64`]); a **privada** nunca
//!   entra no repositório/binário — vive só na máquina que publica
//!   (`references/manifest-signing.key`, fora do git).
//! * `[update] require_signature = true` faz o cliente **recusar** manifesto sem
//!   assinatura (fail-closed). Com `false`, assinatura ausente é aceita, mas
//!   assinatura **presente e inválida sempre é rejeitada** (adulteração).
//! * Rotação de chave = publicar nova versão do app com a nova chave pública.

use base64_impl as b64;

use fio_core::errors::{FioError, FioResult};

use crate::manifest::Manifest;

/// Chave pública Ed25519 (32 bytes em base64) usada para verificar manifestos.
///
/// Trocada apenas em rotação de chave, e sempre junto de uma versão nova do app.
pub const MANIFEST_PUBKEY_B64: &str = "1vUIcBfU+Csh5jMWLVQZ9WCtiUCGM/rqmUO+zYvAz8g=";

/// Payload canônico: manifesto em JSON compacto **sem** o campo `signature`.
///
/// Assinador e verificador passam por aqui, então a ordem dos campos e a
/// formatação são as mesmas dos dois lados.
pub fn canonical_payload(manifest: &Manifest) -> FioResult<Vec<u8>> {
    #[derive(serde::Serialize)]
    struct Payload<'a> {
        schema: u32,
        product: &'a str,
        version: &'a str,
        min_supported: &'a str,
        channel: &'a str,
        released_at: &'a str,
        notes: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        release_url: Option<&'a str>,
        mandatory: bool,
        assets: &'a [crate::manifest::Asset],
    }
    let payload = Payload {
        schema: manifest.schema,
        product: &manifest.product,
        version: &manifest.version,
        min_supported: &manifest.min_supported,
        channel: &manifest.channel,
        released_at: &manifest.released_at,
        notes: &manifest.notes,
        release_url: manifest.release_url.as_deref(),
        mandatory: manifest.mandatory,
        assets: &manifest.assets,
    };
    serde_json::to_vec(&payload).map_err(|e| FioError::Serialization(e.to_string()))
}

fn decode_key(b64_text: &str) -> FioResult<[u8; 32]> {
    let bytes = fio_core::profile::base64_decode(b64_text.trim())
        .ok_or_else(|| FioError::Config("chave pública Ed25519 não é base64".into()))?;
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| FioError::Config("chave pública Ed25519 precisa ter 32 bytes".into()))?;
    Ok(array)
}

fn decode_signature(b64_text: &str) -> FioResult<[u8; 64]> {
    let bytes = fio_core::profile::base64_decode(b64_text.trim())
        .ok_or_else(|| FioError::Config("assinatura não é base64".into()))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| FioError::Config("assinatura Ed25519 precisa ter 64 bytes".into()))
}

/// Resultado da verificação de assinatura do manifesto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerdict {
    /// Assinatura presente e válida.
    Valid,
    /// Manifesto sem assinatura (só aceitável quando não é obrigatória).
    Missing,
}

/// Verifica a assinatura do manifesto contra a chave pública embutida.
///
/// * assinatura inválida → `Err` **sempre** (adulteração);
/// * assinatura ausente → [`SignatureVerdict::Missing`] (o chamador decide se
///   aceita, conforme `require_signature`).
pub fn verify_manifest(manifest: &Manifest) -> FioResult<SignatureVerdict> {
    let Some(signature_b64) = manifest.signature.as_deref() else {
        return Ok(SignatureVerdict::Missing);
    };
    let payload = canonical_payload(manifest)?;
    let public_key = decode_key(MANIFEST_PUBKEY_B64)?;
    let signature = decode_signature(signature_b64)?;

    let key = ed25519_dalek::VerifyingKey::from_bytes(&public_key)
        .map_err(|e| FioError::Config(format!("chave pública Ed25519 inválida: {e}")))?;
    let sig = ed25519_dalek::Signature::from_bytes(&signature);
    key.verify_strict(&payload, &sig)
        .map_err(|_| FioError::Config("assinatura do manifesto inválida (adulterado?)".into()))?;
    Ok(SignatureVerdict::Valid)
}

/// Assina o payload canônico com uma chave privada (usado pela ferramenta de
/// publicação; **não** é chamado pelo app).
pub fn sign_manifest(manifest: &mut Manifest, private_key: &[u8; 32]) -> FioResult<()> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(private_key);
    let payload = canonical_payload(manifest)?;
    use ed25519_dalek::Signer;
    let signature = signing_key.sign(&payload);
    manifest.signature = Some(b64::encode(signature.to_bytes().as_slice()));
    Ok(())
}

/// Base64 local (mesma tabela do `fio-core`, exposta aqui para o assinador).
mod base64_impl {
    pub fn encode(bytes: &[u8]) -> String {
        fio_core::profile::base64_encode(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Asset, AssetKind};

    fn fixture() -> Manifest {
        Manifest {
            schema: 1,
            product: "desjanjador".into(),
            version: "9.9.9".into(),
            min_supported: "1.0.0".into(),
            channel: "beta".into(),
            released_at: "2026-12-03T00:00:00Z".into(),
            notes: "teste".into(),
            release_url: None,
            mandatory: false,
            assets: vec![Asset {
                name: "Desjanjador-Setup-x64.exe".into(),
                url: "https://example.invalid/Desjanjador-Setup-x64.exe".into(),
                sha256: "a".repeat(64),
                size: 1,
                kind: AssetKind::Installer,
            }],
            signature: None,
        }
    }

    fn keypair() -> ([u8; 32], String) {
        // Chave fixa de teste (não é segredo e não assina nada publicado).
        let private = [7u8; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&private);
        let public = fio_core::profile::base64_encode(signing.verifying_key().as_bytes());
        (private, public)
    }

    #[test]
    fn assinatura_valida_e_aceita_com_a_chave_certa() {
        let (private, public_b64) = keypair();
        let mut manifest = fixture();
        sign_manifest(&mut manifest, &private).unwrap();
        assert!(manifest.signature.is_some());

        // Verifica com a chave do par de teste (a constante embutida é outra).
        let payload = canonical_payload(&manifest).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&private).verifying_key();
        let sig = decode_signature(manifest.signature.as_deref().unwrap()).unwrap();
        key.verify_strict(&payload, &ed25519_dalek::Signature::from_bytes(&sig))
            .expect("assinatura do próprio par deve validar");
        assert_eq!(public_b64.len(), 44);
    }

    #[test]
    fn adulteracao_invalida_a_assinatura() {
        let (private, _) = keypair();
        let mut manifest = fixture();
        sign_manifest(&mut manifest, &private).unwrap();
        manifest.version = "9.9.10".into(); // muda o payload
        let payload = canonical_payload(&manifest).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&private).verifying_key();
        let sig = decode_signature(manifest.signature.as_deref().unwrap()).unwrap();
        assert!(
            key.verify_strict(&payload, &ed25519_dalek::Signature::from_bytes(&sig))
                .is_err(),
            "mudar o payload precisa invalidar a assinatura"
        );
    }

    #[test]
    fn manifesto_sem_assinatura_e_missing() {
        let manifest = fixture();
        assert_eq!(
            verify_manifest(&manifest).unwrap(),
            SignatureVerdict::Missing
        );
    }

    #[test]
    fn assinatura_invalida_e_rejeitada_sempre() {
        let mut manifest = fixture();
        manifest.signature = Some(fio_core::profile::base64_encode(&[0u8; 64]));
        assert!(
            verify_manifest(&manifest).is_err(),
            "assinatura lixo não pode passar"
        );
    }

    #[test]
    fn payload_canonico_nao_inclui_a_assinatura() {
        let mut manifest = fixture();
        let before = canonical_payload(&manifest).unwrap();
        manifest.signature = Some("qualquer coisa".into());
        let after = canonical_payload(&manifest).unwrap();
        assert_eq!(before, after);
        assert!(!String::from_utf8_lossy(&after).contains("signature"));
    }
}
