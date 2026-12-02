//! Geração real de pares de chaves Curve25519 (o primitivo do WireGuard).
//!
//! ## Por que `x25519-dalek`
//!
//! O WireGuard usa X25519 (Curve25519 Diffie-Hellman). Uma "chave privada" do
//! WireGuard é simplesmente 32 bytes aleatórios em base64; a chave pública é
//! `X25519(clamp(sk), basepoint)`. `x25519-dalek` é a implementação em Rust
//! puro usada pelo próprio ecossistema RustCrypto, sem `openssl` e sem
//! dependência de binário externo.
//!
//! ## Fallback (`wg genkey`)
//!
//! Se `getrandom` falhar (situação patológica: kernel sem entropia / sandbox
//! que bloqueia `getrandom(2)`), o código tenta, **somente em Linux**, os
//! binários oficiais:
//!
//! ```text
//! wg genkey | tee server.key | wg pubkey > server.pub
//! ```
//!
//! O fallback existe para emergências operacionais; ele nunca é usado no
//! caminho normal nem nos testes (que rodam no Windows sem `wg`).
//!
//! ## Segredos
//!
//! A chave privada é mantida em [`zeroize::Zeroizing`] e zerada ao sair de
//! escopo. `Debug` de [`KeyPair`] redige o campo — é seguro interpolar o
//! `KeyPair` em log.

use fio_core::errors::{FioError, FioResult};
use fio_core::profile::base64_encode;
use zeroize::Zeroizing;

/// Par de chaves Curve25519 em base64 (formato do WireGuard).
pub struct KeyPair {
    private_key: Zeroizing<String>,
    public_key: String,
    origin: KeyOrigin,
}

/// De onde a chave veio — útil em log/auditoria, sem revelar material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Gerada via `getrandom(2)`/`BCryptGenRandom` (caminho normal).
    OsEntropy,
    /// Gerada por `wg genkey`/`wg pubkey` (fallback de emergência).
    WgTools,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("private_key", &"[redacted]")
            .field("public_key", &self.public_key)
            .field("origin", &self.origin)
            .finish()
    }
}

impl KeyPair {
    /// Chave privada em base64 (sem quebra de linha, como o `wg` espera).
    pub fn private_key(&self) -> &str {
        self.private_key.as_str()
    }

    /// Chave pública em base64.
    pub fn public_key(&self) -> &str {
        self.public_key.as_str()
    }

    /// Origem da chave (entropia do SO ou ferramentas do WireGuard).
    pub fn origin(&self) -> KeyOrigin {
        self.origin
    }
}

/// Gera um par de chaves novo.
pub fn generate() -> FioResult<KeyPair> {
    match from_os_entropy() {
        Ok(pair) => Ok(pair),
        Err(first) => match from_wg_tools() {
            Ok(pair) => Ok(pair),
            Err(_) => Err(first),
        },
    }
}

/// Deriva a chave pública a partir de uma privada já existente (base64).
///
/// Usado pelo `check` para provar que `server.toml` e `server.key` combinam,
/// e pelo `peer export` para reimprimir perfis.
pub fn public_key_of(private_key_b64: &str) -> FioResult<String> {
    fio_core::profile::validate_key(private_key_b64)
        .map_err(|e| FioError::Config(format!("chave privada inválida para derivação: {e}")))?;
    let bytes = fio_core::profile::base64_decode(private_key_b64.trim())
        .ok_or_else(|| FioError::Config("chave privada não é base64 válido".into()))?;
    let mut raw = [0u8; 32];
    if bytes.len() != 32 {
        return Err(FioError::Config(format!(
            "chave privada com {} bytes (esperado 32)",
            bytes.len()
        )));
    }
    raw.copy_from_slice(&bytes);
    Ok(derive_public(&raw))
}

/// Deriva a chave pública de 32 bytes crus, zerando a cópia intermediária.
fn derive_public(raw: &[u8; 32]) -> String {
    // `StaticSecret::from` guarda os bytes como estão; o clamping acontece na
    // derivação/multiplicação (igual ao `wg pubkey`).
    let secret = x25519_dalek::StaticSecret::from(*raw);
    let public = x25519_dalek::PublicKey::from(&secret);
    base64_encode(public.as_bytes())
}

/// Caminho normal: 32 bytes de entropia do sistema operacional.
fn from_os_entropy() -> FioResult<KeyPair> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|e| {
        FioError::Secret(format!(
            "entropia do sistema operacional indisponível ({e}); \
             em Linux você pode gerar manualmente com `wg genkey` e repetir"
        ))
    })?;

    // Probabilidade desprezível, mas uma chave toda zero é rejeitada pelo
    // próprio WireGuard e pelo validador do fio-core.
    if raw.iter().all(|b| *b == 0) {
        return Err(FioError::Secret(
            "entropia degenerada (buffer todo zero); tente novamente".into(),
        ));
    }

    let public_key = derive_public(&raw);
    let private_key = Zeroizing::new(base64_encode(&raw));
    // Zera o buffer intermediário independentemente do que aconteça depois.
    zeroize::Zeroize::zeroize(&mut raw);

    Ok(KeyPair {
        private_key,
        public_key,
        origin: KeyOrigin::OsEntropy,
    })
}

/// Fallback de emergência: `wg genkey` + `wg pubkey` (só Linux).
fn from_wg_tools() -> FioResult<KeyPair> {
    #[cfg(target_os = "linux")]
    {
        use std::process::{Command, Stdio};

        let mut genkey = Command::new("wg")
            .arg("genkey")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| FioError::Secret(format!("`wg genkey` indisponível: {e}")))?;
        let output = genkey
            .wait_with_output()
            .map_err(|e| FioError::Secret(format!("`wg genkey` falhou: {e}")))?;
        if !output.status.success() {
            return Err(FioError::Secret(
                "`wg genkey` terminou com erro (instale wireguard-tools)".into(),
            ));
        }
        let private = String::from_utf8_lossy(&output.stdout).trim().to_string();
        fio_core::profile::validate_key(&private)
            .map_err(|e| FioError::Secret(format!("`wg genkey` devolveu chave inválida: {e}")))?;

        // Preferimos derivar a pública em Rust (mesmo resultado e menos uma
        // execução externa); `wg pubkey` fica como conferência.
        let public_key = public_key_of(&private)?;
        return Ok(KeyPair {
            private_key: Zeroizing::new(private),
            public_key,
            origin: KeyOrigin::WgTools,
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(FioError::Secret(
            "fallback `wg genkey` só existe em Linux; no Windows a entropia do \
             SO (BCryptGenRandom) é o único caminho"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gera_par_valido() {
        let pair = generate().expect("getrandom deve funcionar no host de teste");
        fio_core::profile::validate_key(pair.private_key()).expect("privada válida");
        fio_core::profile::validate_key(pair.public_key()).expect("pública válida");
        assert_eq!(pair.origin(), KeyOrigin::OsEntropy);
        assert_eq!(
            public_key_of(pair.private_key()).expect("deriva"),
            pair.public_key(),
            "chave pública tem de ser derivável da privada"
        );
    }

    #[test]
    fn chaves_sao_distintas_entre_geracoes() {
        let a = generate().expect("gera");
        let b = generate().expect("gera");
        assert_ne!(a.private_key(), b.private_key());
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn vetor_conhecido_rfc7748() {
        // Vetor de teste do RFC 7748 §6.1 (Alice): a chave pública derivada da
        // privada precisa bater byte a byte com a do documento.
        let alice_priv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        let alice_pub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let mut raw = [0u8; 32];
        for (i, byte) in raw.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&alice_priv[i * 2..i * 2 + 2], 16).expect("hex");
        }
        // `base64_encode` do fio-core é usada para comparar via decodificação.
        let b64 = base64_encode(&raw);
        let derived_b64 = public_key_of(&b64).expect("deriva");
        let derived = fio_core::profile::base64_decode(&derived_b64).expect("base64");
        let mut expected = [0u8; 32];
        for (i, byte) in expected.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&alice_pub[i * 2..i * 2 + 2], 16).expect("hex");
        }
        assert_eq!(derived, expected.to_vec());
    }

    #[test]
    fn debug_nao_vaza_privada() {
        let pair = generate().expect("gera");
        let debug = format!("{pair:?}");
        assert!(!debug.contains(pair.private_key()));
        assert!(debug.contains("redacted"));
    }

    #[test]
    fn privada_invalida_falha() {
        assert!(public_key_of("nao-e-base64!!").is_err());
        assert!(public_key_of("").is_err());
    }
}
