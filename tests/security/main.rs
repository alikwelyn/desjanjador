//! Testes de segurança: sanitização, manifesto/atualização e telemetria.

use fio_core::config::{Config, UpdateConfig, UpdateEnforcement};
use fio_core::sanitize;
use fio_update::checker::{sha256_hex, UpdateChecker, UpdatePolicy};
use fio_update::manifest::{Asset, AssetKind, Manifest};

fn tmp(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("fio-sec-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Converte um caminho local em URL `file://` (suportada pelo fio-http).
fn file_url(path: &std::path::Path) -> String {
    format!("file://{}", path.to_string_lossy().replace('\\', "/"))
}

#[test]
fn nenhuma_chave_privada_em_texto_livre() {
    let chave = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    let linhas = [
        format!("PrivateKey = {chave}"),
        format!("private_key={chave}"),
        format!("{{ \"PrivateKey\": \"{chave}\" }}"),
    ];
    for linha in linhas {
        let out = sanitize::redact(&linha);
        assert!(!out.contains(chave), "chave não foi redigida em: {out}");
    }
}

#[test]
fn webhook_nao_vaza_em_log() {
    let linha = "POST https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz012345";
    let out = sanitize::redact(linha);
    assert!(!out.contains("abcdefghijklmnopqrstuvwxyz012345"));
}

#[test]
fn config_padrao_nao_contem_segredo_nem_endpoint_exposto() {
    let texto = toml::to_string_pretty(&Config::default()).unwrap();
    assert!(!texto.contains("PrivateKey"));
    assert!(!texto.contains("discord.com/api/webhooks"));
    // O endpoint de telemetria só existe compilado, nunca no TOML por padrão.
    assert!(Config::default().telemetry.endpoint.is_empty());
}

#[test]
fn atualizacao_obrigatoria_bloqueia_ate_instalar() {
    let dir = tmp("update");
    let payload = b"instalador-falso-do-teste";
    let payload_path = dir.join("Desjanjador-Setup-x64.exe");
    std::fs::write(&payload_path, payload).unwrap();

    let manifest = Manifest {
        schema: 1,
        product: "desjanjador".into(),
        // Versão futura em relação à instalada, para exercitar o bloqueio.
        version: "99.0.0".into(),
        min_supported: "0.1.0".into(),
        channel: "stable".into(),
        released_at: "2026-12-03T00:00:00Z".into(),
        notes: "teste".into(),
        release_url: None,
        mandatory: false,
        assets: vec![Asset {
            name: "Desjanjador-Setup-x64.exe".into(),
            url: file_url(&payload_path),
            sha256: sha256_hex(payload),
            size: payload.len() as u64,
            kind: AssetKind::Installer,
        }],
        signature: None,
    };
    let manifest_path = dir.join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

    let checker = UpdateChecker::new(
        UpdatePolicy::from_config(&UpdateConfig::default())
            .with_manifest_url(manifest_path.to_string_lossy().to_string()),
    );
    // Política do beta: versão nova sozinha é OPCIONAL (não bloqueia).
    // Bloqueio de uso exige `mandatory = true` no manifesto E enforcement hard.
    let decision = checker.check().unwrap();
    if decision.required {
        assert!(
            decision.recommended,
            "versão nova não pode exigir sem mandatory"
        );
    }
    assert!(
        !decision.required,
        "atualização comum não pode bloquear o uso"
    );
    assert!(decision.recommended);
    assert!(!decision.blocking());
    assert_eq!(decision.latest.as_deref(), Some("99.0.0"));

    // Só bloqueia quando o manifesto marca `mandatory` (correção crítica).
    let mut obrigatorio = manifest.clone();
    obrigatorio.mandatory = true;
    std::fs::write(&manifest_path, serde_json::to_string(&obrigatorio).unwrap()).unwrap();
    // Com enforcement padrão (soft) `mandatory` marca required mas não bloqueia;
    // o bloqueio real aparece quando o dono configura `enforcement = "hard"`.
    let d_critica = checker.check().unwrap();
    assert!(d_critica.required, "mandatory marca required");
    assert!(!d_critica.blocking(), "soft não bloqueia");
    let hard = UpdateChecker::new(
        UpdatePolicy::from_config(&UpdateConfig {
            enforcement: UpdateEnforcement::Hard,
            ..Default::default()
        })
        .with_manifest_url(manifest_path.to_string_lossy().to_string()),
    );
    assert!(
        hard.check().unwrap().blocking(),
        "hard + mandatory bloqueia até instalar"
    );
    std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

    // Download + verificação.
    let out = checker
        .download_installer(&decision, &dir.join("cache"))
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);

    // Instalador adulterado é rejeitado.
    let mut ruim = manifest.clone();
    ruim.assets[0].sha256 = "0".repeat(64);
    std::fs::write(&manifest_path, serde_json::to_string(&ruim).unwrap()).unwrap();
    let d2 = checker.check().unwrap();
    let err = checker
        .download_installer(&d2, &dir.join("cache2"))
        .unwrap_err();
    assert!(err.to_string().contains("SHA-256"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enforcement_soft_serve_apenas_para_desenvolvimento() {
    let cfg = UpdateConfig {
        enforcement: UpdateEnforcement::Soft,
        ..Default::default()
    };
    let policy = UpdatePolicy::from_config(&cfg);
    assert_eq!(policy.enforcement, UpdateEnforcement::Soft);
    // Padrão do beta é soft: atualização obrigatória desligada por padrão.
    assert_eq!(
        UpdatePolicy::from_config(&UpdateConfig::default()).enforcement,
        UpdateEnforcement::Soft
    );
}

#[test]
fn relatorio_de_diagnostico_nao_leva_segredo() {
    use fio_telemetry::report::{Report, ReportKind};
    let mut report = Report::new(ReportKind::Error, "teste de vazamento");
    report = report.with_logs(vec![
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".to_string(),
        "token=super-secreto-123".to_string(),
    ]);
    let payload = serde_json::to_string(&report.to_discord(5800)).unwrap();
    assert!(!payload.contains("yAnz5TF"));
    assert!(!payload.contains("super-secreto-123"));
}

#[test]
fn extensao_de_instalador_nao_pode_escapar_do_diretorio() {
    use fio_update::checker::safe_file_name;
    assert!(
        safe_file_name("..\\..\\Windows\\System32\\evil.exe").is_err()
            || safe_file_name("..\\..\\Windows\\System32\\evil.exe").unwrap() == "evil.exe"
    );
    assert_eq!(
        safe_file_name("Desjanjador-Setup-x64.exe").unwrap(),
        "Desjanjador-Setup-x64.exe"
    );
}
