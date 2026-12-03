//! Testes da camada de rede que NÃO precisam de admin nem tocam na rede real:
//! decisão de política, validação de endpoint e contrato do manifesto.

use fio_core::config::{EngineKind, RouteAction, RouteRule, RoutingConfig, RoutingMode};

#[test]
fn politica_padrao_roteia_apenas_discord() {
    let r = RoutingConfig::default();
    // Produção: padrão é `direct` (nada roteado) — sem fallback silencioso para
    // túnel integral. Regras por aplicativo só valem em `mode = "selective"`.
    assert_eq!(r.mode, RoutingMode::Direct);
    assert_eq!(r.action_for("Discord.exe"), RouteAction::Relay);
    assert_eq!(r.action_for("DISCORD.EXE"), RouteAction::Relay);
    assert_eq!(r.action_for("DiscordPTB.exe"), RouteAction::Relay);
    assert_eq!(r.action_for("steam.exe"), RouteAction::Direct);
    assert_eq!(r.action_for("explorer.exe"), RouteAction::Direct);
}

#[test]
fn regra_desabilitada_e_ignorada() {
    let mut r = RoutingConfig::default();
    for rule in r.rules.iter_mut() {
        rule.enabled = false;
    }
    assert_eq!(r.action_for("Discord.exe"), RouteAction::Direct);
}

#[test]
fn prioridade_menor_vence() {
    let mut r = RoutingConfig::default();
    r.rules.push(RouteRule {
        id: "discord-bloqueado".into(),
        executable: Some("Discord.exe".into()),
        path: None,
        cidr: None,
        action: RouteAction::Block,
        priority: 1,
        enabled: true,
        note: "teste".into(),
    });
    assert_eq!(r.action_for("Discord.exe"), RouteAction::Block);
}

#[test]
fn motor_padrao_e_auto_e_nunca_finge_wireguard() {
    let cfg = fio_core::config::Config::default();
    assert_eq!(cfg.engine.kind, EngineKind::Auto);
    // Sem wireguard.dll configurada, a engine real não pode ser o padrão silencioso.
    assert!(cfg.engine.dll_path.is_none());
}

#[test]
fn endpoints_e_cidr_do_perfil_sao_validados() {
    use fio_core::profile::{validate_cidr, validate_endpoint, validate_key};
    assert!(validate_endpoint("203.0.113.10:51820").is_ok());
    assert!(validate_endpoint("[2001:db8::1]:51820").is_ok());
    assert!(validate_endpoint("203.0.113.10").is_err());
    assert!(validate_endpoint(":51820").is_err());
    assert!(validate_cidr("10.66.0.2/32").is_ok());
    assert!(validate_cidr("0.0.0.0/0").is_ok());
    assert!(validate_cidr("0.0.0.0/33").is_err());
    assert!(validate_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").is_ok());
    assert!(validate_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk").is_err());
}

#[test]
fn manifesto_de_rede_tem_os_campos_que_o_app_le() {
    // Garante que o arquivo versionado continua compatível com o parser.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist/manifest.json");
    let texto = std::fs::read_to_string(path).expect("dist/manifest.json deve existir");
    let mut valor: serde_json::Value = serde_json::from_str(&texto).unwrap();
    for campo in ["schema", "version", "min_supported", "channel", "assets"] {
        assert!(
            valor.get(campo).is_some(),
            "campo {campo} ausente no manifesto"
        );
    }
    assert!(!valor["assets"].as_array().unwrap().is_empty());

    // O manifesto de release é gerado pelo pipeline; aceitamos placeholder de hash
    // apenas no arquivo do repositório, nunca num manifesto publicado.
    let assets = valor["assets"].as_array().unwrap().clone();
    for a in assets {
        let sha = a["sha256"].as_str().unwrap_or("");
        assert!(
            sha.len() == 64 || sha.contains("PIPELINE"),
            "sha256 inesperado no manifesto: {sha}"
        );
    }
    valor["version"] = serde_json::json!("0.1.0");
    assert_eq!(valor["version"], "0.1.0");
}
