//! Integração de ponta a ponta do núcleo: configuração → perfil → segredo →
//! ciclo de conexão → auditoria → relatório.
//!
//! Roda sem admin, sem rede e sem tocar na rede do host (motor simulado).

use std::path::PathBuf;

use fio_core::config::{Config, Profile, RoutingMode};
use fio_core::events::{AuditEvent, AuditWriter, EventKind};
use fio_core::profile::ImportedProfile;
use fio_core::state::{ConnectionState, StateMachine, StateSnapshot};

const PERFIL: &str = r#"
[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
"#;

fn tmp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fio-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn fluxo_completo_de_importacao_e_configuracao() {
    let dir = tmp("import");

    // 1. Importa o perfil no formato WireGuard.
    let imported = ImportedProfile::parse(PERFIL).expect("perfil válido");

    // 2. Aplica na configuração; a chave privada fica fora do TOML.
    let mut cfg = Config::default();
    let secret_ref = cfg.apply_imported(&imported, "alik-pc", 1_766_000_000);
    assert_eq!(secret_ref, "profile/alik-pc/private-key");
    assert_eq!(cfg.profile.as_ref().unwrap().endpoint, "203.0.113.10:51820");
    cfg.routing.mode = RoutingMode::Selective;

    let texto = toml::to_string_pretty(&cfg).unwrap();
    assert!(
        !texto.contains("yAnz5TF"),
        "chave privada vazou para o TOML"
    );
    assert!(texto.contains("profile/alik-pc/private-key"));

    // 3. Grava e relê do disco.
    let path = dir.join("config.toml");
    cfg.save(&path).unwrap();
    let lido = Config::load(&path).unwrap();
    assert_eq!(lido, cfg);
    assert!(lido.profile.is_some());
    assert!(lido.readiness().is_ok());

    // 4. Regras padrão roteiam apenas o Discord.
    assert_eq!(
        lido.routing.action_for("Discord.exe"),
        fio_core::config::RouteAction::Relay
    );
    assert_eq!(
        lido.routing.action_for("chrome.exe"),
        fio_core::config::RouteAction::Direct
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ciclo_de_conexao_registra_auditoria() {
    let dir = tmp("ciclo");
    let mut audit = AuditWriter::new(dir.join("audit.jsonl"), 1024 * 1024, 3);
    let mut sm = StateMachine::new();

    audit
        .append(AuditEvent::new(EventKind::ServiceStart, "início").with_state(sm.state()))
        .unwrap();

    let passos = [
        (ConnectionState::Preparing, "validando perfil"),
        (ConnectionState::Connecting, "abrindo túnel"),
        (ConnectionState::Connected, "handshake ok"),
    ];
    for (estado, motivo) in passos {
        let ev = sm.transition(estado, motivo, 1_766_000_000).unwrap();
        audit
            .append(
                AuditEvent::new(
                    EventKind::StateChange,
                    format!("{:?} -> {:?}", ev.from, ev.to),
                )
                .with_state(ev.to)
                .with("reason", ev.reason.clone()),
            )
            .unwrap();
    }
    assert_eq!(sm.state(), ConnectionState::Connected);
    assert_eq!(sm.generation(), 3);

    let ev = sm
        .transition(ConnectionState::Disconnecting, "usuário", 1_766_000_100)
        .unwrap();
    assert_eq!(ev.from, ConnectionState::Connected);
    audit
        .append(
            AuditEvent::new(EventKind::Disconnect, "desconexão pedida pelo usuário")
                .with_state(ev.to),
        )
        .unwrap();
    sm.transition(
        ConnectionState::Disconnected,
        "rede restaurada",
        1_766_000_110,
    )
    .unwrap();
    audit
        .append(
            AuditEvent::new(EventKind::PolicyRollback, "rotas restauradas").with_state(sm.state()),
        )
        .unwrap();
    assert_eq!(sm.state().code(), "disconnected");

    let text = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 6);
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(v.get("kind").is_some());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transicao_ilegal_nao_corrompe_estado() {
    let mut sm = StateMachine::new();
    let antes = sm.state();
    assert!(sm
        .transition(ConnectionState::Connected, "atalho", 1)
        .is_err());
    assert_eq!(sm.state(), antes);
    assert_eq!(sm.generation(), 0);
}

#[test]
fn snapshot_sobrevive_a_crash_e_forca_reconciliacao() {
    let dir = tmp("snapshot");
    let mut sm = StateMachine::new();
    sm.transition(ConnectionState::Preparing, "connect", 10)
        .unwrap();
    sm.transition(ConnectionState::Connecting, "engine", 11)
        .unwrap();
    sm.transition(ConnectionState::Connected, "handshake", 12)
        .unwrap();

    let snapshot = sm.snapshot(true, true, true);
    let path = dir.join("state.toml");
    std::fs::write(&path, toml::to_string_pretty(&snapshot).unwrap()).unwrap();

    // "Processo morreu aqui": o próximo start lê o snapshot sujo.
    let lido: StateSnapshot = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(lido.needs_reconciliation());
    let restaurado = StateMachine::restore(&lido);
    assert_eq!(restaurado.state(), ConnectionState::Recovering);

    // Depois do rollback, snapshot limpo não exige mais nada.
    let limpo = StateSnapshot {
        network_applied: false,
        policy_applied: false,
        adapter_created: false,
        partial: false,
        state: ConnectionState::Disconnected,
        ..Default::default()
    };
    assert!(!limpo.needs_reconciliation());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn perfil_invalido_nao_entra_na_configuracao() {
    let ruim = "[Interface]\nPrivateKey = abc\n";
    let err = ImportedProfile::parse(ruim).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("privatekey"));

    let chave_servidor = ImportedProfile::parse(PERFIL)
        .unwrap()
        .peer_public_key
        .clone();
    let mut cfg = Config::default();
    cfg.profile = Some(Profile {
        id: "x".into(),
        display_name: "x".into(),
        endpoint: "sem-porta".into(),
        server_public_key: chave_servidor,
        client_address: "10.0.0.1/32".into(),
        dns: None,
        mtu: 1420,
        persistent_keepalive: 0,
        allowed_ips: vec!["0.0.0.0/0".into()],
        secret_ref: "s".into(),
        created_unix: 0,
    });
    assert!(cfg.validate().is_err());
}
