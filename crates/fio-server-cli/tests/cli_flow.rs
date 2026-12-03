//! Testes de integração do fluxo real da CLI: `init` → `peer add` → `render`
//! → `check` → `peer revoke`.
//!
//! Todos os testes rodam num diretório temporário próprio ([`common::TempDir`])
//! e **nenhum deles escreve fora dele**. Também não dependem de `wg`,
//! `systemctl` ou `nft` — o host de teste é Windows e não tem esses binários.

mod common;

use std::collections::HashMap;

use common::{init_options, peer_options, render_options, TempDir};

use fio_core::errors::FioError;
use fio_core::profile::{validate_key, ImportedProfile};
use fio_server_cli::commands::{self, RenderOptions};
use fio_server_cli::model::{PeerRecord, PeersFile, ServerConfig};
use fio_server_cli::store::{self, StorePaths};
use fio_server_cli::{check, health, util, PEERS_SCHEMA, SERVER_SCHEMA};

/// Lê o `server.toml` de um diretório já inicializado.
fn load_config(dir: &std::path::Path) -> ServerConfig {
    store::load_config(&StorePaths::new(dir)).expect("server.toml legível")
}

/// Lê o `peers.json` de um diretório já inicializado.
fn load_peers(dir: &std::path::Path) -> PeersFile {
    store::load_peers(&StorePaths::new(dir)).expect("peers.json legível")
}

#[test]
fn diretorio_de_teste_fica_dentro_do_temp() {
    let temp = TempDir::new("sanidade");
    let canonical = temp.canonical();
    let root = common::temp_root();
    assert!(
        canonical.starts_with(&root),
        "o diretório de teste ({}) precisa ficar em {}",
        canonical.display(),
        root.display()
    );
}

#[test]
fn init_cria_arquivos_e_nao_vaza_chave_privada_no_toml() {
    let temp = TempDir::new("init");
    let dir = temp.path();
    let outcome = commands::init(&init_options(dir)).expect("init");

    let paths = StorePaths::new(dir);
    assert!(paths.config.is_file(), "server.toml criado");
    assert!(paths.key.is_file(), "server.key criado");
    assert!(paths.peers.is_file(), "peers.json criado");

    // A chave privada existe no server.key e é uma chave Curve25519 válida.
    let secret = store::load_server_key(&paths).expect("server.key legível");
    validate_key(secret.as_str()).expect("server.key com chave válida");

    // O server.toml NÃO pode conter a chave privada (nem a palavra PrivateKey).
    let toml_text = std::fs::read_to_string(&paths.config).expect("ler server.toml");
    assert!(
        !toml_text.contains(secret.as_str()),
        "a chave privada nunca pode aparecer no server.toml"
    );
    assert!(!toml_text.contains("PrivateKey"));
    assert!(toml_text.contains("# desjanjador — configuração do servidor"));

    // A chave pública gravada é derivada da privada.
    let config = load_config(dir);
    assert_eq!(
        config.server.public_key,
        fio_server_cli::keys::public_key_of(secret.as_str()).expect("deriva")
    );
    assert_eq!(config.server.public_key, outcome.public_key);
    assert_eq!(config.schema, SERVER_SCHEMA);
    assert_eq!(config.wireguard.network, "10.66.0.0/24");
    assert_eq!(config.server.address, "10.66.0.1/24");
    assert_eq!(config.wireguard.listen_port, 51820);
    assert_eq!(config.wireguard.mtu, 1420);
    assert_eq!(config.wireguard.persistent_keepalive, 25);
    assert_eq!(config.dns.servers, vec!["1.1.1.1".to_string()]);
    assert_eq!(config.server.endpoint, "203.0.113.10:51820");

    // O cadastro nasce vazio e versionado.
    let peers = load_peers(dir);
    assert_eq!(peers.schema, PEERS_SCHEMA);
    assert!(peers.peers.is_empty());
    assert!(
        !peers.doc.is_empty(),
        "o _doc documenta o formato do arquivo"
    );
}

#[test]
fn init_sem_endpoint_usa_placeholder_e_avisa() {
    let temp = TempDir::new("init-placeholder");
    let dir = temp.path();
    let mut options = init_options(dir);
    options.endpoint = None;
    let outcome = commands::init(&options).expect("init sem endpoint");

    assert_eq!(
        load_config(dir).server.endpoint,
        "203.0.113.10:51820".to_string()
    );
    assert!(
        outcome.warnings.iter().any(|w| w.contains("placeholder")),
        "precisa avisar que o endpoint é de documentação: {:?}",
        outcome.warnings
    );
}

#[test]
fn init_recusa_sobrescrever_sem_force() {
    let temp = TempDir::new("init-force");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("primeiro init");

    let error = commands::init(&init_options(dir)).expect_err("segundo init sem --force");
    assert_eq!(error.exit_code(), 73, "código de 'já inicializado'");

    let key_before = store::load_server_key(&StorePaths::new(dir)).expect("chave");

    let mut forced = init_options(dir);
    forced.force = true;
    let outcome = commands::init(&forced).expect("init --force");
    assert!(outcome.overwritten);
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.contains("server.key mudou")),
        "--force precisa avisar que os perfis antigos morrem"
    );

    let key_after = store::load_server_key(&StorePaths::new(dir)).expect("chave");
    assert_ne!(
        key_before.as_str(),
        key_after.as_str(),
        "a chave foi trocada"
    );
}

#[test]
fn peer_add_aloca_ips_sequenciais_e_perfil_e_importavel() {
    let temp = TempDir::new("peer-add");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    let config = load_config(dir);

    let first = commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer 1");
    assert_eq!(first.address, "10.66.0.2/32");
    let second = commands::peer_add(&peer_options(dir, "Ciclano-Notebook")).expect("peer 2");
    assert_eq!(second.address, "10.66.0.3/32");
    let third = commands::peer_add(&peer_options(dir, "Beltrano")).expect("peer 3");
    assert_eq!(third.address, "10.66.0.4/32");

    // O perfil é um .conf do WireGuard válido para o parser do app.
    let profile = ImportedProfile::parse(&second.profile).expect("perfil importável");
    assert_eq!(profile.address, "10.66.0.3/32");
    assert_eq!(profile.endpoint, config.server.endpoint);
    assert_eq!(profile.peer_public_key, config.server.public_key);
    assert_eq!(profile.mtu, 1420);
    assert_eq!(profile.persistent_keepalive, 25);
    assert_eq!(profile.dns.as_deref(), Some("1.1.1.1"));
    assert_eq!(profile.allowed_ips, vec!["0.0.0.0/0", "::/0"]);

    // A chave privada do perfil é do cliente (diferente da do servidor) e a
    // pública salva no cadastro é derivada dela.
    let server_key = store::load_server_key(&StorePaths::new(dir)).expect("server key");
    assert_ne!(profile.private_key, server_key.as_str());
    assert_eq!(
        profile.peer_public_key, config.server.public_key,
        "PublicKey do perfil é a chave pública do SERVIDOR"
    );
    assert_eq!(
        second.peer.public_key,
        fio_server_cli::keys::public_key_of(&profile.private_key).expect("deriva"),
        "a chave pública do cadastro é derivada da privada entregue"
    );

    // Cadastro persistido com os três peers, todos ativos.
    let peers = load_peers(dir);
    assert_eq!(peers.peers.len(), 3);
    assert_eq!(peers.active().count(), 3);
    assert_eq!(third.active_peers, 3);
}

#[test]
fn peer_add_recusa_nome_duplicado() {
    let temp = TempDir::new("peer-dup");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer 1");

    let error = commands::peer_add(&peer_options(dir, "Fulano-PC")).expect_err("duplicado");
    assert_eq!(error.exit_code(), 65);
    assert!(error.to_string().contains("já existe um peer"));

    // Comparação não diferencia maiúsculas de minúsculas.
    let error = commands::peer_add(&peer_options(dir, "fulano-pc")).expect_err("duplicado (caixa)");
    assert_eq!(error.exit_code(), 65);

    // E o cadastro continua com um peer só.
    assert_eq!(load_peers(dir).peers.len(), 1);
}

#[test]
fn peer_add_recusa_ip_ocupado_e_fora_da_rede() {
    let temp = TempDir::new("peer-ip");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "A")).expect("peer A");

    let mut options = peer_options(dir, "B");
    options.address = Some("10.66.0.2".to_string());
    let error = commands::peer_add(&options).expect_err("IP em uso");
    assert_eq!(error.exit_code(), 2, "erro de uso");

    let mut options = peer_options(dir, "C");
    options.address = Some("10.99.0.5".to_string());
    assert!(commands::peer_add(&options).is_err(), "IP fora da rede");

    let mut options = peer_options(dir, "D");
    options.address = Some("10.66.0.1".to_string());
    assert!(
        commands::peer_add(&options).is_err(),
        "endereço do servidor não pode ser usado por peer"
    );

    // Um endereço explícito livre é aceito e normalizado.
    let mut options = peer_options(dir, "E");
    options.address = Some("10.66.0.42".to_string());
    let outcome = commands::peer_add(&options).expect("IP livre");
    assert_eq!(outcome.address, "10.66.0.42/32");

    // O próximo automático continua sequencial (primeiro livre).
    let outcome = commands::peer_add(&peer_options(dir, "F")).expect("próximo livre");
    assert_eq!(outcome.address, "10.66.0.3/32");
}

#[test]
fn peer_add_grava_perfil_com_out() {
    let temp = TempDir::new("peer-out");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");

    let mut options = peer_options(dir, "Fulano-PC");
    options.out = Some(temp.join("Fulano-PC.conf"));
    let outcome = commands::peer_add(&options).expect("peer add --out");

    let out_path = outcome.out_path.expect("caminho gravado");
    let written = std::fs::read_to_string(&out_path).expect("ler perfil gravado");
    assert_eq!(written, outcome.profile);
    let parsed = ImportedProfile::parse(&written).expect("perfil gravado é válido");
    assert_eq!(parsed.address, "10.66.0.2/32");
}

#[test]
fn peer_revoke_exclui_do_render_mantendo_historico() {
    let temp = TempDir::new("revoke");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer 1");
    commands::peer_add(&peer_options(dir, "Ciclano")).expect("peer 2");

    // Antes da revogação, os dois aparecem no wg0.conf.
    let outcome = commands::render(&render_options(dir)).expect("render 1");
    let wg0 = std::fs::read_to_string(dir.join("wg0.conf")).expect("wg0.conf");
    assert!(wg0.contains("# nome: Fulano-PC"));
    assert!(wg0.contains("# nome: Ciclano"));
    assert_eq!(
        outcome.files.len(),
        4,
        "wg0.conf, nftables, peers.nft, sha256"
    );

    let revoked = commands::peer_revoke(dir, "Fulano-PC").expect("revoke");
    assert_eq!(revoked.remaining_active, 1);
    assert!(revoked.peer.revoked_unix.is_some());

    // O histórico permanece no cadastro...
    let peers = load_peers(dir);
    assert_eq!(peers.peers.len(), 2);
    assert_eq!(peers.active().count(), 1);
    assert_eq!(peers.revoked().count(), 1);
    let record: &PeerRecord = peers.find("Fulano-PC").expect("registro preservado");
    assert!(record.revoked_unix.is_some());

    // ...mas o render deixa de incluir o peer revogado.
    commands::render(&render_options(dir)).expect("render 2");
    let wg0 = std::fs::read_to_string(dir.join("wg0.conf")).expect("wg0.conf");
    assert!(
        !wg0.contains("# nome: Fulano-PC"),
        "revogado fora do wg0.conf"
    );
    assert!(
        !wg0.contains("10.66.0.2/32"),
        "IP do revogado fora do wg0.conf"
    );
    assert!(wg0.contains("# nome: Ciclano"));

    let nft = std::fs::read_to_string(dir.join("nftables.conf")).expect("nftables.conf");
    assert!(
        nft.contains("elements = { 10.66.0.3 }"),
        "set só com ativos"
    );
    assert!(!nft.contains("10.66.0.2"), "IP revogado fora do firewall");

    // Reexportar um peer revogado falha.
    let error = commands::peer_export(dir, "Fulano-PC", None).expect_err("revogado");
    assert_eq!(error.exit_code(), 68);
}

#[test]
fn revoke_de_peer_inexistente_falha() {
    let temp = TempDir::new("revoke-404");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    let error = commands::peer_revoke(dir, "Ninguem").expect_err("não existe");
    assert_eq!(error.exit_code(), 67);

    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer");
    commands::peer_revoke(dir, "Fulano-PC").expect("revoga");
    // Revogar duas vezes é erro explicativo (não sobrescreve a data).
    let error = commands::peer_revoke(dir, "Fulano-PC").expect_err("já revogado");
    assert!(error.to_string().contains("já foi revogado"));
}

#[test]
fn render_gera_blocos_de_peer_e_firewall_com_a_rede_certa() {
    let temp = TempDir::new("render");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer 1");
    commands::peer_add(&peer_options(dir, "Ciclano")).expect("peer 2");

    let outcome = commands::render(&render_options(dir)).expect("render");
    assert_eq!(outcome.rendered.active_peers, 2);
    assert_eq!(outcome.rendered.wg_conf_name, "wg0.conf");

    // --- wg0.conf -------------------------------------------------------
    let wg0 = std::fs::read_to_string(dir.join("wg0.conf")).expect("wg0.conf");
    assert_eq!(wg0.matches("[Peer]").count(), 2, "um bloco por peer ativo");
    assert_eq!(wg0.matches("PublicKey = ").count(), 2);
    assert!(wg0.contains("[Interface]"));
    assert!(wg0.contains("Address = 10.66.0.1/24"));
    assert!(wg0.contains("ListenPort = 51820"));
    assert!(wg0.contains("MTU = 1420"));

    let config = load_config(dir);
    let secret = store::load_server_key(&StorePaths::new(dir)).expect("chave");
    assert!(
        wg0.contains(&format!("PrivateKey = {}", secret.as_str())),
        "o wg0.conf precisa da chave privada do servidor para subir a interface"
    );

    // Chaves públicas dos dois peers aparecem, cada uma com seu /32.
    for peer in load_peers(dir).active() {
        assert!(wg0.contains(&peer.public_key));
        assert!(wg0.contains(&format!("AllowedIPs = {}", peer.address)));
    }

    // --- nftables.conf --------------------------------------------------
    let nft = std::fs::read_to_string(dir.join("nftables.conf")).expect("nftables.conf");
    assert!(nft.contains("table inet fio"));
    assert!(nft.contains("elements = { 10.66.0.2, 10.66.0.3 }"));
    assert!(
        nft.contains("saddr != 10.66.0.0/24"),
        "rede do túnel no anti-spoofing"
    );
    assert!(nft.contains("udp dport 51820"), "porta do WireGuard");
    assert!(nft.contains("tcp dport 22"), "porta do SSH");
    assert!(nft.contains("iifname \"eth0\"") || nft.contains("oifname \"eth0\""));
    assert!(nft.contains("policy drop"));
    assert!(nft.contains("masquerade"));
    assert!(nft.contains("counter name \"fio_peer_10_66_0_2\""));
    assert!(
        !nft.contains("__"),
        "nenhum placeholder sobra no arquivo final"
    );

    // --- peers.nft ------------------------------------------------------
    let peers_nft = std::fs::read_to_string(dir.join("peers.nft")).expect("peers.nft");
    assert!(peers_nft.contains("elements = { 10.66.0.2, 10.66.0.3 }"));

    // --- checksum -------------------------------------------------------
    let sha_file = std::fs::read_to_string(dir.join("wg0.conf.sha256")).expect("sha256");
    let expected = util::sha256_hex(wg0.as_bytes());
    assert_eq!(sha_file.trim(), format!("{expected}  wg0.conf"));
    assert!(!config.server.public_key.is_empty());
}

#[test]
fn render_respeita_out_dir() {
    let temp = TempDir::new("render-outdir");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer");

    let out_dir = temp.join("saida");
    let outcome = commands::render(&RenderOptions {
        dir: dir.to_path_buf(),
        out_dir: Some(out_dir.clone()),
        template_path: None,
    })
    .expect("render com --out-dir");

    assert!(out_dir.join("wg0.conf").is_file());
    assert!(out_dir.join("nftables.conf").is_file());
    assert!(out_dir.join("peers.nft").is_file());
    assert!(out_dir.join("wg0.conf.sha256").is_file());
    assert!(
        !dir.join("wg0.conf").exists(),
        "com --out-dir nada é escrito no diretório de configuração"
    );
    for file in &outcome.files {
        assert!(file.path.starts_with(&out_dir));
    }
}

#[test]
fn render_recusa_cadastro_invalido() {
    let temp = TempDir::new("render-invalido");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "A")).expect("peer A");

    // Forja um cadastro com IP fora da rede do túnel.
    let mut peers = load_peers(dir);
    peers.peers[0].address = "10.99.0.9/32".to_string();
    store::save_peers(&StorePaths::new(dir), &peers).expect("grava cadastro forjado");

    let error = commands::render(&render_options(dir)).expect_err("render deve recusar");
    assert!(error.to_string().contains("peers.json inválido"));
}

#[test]
fn check_detecta_ip_duplicado_forjado() {
    let temp = TempDir::new("check-dup");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "A")).expect("peer A");
    commands::peer_add(&peer_options(dir, "B")).expect("peer B");

    // Estado limpo: check passa.
    let report = check::run(dir).expect("check limpo");
    assert!(report.ok, "problemas inesperados: {:?}", report.problems);
    assert_eq!(report.peers_active, 2);

    // Adultera o peers.json para dois peers ativos com o MESMO IP.
    let mut peers = load_peers(dir);
    let duplicate = peers.peers[0].address.clone();
    peers.peers[1].address = duplicate;
    store::save_peers(&StorePaths::new(dir), &peers).expect("grava duplicado");

    let report = check::run(dir).expect("check roda mesmo inválido");
    assert!(!report.ok, "check precisa falhar com IP duplicado");
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("duplicado")),
        "mensagem precisa citar duplicidade: {:?}",
        report.problems
    );
    let text = report.to_text();
    assert!(text.contains("Resultado: FALHOU"));
}

#[test]
fn check_detecta_chave_publica_trocada() {
    let temp = TempDir::new("check-key");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");

    // Troca a chave pública publicada por outra válida qualquer.
    let other = fio_server_cli::keys::generate().expect("gera chave");
    let mut config = load_config(dir);
    config.server.public_key = other.public_key().to_string();
    store::save_config(&StorePaths::new(dir), &config).expect("grava config adulterada");

    let report = check::run(dir).expect("check");
    assert!(!report.ok);
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("não corresponde ao server.key")),
        "{:?}",
        report.problems
    );
}

#[test]
fn check_avisa_endpoint_de_documentacao() {
    let temp = TempDir::new("check-endpoint");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");

    let report = check::run(dir).expect("check");
    assert!(report.ok, "placeholder é aviso, não erro");
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("endpoint") && warning.contains("documentação")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn peer_export_reimprime_perfil_sem_revogados() {
    let temp = TempDir::new("export");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    let created = commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer");

    let exported = commands::peer_export(dir, "Fulano-PC", None).expect("export");
    assert_eq!(exported.peer.address, created.peer.address);
    let parsed = ImportedProfile::parse(&exported.profile).expect("perfil válido");
    assert_eq!(parsed.address, created.peer.address);
    assert_eq!(parsed.peer_public_key, load_config(dir).server.public_key);

    // --out grava o perfil de novo.
    let out = temp.join("reenvio.conf");
    let exported = commands::peer_export(dir, "Fulano-PC", Some(&out)).expect("export --out");
    assert!(out.is_file());
    assert_eq!(std::fs::read_to_string(&out).expect("lê"), exported.profile);

    // Nome inexistente é erro claro.
    let error = commands::peer_export(dir, "Ninguem", None).expect_err("não existe");
    assert_eq!(error.exit_code(), 67);
}

#[test]
fn peer_list_nao_expoe_chave_privada() {
    let temp = TempDir::new("list");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    let created = commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer");
    let peer_secret = load_peers(dir).peers[0]
        .private_key
        .clone()
        .expect("chave guardada");

    let handshakes: HashMap<String, i64> = HashMap::new();
    let outcome = commands::peer_list(dir, true, Some(&handshakes)).expect("list");
    assert_eq!(outcome.active, 1);
    assert_eq!(outcome.views.len(), 1);

    let json = serde_json::to_string(&outcome.views).expect("serializa");
    assert!(
        !json.contains(&peer_secret),
        "list --json nunca traz segredo"
    );
    assert!(!json.contains("private_key"));
    assert!(json.contains(&created.peer.public_key));

    // A tabela de terminal também não imprime segredo.
    let table = commands::format_peer_table(&outcome.views);
    assert!(table.contains("Fulano-PC"));
    assert!(table.contains("10.66.0.2/32"));
    assert!(!table.contains(&peer_secret));
}

#[test]
fn health_json_roda_sem_execucao_externa() {
    let temp = TempDir::new("health");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "Fulano-PC")).expect("peer");

    let report = health::run(dir, true).expect("health --no-exec");
    assert!(report.ok, "sem execução externa nada crítico falha");
    assert_eq!(report.config.peers_active, 1);
    assert_eq!(report.config.interface, "wg0");
    assert!(report.wireguard.listen_port.is_none());
    assert!(report
        .checks
        .iter()
        .any(|check| check.id == "wg_interface" && check.detail.contains("--no-exec")));

    let json = serde_json::to_string_pretty(&report).expect("health --json");
    assert!(json.contains("\"schema\""));
    assert!(json.contains("\"checks\""));
    // O diagnóstico nunca inclui a chave privada do servidor.
    let secret = store::load_server_key(&StorePaths::new(dir)).expect("chave");
    assert!(!json.contains(secret.as_str()));
    assert!(report.to_text().contains("diagnóstico do servidor"));
}

#[test]
fn nada_e_escrito_fora_do_diretorio_temporario() {
    // Roda o fluxo completo e confere que todo arquivo gerado está sob o
    // diretório temporário do teste.
    let temp = TempDir::new("escopo");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    commands::peer_add(&peer_options(dir, "A")).expect("peer A");
    commands::render(&render_options(dir)).expect("render");

    let root = temp.canonical();
    let canonical_dir =
        std::fs::canonicalize(dir).expect("canonicalizar o diretório de configuração");
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&canonical_dir)
        .expect("listar diretório")
        .flatten()
    {
        let path = entry.path();
        let canonical = std::fs::canonicalize(&path).expect("canonicalizar arquivo gerado");
        assert!(
            canonical.starts_with(&root),
            "arquivo fora do diretório temporário: {}",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked >= 7,
        "esperados pelo menos 7 arquivos, vieram {checked}"
    );

    // O diretório de configuração usado está sob o temp: nada foi escrito no
    // /etc/fio do host nem em nenhum caminho padrão.
    assert!(canonical_dir.starts_with(&root));
    assert!(
        !dir.to_string_lossy().contains("etc"),
        "o teste nunca usa /etc/fio"
    );
}

#[test]
fn erro_de_diretorio_nao_inicializado_e_explicativo() {
    let temp = TempDir::new("sem-init");
    let dir = temp.join("vazio");
    std::fs::create_dir_all(&dir).expect("cria dir");

    let error = check::run(&dir).expect_err("check sem server.toml");
    assert_eq!(error.exit_code(), 66);
    assert!(error.to_string().contains("init"));
    match error {
        fio_server_cli::error::CliError::MissingConfig(_) => {}
        other => panic!("erro inesperado: {other:?}"),
    }
}

#[test]
fn erro_de_config_corrompida_vira_erro_de_configuracao() {
    let temp = TempDir::new("corrompido");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");
    std::fs::write(dir.join("server.toml"), "schema = ").expect("corrompe");

    let error = check::run(dir).expect_err("check com TOML inválido");
    assert_eq!(error.exit_code(), 66);
    match error {
        fio_server_cli::error::CliError::Core(FioError::Config(_)) => {}
        other => panic!("erro inesperado: {other:?}"),
    }
}

#[test]
fn schema_versionado_antigo_e_recusado() {
    let temp = TempDir::new("schema");
    let dir = temp.path();
    commands::init(&init_options(dir)).expect("init");

    let mut config = load_config(dir);
    config.schema = 99;
    store::save_config(&StorePaths::new(dir), &config).expect("grava schema futuro");

    let report = check::run(dir).expect("check");
    assert!(!report.ok);
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.contains("schema 99 não suportado")),
        "{:?}",
        report.problems
    );
}
