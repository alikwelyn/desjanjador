//! Binário `desjanjador-server` — CLI administrativa do bare metal do desjanjador.
//!
//! Este arquivo é só a "casca": define os argumentos (clap), inicializa o log,
//! chama a biblioteca (`fio_server_cli`) e imprime o resultado. Toda a lógica
//! testável mora nos módulos da lib.
//!
//! ## Ajuda em pt-BR
//!
//! `desjanjador-server --help`, `desjanjador-server peer --help`, `desjanjador-server peer add --help`
//! documentam cada opção. Os textos abaixo usam `doc =` para explicar o efeito
//! real de cada comando no servidor.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};

use fio_server_cli::check;
use fio_server_cli::commands::{self, InitOptions, PeerAddOptions, RenderOptions};
use fio_server_cli::error::{CliError, CliResult};
use fio_server_cli::health;
use fio_server_cli::util::iso8601_utc;
use fio_server_cli::{
    BIN_NAME, DEFAULT_DIR, DEFAULT_INTERFACE, DEFAULT_KEEPALIVE, DEFAULT_MTU, DEFAULT_NETWORK,
    DEFAULT_WG_PORT, VERSION,
};

/// CLI administrativa do servidor do desjanjador.
#[derive(Debug, Parser)]
#[command(
    name = BIN_NAME,
    version = VERSION,
    about = "desjanjador — provisionamento de peers, revogação e diagnóstico do servidor WireGuard",
    long_about = "Administra o bare metal Linux do desjanjador: cria a configuração do servidor \
                  WireGuard, cadastra/revoga amigos, renderiza wg0.conf + nftables.conf e \
                  diagnostica a saúde do túnel. Não faz login, não usa telemetria e nunca \
                  imprime a chave privada do servidor.",
    propagate_version = true,
    disable_help_subcommand = true,
    after_help = "Exemplos:\n  \
        desjanjador-server init --dir /etc/fio --endpoint 203.0.113.10:51820\n  \
        desjanjador-server peer add --dir /etc/fio --name \"Fulano-PC\" --out /tmp/Fulano-PC.conf\n  \
        desjanjador-server render --dir /etc/fio\n  \
        desjanjador-server check --dir /etc/fio\n  \
        desjanjador-server health --dir /etc/fio --json"
)]
struct Cli {
    /// Aumenta o nível de log no stderr (-v = info, -vv = debug, -vvv = trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

/// Subcomandos.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Cria server.toml, server.key e peers.json num diretório novo.
    Init(InitArgs),
    /// Gerencia os peers (amigos) do túnel.
    #[command(subcommand)]
    Peer(PeerCommands),
    /// Renderiza wg0.conf, nftables.conf, peers.nft e o checksum do wg0.conf.
    Render(RenderArgs),
    /// Valida chaves, IPs, endpoint e permissões (exit code != 0 se houver erro).
    Check(CheckArgs),
    /// Diagnóstico do servidor: WireGuard, systemd, porta UDP, rota, disco, journal.
    Health(HealthArgs),
    /// Mostra versão, alvo de compilação e metadados de build.
    Version,
    /// Gera o script de completação para o shell.
    Completions(CompletionsArgs),
}

/// Opções do `init`.
#[derive(Debug, Args)]
struct InitArgs {
    /// Diretório de configuração (criado se não existir; use /etc/fio em produção).
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Endpoint público dos clientes no formato host:porta (IP fixo ou DNS).
    #[arg(long, value_name = "HOST:PORTA")]
    endpoint: Option<String>,

    /// Rede do túnel em CIDR. O servidor fica no primeiro host e os peers a partir do segundo.
    #[arg(long, value_name = "CIDR", default_value = DEFAULT_NETWORK)]
    network: String,

    /// Nome da interface WireGuard (precisa ter até 15 caracteres).
    #[arg(long, value_name = "IFACE", default_value = DEFAULT_INTERFACE)]
    interface: String,

    /// DNS entregue aos clientes (pode repetir ou separar por vírgula).
    #[arg(long = "dns", value_name = "IP", value_delimiter = ',')]
    dns: Vec<String>,

    /// Porta UDP de escuta do WireGuard.
    #[arg(long, value_name = "PORTA", default_value_t = DEFAULT_WG_PORT)]
    port: u16,

    /// Porta SSH de administração liberada pelo template do firewall.
    #[arg(long = "ssh-port", value_name = "PORTA", default_value_t = 22)]
    ssh_port: u16,

    /// Interface WAN do servidor ("auto" detecta pela rota default em Linux).
    #[arg(long = "wan", value_name = "IFACE")]
    wan: Option<String>,

    /// Sobrescreve uma configuração existente (invalida os perfis já entregues).
    #[arg(long)]
    force: bool,
}

/// Subcomandos de `peer`.
#[derive(Debug, Subcommand)]
enum PeerCommands {
    /// Cria um amigo novo, aloca IP e imprime o perfil WireGuard dele.
    Add(PeerAddArgs),
    /// Lista os peers cadastrados (ativos e, com --all, revogados).
    List(PeerListArgs),
    /// Revoga um peer (mantém o histórico; o render deixa de incluí-lo).
    Revoke(PeerRevokeArgs),
    /// Reimprime (e opcionalmente grava) o perfil de um peer existente.
    Export(PeerExportArgs),
}

/// Opções do `peer add`.
#[derive(Debug, Args)]
struct PeerAddArgs {
    /// Diretório de configuração (o mesmo usado no `init`).
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Nome do amigo (único, até 64 caracteres; ex.: "Fulano-PC").
    #[arg(long, value_name = "NOME")]
    name: String,

    /// Endereço fixo do peer (padrão: próximo IP livre da rede do túnel).
    #[arg(long, value_name = "IP")]
    address: Option<String>,

    /// Anotação livre que fica registrada no peers.json e no wg0.conf.
    #[arg(long, value_name = "TEXTO", default_value = "")]
    note: String,

    /// AllowedIPs do perfil do cliente (padrão: 0.0.0.0/0,::/0 = túnel total).
    #[arg(long = "allowed-ips", value_name = "CIDR", value_delimiter = ',')]
    allowed_ips: Vec<String>,

    /// Grava o perfil num arquivo (ou num diretório, usando <nome>.conf).
    #[arg(long, value_name = "ARQUIVO")]
    out: Option<PathBuf>,
}

/// Opções do `peer list`.
#[derive(Debug, Args)]
struct PeerListArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Saída em JSON (sem chaves privadas).
    #[arg(long)]
    json: bool,

    /// Inclui os peers revogados (histórico de auditoria).
    #[arg(long)]
    all: bool,
}

/// Opções do `peer revoke`.
#[derive(Debug, Args)]
struct PeerRevokeArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Nome do peer a revogar.
    #[arg(long, value_name = "NOME")]
    name: String,
}

/// Opções do `peer export`.
#[derive(Debug, Args)]
struct PeerExportArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Nome do peer.
    #[arg(long, value_name = "NOME")]
    name: String,

    /// Grava o perfil num arquivo (ou num diretório, usando <nome>.conf).
    #[arg(long, value_name = "ARQUIVO")]
    out: Option<PathBuf>,
}

/// Opções do `render`.
#[derive(Debug, Args)]
struct RenderArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Onde escrever os arquivos (padrão: o próprio --dir).
    #[arg(long = "out-dir", value_name = "DIR")]
    out_dir: Option<PathBuf>,

    /// Template alternativo do nftables (padrão: o embutido no binário).
    #[arg(long = "nft-template", value_name = "ARQUIVO")]
    nft_template: Option<PathBuf>,
}

/// Opções do `check`.
#[derive(Debug, Args)]
struct CheckArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,
}

/// Opções do `health`.
#[derive(Debug, Args)]
struct HealthArgs {
    /// Diretório de configuração.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    /// Saída em JSON (uma linha por campo, ideal para journal/monitoramento).
    #[arg(long)]
    json: bool,

    /// Não executa nenhum comando externo (wg, systemctl, nft, ip, df, journalctl).
    #[arg(long = "no-exec")]
    no_exec: bool,
}

/// Opções do `completions`.
#[derive(Debug, Args)]
struct CompletionsArgs {
    /// Shell alvo.
    #[arg(long, value_name = "SHELL", value_enum, default_value_t = ShellChoice::Bash)]
    shell: ShellChoice,
}

/// Shells suportados na geração de completação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ShellChoice {
    Bash,
    Zsh,
    Fish,
    #[value(name = "powershell")]
    PowerShell,
    Elvish,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    match dispatch(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(error) => {
            // Mensagem de erro sempre em stderr, em pt-BR, sem segredo.
            eprintln!("desjanjador-server: {error}");
            if let CliError::Usage(_) = error {
                eprintln!("Dica: `{BIN_NAME} --help` lista os comandos e `{BIN_NAME} <comando> --help` explica cada opção.");
            }
            ExitCode::from(error.exit_code().clamp(1, 255) as u8)
        }
    }
}

/// Despacha o subcomando, devolvendo o exit code desejado.
fn dispatch(cli: Cli) -> CliResult<i32> {
    match cli.command {
        Commands::Init(args) => cmd_init(args),
        Commands::Peer(command) => match command {
            PeerCommands::Add(args) => cmd_peer_add(args),
            PeerCommands::List(args) => cmd_peer_list(args),
            PeerCommands::Revoke(args) => cmd_peer_revoke(args),
            PeerCommands::Export(args) => cmd_peer_export(args),
        },
        Commands::Render(args) => cmd_render(args),
        Commands::Check(args) => cmd_check(args),
        Commands::Health(args) => cmd_health(args),
        Commands::Version => {
            cmd_version();
            Ok(0)
        }
        Commands::Completions(args) => cmd_completions(args),
    }
}

/// Inicializa o `tracing` no stderr (respeita `FIO_LOG`).
fn init_tracing(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = std::env::var("FIO_LOG")
        .unwrap_or_else(|_| format!("fio_server_cli={level},fio_core={level}"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

fn cmd_init(args: InitArgs) -> CliResult<i32> {
    let options = InitOptions {
        dir: args.dir,
        endpoint: args.endpoint,
        network: args.network,
        interface: args.interface,
        dns: args.dns,
        port: args.port,
        ssh_port: args.ssh_port,
        wan: args.wan,
        force: args.force,
    };
    let outcome = commands::init(&options)?;

    println!("desjanjador — servidor inicializado");
    println!("  diretório    : {}", outcome.paths.dir.display());
    println!("  configuração : {}", outcome.paths.config.display());
    println!(
        "  chave        : {} (permissão 0600; NUNCA copie este arquivo)",
        outcome.paths.key.display()
    );
    println!("  cadastro     : {}", outcome.paths.peers.display());
    println!("  chave pública: {}", outcome.public_key);
    println!(
        "  origem da chave: {}",
        match outcome.key_origin {
            fio_server_cli::keys::KeyOrigin::OsEntropy => "entropia do sistema operacional",
            fio_server_cli::keys::KeyOrigin::WgTools => "`wg genkey` (fallback)",
        }
    );
    println!(
        "  criado em    : {} ({})",
        iso8601_utc(outcome.created_unix),
        outcome.created_unix
    );
    println!();
    println!("Próximos passos:");
    println!(
        "  1.  edite [server].endpoint em {} se ainda for o placeholder",
        outcome.paths.config.display()
    );
    println!(
        "  2.  crie o primeiro amigo:  {BIN_NAME} peer add --dir {} --name \"Fulano-PC\"",
        outcome.paths.dir.display()
    );
    println!(
        "  3.  gere os artefatos:      {BIN_NAME} render --dir {}",
        outcome.paths.dir.display()
    );
    println!(
        "  4.  valide tudo:            {BIN_NAME} check --dir {}",
        outcome.paths.dir.display()
    );

    print_warnings(&outcome.warnings);
    Ok(0)
}

// ---------------------------------------------------------------------------
// peer add / list / revoke / export
// ---------------------------------------------------------------------------

fn cmd_peer_add(args: PeerAddArgs) -> CliResult<i32> {
    let options = PeerAddOptions {
        dir: args.dir,
        name: args.name,
        address: args.address,
        note: args.note,
        allowed_ips: args.allowed_ips,
        out: args.out,
    };
    let outcome = commands::peer_add(&options)?;

    println!("Peer criado");
    println!("  nome         : {}", outcome.peer.name);
    println!("  endereço     : {}", outcome.address);
    println!("  chave pública: {}", outcome.peer.public_key);
    println!(
        "  criado em    : {}",
        iso8601_utc(outcome.peer.created_unix)
    );
    println!("  peers ativos : {}", outcome.active_peers);
    match &outcome.out_path {
        Some(path) => println!("  perfil salvo : {}", path.display()),
        None => println!("  perfil       : impresso abaixo (use --out para gravar em arquivo)"),
    }
    println!();
    println!(
        "⚠ O perfil abaixo contém a chave privada DESTE peer. Entregue por canal \
         privado e apague o arquivo depois do import."
    );
    println!();
    print!("{}", outcome.profile);
    println!();
    println!(
        "Depois de entregar o perfil, rode `{BIN_NAME} render --dir <dir>` para que o \
         servidor passe a aceitar este peer."
    );
    Ok(0)
}

fn cmd_peer_list(args: PeerListArgs) -> CliResult<i32> {
    // Handshake é best-effort: no Windows não há `wg` e a coluna fica "—".
    let handshakes = commands::local_handshakes("wg0");
    let outcome = commands::peer_list(&args.dir, args.all, handshakes.as_ref())?;

    if args.json {
        let payload = serde_json::json!({
            "dir": args.dir.display().to_string(),
            "interface": outcome.config.wireguard.interface,
            "network": outcome.config.wireguard.network,
            "endpoint": outcome.config.server.endpoint,
            "active": outcome.active,
            "revoked": outcome.revoked,
            "peers": outcome.views,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(0);
    }

    println!(
        "Peers de {} ({} ativo(s), {} revogado(s){})",
        args.dir.display(),
        outcome.active,
        outcome.revoked,
        if args.all {
            ""
        } else {
            "; use --all para ver revogados"
        }
    );
    println!();
    if outcome.views.is_empty() {
        println!("Nenhum peer cadastrado. Crie um com:");
        println!(
            "  {BIN_NAME} peer add --dir {} --name \"Fulano-PC\"",
            args.dir.display()
        );
        return Ok(0);
    }
    print!("{}", commands::format_peer_table(&outcome.views));
    Ok(0)
}

fn cmd_peer_revoke(args: PeerRevokeArgs) -> CliResult<i32> {
    let outcome = commands::peer_revoke(&args.dir, &args.name)?;
    let revoked_at = outcome
        .peer
        .revoked_unix
        .map(iso8601_utc)
        .unwrap_or_else(|| "?".into());

    println!("Peer revogado");
    println!("  nome        : {}", outcome.peer.name);
    println!("  endereço    : {}", outcome.peer.address);
    println!("  revogado em : {revoked_at}");
    println!("  ativos      : {}", outcome.remaining_active);
    println!();
    println!("O histórico continua em peers.json (auditoria). Para valer no servidor:");
    println!("  {BIN_NAME} render --dir {}", args.dir.display());
    println!("  wg syncconf <iface> <(wg-quick strip <iface>)   # ou systemctl restart fio-wg");
    Ok(0)
}

fn cmd_peer_export(args: PeerExportArgs) -> CliResult<i32> {
    let outcome = commands::peer_export(&args.dir, &args.name, args.out.as_deref())?;
    println!("Perfil regenerado");
    println!("  nome      : {}", outcome.peer.name);
    println!("  endereço  : {}", outcome.peer.address);
    if let Some(path) = &outcome.out_path {
        println!("  arquivo   : {}", path.display());
    }
    println!();
    println!("⚠ O perfil contém a chave privada deste peer. Entregue em canal privado.");
    println!();
    print!("{}", outcome.profile);
    Ok(0)
}

// ---------------------------------------------------------------------------
// render
// ---------------------------------------------------------------------------

fn cmd_render(args: RenderArgs) -> CliResult<i32> {
    let options = RenderOptions {
        dir: args.dir,
        out_dir: args.out_dir,
        template_path: args.nft_template,
    };
    let outcome = commands::render(&options)?;

    println!("Configuração renderizada");
    println!("  interface : {}", outcome.interface);
    println!(
        "  peers     : {} ativo(s), {} revogado(s) fora do wg0.conf",
        outcome.rendered.active_peers, outcome.rendered.revoked_peers
    );
    println!();
    println!("Arquivos:");
    for file in &outcome.files {
        println!(
            "  {:<28} {:>7} bytes{}",
            file.path.display().to_string(),
            file.bytes,
            if file.secret {
                "  (0600, contém segredo)"
            } else {
                ""
            }
        );
    }
    println!();
    println!(
        "  SHA-256 do {}: {}",
        outcome.rendered.wg_conf_name, outcome.rendered.wg_conf_sha256
    );
    println!();
    println!("Aplicar no servidor:");
    println!(
        "  sudo install -m 600 {}/{} /etc/wireguard/{}",
        args_dir_display(&outcome.files),
        outcome.rendered.wg_conf_name,
        outcome.rendered.wg_conf_name
    );
    println!("  sudo wg-quick down {} || true", outcome.interface);
    println!("  sudo wg-quick up {}", outcome.interface);
    println!(
        "  sudo nft -f {}/nftables.conf",
        args_dir_display(&outcome.files)
    );
    println!("  # ou, com as units do projeto: sudo systemctl restart fio-wg fio-firewall");

    print_warnings(&outcome.warnings);
    Ok(0)
}

/// Diretório onde os arquivos foram gravados (para as dicas de aplicação).
fn args_dir_display(files: &[fio_server_cli::render::WrittenFile]) -> String {
    files
        .first()
        .and_then(|file| file.path.parent())
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| ".".to_string())
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

fn cmd_check(args: CheckArgs) -> CliResult<i32> {
    let report = check::run(&args.dir)?;
    print!("{}", report.to_text());
    Ok(if report.ok { 0 } else { 66 })
}

// ---------------------------------------------------------------------------
// health
// ---------------------------------------------------------------------------

fn cmd_health(args: HealthArgs) -> CliResult<i32> {
    let report = health::run(&args.dir, args.no_exec)?;
    if args.json {
        let mut json = serde_json::to_string_pretty(&report)?;
        json.push('\n');
        print!("{json}");
    } else {
        print!("{}", report.to_text());
    }
    Ok(if report.ok { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// version / completions
// ---------------------------------------------------------------------------

fn cmd_version() {
    println!("{BIN_NAME} {VERSION}");
    println!("  fio-core   : {}", fio_core::version::VERSION);
    println!("  alvo       : {}", fio_core::version::TARGET);
    println!("  perfil     : {}", fio_core::version::PROFILE);
    println!("  commit     : {}", fio_core::version::GIT_SHA);
    println!("  build      : {}", fio_core::version::BUILD_DATE);
    println!(
        "  schema     : server.toml v{}, peers.json v{}",
        fio_server_cli::SERVER_SCHEMA,
        fio_server_cli::PEERS_SCHEMA
    );
    println!("  padrões    : rede {DEFAULT_NETWORK}, interface {DEFAULT_INTERFACE}, porta {DEFAULT_WG_PORT}, MTU {DEFAULT_MTU}, keepalive {DEFAULT_KEEPALIVE}");
}

fn cmd_completions(args: CompletionsArgs) -> CliResult<i32> {
    let shell = match args.shell {
        ShellChoice::Bash => clap_complete::Shell::Bash,
        ShellChoice::Zsh => clap_complete::Shell::Zsh,
        ShellChoice::Fish => clap_complete::Shell::Fish,
        ShellChoice::PowerShell => clap_complete::Shell::PowerShell,
        ShellChoice::Elvish => clap_complete::Shell::Elvish,
    };
    let mut command = Cli::command();
    clap_complete::generate(shell, &mut command, BIN_NAME, &mut std::io::stdout());
    Ok(0)
}

/// Imprime avisos em stderr, prefixados, sem poluir a saída de dados.
fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("aviso: {warning}");
    }
}
