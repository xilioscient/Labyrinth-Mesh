use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use labyrinth_core::pipeline;

#[derive(Deserialize, Serialize, Default, Debug)]
struct ConfigFile {
    #[serde(default)]
    send: SendConfig,
    #[serde(default)]
    recv: RecvConfig,
    #[serde(default)]
    common: CommonConfig,
}

#[derive(Deserialize, Serialize, Default, Debug)]
struct SendConfig {
    to: Option<String>,
    remotes: Option<String>,
    jitter_min: Option<u64>,
    jitter_max: Option<u64>,
    stagger: Option<u64>,
}

#[derive(Deserialize, Serialize, Default, Debug)]
struct RecvConfig {
    ctrl: Option<String>,
    udp: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Debug)]
struct CommonConfig {
    mgmt: Option<String>,
}

fn load_config(path: Option<&PathBuf>) -> ConfigFile {
    let p = match path {
        Some(p) => p.clone(),
        None => {
            if let Ok(env) = std::env::var("LABYRINTH_CONFIG") {
                PathBuf::from(env)
            } else {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                PathBuf::from(home).join(".labyrinth").join("config.toml")
            }
        }
    };
    match std::fs::read_to_string(&p) {
        Ok(s) => toml::from_str(&s).unwrap_or_else(|e| {
            eprintln!("[labyrinth] warning: config file {:?} parse error: {e}", p);
            ConfigFile::default()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfigFile::default(),
        Err(e) => {
            eprintln!("[labyrinth] warning: could not read config {:?}: {e}", p);
            ConfigFile::default()
        }
    }
}

#[derive(Parser)]
#[command(
    name = "labyrinth",
    about = "Labyrinth-Mesh — post-quantum resilient multi-path tunnel",
    version
)]
struct Cli {
    /// Config file path (default: ~/.labyrinth/config.toml)
    #[arg(long, short = 'c', global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Send data through the tunnel (file or stdin)
    Send(SendArgs),
    /// Receive data from the tunnel (file or stdout)
    Recv(RecvArgs),
    /// Query the management plane and print live metrics
    Status(StatusArgs),
    /// Interactive setup wizard
    Setup,
}

#[derive(Args)]
struct SendArgs {
    /// Receiver control address for KEM key exchange
    #[arg(long, default_value = "127.0.0.1:8199")]
    to: SocketAddr,

    /// File to send (reads stdin when omitted)
    #[arg(long, short = 'f')]
    file: Option<PathBuf>,

    /// UDP remote addresses, comma-separated
    #[arg(long, default_value = "127.0.0.1:8200")]
    remotes: String,

    /// Inter-batch jitter minimum (ms)
    #[arg(long, default_value_t = 200)]
    jitter_min: u64,

    /// Inter-batch jitter maximum (ms)
    #[arg(long, default_value_t = 1200)]
    jitter_max: u64,

    /// Intra-batch share stagger (ms)
    #[arg(long, default_value_t = 5)]
    stagger: u64,

    /// Start management plane on this address
    #[arg(long)]
    mgmt: Option<String>,

    /// Expected receiver signing key fingerprint (e.g. "ab:cd:ef:01:02:03:04:05").
    /// If set, the connection is aborted when the receiver's Dilithium pk does not match.
    #[arg(long)]
    receiver_key: Option<String>,

    /// Threshold KEM: minimum relay shares required to reconstruct session key.
    /// When set, the receiver must have been started with --tkem-relays >= this value.
    /// Security: session key requires compromising this many relay sub-keys simultaneously.
    #[arg(long)]
    tkem_threshold: Option<usize>,

    /// Use real HTTPS/HTTP2 transport instead of raw UDP.
    /// Receiver must also be started with --http. Shares are POSTed via TLS 1.3 + HTTP/2
    /// with Chrome-like headers and empirical size bucketing. Zero external configuration.
    #[arg(long, default_value_t = false)]
    http: bool,
}

#[derive(Args)]
struct RecvArgs {
    /// TCP control listen address (serves receiver public key)
    #[arg(long, default_value = "127.0.0.1:8199")]
    ctrl: SocketAddr,

    /// UDP listen address
    #[arg(long, default_value = "127.0.0.1:8200")]
    udp: SocketAddr,

    /// Write received data to this file (writes stdout when omitted)
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,

    /// Start management plane on this address
    #[arg(long)]
    mgmt: Option<String>,

    /// Enable Dilithium3 signing of KEM public key (prevents MITM on ctrl channel).
    /// Prints fingerprint to stderr on startup.
    #[arg(long)]
    sign: bool,

    /// Threshold KEM: number of independent relay sub-keypairs to generate.
    /// Session key requires >= --tkem-threshold shares from distinct relay sub-keys.
    /// Eliminates single-point-of-compromise in the KEM setup phase.
    #[arg(long, default_value_t = 1)]
    tkem_relays: usize,

    /// Use real HTTPS/HTTP2 transport instead of raw UDP.
    /// Generates a self-signed TLS cert at startup; fingerprint is exchanged via the
    /// existing Dilithium3-signed ctrl channel. Sender must also use --http.
    #[arg(long, default_value_t = false)]
    http: bool,
}

#[derive(Args)]
struct StatusArgs {
    /// Management plane address
    #[arg(long, default_value = "127.0.0.1:9090")]
    mgmt: String,

    /// Output format: text or json
    #[arg(long, default_value = "text")]
    format: String,
}

fn parse_remotes(s: &str) -> Vec<SocketAddr> {
    s.split(',').filter_map(|p| p.trim().parse().ok()).collect()
}

fn cmd_send(args: SendArgs, cfg: &ConfigFile) {
    let remotes_str = args.remotes.as_str();
    let remotes = parse_remotes(
        if remotes_str != "127.0.0.1:8200" {
            remotes_str
        } else {
            cfg.send.remotes.as_deref().unwrap_or(remotes_str)
        },
    );
    if remotes.is_empty() {
        eprintln!("error: --remotes contains no valid addresses");
        std::process::exit(1);
    }

    let mgmt = args.mgmt.or_else(|| cfg.common.mgmt.clone());

    pipeline::run_send(pipeline::SendParams {
        to: args.to,
        file: args.file,
        remotes,
        jitter_min: args.jitter_min,
        jitter_max: args.jitter_max,
        stagger: args.stagger,
        mgmt,
        receiver_key: args.receiver_key,
        tkem_threshold: args.tkem_threshold,
        http: args.http,
    });
}

fn cmd_recv(args: RecvArgs, cfg: &ConfigFile) {
    let mgmt = args.mgmt.or_else(|| cfg.common.mgmt.clone());

    pipeline::run_recv(pipeline::RecvParams {
        ctrl: args.ctrl,
        udp: args.udp,
        output: args.output,
        mgmt,
        sign: args.sign,
        tkem_relays: args.tkem_relays,
        http: args.http,
    });
}

#[derive(Deserialize)]
struct HealthResp {
    status: String,
    paths_active: usize,
    paths_total: usize,
}

#[derive(Deserialize)]
struct MetricsResp {
    session_count: usize,
    fragments_sent: u64,
    fragments_recv: u64,
    reconstructed_count: u64,
    ratchet_step: u64,
    replay_detected_count: u64,
    last_bps: f64,
}

fn cmd_status(args: StatusArgs, cfg: &ConfigFile) {
    let raw = args.mgmt.as_str();
    let addr = if raw == "127.0.0.1:9090" {
        cfg.common.mgmt.as_deref().unwrap_or(raw)
    } else {
        raw
    };
    let base = if addr.starts_with("http") {
        addr.to_string()
    } else {
        format!("http://{addr}")
    };

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .expect("http client");

    let health: Option<HealthResp> = client.get(format!("{base}/health")).send()
        .and_then(|r| r.json()).ok();
    let metrics: Option<MetricsResp> = client.get(format!("{base}/metrics")).send()
        .and_then(|r| r.json()).ok();

    if health.is_none() && metrics.is_none() {
        eprintln!("error: could not reach management plane at {base}");
        std::process::exit(1);
    }

    if args.format == "json" {
        let h = client.get(format!("{base}/health")).send().and_then(|r| r.text()).unwrap_or_default();
        let m = client.get(format!("{base}/metrics")).send().and_then(|r| r.text()).unwrap_or_default();
        println!("{{\"health\":{h},\"metrics\":{m}}}");
        return;
    }

    if let Some(h) = &health {
        println!("Health:      {} ({}/{} paths active)", h.status, h.paths_active, h.paths_total);
    }
    if let Some(m) = &metrics {
        let bps = if m.last_bps >= 1_000_000.0 { format!("{:.2} Mbps", m.last_bps / 1_000_000.0) }
            else if m.last_bps >= 1_000.0 { format!("{:.1} Kbps", m.last_bps / 1_000.0) }
            else { format!("{:.0} bps", m.last_bps) };
        println!("Sessions:    {}", m.session_count);
        println!("Throughput:  {bps}");
        println!("Ratchet:     step {}", m.ratchet_step);
        println!("Frags sent:  {}", m.fragments_sent);
        println!("Frags recv:  {}", m.fragments_recv);
        println!("Reconstruct: {}", m.reconstructed_count);
        println!("Replays:     {}", m.replay_detected_count);
    }
}

fn prompt(question: &str, default: &str) -> String {
    print!("{question} [{default}]: ");
    io::stdout().flush().unwrap();
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    let t = line.trim();
    if t.is_empty() { default.to_string() } else { t.to_string() }
}

fn cmd_setup() {
    println!("=== Labyrinth-Mesh setup wizard ===\n");

    let mode = prompt("Mode? (send/recv)", "recv");
    let mgmt = prompt("Enable management plane? (yes/no)", "yes");
    let mgmt_addr = if mgmt == "yes" {
        prompt("Management plane address", "0.0.0.0:9090")
    } else {
        String::new()
    };

    let mgmt_arg = if !mgmt_addr.is_empty() { format!(" --mgmt {mgmt_addr}") } else { String::new() };

    println!("\n─── Suggested command ───");
    match mode.as_str() {
        "send" => {
            let to = prompt("Receiver control address", "127.0.0.1:8199");
            let remotes = prompt("UDP remote addresses (comma-separated)", "127.0.0.1:8200");
            let file = prompt("File to send (leave blank for stdin)", "");
            let file_arg = if file.is_empty() { String::new() } else { format!(" --file {file}") };
            let sign = prompt("Verify receiver identity? (yes/no)", "no");
            let sign_arg = if sign == "yes" {
                let fp = prompt("Expected receiver key fingerprint (from receiver startup output)", "");
                if fp.is_empty() { String::new() } else { format!(" --receiver-key {fp}") }
            } else { String::new() };
            println!("\n  labyrinth send --to {to} --remotes {remotes}{file_arg}{sign_arg}{mgmt_arg}\n");
        }
        _ => {
            let ctrl = prompt("Control listen address", "0.0.0.0:8199");
            let udp = prompt("UDP listen address", "0.0.0.0:8200");
            let output = prompt("Output file (leave blank for stdout)", "");
            let out_arg = if output.is_empty() { String::new() } else { format!(" --output {output}") };
            let sign = prompt("Enable Dilithium signing? (yes/no)", "yes");
            let sign_arg = if sign == "yes" { " --sign".to_string() } else { String::new() };
            println!("\n  labyrinth recv --ctrl {ctrl} --udp {udp}{out_arg}{sign_arg}{mgmt_arg}\n");
        }
    }

    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".into());
    let config_path = format!("{home}/.labyrinth/config.toml");
    println!("─── Config file: {config_path} ───");
    println!(
        r#"[send]
# to = "127.0.0.1:8199"
# remotes = "127.0.0.1:8200"
# jitter_min = 200
# jitter_max = 1200

[recv]
# ctrl = "0.0.0.0:8199"
# udp = "0.0.0.0:8200"

[common]
# mgmt = "0.0.0.0:9090"
"#
    );
}

fn main() {
    labyrinth_core::log_capture::init_with_capture();
    let cli = Cli::parse();
    let cfg = load_config(cli.config.as_ref());
    match cli.command {
        Commands::Send(args) => cmd_send(args, &cfg),
        Commands::Recv(args) => cmd_recv(args, &cfg),
        Commands::Status(args) => cmd_status(args, &cfg),
        Commands::Setup => cmd_setup(),
    }
}
