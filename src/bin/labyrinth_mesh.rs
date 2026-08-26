//! Env-driven mesh node frontend. Resolves `LABYRINTH_*` / `DMPOT_MGMT_ADDR`
//! configuration into pipeline params and delegates to the shared
//! `labyrinth_core::pipeline` implementation.

use std::net::SocketAddr;

use labyrinth_core::file_transfer::parse_file_args;
use labyrinth_core::pipeline;

enum Mode {
    Send,
    Receive,
}

fn parse_env_addr(var: &str, default: &str) -> SocketAddr {
    std::env::var(var)
        .unwrap_or_else(|_| default.into())
        .parse()
        .unwrap_or_else(|e| {
            eprintln!("error: {var} is not a valid SocketAddr: {e}");
            std::process::exit(1)
        })
}

fn env_u64(var: &str, default: u64) -> u64 {
    std::env::var(var).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn env_remotes() -> Vec<SocketAddr> {
    std::env::var("LABYRINTH_REMOTES")
        .unwrap_or_else(|_| "127.0.0.1:8200".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}

fn main() {
    labyrinth_core::log_capture::init_with_capture();

    let mode = match std::env::var("LABYRINTH_MODE").as_deref() {
        Ok("recv") => Mode::Receive,
        _ => Mode::Send,
    };
    let http_mode = std::env::var("LABYRINTH_HTTP_MODE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let (file_in, file_out) = parse_file_args();

    let mgmt = std::env::var("DMPOT_MGMT_ADDR").ok();
    if let Some(ref addr) = mgmt {
        eprintln!("Dashboard available: ./ESbin/dashboard --mgmt {addr}");
    }

    match mode {
        Mode::Send => {
            let remotes = env_remotes();
            if remotes.is_empty() {
                eprintln!("error: LABYRINTH_REMOTES contains no valid addresses");
                std::process::exit(1);
            }
            pipeline::run_send(pipeline::SendParams {
                to: parse_env_addr("LABYRINTH_RECV_CTRL", "127.0.0.1:8199"),
                file: file_in,
                remotes,
                jitter_min: env_u64("LABYRINTH_JITTER_MIN_MS", 200),
                jitter_max: env_u64("LABYRINTH_JITTER_MAX_MS", 1200),
                stagger: env_u64("LABYRINTH_SHARE_STAGGER_MS", 5),
                mgmt,
                receiver_key: None,
                tkem_threshold: None,
                http: http_mode,
            });
        }
        Mode::Receive => {
            pipeline::run_recv(pipeline::RecvParams {
                ctrl: parse_env_addr("LABYRINTH_CTRL", "0.0.0.0:8199"),
                udp: parse_env_addr("LABYRINTH_UDP_LISTEN", "0.0.0.0:8200"),
                output: file_out,
                mgmt,
                sign: false,
                tkem_relays: 1,
                http: http_mode,
            });
        }
    }
}
