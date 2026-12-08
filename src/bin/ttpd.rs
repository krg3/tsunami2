//! File server.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use ttp::protocol::{DEFAULT_PORT, DEFAULT_SECRET, PROTOCOL_REVISION};
use ttp::server::{Server, ServerConfig};

#[derive(Parser)]
#[command(
    version,
    about = "Serves files over a TCP control channel and a rate-controlled UDP data channel"
)]
struct Args {
    /// Verbose output (the default; kept for compatibility)
    #[arg(short, long)]
    verbose: bool,
    /// Suppress per-transfer statistics
    #[arg(short, long, conflicts_with = "verbose")]
    quiet: bool,
    /// Write a statistics transcript (.tsus) per transfer
    #[arg(short, long)]
    transcript: bool,
    /// Listen on IPv6 (dual-stack where the OS allows) instead of IPv4
    #[arg(long = "v6")]
    ipv6: bool,
    /// TCP port to listen on
    #[arg(short, long, default_value_t = DEFAULT_PORT)]
    port: u16,
    /// Shared secret clients must prove they know
    #[arg(short, long, default_value = DEFAULT_SECRET)]
    secret: String,
    /// UDP send buffer size in bytes
    #[arg(short, long, default_value_t = 20_000_000)]
    buffer: usize,
    /// Seconds without client feedback before a transfer is abandoned
    #[arg(long = "hbtimeout", default_value_t = 15)]
    hb_timeout: u64,
    /// Testing aid: drop this fraction (0-1) of outgoing datagrams
    #[arg(long, default_value_t = 0.0, hide = true)]
    simulate_loss: f64,
    /// Files to offer for `dir` and `get *`
    files: Vec<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let listen: SocketAddr = if args.ipv6 {
        SocketAddr::from(([0u16; 8], args.port))
    } else {
        SocketAddr::from(([0, 0, 0, 0], args.port))
    };
    let server = Server::bind(ServerConfig {
        listen,
        secret: args.secret.into_bytes(),
        udp_buffer: args.buffer,
        heartbeat_timeout: Duration::from_secs(args.hb_timeout),
        verbose: !args.quiet,
        transcript: args.transcript,
        shared_files: args.files,
        simulate_loss: args.simulate_loss,
    })?;

    eprintln!(
        "ttpd {} for protocol rev {PROTOCOL_REVISION:X}, listening on {}",
        env!("CARGO_PKG_VERSION"),
        server.local_addr()?
    );
    let shared = server.shared_files();
    if !shared.is_empty() {
        eprintln!(
            "The specified {} files will be listed on GET *:",
            shared.len()
        );
        for (i, f) in shared.iter().enumerate() {
            eprintln!(
                " {:3})   {:<20}  {} bytes",
                i + 1,
                String::from_utf8_lossy(&f.name),
                f.size
            );
        }
    }
    eprintln!("Waiting for clients to connect.");
    server.run()
}
