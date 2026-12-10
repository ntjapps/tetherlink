//! tetherlink: host a Wi-Fi hotspot on Windows and share the PC's own
//! connection through a user-space network stack.
//!
//! Stage 1: hotspot, DHCP and the CLI. Packet capture, DNS and TCP/UDP
//! relaying are added in later stages (see README).

mod clients;
mod config;
mod dhcp;
// Only the pure restart policy is used off Windows (by its tests).
#[cfg_attr(not(windows), allow(dead_code))]
mod hotspot;
mod mac;
mod netif;
mod start;

use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "tetherlink", version, about)]
struct Cli {
    /// Path to the config file
    #[arg(short, long, default_value = "tetherlink.toml", global = true)]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the hotspot and relay (run as administrator; Ctrl+C stops it)
    Start,
    /// Stop a running instance
    Stop,
    /// Show hotspot and relay status
    Status,
    /// List clients with an active DHCP lease
    Clients,
    /// Disconnect a client by MAC address
    Kick { mac: String },
    /// Run connectivity checks (TCP, UDP, DNS)
    Probe,
    /// Validate the config file and print it
    CheckConfig,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig => {
            let cfg = config::Config::load(&cli.config)?;
            println!("{cfg:#?}");
            Ok(())
        }
        Command::Start => start::run(&cli.config),
        Command::Clients => clients::run(&cli.config),
        Command::Stop | Command::Status | Command::Kick { .. } | Command::Probe => {
            bail!("not implemented yet")
        }
    }
}
