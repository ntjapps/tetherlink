//! tetherlink: host a Wi-Fi hotspot on Windows and share the PC's own
//! connection through a user-space network stack.
//!
//! Stages 1 and 2: the hotspot, DHCP, and the relay that gives its clients
//! internet access (packet capture, DNS, TCP/UDP/ICMP). The rest of the CLI
//! follows in later stages (see README).

mod clients;
mod config;
mod dhcp;
mod divert;
mod dns;
mod forwarding;
mod hotspot;
mod mac;
mod netif;
mod packet;
mod ping;
mod relay;
mod start;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "tetherlink", version, about)]
struct Cli {
    /// Path to the config file [default: tetherlink.toml next to the executable]
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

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

/// Config file name used when `--config` is not given.
const DEFAULT_CONFIG: &str = "tetherlink.toml";

/// The config file: `--config`, else `tetherlink.toml` next to the executable
/// (not the working directory, which is arbitrary for an elevated terminal).
fn config_path(arg: Option<PathBuf>) -> Result<PathBuf> {
    match arg {
        Some(path) => Ok(path),
        None => {
            let exe = std::env::current_exe().context("locating the tetherlink executable")?;
            Ok(default_config_path(&exe))
        }
    }
}

fn default_config_path(exe: &Path) -> PathBuf {
    exe.with_file_name(DEFAULT_CONFIG)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let config = config_path(cli.config)?;
    match cli.command {
        Command::CheckConfig => {
            let cfg = config::Config::load(&config)?;
            println!("{cfg:#?}");
            Ok(())
        }
        Command::Start => start::run(&config),
        Command::Clients => clients::run(&config),
        Command::Stop | Command::Status | Command::Kick { .. } | Command::Probe => {
            bail!("not implemented yet")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_sits_next_to_the_executable() {
        assert_eq!(
            default_config_path(Path::new("/opt/tetherlink/tetherlink.exe")),
            Path::new("/opt/tetherlink/tetherlink.toml")
        );
        assert_eq!(
            default_config_path(Path::new("tetherlink.exe")),
            Path::new("tetherlink.toml")
        );
    }

    #[test]
    fn explicit_config_wins() {
        let given = PathBuf::from("elsewhere/my.toml");
        assert_eq!(config_path(Some(given.clone())).unwrap(), given);
    }

    #[test]
    fn config_option_is_optional_and_global() {
        let cli = Cli::try_parse_from(["tetherlink", "start"]).unwrap();
        assert!(cli.config.is_none());
        let cli = Cli::try_parse_from(["tetherlink", "start", "-c", "a.toml"]).unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("a.toml")));
    }
}
