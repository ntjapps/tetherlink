//! tetherlink command line. The work is done in the library crate; the GUI is
//! the `tetherlink-gui` binary.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use tetherlink::{clients, config, mcp, start};

#[derive(Parser)]
#[command(name = "tetherlink", version = version_text(), about)]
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
    /// Serve read-only debugging tools to an MCP client over stdio
    Mcp {
        /// Folder with saved logs that may be read (repeatable)
        #[arg(long = "logs", value_name = "DIR")]
        logs: Vec<PathBuf>,
    },
}

/// `--version` shows what the GUI footer shows (`v0.4.1 (abc1234)`, or just
/// `v0.4.1` when the commit is not known).
fn version_text() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(tetherlink::version::display)
}

/// The config file: `--config`, else `tetherlink.toml` next to the executable
/// (not the working directory, which is arbitrary for an elevated terminal).
fn config_path(arg: Option<PathBuf>) -> Result<PathBuf> {
    match arg {
        Some(path) => Ok(path),
        None => {
            let exe = std::env::current_exe().context("locating the tetherlink executable")?;
            Ok(config::default_path(&exe))
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let logging = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
    );
    // Standard output is the protocol of `mcp`: nothing else may go there.
    if matches!(cli.command, Command::Mcp { .. }) {
        logging.with_writer(std::io::stderr).with_ansi(false).init();
    } else {
        logging.init();
    }

    let config = config_path(cli.config)?;
    match cli.command {
        Command::Mcp { logs } => mcp::run(config, logs),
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
    use std::path::Path;

    use super::*;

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
