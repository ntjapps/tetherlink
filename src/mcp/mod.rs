//! `tetherlink mcp`: a read-only MCP server over stdio for debugging, from the
//! config file, the files next to it and a saved log. It opens no port, needs no
//! administrator rights and asks nothing of a running hotspot.

mod protocol;
mod redact;
mod tools;

use std::{io, path::PathBuf};

use anyhow::{Context, Result};

/// Serve until the client closes stdin. Standard output carries only the
/// protocol, so the caller must not log to it.
pub fn run(config: PathBuf, log_dirs: Vec<PathBuf>) -> Result<()> {
    let program = std::env::current_exe().context("locating the tetherlink executable")?;
    let program_dir = program.parent().map(PathBuf::from).unwrap_or_default();
    let server = tools::Tools::new(config, log_dirs, program_dir);
    protocol::serve(&server, io::stdin().lock(), io::stdout().lock())?;
    Ok(())
}
