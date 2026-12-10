//! DHCP server for the hotspot subnet.
//!
//! `pool` (address and lease bookkeeping) and `server::Engine` (request in,
//! reply out) are pure and platform independent. The relay captures the
//! requests and sends the replies, see `relay`.

mod pool;
mod server;

use std::{
    collections::HashSet,
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::mac::Mac;

pub use pool::{Lease, Pool};
pub use server::{encode, save_if_changed, Engine, Params};

/// File name of the persisted leases, stored next to the config file.
pub const LEASE_FILE: &str = "tetherlink-leases.json";

/// The lease file lives next to the config file.
pub fn lease_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name(LEASE_FILE)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allowed,
    Blocked,
    /// An allow list exists and this client is not on it.
    NotAllowed,
}

/// `clients.allow` / `clients.block` from the config. Block wins over allow;
/// an empty allow list admits everyone who is not blocked.
#[derive(Debug, Default)]
pub struct ClientFilter {
    allow: HashSet<Mac>,
    block: HashSet<Mac>,
}

impl ClientFilter {
    pub fn new(allow: Vec<Mac>, block: Vec<Mac>) -> Self {
        Self {
            allow: allow.into_iter().collect(),
            block: block.into_iter().collect(),
        }
    }

    pub fn check(&self, mac: Mac) -> Access {
        if self.block.contains(&mac) {
            Access::Blocked
        } else if !self.allow.is_empty() && !self.allow.contains(&mac) {
            Access::NotAllowed
        } else {
            Access::Allowed
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct LeaseFile {
    #[serde(default)]
    leases: Vec<Lease>,
}

/// A missing file means no leases yet.
pub fn load_leases(path: &Path) -> Result<Vec<Lease>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file: LeaseFile =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    Ok(file.leases)
}

/// Write via a temporary file so a crash never leaves a truncated lease file.
pub fn save_leases(path: &Path, leases: &[Lease]) -> Result<()> {
    let file = LeaseFile {
        leases: leases.to_vec(),
    };
    let json = serde_json::to_string_pretty(&file)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        // Flush to disk before the rename so a crash cannot leave an empty file.
        file.sync_all()
    };
    write().with_context(|| format!("writing {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, last])
    }

    #[test]
    fn lease_file_sits_next_to_the_config() {
        assert_eq!(
            lease_path(Path::new("conf/tetherlink.toml")),
            Path::new("conf/tetherlink-leases.json")
        );
        assert_eq!(
            lease_path(Path::new("tetherlink.toml")),
            Path::new("tetherlink-leases.json")
        );
    }

    #[test]
    fn empty_filter_allows_everyone() {
        let f = ClientFilter::default();
        assert_eq!(f.check(mac(1)), Access::Allowed);
    }

    #[test]
    fn allow_list_excludes_others() {
        let f = ClientFilter::new(vec![mac(1)], vec![]);
        assert_eq!(f.check(mac(1)), Access::Allowed);
        assert_eq!(f.check(mac(2)), Access::NotAllowed);
    }

    #[test]
    fn block_list_wins_over_allow_list() {
        let f = ClientFilter::new(vec![mac(1), mac(2)], vec![mac(2), mac(3)]);
        assert_eq!(f.check(mac(1)), Access::Allowed);
        assert_eq!(f.check(mac(2)), Access::Blocked);
        assert_eq!(f.check(mac(3)), Access::Blocked);
    }

    #[test]
    fn lease_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("tetherlink-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(LEASE_FILE);
        assert!(load_leases(&path).unwrap().is_empty());

        let leases = vec![Lease {
            key: mac(1).to_string(),
            mac: mac(1),
            ip: "192.168.137.10".parse().unwrap(),
            hostname: Some("phone".into()),
            expires: 1234,
        }];
        save_leases(&path, &leases).unwrap();
        save_leases(&path, &leases).unwrap();
        assert_eq!(load_leases(&path).unwrap(), leases);
        assert!(!dir.join("tetherlink-leases.json.tmp").exists());

        fs::write(&path, "not json").unwrap();
        assert!(load_leases(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
