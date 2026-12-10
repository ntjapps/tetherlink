use std::{net::Ipv4Addr, path::Path};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hotspot: Hotspot,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub udp: Udp,
    #[serde(default)]
    pub clients: Clients,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hotspot {
    pub ssid: String,
    pub passphrase: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub subnet: String,
    pub dhcp_range_start: Ipv4Addr,
    pub dhcp_range_end: Ipv4Addr,
    pub lease_hours: u32,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            subnet: "192.168.137.0/24".into(),
            dhcp_range_start: Ipv4Addr::new(192, 168, 137, 10),
            dhcp_range_end: Ipv4Addr::new(192, 168, 137, 250),
            lease_hours: 12,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Udp {
    pub idle_timeout_secs: u64,
}

impl Default for Udp {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clients {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).context("parsing config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let ssid_len = self.hotspot.ssid.len();
        if ssid_len == 0 || ssid_len > 32 {
            bail!("hotspot.ssid must be 1-32 bytes");
        }
        let pass_len = self.hotspot.passphrase.len();
        if !(8..=63).contains(&pass_len) {
            bail!("hotspot.passphrase must be 8-63 characters (WPA2)");
        }
        if u32::from(self.network.dhcp_range_start) > u32::from(self.network.dhcp_range_end) {
            bail!("network.dhcp_range_start must not be after dhcp_range_end");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let cfg = Config::parse(include_str!("../config.example.toml")).unwrap();
        assert_eq!(cfg.network.lease_hours, 12);
        assert_eq!(cfg.udp.idle_timeout_secs, 60);
    }

    #[test]
    fn short_passphrase_rejected() {
        let err = Config::parse("[hotspot]\nssid = \"x\"\npassphrase = \"short\"\n").unwrap_err();
        assert!(err.to_string().contains("passphrase"));
    }

    #[test]
    fn defaults_fill_missing_sections() {
        let cfg = Config::parse("[hotspot]\nssid = \"x\"\npassphrase = \"12345678\"\n").unwrap();
        assert_eq!(cfg.network.subnet, "192.168.137.0/24");
    }
}
