use std::{net::Ipv4Addr, path::Path};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::mac::Mac;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hotspot: Hotspot,
    #[serde(default)]
    pub network: Network,
    // Read by the UDP relay in stage 2.
    #[allow(dead_code)]
    #[serde(default)]
    pub udp: Udp,
    #[serde(default)]
    pub clients: Clients,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hotspot {
    pub ssid: String,
    pub passphrase: String,
}

// Hand-written so `check-config` and logs never print the passphrase.
impl std::fmt::Debug for Hotspot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hotspot")
            .field("ssid", &self.ssid)
            .field("passphrase", &"<hidden>")
            .finish()
    }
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
    #[allow(dead_code)]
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

/// An IPv4 subnet in CIDR form, e.g. `192.168.137.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    network: u32,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, prefix) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| anyhow!("network.subnet must be in CIDR form like 192.168.137.0/24"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .with_context(|| format!("network.subnet has an invalid address {addr:?}"))?;
        let prefix: u8 = prefix
            .parse()
            .with_context(|| format!("network.subnet has an invalid prefix {prefix:?}"))?;
        if !(8..=30).contains(&prefix) {
            bail!("network.subnet prefix must be between /8 and /30");
        }
        let subnet = Subnet {
            network: u32::from(addr) & Self::mask_bits(prefix),
            prefix,
        };
        if subnet.network() != addr {
            bail!("network.subnet {text:?} has host bits set, use {subnet}");
        }
        Ok(subnet)
    }

    fn mask_bits(prefix: u8) -> u32 {
        u32::MAX << (32 - u32::from(prefix))
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(Self::mask_bits(self.prefix))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network | !Self::mask_bits(self.prefix))
    }

    /// The first host address, used as the hotspot's own address.
    pub fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 1)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask_bits(self.prefix) == self.network
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

impl Network {
    pub fn subnet(&self) -> Result<Subnet> {
        Subnet::parse(&self.subnet)
    }
}

impl Clients {
    pub fn allow_macs(&self) -> Result<Vec<Mac>> {
        parse_macs("clients.allow", &self.allow)
    }

    pub fn block_macs(&self) -> Result<Vec<Mac>> {
        parse_macs("clients.block", &self.block)
    }
}

fn parse_macs(field: &str, items: &[String]) -> Result<Vec<Mac>> {
    items
        .iter()
        .map(|item| {
            item.parse()
                .with_context(|| format!("{field} entry {item:?}"))
        })
        .collect()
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
        self.validate_network()?;
        self.clients.allow_macs()?;
        self.clients.block_macs()?;
        Ok(())
    }

    fn validate_network(&self) -> Result<()> {
        let net = &self.network;
        let subnet = net.subnet()?;
        let (start, end) = (net.dhcp_range_start, net.dhcp_range_end);
        if u32::from(start) > u32::from(end) {
            bail!("network.dhcp_range_start must not be after dhcp_range_end");
        }
        for (name, ip) in [("dhcp_range_start", start), ("dhcp_range_end", end)] {
            if !subnet.contains(ip) || ip == subnet.network() || ip == subnet.broadcast() {
                bail!("network.{name} {ip} is not a host address inside {subnet}");
            }
        }
        let gateway = subnet.gateway();
        if (u32::from(start)..=u32::from(end)).contains(&u32::from(gateway)) {
            bail!("network.dhcp_range must not include the gateway address {gateway}");
        }
        if !(1..=87_600).contains(&net.lease_hours) {
            bail!("network.lease_hours must be between 1 and 87600");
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
        let cfg = Config::parse(&with_network("")).unwrap();
        assert_eq!(cfg.network.subnet, "192.168.137.0/24");
        let gateway = cfg.network.subnet().unwrap().gateway();
        assert_eq!(gateway, Ipv4Addr::new(192, 168, 137, 1));
    }

    fn with_network(extra: &str) -> String {
        format!("[hotspot]\nssid = \"x\"\npassphrase = \"12345678\"\n{extra}")
    }

    fn network_err(subnet: &str, start: &str, end: &str) -> String {
        let text = with_network(&format!(
            "[network]\nsubnet = \"{subnet}\"\ndhcp_range_start = \"{start}\"\n\
             dhcp_range_end = \"{end}\"\nlease_hours = 12\n"
        ));
        Config::parse(&text).unwrap_err().to_string()
    }

    #[test]
    fn subnet_helpers() {
        let s = Subnet::parse("10.20.30.0/24").unwrap();
        assert_eq!(s.mask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(s.gateway(), Ipv4Addr::new(10, 20, 30, 1));
        assert_eq!(s.broadcast(), Ipv4Addr::new(10, 20, 30, 255));
        assert!(s.contains(Ipv4Addr::new(10, 20, 30, 77)));
        assert!(!s.contains(Ipv4Addr::new(10, 20, 31, 1)));
        let s = Subnet::parse("172.16.0.0/12").unwrap();
        assert_eq!(s.mask(), Ipv4Addr::new(255, 240, 0, 0));
        assert!(s.contains(Ipv4Addr::new(172, 31, 255, 254)));
        assert_eq!(s.to_string(), "172.16.0.0/12");
    }

    #[test]
    fn subnet_rejects_bad_input() {
        for bad in [
            "192.168.137.0",
            "192.168.137.0/7",
            "192.168.137.0/31",
            "192.168.137.0/abc",
            "not-an-ip/24",
            "192.168.137.5/24",
        ] {
            assert!(Subnet::parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn dhcp_range_must_sit_inside_subnet() {
        let err = network_err("192.168.137.0/24", "192.168.137.10", "192.168.138.20");
        assert!(err.contains("dhcp_range_end"), "{err}");
        let err = network_err("192.168.137.0/24", "192.168.137.10", "192.168.137.255");
        assert!(err.contains("dhcp_range_end"), "{err}");
    }

    #[test]
    fn dhcp_range_must_exclude_gateway() {
        let err = network_err("192.168.137.0/24", "192.168.137.1", "192.168.137.50");
        assert!(err.contains("gateway"), "{err}");
        let err = network_err("192.168.137.0/24", "192.168.137.0", "192.168.137.50");
        assert!(err.contains("dhcp_range_start"), "{err}");
    }

    #[test]
    fn dhcp_range_order_checked() {
        let err = network_err("192.168.137.0/24", "192.168.137.50", "192.168.137.10");
        assert!(err.contains("must not be after"), "{err}");
    }

    #[test]
    fn custom_subnet_with_matching_range_is_accepted() {
        let text = with_network(
            "[network]\nsubnet = \"10.5.0.0/16\"\ndhcp_range_start = \"10.5.1.10\"\n\
             dhcp_range_end = \"10.5.1.200\"\nlease_hours = 1\n",
        );
        assert!(Config::parse(&text).is_ok());
    }

    #[test]
    fn client_macs_validated() {
        let ok = with_network(
            "[clients]\nallow = [\"AA-BB-CC-DD-EE-FF\"]\nblock = [\"11:22:33:44:55:66\"]\n",
        );
        let cfg = Config::parse(&ok).unwrap();
        let allowed = cfg.clients.allow_macs().unwrap();
        assert_eq!(allowed[0].to_string(), "aa:bb:cc:dd:ee:ff");
        let err = Config::parse(&with_network("[clients]\nblock = [\"nope\"]\n")).unwrap_err();
        assert!(format!("{err:#}").contains("clients.block"), "{err:#}");
    }

    #[test]
    fn lease_hours_zero_rejected() {
        let text = with_network(
            "[network]\nsubnet = \"192.168.137.0/24\"\ndhcp_range_start = \"192.168.137.10\"\n\
             dhcp_range_end = \"192.168.137.20\"\nlease_hours = 0\n",
        );
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn debug_output_hides_passphrase() {
        let cfg = Config::parse(include_str!("../config.example.toml")).unwrap();
        let shown = format!("{cfg:#?}");
        assert!(!shown.contains(&cfg.hotspot.passphrase));
        assert!(shown.contains("<hidden>"));
    }
}
