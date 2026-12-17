use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::mac::Mac;

/// Config file name used when no path is given.
pub const DEFAULT_FILE: &str = "tetherlink.toml";

/// The only network Windows' Mobile Hotspot hands out.
const MOBILE_HOTSPOT_SUBNET: &str = "192.168.137.0/24";

/// The passphrase in `config.example.toml`: public, so never accepted.
pub const EXAMPLE_PASSPHRASE: &str = "change-me-please";

/// The config file that belongs to an executable: `tetherlink.toml` in the
/// same folder (not the working directory, which is arbitrary for an elevated
/// program).
pub fn default_path(exe: &Path) -> PathBuf {
    exe.with_file_name(DEFAULT_FILE)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hotspot: Hotspot,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub udp: Udp,
    #[serde(default)]
    pub dhcp: Dhcp,
    #[serde(default)]
    pub capture: Capture,
    #[serde(default)]
    pub radio: Radio,
    #[serde(default)]
    pub clients: Clients,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hotspot {
    pub ssid: String,
    pub passphrase: String,
    /// Answer Wi-Fi Direct connection requests (off by default). Devices that
    /// join the network with the SSID and passphrase do not need it, and
    /// answering requests that never complete was seen to drop those devices.
    #[serde(default)]
    pub wifi_direct_connections: bool,
    /// How the access point is created.
    #[serde(default)]
    pub method: HotspotMethod,
    /// The Wi-Fi band of the access point. Only `mobile-hotspot` can honour it.
    #[serde(default)]
    pub band: HotspotBand,
    /// The name of the network connection to share (as Settings > Network
    /// shows it). The clients' traffic leaves through it, whatever Windows
    /// would route it through; with `mobile-hotspot` Windows also shares it
    /// when it can. None: the connection Windows uses for the internet.
    #[serde(default)]
    pub share_from: Option<String>,
}

/// How the Wi-Fi access point is created.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HotspotMethod {
    /// Windows' own Mobile Hotspot (tetherlink replaces its DHCP and routing).
    /// Windows' Internet Connection Sharing runs next to tetherlink and may
    /// still route the clients' traffic, which tetherlink then drops.
    #[default]
    MobileHotspot,
    /// A Wi-Fi Direct advertisement publisher in legacy mode.
    WifiDirect,
}

/// The Wi-Fi band of the access point.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum HotspotBand {
    /// Windows chooses.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2.4ghz")]
    Ghz2_4,
    #[serde(rename = "5ghz")]
    Ghz5,
    #[serde(rename = "6ghz")]
    Ghz6,
}

impl HotspotBand {
    pub const ALL: [HotspotBand; 4] = [
        HotspotBand::Auto,
        HotspotBand::Ghz2_4,
        HotspotBand::Ghz5,
        HotspotBand::Ghz6,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            HotspotBand::Auto => "auto",
            HotspotBand::Ghz2_4 => "2.4ghz",
            HotspotBand::Ghz5 => "5ghz",
            HotspotBand::Ghz6 => "6ghz",
        }
    }
}

impl HotspotMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            HotspotMethod::MobileHotspot => "mobile-hotspot",
            HotspotMethod::WifiDirect => "wifi-direct",
        }
    }
}

// Hand-written so `check-config` and logs never print the passphrase.
impl std::fmt::Debug for Hotspot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hotspot")
            .field("ssid", &self.ssid)
            .field("passphrase", &"<hidden>")
            .field("wifi_direct_connections", &self.wifi_direct_connections)
            .field("method", &self.method)
            .field("band", &self.band)
            .field("share_from", &self.share_from)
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
    /// A UDP flow with no traffic in either direction for this long is closed.
    pub idle_timeout_secs: u64,
}

impl Default for Udp {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 60,
        }
    }
}

/// Who answers the hotspot's DHCP requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DhcpMode {
    /// tetherlink captures the requests and answers them itself (leases, client
    /// list and allow/block apply).
    #[default]
    Tetherlink,
    /// Windows' own sharing service hands out addresses; tetherlink never sees
    /// DHCP and relays every packet from the hotspot subnet.
    Windows,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dhcp {
    #[serde(default)]
    pub mode: DhcpMode,
}

/// Keeping the Wi-Fi radio steady while the hotspot shares it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Radio {
    /// While running, ask Windows to pause background Wi-Fi scanning and turn
    /// Wi-Fi power saving off (both restored on exit).
    #[serde(default = "default_true")]
    pub tune: bool,
}

impl Default for Radio {
    fn default() -> Self {
        Self { tune: true }
    }
}

fn default_true() -> bool {
    true
}

/// How the clients' packets are taken from Windows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureMode {
    /// Capture the packets addressed to this PC, without changing any system
    /// setting.
    Local,
    /// The default. Also capture the packets Windows would forward, which needs IP
    /// forwarding enabled on the hotspot interface (and on it only) while
    /// tetherlink runs. Every such packet is taken by tetherlink, so Windows
    /// itself forwards nothing.
    #[default]
    Forward,
}

impl CaptureMode {
    /// The value written in the config file.
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureMode::Local => "local",
            CaptureMode::Forward => "forward",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    #[serde(default)]
    pub mode: CaptureMode,
    /// Keep the copies of the clients' packets that Internet Connection
    /// Sharing's NAT sends upstream next to tetherlink's own from leaving the
    /// PC (the "egress guard"; on by default). Only meaningful with
    /// `mode = "forward"`.
    #[serde(default = "default_true")]
    pub block_ics_copies: bool,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            mode: CaptureMode::default(),
            block_ics_copies: true,
        }
    }
}

impl Capture {
    /// Whether the egress guard runs: it has to see the forward layer.
    pub fn ics_guard(&self) -> bool {
        self.block_ics_copies && self.mode == CaptureMode::Forward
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

/// Largest DHCP range accepted; the pool is searched linearly.
pub const MAX_POOL_SIZE: u32 = 4096;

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

    /// True if this subnet and the subnet of `addr/prefix` share addresses.
    pub fn overlaps(&self, addr: Ipv4Addr, prefix: u8) -> bool {
        let shorter = self.prefix.min(prefix.min(32));
        let mask = u32::MAX.checked_shl(32 - u32::from(shorter)).unwrap_or(0);
        u32::from(addr) & mask == self.network & mask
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

/// WPA2 passphrases are printable ASCII (space to tilde).
fn is_wpa_passphrase_byte(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// A parse error as `message (line L, column C)`. The TOML error's own
/// rendering quotes the offending source line, which may be the passphrase,
/// so it is never used; messages about a line that mentions the passphrase
/// are replaced too, as type errors quote the value they rejected.
fn describe_parse_error(text: &str, error: &toml::de::Error) -> String {
    describe_error_at(text, error.span(), error.message())
}

/// `describe_parse_error` for any TOML parser's span and message.
pub(crate) fn describe_error_at(
    text: &str,
    span: Option<std::ops::Range<usize>>,
    message: &str,
) -> String {
    let Some(span) = span else {
        return message.to_owned();
    };
    let before = text.get(..span.start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    let source_line = text.lines().nth(line - 1).unwrap_or("");
    let message = if source_line.to_lowercase().contains("passphrase") {
        "invalid passphrase entry (value not shown)"
    } else {
        message
    };
    format!("{message} (line {line}, column {column})")
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)
            .map_err(|e| anyhow!("parsing config: {}", describe_parse_error(text, &e)))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let ssid_len = self.hotspot.ssid.len();
        if ssid_len == 0 || ssid_len > 32 {
            bail!("hotspot.ssid must be 1-32 bytes");
        }
        let passphrase = &self.hotspot.passphrase;
        if !(8..=63).contains(&passphrase.len()) || !passphrase.bytes().all(is_wpa_passphrase_byte)
        {
            bail!("hotspot.passphrase must be 8-63 printable ASCII characters (WPA2)");
        }
        if passphrase == EXAMPLE_PASSPHRASE {
            bail!("hotspot.passphrase is still the example value: choose your own passphrase");
        }
        if let Some("") = self.hotspot.share_from.as_deref() {
            bail!("hotspot.share_from must not be empty (leave it out to choose automatically)");
        }
        self.validate_network()?;
        if self.hotspot.method == HotspotMethod::MobileHotspot
            && self.network.subnet()?.to_string() != MOBILE_HOTSPOT_SUBNET
        {
            bail!(
                "network.subnet must be {MOBILE_HOTSPOT_SUBNET} with hotspot.method = \
                 \"mobile-hotspot\", the only network Windows gives Mobile Hotspot; set \
                 hotspot.method = \"wifi-direct\" to use another subnet"
            );
        }
        if !(1..=86_400).contains(&self.udp.idle_timeout_secs) {
            bail!("udp.idle_timeout_secs must be between 1 and 86400");
        }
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
        let size = u32::from(end) - u32::from(start) + 1;
        if size > MAX_POOL_SIZE {
            bail!(
                "network.dhcp_range has {size} addresses, at most {MAX_POOL_SIZE} are supported: \
                 narrow dhcp_range_start/dhcp_range_end"
            );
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

    /// The example config with a passphrase of one's own, as a user edits it.
    fn example_with_own_passphrase() -> String {
        include_str!("../config.example.toml").replace(EXAMPLE_PASSPHRASE, "my-own-passphrase")
    }

    #[test]
    fn default_config_sits_next_to_the_executable() {
        assert_eq!(
            default_path(Path::new("/opt/tetherlink/tetherlink.exe")),
            Path::new("/opt/tetherlink/tetherlink.toml")
        );
        assert_eq!(
            default_path(Path::new("tetherlink.exe")),
            Path::new("tetherlink.toml")
        );
    }

    #[test]
    fn example_config_parses() {
        let cfg = Config::parse(&example_with_own_passphrase()).unwrap();
        assert_eq!(cfg.network.lease_hours, 12);
        assert_eq!(cfg.udp.idle_timeout_secs, 60);
        assert_eq!(cfg.dhcp.mode, DhcpMode::Tetherlink);
        assert_eq!(cfg.capture.mode, CaptureMode::Forward);
    }

    #[test]
    fn the_example_passphrase_is_refused() {
        let err = Config::parse(include_str!("../config.example.toml")).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("hotspot.passphrase"), "{message}");
        assert!(message.contains("example"), "{message}");
        assert!(message.contains("choose your own"), "{message}");
        let text = "[hotspot]\nssid = \"x\"\npassphrase = \"change-me-please\"\n";
        assert!(Config::parse(text).is_err());
        // Only that exact value: a passphrase that merely contains it is fine.
        let text = "[hotspot]\nssid = \"x\"\npassphrase = \"change-me-please2\"\n";
        Config::parse(text).unwrap();
    }

    #[test]
    fn loading_the_example_file_tells_the_user_to_change_the_passphrase() {
        let name = format!("tetherlink-example-{}.toml", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, include_str!("../config.example.toml")).unwrap();
        let result = Config::load(&path);
        let _ = std::fs::remove_file(&path);
        let message = format!("{:#}", result.unwrap_err());
        assert!(message.contains("choose your own passphrase"), "{message}");
    }

    #[test]
    fn radio_tuning_is_on_unless_turned_off() {
        let base = "[hotspot]\nssid = \"x\"\npassphrase = \"12345678\"\n";
        assert!(Config::parse(base).unwrap().radio.tune);
        let off = format!("{base}[radio]\ntune = false\n");
        assert!(!Config::parse(&off).unwrap().radio.tune);
        let on = format!("{base}[radio]\n");
        assert!(Config::parse(&on).unwrap().radio.tune);
        assert!(Config::parse(&format!("{base}[radio]\ntune = \"no\"\n")).is_err());
        assert!(Config::parse(&format!("{base}[radio]\nbogus = 1\n")).is_err());
        let example = Config::parse(&example_with_own_passphrase()).unwrap();
        assert!(example.radio.tune);
        assert!(include_str!("../config.example.toml").contains("[radio]"));
    }

    #[test]
    fn capture_mode_is_parsed_and_validated() {
        let cfg = Config::parse(&with_network("[capture]\nmode = \"forward\"\n")).unwrap();
        assert_eq!(cfg.capture.mode, CaptureMode::Forward);
        let cfg = Config::parse(&with_network("[capture]\nmode = \"local\"\n")).unwrap();
        assert_eq!(cfg.capture.mode, CaptureMode::Local);
        let cfg = Config::parse(&with_network("")).unwrap();
        assert_eq!(cfg.capture.mode, CaptureMode::Forward);
        assert!(Config::parse(&with_network("[capture]\nmode = \"other\"\n")).is_err());
        assert!(Config::parse(&with_network("[capture]\nbogus = 1\n")).is_err());
    }

    #[test]
    fn the_egress_guard_is_on_by_default_and_follows_the_capture_mode() {
        let cfg = Config::parse(&with_network("")).unwrap();
        assert!(cfg.capture.block_ics_copies);
        assert!(cfg.capture.ics_guard());
        let cfg = Config::parse(&with_network("[capture]\nmode = \"forward\"\n")).unwrap();
        assert!(
            cfg.capture.block_ics_copies,
            "the default holds inside [capture]"
        );
        let cfg = Config::parse(&with_network("[capture]\nblock_ics_copies = false\n")).unwrap();
        assert!(!cfg.capture.block_ics_copies);
        assert!(!cfg.capture.ics_guard());
        // Local mode never sees the forward layer, so there is nothing to guard.
        let cfg = Config::parse(&with_network("[capture]\nmode = \"local\"\n")).unwrap();
        assert!(cfg.capture.block_ics_copies);
        assert!(!cfg.capture.ics_guard());
        assert!(Config::parse(&with_network("[capture]\nblock_ics_copies = \"no\"\n")).is_err());
        let example = Config::parse(&example_with_own_passphrase()).unwrap();
        assert!(example.capture.ics_guard());
        assert!(include_str!("../config.example.toml").contains("block_ics_copies"));
    }

    #[test]
    fn dhcp_mode_is_parsed_and_validated() {
        let cfg = Config::parse(&with_network("[dhcp]\nmode = \"windows\"\n")).unwrap();
        assert_eq!(cfg.dhcp.mode, DhcpMode::Windows);
        let cfg = Config::parse(&with_network("[dhcp]\nmode = \"tetherlink\"\n")).unwrap();
        assert_eq!(cfg.dhcp.mode, DhcpMode::Tetherlink);
        assert!(Config::parse(&with_network("[dhcp]\nmode = \"other\"\n")).is_err());
        assert!(Config::parse(&with_network("[dhcp]\nbogus = 1\n")).is_err());
    }

    #[test]
    fn udp_idle_timeout_must_be_sane() {
        for bad in ["0", "86401"] {
            let text = with_network(&format!("[udp]\nidle_timeout_secs = {bad}\n"));
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
        let cfg = Config::parse(&with_network("[udp]\nidle_timeout_secs = 5\n")).unwrap();
        assert_eq!(cfg.udp.idle_timeout_secs, 5);
    }

    #[test]
    fn wifi_direct_connections_default_off() {
        let cfg = Config::parse(&with_network("")).unwrap();
        assert!(!cfg.hotspot.wifi_direct_connections);
        let cfg = Config::parse(&with_network("").replacen(
            "[hotspot]\n",
            "[hotspot]\nwifi_direct_connections = true\n",
            1,
        ))
        .unwrap();
        assert!(cfg.hotspot.wifi_direct_connections);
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

    /// Like `with_network`, for the Wi-Fi Direct method, which allows any subnet.
    fn with_direct_network(extra: &str) -> String {
        with_network(&format!("method = \"wifi-direct\"\n{extra}"))
    }

    fn network_err(subnet: &str, start: &str, end: &str) -> String {
        let text = with_network(&format!(
            "[network]\nsubnet = \"{subnet}\"\ndhcp_range_start = \"{start}\"\n\
             dhcp_range_end = \"{end}\"\nlease_hours = 12\n"
        ));
        Config::parse(&text).unwrap_err().to_string()
    }

    #[test]
    fn passphrase_must_be_printable_ascii_of_valid_length() {
        let with =
            |p: &str| Config::parse(&format!("[hotspot]\nssid = \"x\"\npassphrase = \"{p}\"\n"));
        assert!(with("12345678").is_ok());
        assert!(with(&"a".repeat(63)).is_ok());
        assert!(with("pass word ~!").is_ok());
        assert!(with("1234567").is_err());
        assert!(with(&"a".repeat(64)).is_err());
        // 8 bytes but not ASCII, and a control character (TOML \t escape).
        assert!(with("p\u{e4}ssw\u{f6}r").is_err());
        assert!(with("abcd\\tefgh").is_err());
        let err = with("p\u{e4}ssw\u{f6}rd1").unwrap_err().to_string();
        assert!(err.contains("printable ASCII"), "{err}");
        assert!(!err.contains("ssw"), "{err}");
    }

    #[test]
    fn parse_errors_do_not_echo_the_passphrase_line() {
        for bad in [
            // Wrong type: serde's message quotes the value.
            "[hotspot]\nssid = \"x\"\npassphrase = 987654321\n",
            // Unterminated string.
            "[hotspot]\nssid = \"x\"\npassphrase = \"hunter2hunter2\n",
            // Syntax error after the value.
            "[hotspot]\nssid = \"x\"\npassphrase = \"hunter2hunter2\" extra\n",
            "[hotspot]\nssid = \"x\"\npassphrase = hunter2hunter2\n",
        ] {
            let err = format!("{:#}", Config::parse(bad).unwrap_err());
            assert!(err.contains("line 3"), "{err}");
            assert!(err.contains("column"), "{err}");
            for secret in ["987654321", "hunter2hunter2", "hunter2"] {
                assert!(!err.contains(secret), "{err}");
            }
        }
    }

    #[test]
    fn other_parse_errors_report_message_and_position() {
        let err = Config::parse("[hotspot]\nssid = \"x\"\npassphrase = \"12345678\"\nbogus = 1\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("bogus"), "{err}");
        assert!(err.contains("line 4"), "{err}");
        assert!(!err.contains("12345678"), "{err}");
    }

    fn network_ok(subnet: &str, start: &str, end: &str) -> bool {
        let text = with_direct_network(&format!(
            "[network]\nsubnet = \"{subnet}\"\ndhcp_range_start = \"{start}\"\n\
             dhcp_range_end = \"{end}\"\nlease_hours = 12\n"
        ));
        Config::parse(&text).is_ok()
    }

    #[test]
    fn dhcp_pool_size_is_capped() {
        let ok = network_ok("10.0.0.0/8", "10.0.0.10", "10.0.16.9");
        assert!(ok, "4096 addresses are accepted");
        let err = network_err("10.0.0.0/8", "10.0.0.10", "10.0.16.10");
        assert!(err.contains("4096"), "{err}");
        assert!(err.contains("4097"), "{err}");
        let err = network_err("10.0.0.0/8", "10.0.0.2", "10.255.255.254");
        assert!(err.contains("at most 4096"), "{err}");
    }

    #[test]
    fn subnet_overlap() {
        let s = Subnet::parse("192.168.137.0/24").unwrap();
        assert!(s.overlaps(Ipv4Addr::new(192, 168, 137, 77), 24));
        assert!(s.overlaps(Ipv4Addr::new(192, 168, 0, 5), 16));
        assert!(s.overlaps(Ipv4Addr::new(192, 168, 137, 128), 25));
        assert!(!s.overlaps(Ipv4Addr::new(10, 1, 1, 1), 8));
        assert!(!s.overlaps(Ipv4Addr::new(192, 168, 138, 5), 24));
        assert!(!s.overlaps(Ipv4Addr::new(169, 254, 3, 4), 16));
        assert!(s.overlaps(Ipv4Addr::new(192, 168, 137, 1), 32));
        let wide = Subnet::parse("10.0.0.0/8").unwrap();
        assert!(wide.overlaps(Ipv4Addr::new(10, 200, 1, 1), 24));
        assert!(wide.overlaps(Ipv4Addr::new(10, 0, 0, 1), 0));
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
        let text = with_direct_network(
            "[network]\nsubnet = \"10.5.0.0/16\"\ndhcp_range_start = \"10.5.1.10\"\n\
             dhcp_range_end = \"10.5.1.200\"\nlease_hours = 1\n",
        );
        assert!(Config::parse(&text).is_ok());
    }

    #[test]
    fn method_defaults_to_mobile_hotspot() {
        let cfg = Config::parse(&with_network("")).unwrap();
        assert_eq!(cfg.hotspot.method, HotspotMethod::MobileHotspot);
        assert_eq!(cfg.hotspot.share_from, None);
        assert_eq!(HotspotMethod::default().as_str(), "mobile-hotspot");
    }

    #[test]
    fn method_is_parsed_from_its_two_names() {
        for (name, want) in [
            ("mobile-hotspot", HotspotMethod::MobileHotspot),
            ("wifi-direct", HotspotMethod::WifiDirect),
        ] {
            let cfg = Config::parse(&with_network(&format!("method = \"{name}\"\n"))).unwrap();
            assert_eq!(cfg.hotspot.method, want);
            assert_eq!(want.as_str(), name);
        }
        for bad in ["wifi_direct", "Mobile-Hotspot", "ics", ""] {
            let err = Config::parse(&with_network(&format!("method = \"{bad}\"\n")));
            assert!(err.is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn band_defaults_to_auto_and_is_parsed_from_its_four_names() {
        let cfg = Config::parse(&with_network("")).unwrap();
        assert_eq!(cfg.hotspot.band, HotspotBand::Auto);
        assert_eq!(HotspotBand::default().as_str(), "auto");
        for (name, want) in [
            ("auto", HotspotBand::Auto),
            ("2.4ghz", HotspotBand::Ghz2_4),
            ("5ghz", HotspotBand::Ghz5),
            ("6ghz", HotspotBand::Ghz6),
        ] {
            let cfg = Config::parse(&with_network(&format!("band = \"{name}\"\n"))).unwrap();
            assert_eq!(cfg.hotspot.band, want);
            assert_eq!(want.as_str(), name);
            assert!(HotspotBand::ALL.contains(&want));
        }
        for bad in ["2.4", "5GHz", "5 ghz", "7ghz", "both", ""] {
            let err = Config::parse(&with_network(&format!("band = \"{bad}\"\n")));
            assert!(err.is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn band_is_accepted_with_either_method() {
        for method in ["mobile-hotspot", "wifi-direct"] {
            let text = with_network(&format!("method = \"{method}\"\nband = \"5ghz\"\n"));
            assert_eq!(
                Config::parse(&text).unwrap().hotspot.band,
                HotspotBand::Ghz5
            );
        }
    }

    #[test]
    fn mobile_hotspot_needs_the_windows_subnet() {
        let network = "[network]\nsubnet = \"10.5.0.0/16\"\ndhcp_range_start = \"10.5.1.10\"\n\
                       dhcp_range_end = \"10.5.1.200\"\nlease_hours = 1\n";
        let err = Config::parse(&with_network(network))
            .unwrap_err()
            .to_string();
        assert!(err.contains("192.168.137.0/24"), "{err}");
        assert!(err.contains("wifi-direct"), "{err}");
        let explicit = with_network(&format!("method = \"mobile-hotspot\"\n{network}"));
        assert!(Config::parse(&explicit).is_err());
        // Wi-Fi Direct takes it, and Mobile Hotspot takes its own subnet and
        // a narrower range inside it.
        assert!(Config::parse(&with_direct_network(network)).is_ok());
        let own = "[network]\nsubnet = \"192.168.137.0/24\"\n\
                   dhcp_range_start = \"192.168.137.20\"\n\
                   dhcp_range_end = \"192.168.137.30\"\nlease_hours = 1\n";
        assert!(Config::parse(&with_network(own)).is_ok());
    }

    #[test]
    fn a_broken_network_is_reported_before_the_subnet_rule() {
        let err = network_err("10.5.0.0/16", "10.5.1.50", "10.5.1.10");
        assert!(err.contains("must not be after"), "{err}");
    }

    #[test]
    fn share_from_is_optional_but_not_empty() {
        let cfg = Config::parse(&with_network("share_from = \"My Wi-Fi\"\n")).unwrap();
        assert_eq!(cfg.hotspot.share_from.as_deref(), Some("My Wi-Fi"));
        let err = Config::parse(&with_network("share_from = \"\"\n")).unwrap_err();
        assert!(err.to_string().contains("share_from"), "{err}");
    }

    #[test]
    fn debug_output_shows_the_method_but_not_the_passphrase() {
        let cfg = Config::parse(&with_network("share_from = \"Home\"\n")).unwrap();
        let text = format!("{:?}", cfg.hotspot);
        assert!(text.contains("MobileHotspot"), "{text}");
        assert!(text.contains("Home"), "{text}");
        assert!(!text.contains("12345678"), "{text}");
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
        let cfg = Config::parse(&example_with_own_passphrase()).unwrap();
        let shown = format!("{cfg:#?}");
        assert!(!shown.contains(&cfg.hotspot.passphrase));
        assert!(shown.contains("<hidden>"));
    }
}
