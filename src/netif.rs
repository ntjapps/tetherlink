//! Network interface helpers: finding the hotspot's virtual adapter, giving it
//! the gateway address, and a few Windows environment checks.

use std::{net::Ipv4Addr, time::Duration};

use anyhow::{bail, Result};
use tokio::time::{sleep, Instant};
use tracing::{debug, warn};

use crate::config::Subnet;

#[cfg(not(windows))]
use other::default_ttl;
#[cfg(not(windows))]
pub use other::{ensure_elevated, ics_service_running, list_adapters, AddressGuard};
#[cfg(windows)]
use win::default_ttl;
#[cfg(windows)]
pub use win::{ensure_elevated, ics_service_running, list_adapters, AddressGuard};

/// Lower-cased fragment of the description Windows gives the AP's adapter
/// ("Microsoft Wi-Fi Direct Virtual Adapter", numbered when there are several).
const HOTSPOT_ADAPTER_MARKER: &str = "wi-fi direct virtual adapter";
const ADAPTER_POLL_INTERVAL: Duration = Duration::from_millis(500);
/// The last part of the wait in which an adapter that was already up before
/// the hotspot started is accepted. Before that only a newly up adapter
/// counts, so a stale adapter from an earlier session is not picked while the
/// real one is still coming up.
const ADAPTER_FALLBACK_WINDOW: Duration = Duration::from_secs(3);
/// With a Mobile Hotspot: how long to wait for the adapter to hold the
/// gateway address before taking a Wi-Fi Direct adapter that does not.
const ADDRESS_WINDOW: Duration = Duration::from_secs(8);

/// The IPv4 TTL Windows starts its own packets with unless it is changed.
const FALLBACK_TTL: u8 = 128;

/// The PC's default IPv4 TTL (`dwDefaultTTL` of the IP statistics), which the
/// packets of the PC's own sockets leave with; 128 if it cannot be read.
pub fn pc_default_ttl() -> u8 {
    ttl_or_fallback(default_ttl())
}

/// A TTL of 0 is not a usable default, and nothing above 255 fits a header.
fn ttl_or_fallback(raw: Option<u32>) -> u8 {
    raw.and_then(|ttl| u8::try_from(ttl).ok())
        .filter(|ttl| *ttl > 0)
        .unwrap_or(FALLBACK_TTL)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub if_index: u32,
    pub luid: u64,
    pub name: String,
    pub description: String,
    pub oper_up: bool,
    /// Configured IPv4 addresses with their prefix length.
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    /// Of `ipv4`, the addresses that cannot be used yet: still tentative
    /// (duplicate address detection running) or found to be a duplicate.
    pub not_ready: Vec<Ipv4Addr>,
}

impl AdapterInfo {
    fn is_wifi_direct(&self) -> bool {
        self.description
            .to_lowercase()
            .contains(HOTSPOT_ADAPTER_MARKER)
    }

    pub fn has_address(&self, ip: Ipv4Addr) -> bool {
        self.ipv4.iter().any(|(addr, _)| *addr == ip)
    }
}

fn was_up_before(before: &[AdapterInfo], adapter: &AdapterInfo) -> bool {
    before.iter().any(|b| b.luid == adapter.luid && b.oper_up)
}

/// Pick the hotspot adapter from the current adapter list: a Wi-Fi Direct
/// virtual adapter that is up, preferring one that was not up before the
/// hotspot started, then the highest interface index.
pub fn pick_hotspot_adapter<'a>(
    before: &[AdapterInfo],
    now: &'a [AdapterInfo],
) -> Option<&'a AdapterInfo> {
    now.iter()
        .filter(|a| a.is_wifi_direct() && a.oper_up)
        .max_by_key(|a| (!was_up_before(before, a), a.if_index))
}

/// Only a Wi-Fi Direct virtual adapter that was not up before the hotspot
/// started (highest interface index first).
pub fn pick_new_hotspot_adapter<'a>(
    before: &[AdapterInfo],
    now: &'a [AdapterInfo],
) -> Option<&'a AdapterInfo> {
    now.iter()
        .filter(|a| a.is_wifi_direct() && a.oper_up && !was_up_before(before, a))
        .max_by_key(|a| a.if_index)
}

/// The adapter that is up and holds `ip`, a Wi-Fi Direct virtual adapter if
/// there are several: Mobile Hotspot gives its adapter the gateway address
/// itself, and may reuse an adapter from an earlier run.
pub fn pick_adapter_with_address(now: &[AdapterInfo], ip: Ipv4Addr) -> Option<&AdapterInfo> {
    now.iter()
        .filter(|a| a.oper_up && a.has_address(ip))
        .max_by_key(|a| (a.is_wifi_direct(), a.if_index))
}

/// Poll until the hotspot's adapter is up. `before` is the adapter list taken
/// before the hotspot was started. A newly up adapter is awaited for most of
/// `timeout`; only then is one that was already up accepted (Windows may reuse
/// it across restarts).
///
/// With `address` (the gateway of a Mobile Hotspot) the adapter that holds it
/// is taken as soon as it appears, and the other rules only apply once
/// `ADDRESS_WINDOW` has passed: Windows may bring the adapter up before it has
/// given it the address.
pub async fn wait_for_hotspot_adapter(
    before: &[AdapterInfo],
    address: Option<Ipv4Addr>,
    timeout: Duration,
) -> Result<AdapterInfo> {
    let start = Instant::now();
    let deadline = start + timeout;
    let accept_existing_from = start + timeout.saturating_sub(ADAPTER_FALLBACK_WINDOW);
    let accept_without_address_from = start + ADDRESS_WINDOW.min(timeout);
    loop {
        let now = list_adapters()?;
        if let Some(ip) = address {
            if let Some(adapter) = pick_adapter_with_address(&now, ip) {
                return Ok(adapter.clone());
            }
        }
        let without_address_ok = address.is_none() || Instant::now() >= accept_without_address_from;
        let picked = pick_new_hotspot_adapter(before, &now)
            .filter(|_| without_address_ok)
            .or_else(|| {
                if without_address_ok && Instant::now() >= accept_existing_from {
                    pick_hotspot_adapter(before, &now)
                } else {
                    None
                }
            });
        if let Some(adapter) = picked {
            return Ok(adapter.clone());
        }
        if Instant::now() >= deadline {
            let wanted = match address {
                Some(ip) => format!("no adapter with {ip} or Wi-Fi Direct virtual adapter"),
                None => "no Wi-Fi Direct virtual adapter".to_owned(),
            };
            bail!("{wanted} came up within {} seconds", timeout.as_secs());
        }
        debug!("hotspot adapter not up yet");
        sleep(ADAPTER_POLL_INTERVAL).await;
    }
}

/// Adapters other than `hotspot` that are up and have an IPv4 subnet sharing
/// addresses with `subnet`.
pub fn overlapping_adapters<'a>(
    adapters: &'a [AdapterInfo],
    hotspot: &AdapterInfo,
    subnet: Subnet,
) -> Vec<&'a AdapterInfo> {
    adapters
        .iter()
        .filter(|a| a.luid != hotspot.luid && a.oper_up)
        .filter(|a| {
            a.ipv4
                .iter()
                .any(|&(addr, prefix)| subnet.overlaps(addr, prefix))
        })
        .collect()
}

/// Warn about other adapters whose subnet overlaps the hotspot's: routing to
/// the hotspot clients would then be ambiguous.
pub fn warn_on_subnet_overlap(hotspot: &AdapterInfo, subnet: Subnet) {
    let Ok(adapters) = list_adapters() else {
        return;
    };
    for other in overlapping_adapters(&adapters, hotspot, subnet) {
        let addrs: Vec<String> = other
            .ipv4
            .iter()
            .map(|(addr, prefix)| format!("{addr}/{prefix}"))
            .collect();
        warn!(
            adapter = %other.name,
            description = %other.description,
            addresses = %addrs.join(", "),
            "another network adapter uses addresses inside the hotspot subnet {subnet}; \
             change network.subnet to avoid routing problems"
        );
    }
}

/// After the system reported that `ip` already exists: it must be on `chosen`
/// (an earlier run left it there); on another interface it belongs to someone
/// else and DHCP clients would be configured with an address we do not own.
#[cfg_attr(not(windows), allow(dead_code))]
fn check_address_owner(adapters: &[AdapterInfo], chosen: &AdapterInfo, ip: Ipv4Addr) -> Result<()> {
    if adapters
        .iter()
        .any(|a| a.luid == chosen.luid && a.has_address(ip))
    {
        return Ok(());
    }
    match adapters.iter().find(|a| a.has_address(ip)) {
        Some(owner) => bail!(
            "{ip} is already assigned to another network interface ({}, {}): Internet \
             Connection Sharing or Mobile Hotspot most likely holds it. Turn them off, or choose \
             another network.subnet",
            owner.name,
            owner.description
        ),
        None => bail!(
            "{ip} could not be assigned to the hotspot adapter: the system says the address \
             exists, but no adapter lists it"
        ),
    }
}

#[cfg(windows)]
fn confirm_address_on(adapter: &AdapterInfo, ip: Ipv4Addr) -> Result<()> {
    check_address_owner(&list_adapters()?, adapter, ip)
}

/// Give `adapter` the address `ip/prefix`. Returns `None` when it already has
/// the address; otherwise a guard that removes the address again when dropped.
pub fn assign_address(
    adapter: &AdapterInfo,
    ip: Ipv4Addr,
    prefix: u8,
) -> Result<Option<AddressGuard>> {
    if adapter.has_address(ip) {
        return Ok(None);
    }
    AddressGuard::add(adapter, ip, prefix)
}

#[cfg(windows)]
mod win {
    use std::net::Ipv4Addr;

    use anyhow::{bail, Result};
    use tracing::{debug, info, warn};
    use windows::{
        core::{w, PCWSTR, PWSTR},
        Win32::{
            Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS},
            NetworkManagement::{
                IpHelper::{
                    CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, GetAdaptersAddresses,
                    GetIpStatisticsEx, InitializeUnicastIpAddressEntry, GAA_FLAG_SKIP_ANYCAST,
                    GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
                    IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IPSTATS_LH, MIB_UNICASTIPADDRESS_ROW,
                },
                Ndis::{IfOperStatusUp, NET_LUID_LH},
            },
            Networking::WinSock::{
                IpDadStateDeprecated, IpDadStatePreferred, IpPrefixOriginManual, NlsoManual,
                AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN,
            },
            System::Services::{
                CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
                SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
            },
            UI::Shell::IsUserAnAdmin,
        },
    };

    use super::AdapterInfo;

    /// `dwDefaultTTL` of the IPv4 statistics, if they can be read.
    pub fn default_ttl() -> Option<u32> {
        let mut stats = MIB_IPSTATS_LH::default();
        // SAFETY: `stats` is a valid, writable MIB_IPSTATS_LH for the call.
        let error = unsafe { GetIpStatisticsEx(&mut stats, u32::from(AF_INET.0)) };
        (error == 0).then_some(stats.dwDefaultTTL)
    }

    pub fn ensure_elevated() -> Result<()> {
        // SAFETY: takes no arguments and only inspects the current token.
        if unsafe { IsUserAnAdmin() }.as_bool() {
            Ok(())
        } else {
            bail!("tetherlink must run as administrator: start it from an elevated terminal")
        }
    }

    /// True if the Internet Connection Sharing service is running. ICS (also
    /// used by Windows' own Mobile Hotspot) serves DHCP on 192.168.137.0/24
    /// itself, which tetherlink's capture takes the requests away from.
    pub fn ics_service_running() -> bool {
        // SAFETY: plain service-control-manager calls; every handle that is
        // opened is closed before returning.
        unsafe {
            let Ok(manager) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            else {
                return false;
            };
            let running = match OpenServiceW(manager, w!("SharedAccess"), SERVICE_QUERY_STATUS) {
                Ok(service) => {
                    let mut status = SERVICE_STATUS::default();
                    let queried = QueryServiceStatus(service, &mut status).is_ok();
                    let _ = CloseServiceHandle(service);
                    queried && status.dwCurrentState == SERVICE_RUNNING
                }
                Err(_) => false,
            };
            let _ = CloseServiceHandle(manager);
            running
        }
    }

    /// Enumerate IPv4-capable adapters.
    pub fn list_adapters() -> Result<Vec<AdapterInfo>> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        for _ in 0..5 {
            // u64 elements give the 8-byte alignment the structures need.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `first` points at a zeroed buffer of at least `size` bytes.
            let rc = unsafe {
                GetAdaptersAddresses(u32::from(AF_INET.0), flags, None, Some(first), &mut size)
            };
            if rc == ERROR_BUFFER_OVERFLOW.0 {
                // `size` now holds the required length; try again.
                continue;
            }
            if rc != ERROR_SUCCESS.0 {
                bail!("GetAdaptersAddresses failed with error {rc}");
            }
            // SAFETY: the call succeeded, so `first` heads a valid list that
            // lives in `buffer` until the end of this iteration.
            return Ok(unsafe { read_adapters(first) });
        }
        bail!("GetAdaptersAddresses kept asking for a larger buffer")
    }

    /// # Safety
    /// `first` must head a list returned by `GetAdaptersAddresses` whose
    /// backing buffer outlives this call.
    unsafe fn read_adapters(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<AdapterInfo> {
        let mut adapters = Vec::new();
        let mut current = first;
        while !current.is_null() {
            let a = unsafe { &*current };
            adapters.push(AdapterInfo {
                if_index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                luid: unsafe { a.Luid.Value },
                name: unsafe { pwstr_to_string(a.FriendlyName) },
                description: unsafe { pwstr_to_string(a.Description) },
                oper_up: a.OperStatus == IfOperStatusUp,
                ipv4: unsafe { read_ipv4(a.FirstUnicastAddress) },
                not_ready: unsafe { read_not_ready(a.FirstUnicastAddress) },
            });
            current = a.Next;
        }
        adapters
    }

    /// # Safety
    /// `first` must be null or head a valid unicast address list.
    unsafe fn read_ipv4(first: *const IP_ADAPTER_UNICAST_ADDRESS_LH) -> Vec<(Ipv4Addr, u8)> {
        let mut addrs = Vec::new();
        let mut current = first;
        while !current.is_null() {
            let u = unsafe { &*current };
            let sockaddr = u.Address.lpSockaddr;
            if !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                let sin = unsafe { &*sockaddr.cast::<SOCKADDR_IN>() };
                let raw = unsafe { sin.sin_addr.S_un.S_addr };
                addrs.push((Ipv4Addr::from(raw.to_ne_bytes()), u.OnLinkPrefixLength));
            }
            current = u.Next;
        }
        addrs
    }

    /// # Safety
    /// `first` must be null or head a valid unicast address list.
    unsafe fn read_not_ready(first: *const IP_ADAPTER_UNICAST_ADDRESS_LH) -> Vec<Ipv4Addr> {
        let mut addrs = Vec::new();
        let mut current = first;
        while !current.is_null() {
            let u = unsafe { &*current };
            let sockaddr = u.Address.lpSockaddr;
            let ready = u.DadState == IpDadStatePreferred || u.DadState == IpDadStateDeprecated;
            if !ready && !sockaddr.is_null() && unsafe { (*sockaddr).sa_family } == AF_INET {
                let sin = unsafe { &*sockaddr.cast::<SOCKADDR_IN>() };
                let raw = unsafe { sin.sin_addr.S_un.S_addr };
                addrs.push(Ipv4Addr::from(raw.to_ne_bytes()));
            }
            current = u.Next;
        }
        addrs
    }

    /// # Safety
    /// `text` must be null or point at a NUL-terminated UTF-16 string.
    unsafe fn pwstr_to_string(text: PWSTR) -> String {
        if text.is_null() {
            String::new()
        } else {
            unsafe { text.to_string() }.unwrap_or_default()
        }
    }

    fn unicast_row(luid: u64, if_index: u32, ip: Ipv4Addr, prefix: u8) -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: `row` is a valid, writable MIB_UNICASTIPADDRESS_ROW.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.Address.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row.InterfaceIndex = if_index;
        row.OnLinkPrefixLength = prefix;
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = NlsoManual;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row
    }

    /// An IPv4 address added by tetherlink; removed again on drop.
    pub struct AddressGuard {
        luid: u64,
        if_index: u32,
        ip: Ipv4Addr,
        prefix: u8,
    }

    impl AddressGuard {
        pub(super) fn add(adapter: &AdapterInfo, ip: Ipv4Addr, prefix: u8) -> Result<Option<Self>> {
            let row = unicast_row(adapter.luid, adapter.if_index, ip, prefix);
            // SAFETY: `row` is fully initialised.
            let err = unsafe { CreateUnicastIpAddressEntry(&row) };
            if err == ERROR_OBJECT_ALREADY_EXISTS {
                // Only fine if it is on this adapter and not on another one.
                super::confirm_address_on(adapter, ip)?;
                debug!(%ip, "address already present on the hotspot adapter");
                return Ok(None);
            }
            if err != ERROR_SUCCESS {
                bail!(
                    "adding {ip}/{prefix} to the hotspot adapter failed (error {})",
                    err.0
                );
            }
            info!(%ip, prefix, "assigned gateway address to the hotspot adapter");
            Ok(Some(Self {
                luid: adapter.luid,
                if_index: adapter.if_index,
                ip,
                prefix,
            }))
        }
    }

    impl Drop for AddressGuard {
        fn drop(&mut self) {
            let row = unicast_row(self.luid, self.if_index, self.ip, self.prefix);
            // SAFETY: `row` is fully initialised.
            let err = unsafe { DeleteUnicastIpAddressEntry(&row) };
            if err == ERROR_SUCCESS {
                info!(ip = %self.ip, "removed gateway address from the hotspot adapter");
            } else {
                warn!(ip = %self.ip, error = err.0, "could not remove the gateway address");
            }
        }
    }
}

#[cfg(not(windows))]
mod other {
    use std::net::Ipv4Addr;

    use anyhow::{bail, Result};

    use super::AdapterInfo;

    pub fn default_ttl() -> Option<u32> {
        None
    }

    pub fn ensure_elevated() -> Result<()> {
        bail!("tetherlink runs on Windows only")
    }

    pub fn ics_service_running() -> bool {
        false
    }

    pub fn list_adapters() -> Result<Vec<AdapterInfo>> {
        bail!("tetherlink runs on Windows only")
    }

    /// Uninhabited: addresses are only ever assigned on Windows.
    pub enum AddressGuard {}

    impl AddressGuard {
        pub(super) fn add(_: &AdapterInfo, _: Ipv4Addr, _: u8) -> Result<Option<Self>> {
            bail!("tetherlink runs on Windows only")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pc_ttl_falls_back_to_128_when_unreadable_or_unusable() {
        assert_eq!(ttl_or_fallback(Some(64)), 64);
        assert_eq!(ttl_or_fallback(Some(128)), 128);
        assert_eq!(ttl_or_fallback(Some(255)), 255);
        assert_eq!(ttl_or_fallback(None), 128);
        assert_eq!(ttl_or_fallback(Some(0)), 128);
        assert_eq!(ttl_or_fallback(Some(256)), 128);
        // No Windows API to ask on other platforms.
        #[cfg(not(windows))]
        assert_eq!(pc_default_ttl(), 128);
    }

    fn adapter(if_index: u32, desc: &str, up: bool) -> AdapterInfo {
        AdapterInfo {
            if_index,
            luid: u64::from(if_index) << 24,
            name: format!("Local Area Connection* {if_index}"),
            description: desc.to_owned(),
            oper_up: up,
            ipv4: vec![],
            not_ready: vec![],
        }
    }

    const WFD: &str = "Microsoft Wi-Fi Direct Virtual Adapter";

    #[test]
    fn ignores_adapters_that_are_not_wifi_direct_or_not_up() {
        let now = vec![
            adapter(3, "Intel(R) Wi-Fi 6 AX201", true),
            adapter(7, WFD, false),
            adapter(9, "Hyper-V Virtual Ethernet Adapter", true),
        ];
        assert!(pick_hotspot_adapter(&[], &now).is_none());
    }

    #[test]
    fn matches_numbered_adapter_case_insensitively() {
        let now = vec![adapter(
            12,
            "MICROSOFT WI-FI DIRECT VIRTUAL ADAPTER #3",
            true,
        )];
        assert_eq!(pick_hotspot_adapter(&[], &now).unwrap().if_index, 12);
    }

    #[test]
    fn prefers_adapter_that_came_up_after_start() {
        let before = vec![adapter(7, WFD, true), adapter(8, WFD, false)];
        let now = vec![adapter(7, WFD, true), adapter(8, WFD, true)];
        assert_eq!(pick_hotspot_adapter(&before, &now).unwrap().if_index, 8);
    }

    #[test]
    fn prefers_brand_new_adapter_over_existing_one() {
        let before = vec![adapter(7, WFD, true)];
        let now = vec![adapter(7, WFD, true), adapter(15, WFD, true)];
        assert_eq!(pick_hotspot_adapter(&before, &now).unwrap().if_index, 15);
    }

    #[test]
    fn falls_back_to_one_that_was_already_up() {
        let before = vec![adapter(7, WFD, true)];
        let now = before.clone();
        assert_eq!(pick_hotspot_adapter(&before, &now).unwrap().if_index, 7);
    }

    const GATEWAY: [u8; 4] = [192, 168, 137, 1];

    #[test]
    fn the_adapter_holding_the_gateway_address_is_found() {
        let gateway = Ipv4Addr::from(GATEWAY);
        let reused = with_ip(adapter(7, WFD, true), GATEWAY, 24);
        let without = adapter(9, WFD, true);
        let lan = with_ip(adapter(3, "Realtek PCIe GbE", true), [192, 168, 1, 5], 24);
        let now = [lan.clone(), without.clone(), reused.clone()];
        assert_eq!(pick_adapter_with_address(&now, gateway), Some(&reused));
        // Not up, or no such address: nothing.
        let mut down = reused;
        down.oper_up = false;
        let now = [down, without, lan];
        assert_eq!(pick_adapter_with_address(&now, gateway), None);
    }

    #[test]
    fn a_wifi_direct_adapter_wins_over_another_holder_of_the_address() {
        let gateway = Ipv4Addr::from(GATEWAY);
        let other = with_ip(adapter(20, "Some Virtual Switch", true), GATEWAY, 24);
        let direct = with_ip(adapter(5, WFD, true), GATEWAY, 24);
        let now = [other, direct.clone()];
        assert_eq!(pick_adapter_with_address(&now, gateway), Some(&direct));
    }

    #[test]
    fn highest_index_wins_among_equals() {
        let now = vec![adapter(7, WFD, true), adapter(11, WFD, true)];
        assert_eq!(pick_hotspot_adapter(&[], &now).unwrap().if_index, 11);
    }

    #[test]
    fn new_adapter_picker_ignores_adapters_that_were_already_up() {
        let before = vec![adapter(7, WFD, true)];
        let now = before.clone();
        assert!(pick_new_hotspot_adapter(&before, &now).is_none());
        let now = vec![adapter(7, WFD, true), adapter(8, WFD, true)];
        assert_eq!(pick_new_hotspot_adapter(&before, &now).unwrap().if_index, 8);
        // Present before but down: coming up counts as new.
        let before = vec![adapter(7, WFD, false)];
        let now = vec![adapter(7, WFD, true)];
        assert_eq!(pick_new_hotspot_adapter(&before, &now).unwrap().if_index, 7);
        let now = vec![adapter(3, "Intel(R) Wi-Fi 6 AX201", true)];
        assert!(pick_new_hotspot_adapter(&[], &now).is_none());
    }

    fn with_ip(mut a: AdapterInfo, ip: [u8; 4], prefix: u8) -> AdapterInfo {
        a.ipv4.push((Ipv4Addr::from(ip), prefix));
        a
    }

    #[test]
    fn overlap_is_reported_for_other_adapters_only() {
        let subnet = Subnet::parse("192.168.137.0/24").unwrap();
        let hotspot = with_ip(adapter(9, WFD, true), [192, 168, 137, 1], 24);
        let lan = with_ip(adapter(3, "Ethernet", true), [192, 168, 137, 40], 24);
        let wide = with_ip(adapter(4, "VPN", true), [192, 168, 0, 9], 16);
        let other = with_ip(adapter(5, "Other", true), [10, 0, 0, 5], 8);
        let down = with_ip(adapter(6, "Unplugged", false), [192, 168, 137, 7], 24);
        let all = vec![hotspot.clone(), lan, wide, other, down];
        let names: Vec<u32> = overlapping_adapters(&all, &hotspot, subnet)
            .iter()
            .map(|a| a.if_index)
            .collect();
        assert_eq!(names, vec![3, 4]);
    }

    #[test]
    fn existing_address_must_be_on_the_chosen_adapter() {
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        let chosen = adapter(9, WFD, true);
        let on_chosen = with_ip(chosen.clone(), [192, 168, 137, 1], 24);
        let ics = with_ip(adapter(4, "Ethernet 2", true), [192, 168, 137, 1], 24);
        // Already on the hotspot adapter (left by an earlier run): fine.
        assert!(check_address_owner(&[ics.clone(), on_chosen.clone()], &chosen, gw).is_ok());
        assert!(check_address_owner(&[on_chosen], &chosen, gw).is_ok());
        // On another interface: a clear error naming it.
        let err = check_address_owner(&[chosen.clone(), ics], &chosen, gw)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Ethernet 2"), "{err}");
        assert!(err.contains("Internet Connection Sharing"), "{err}");
        // Nowhere to be found.
        let err = check_address_owner(std::slice::from_ref(&chosen), &chosen, gw)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no adapter lists it"), "{err}");
    }

    #[test]
    fn has_address_checks_configured_ipv4() {
        let mut a = adapter(7, WFD, true);
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        assert!(!a.has_address(gw));
        a.ipv4.push((Ipv4Addr::new(169, 254, 3, 4), 16));
        assert!(!a.has_address(gw));
        a.ipv4.push((gw, 24));
        assert!(a.has_address(gw));
        assert!(assign_address(&a, gw, 24).unwrap().is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reports_unsupported() {
        assert!(list_adapters().is_err());
        assert!(ensure_elevated().is_err());
    }
}
