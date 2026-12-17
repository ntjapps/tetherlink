//! The access point made by Windows' Mobile Hotspot
//! (`NetworkOperatorTetheringManager`).
//!
//! Wi-Fi Direct legacy access points were seen to lose their clients every few
//! minutes on a radio that is also connected to a Wi-Fi network; Mobile
//! Hotspot on the same radio did not. So tetherlink can ask Windows to run its
//! Mobile Hotspot with the configured name and passphrase and then do what it
//! always does: answer DHCP and relay the clients' traffic itself. Mobile
//! Hotspot turns on Windows' Internet Connection Sharing for the hotspot
//! adapter. Capturing the clients' packets does not hide them from ICS: its
//! NAT still gets a copy of each one and sends it upstream next to the packet
//! tetherlink relays, and answers that come back through ICS are dropped as
//! foreign replies. The "egress guard" (`capture.block_ics_copies`, see
//! `relay::ics`) catches those upstream copies on their way out of the PC.
//!
//! The pieces that decide something are plain functions over small types
//! (which connection to share from, what a failure status means); the
//! WinRT calls are in the `win` module.
//!
//! Mobile Hotspot's own settings are changed for good: its network name and
//! password become tetherlink's (they cannot be read back to restore them
//! later). The "turn off when no device is connected" timer is switched off
//! while tetherlink runs and back on afterwards, and the hotspot is stopped
//! on exit.

// The pieces below are used by the Windows backend only; on other systems just
// the tests run them.
#![cfg_attr(not(windows), allow(dead_code))]

use anyhow::{bail, Result};

use crate::config::HotspotBand;

/// Whether a connection may be shared, as `TetheringCapability` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tethering {
    Enabled,
    /// Not allowed; the reason in words.
    Disabled(&'static str),
    /// The capability could not be read.
    Unknown,
}

impl Tethering {
    /// From the numeric value of `TetheringCapability`.
    pub fn from_code(code: i32) -> Self {
        match code {
            0 => Tethering::Enabled,
            1 => Tethering::Disabled("disabled by group policy"),
            2 => Tethering::Disabled("not supported by the hardware"),
            3 => Tethering::Disabled("disabled by the mobile operator"),
            4 => Tethering::Disabled("not available in this edition of Windows"),
            5 => Tethering::Disabled("a required app is not installed"),
            7 => Tethering::Disabled("disabled by the system"),
            _ => Tethering::Disabled("disabled for an unknown reason"),
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Tethering::Enabled => "can be shared",
            Tethering::Disabled(reason) => reason,
            Tethering::Unknown => "could not be checked",
        }
    }
}

/// How well a connection is connected, from `NetworkConnectivityLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    None,
    Local,
    Constrained,
    Internet,
}

impl Level {
    /// From the numeric value of `NetworkConnectivityLevel`.
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => Level::Local,
            2 => Level::Constrained,
            3 => Level::Internet,
            _ => Level::None,
        }
    }
}

/// A network connection Mobile Hotspot could share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The connection's name, as Windows shows it.
    pub name: String,
    /// The one Windows uses for the internet.
    pub is_internet: bool,
    pub level: Level,
    pub tethering: Tethering,
    /// LUID of the network adapter the connection uses, when known.
    pub luid: Option<u64>,
}

impl Candidate {
    /// Whether Mobile Hotspot itself may share this connection.
    pub fn can_tether(&self) -> bool {
        self.tethering == Tethering::Enabled
    }

    /// Whether the connection is up at all.
    pub fn connected(&self) -> bool {
        self.level != Level::None
    }
}

/// The PC's network connections, the internet one first. The GUI offers
/// these as what to share.
pub fn connections() -> Result<Vec<Candidate>> {
    #[cfg(windows)]
    {
        win::connections()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// The PC's network connections as `connections` lists them, but cheap: only
/// the one named `name` gets its adapter (LUID) looked up, the others carry
/// just their name. For reading a known connection again and again.
pub fn connections_named(name: &str) -> Result<Vec<Candidate>> {
    #[cfg(windows)]
    {
        win::connections_named(name)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Ok(Vec::new())
    }
}

/// The connection named `name` (ignoring case), or an error that lists the
/// connections there are.
pub fn find<'a>(candidates: &'a [Candidate], name: &str) -> Result<&'a Candidate> {
    match candidates
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))
    {
        Some(candidate) => Ok(candidate),
        None => bail!(
            "hotspot.share_from \"{name}\" is not a network connection of this PC (found: {})",
            names(candidates)
        ),
    }
}

/// Choose the connection to share, as an index into `candidates`.
///
/// With `share_from` that connection (by name, ignoring case; an unknown name
/// is an error). If Mobile Hotspot may not share it (a VPN, a tunnel, a
/// phone's USB tethering), it is still what the clients' traffic leaves
/// through, since tetherlink relays that itself: Mobile Hotspot is then
/// started on another connection, chosen as without `share_from`.
/// Otherwise the connection Windows uses for the internet if it can be shared
/// (VPN and tunnel adapters such as WARP often are that connection but cannot
/// be), else the first connected one that can.
pub fn choose(candidates: &[Candidate], share_from: Option<&str>) -> Result<usize> {
    if let Some(wanted) = share_from {
        find(candidates, wanted)?;
        if let Some(index) = candidates
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(wanted) && c.can_tether())
        {
            return Ok(index);
        }
    }
    let internet = (0..candidates.len()).filter(|&i| candidates[i].is_internet);
    let others = (0..candidates.len())
        .filter(|&i| !candidates[i].is_internet && candidates[i].level != Level::None);
    let found = internet
        .chain(others)
        .find(|&i| candidates[i].tethering == Tethering::Enabled);
    if let Some(index) = found {
        return Ok(index);
    }
    if candidates.is_empty() {
        bail!("this PC has no network connection to share: connect to a network first");
    }
    let reasons: Vec<String> = candidates
        .iter()
        .map(|c| format!("{} ({})", c.name, c.tethering.reason()))
        .collect();
    bail!(
        "none of this PC's network connections can be shared by Mobile Hotspot: {}",
        reasons.join(", ")
    )
}

fn names(candidates: &[Candidate]) -> String {
    let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// A start or stop that did not succeed, from `TetheringOperationStatus`, in
/// words, with Windows' own additional message when there is one.
pub fn failure_message(status_code: i32, additional: &str) -> String {
    let text = match status_code {
        2 => "the mobile broadband device is off",
        3 => "the Wi-Fi radio is off (check airplane mode and the Wi-Fi switch)",
        4 => "the carrier's entitlement check timed out",
        5 => "the carrier's entitlement check failed",
        6 => "another Mobile Hotspot operation is still in progress, try again in a moment",
        7 => "the Bluetooth device is off",
        8 => "the network connection has limited connectivity",
        9 => "Mobile Hotspot is already on",
        10 => "a radio restriction prevents it (airplane mode or a policy)",
        11 => {
            "the Wi-Fi band is in use by another connection and interferes (another \
             hotspot.band may help)"
        }
        _ => "unknown error",
    };
    let additional = additional.trim();
    if additional.is_empty() {
        text.to_owned()
    } else {
        format!("{text} ({additional})")
    }
}

/// What to do about the configured band, given which bands the adapter
/// reports as supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandPlan {
    /// The band to set; None: leave Mobile Hotspot's own setting alone.
    pub apply: Option<HotspotBand>,
    /// The configured band cannot be used, so `apply` is a fallback.
    pub fell_back: bool,
}

/// Decide which band to set. `supported` answers for a band: Some(true) or
/// Some(false) as the adapter says, None when Windows cannot tell (an older
/// Windows without the band API). An unsupported band falls back to the
/// automatic one, and to leaving the setting alone if that is not supported
/// either.
pub fn plan_band(wanted: HotspotBand, supported: impl Fn(HotspotBand) -> Option<bool>) -> BandPlan {
    if supported(wanted) == Some(true) {
        return BandPlan {
            apply: Some(wanted),
            fell_back: false,
        };
    }
    let apply = (wanted != HotspotBand::Auto && supported(HotspotBand::Auto) == Some(true))
        .then_some(HotspotBand::Auto);
    BandPlan {
        apply,
        fell_back: wanted != HotspotBand::Auto,
    }
}

/// Whether Mobile Hotspot is running, from `TetheringOperationalState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Unknown,
    On,
    Off,
    InTransition,
}

impl State {
    /// From the numeric value of `TetheringOperationalState`.
    pub fn from_code(code: i32) -> Self {
        match code {
            1 => State::On,
            2 => State::Off,
            3 => State::InTransition,
            _ => State::Unknown,
        }
    }
}

#[cfg(windows)]
pub use win::Hotspot;

#[cfg(not(windows))]
pub use other::Hotspot;

#[cfg(windows)]
mod win {
    use std::time::Duration;

    use anyhow::{anyhow, bail, Context, Result};
    use tokio::time::{sleep, timeout};
    use tracing::{debug, info, warn};
    use windows::{
        core::HSTRING,
        Networking::{
            Connectivity::{ConnectionProfile, NetworkInformation},
            NetworkOperators::{
                NetworkOperatorTetheringAccessPointConfiguration,
                NetworkOperatorTetheringManager as Manager,
                NetworkOperatorTetheringOperationResult, TetheringOperationStatus,
                TetheringOperationalState, TetheringWiFiBand,
            },
        },
        Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
    };

    use super::{choose, failure_message, plan_band, Candidate, Level, State, Tethering};
    use crate::config::HotspotBand;

    /// How long starting or stopping may take.
    const OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
    /// How often `down` looks at whether Mobile Hotspot is still on.
    const POLL_INTERVAL: Duration = Duration::from_secs(2);

    fn windows_band(band: HotspotBand) -> TetheringWiFiBand {
        match band {
            HotspotBand::Auto => TetheringWiFiBand::Auto,
            HotspotBand::Ghz2_4 => TetheringWiFiBand::TwoPointFourGigahertz,
            HotspotBand::Ghz5 => TetheringWiFiBand::FiveGigahertz,
            HotspotBand::Ghz6 => TetheringWiFiBand::SixGigahertz,
        }
    }

    /// Set the band on the access point configuration. The band API is newer
    /// Windows only; a band the adapter does not support (or an API that is
    /// missing) falls back to the automatic band, with a warning.
    fn apply_band(config: &NetworkOperatorTetheringAccessPointConfiguration, wanted: HotspotBand) {
        let plan = plan_band(wanted, |band| {
            match config.IsBandSupported(windows_band(band)) {
                Ok(supported) => Some(supported),
                Err(e) => {
                    debug!("Mobile Hotspot band {} not available: {e}", band.as_str());
                    None
                }
            }
        });
        if plan.fell_back {
            match plan.apply {
                Some(_) => warn!(
                    "Mobile Hotspot does not support the {} band here; using the automatic band",
                    wanted.as_str()
                ),
                None => warn!(
                    "Mobile Hotspot does not support the {} band here and has no band setting; \
                     leaving the band as Windows has it",
                    wanted.as_str()
                ),
            }
        }
        let Some(band) = plan.apply else {
            debug!("Mobile Hotspot band not set");
            return;
        };
        match config.SetBand(windows_band(band)) {
            Ok(()) => info!(band = band.as_str(), "Mobile Hotspot band set"),
            Err(e) => warn!("Mobile Hotspot band {} not set: {e}", band.as_str()),
        }
    }

    /// Mobile Hotspot, started by tetherlink. Dropping it stops it.
    pub struct Hotspot {
        manager: Manager,
        /// The "turn off when no device is connected" timer was on and is off
        /// until this is dropped.
        timeout_disabled: bool,
    }

    impl Hotspot {
        /// Choose a connection to share, set Mobile Hotspot's name and
        /// passphrase, and turn it on.
        pub async fn start(
            ssid: &str,
            passphrase: &str,
            share_from: Option<&str>,
            band: HotspotBand,
        ) -> Result<Self> {
            // WinRT needs the thread to be in the multithreaded apartment. An
            // error just means COM was already initialised, which is fine.
            // SAFETY: plain COM/WinRT initialisation call with a valid flag.
            let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };

            let profiles = profiles()?;
            let candidates: Vec<Candidate> = profiles.iter().map(|(c, _)| c.clone()).collect();
            let index = choose(&candidates, share_from)?;
            let (chosen, profile) = &profiles[index];
            let forced = share_from.is_some_and(|wanted| chosen.name.eq_ignore_ascii_case(wanted));
            if let Some(wanted) = share_from.filter(|_| !forced) {
                info!(
                    connection = %chosen.name,
                    "Mobile Hotspot cannot share \"{wanted}\" itself; it runs on this connection \
                     and tetherlink sends the clients' traffic through \"{wanted}\""
                );
            } else if chosen.is_internet || forced {
                info!(connection = %chosen.name, "Mobile Hotspot shares this connection");
            } else {
                info!(
                    connection = %chosen.name,
                    "the internet connection cannot be shared by Mobile Hotspot; sharing this one"
                );
            }
            let manager = Manager::CreateFromConnectionProfile(profile)
                .context("creating the Mobile Hotspot manager")?;

            if manager.TetheringOperationalState()? == TetheringOperationalState::On {
                warn!("Mobile Hotspot was already on: restarting it with tetherlink's settings");
                run(manager.StopTetheringAsync()?, "stopping Mobile Hotspot").await?;
            }

            let config = manager.GetCurrentAccessPointConfiguration()?;
            config.SetSsid(&HSTRING::from(ssid))?;
            config.SetPassphrase(&HSTRING::from(passphrase))?;
            apply_band(&config, band);
            timeout(
                OPERATION_TIMEOUT,
                manager.ConfigureAccessPointAsync(&config)?,
            )
            .await
            .context("timed out configuring Mobile Hotspot")?
            .context("configuring Mobile Hotspot")?;

            let timeout_disabled = disable_idle_timeout();
            let started = run(manager.StartTetheringAsync()?, "starting Mobile Hotspot").await;
            if let Err(e) = started {
                if timeout_disabled {
                    let _ = Manager::EnableNoConnectionsTimeout();
                }
                return Err(e);
            }
            info!(ssid, "hotspot is up (Mobile Hotspot)");
            Ok(Self {
                manager,
                timeout_disabled,
            })
        }

        /// Completes when Mobile Hotspot is turned off, by the user or by
        /// Windows. The caller drops this hotspot and builds a new one.
        pub async fn down(&mut self) -> anyhow::Error {
            loop {
                sleep(POLL_INTERVAL).await;
                match self.manager.TetheringOperationalState() {
                    Ok(state) if State::from_code(state.0) == State::Off => {
                        return anyhow!("Mobile Hotspot was turned off");
                    }
                    Ok(_) => {}
                    Err(e) => debug!("Mobile Hotspot state not readable: {e}"),
                }
            }
        }
    }

    impl Drop for Hotspot {
        fn drop(&mut self) {
            let off = self
                .manager
                .TetheringOperationalState()
                .is_ok_and(|state| State::from_code(state.0) == State::Off);
            if off {
                debug!("Mobile Hotspot was already off");
            } else {
                let stopped = self
                    .manager
                    .StopTetheringAsync()
                    .and_then(|operation| operation.get())
                    .context("stopping Mobile Hotspot")
                    .and_then(check);
                match stopped {
                    Ok(()) => info!("hotspot stopped (Mobile Hotspot)"),
                    Err(e) => warn!("{e:#}"),
                }
            }
            if self.timeout_disabled {
                if let Err(e) = Manager::EnableNoConnectionsTimeout() {
                    debug!("Mobile Hotspot idle timer not turned back on: {e}");
                }
            }
        }
    }

    /// Turn off Mobile Hotspot's "no devices connected" timer (Windows 10 2004
    /// and later). True if it was on and is now off, so it must be turned on
    /// again afterwards.
    fn disable_idle_timeout() -> bool {
        match Manager::IsNoConnectionsTimeoutEnabled() {
            Ok(true) => match Manager::DisableNoConnectionsTimeout() {
                Ok(()) => true,
                Err(e) => {
                    debug!("Mobile Hotspot idle timer not turned off: {e}");
                    false
                }
            },
            Ok(false) => false,
            Err(e) => {
                debug!("Mobile Hotspot idle timer not available: {e}");
                false
            }
        }
    }

    /// Wait for a start or stop and turn a failed status into an error.
    async fn run(
        operation: windows_future::IAsyncOperation<NetworkOperatorTetheringOperationResult>,
        what: &str,
    ) -> Result<()> {
        let result = timeout(OPERATION_TIMEOUT, operation)
            .await
            .map_err(|_| anyhow!("timed out {what}"))?
            .with_context(|| what.to_owned())?;
        check(result).with_context(|| what.to_owned())
    }

    fn check(result: NetworkOperatorTetheringOperationResult) -> Result<()> {
        let status = result.Status()?;
        if status == TetheringOperationStatus::Success {
            return Ok(());
        }
        let additional = result.AdditionalErrorMessage()?.to_string();
        bail!("{}", failure_message(status.0, &additional))
    }

    pub(super) fn connections() -> Result<Vec<Candidate>> {
        // SAFETY: plain COM/WinRT initialisation call with a valid flag; an
        // error means the thread was initialised already, which is fine.
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        Ok(profiles()?.into_iter().map(|(c, _)| c).collect())
    }

    /// Every connection profile, the internet one first, with what is known of
    /// it. Nothing here fails the whole list: a profile whose properties
    /// cannot be read is described with what could be.
    fn profiles() -> Result<Vec<(Candidate, ConnectionProfile)>> {
        Ok(profile_list()?
            .into_iter()
            .map(|(profile, is_internet)| (describe(&profile, is_internet), profile))
            .collect())
    }

    fn profile_list() -> Result<Vec<(ConnectionProfile, bool)>> {
        let mut all: Vec<(ConnectionProfile, bool)> = Vec::new();
        if let Ok(internet) = NetworkInformation::GetInternetConnectionProfile() {
            all.push((internet, true));
        }
        for profile in NetworkInformation::GetConnectionProfiles()? {
            if !all.iter().any(|(known, _)| same_name(known, &profile)) {
                all.push((profile, false));
            }
        }
        Ok(all)
    }

    /// Like `connections`, without asking every profile for its tethering
    /// capability and connectivity: only the profile named `name` is mapped to
    /// its adapter.
    pub(super) fn connections_named(name: &str) -> Result<Vec<Candidate>> {
        // SAFETY: plain COM/WinRT initialisation call with a valid flag; an
        // error means the thread was initialised already, which is fine.
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        Ok(profile_list()?
            .into_iter()
            .map(|(profile, is_internet)| {
                let profile_name = profile.ProfileName().unwrap_or_default().to_string();
                let wanted = profile_name.eq_ignore_ascii_case(name);
                Candidate {
                    luid: wanted.then(|| adapter_luid(&profile)).flatten(),
                    name: profile_name,
                    is_internet,
                    level: Level::None,
                    tethering: Tethering::Unknown,
                }
            })
            .collect())
    }

    fn same_name(a: &ConnectionProfile, b: &ConnectionProfile) -> bool {
        match (a.ProfileName(), b.ProfileName()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }

    fn describe(profile: &ConnectionProfile, is_internet: bool) -> Candidate {
        let level = profile
            .GetNetworkConnectivityLevel()
            .map_or(Level::None, |level| Level::from_code(level.0));
        let tethering = match Manager::GetTetheringCapabilityFromConnectionProfile(profile) {
            Ok(capability) => Tethering::from_code(capability.0),
            Err(_) => Tethering::Unknown,
        };
        Candidate {
            name: profile.ProfileName().unwrap_or_default().to_string(),
            is_internet,
            level,
            tethering,
            luid: adapter_luid(profile),
        }
    }

    fn adapter_luid(profile: &ConnectionProfile) -> Option<u64> {
        use windows::Win32::NetworkManagement::{
            IpHelper::ConvertInterfaceGuidToLuid, Ndis::NET_LUID_LH,
        };
        let guid = profile.NetworkAdapter().ok()?.NetworkAdapterId().ok()?;
        let mut luid = NET_LUID_LH::default();
        // SAFETY: both pointers are valid for the call.
        let rc = unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) };
        // SAFETY: every bit pattern of the union is a valid u64.
        rc.is_ok().then_some(unsafe { luid.Value })
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    use crate::config::HotspotBand;

    /// Uninhabited: Mobile Hotspot only exists on Windows.
    pub enum Hotspot {}

    impl Hotspot {
        pub async fn start(
            _ssid: &str,
            _passphrase: &str,
            _share_from: Option<&str>,
            _band: HotspotBand,
        ) -> Result<Self> {
            bail!("tetherlink runs on Windows only")
        }

        pub async fn down(&mut self) -> anyhow::Error {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, is_internet: bool, level: Level, tethering: Tethering) -> Candidate {
        Candidate {
            name: name.to_owned(),
            is_internet,
            level,
            tethering,
            luid: None,
        }
    }

    fn wifi(name: &str, is_internet: bool) -> Candidate {
        profile(name, is_internet, Level::Internet, Tethering::Enabled)
    }

    fn blocked(name: &str, is_internet: bool) -> Candidate {
        let reason = Tethering::Disabled("disabled by the system");
        profile(name, is_internet, Level::Internet, reason)
    }

    #[test]
    fn the_internet_connection_is_shared_when_it_can_be() {
        let all = [wifi("Other", false), wifi("Home Wi-Fi", true)];
        assert_eq!(choose(&all, None).unwrap(), 1);
    }

    #[test]
    fn another_connection_is_used_when_the_internet_one_cannot_be_shared() {
        // The internet connection is a VPN or tunnel adapter, as with WARP.
        let all = [blocked("WARP", true), wifi("Home Wi-Fi", false)];
        assert_eq!(choose(&all, None).unwrap(), 1);
    }

    #[test]
    fn unconnected_or_unshareable_connections_are_skipped_in_order() {
        let offline = profile("Old", false, Level::None, Tethering::Enabled);
        let all = [
            blocked("WARP", true),
            offline,
            blocked("Ethernet", false),
            wifi("Phone", false),
            wifi("Later", false),
        ];
        assert_eq!(choose(&all, None).unwrap(), 3);
    }

    #[test]
    fn nothing_to_share_is_a_clear_error() {
        let all = [blocked("WARP", true), blocked("Ethernet", false)];
        let message = choose(&all, None).unwrap_err().to_string();
        assert!(
            message.contains("WARP (disabled by the system)"),
            "{message}"
        );
        assert!(message.contains("Ethernet"), "{message}");
        let message = choose(&[], None).unwrap_err().to_string();
        assert!(message.contains("no network connection"), "{message}");
        let unknown = [profile("X", true, Level::Internet, Tethering::Unknown)];
        let message = choose(&unknown, None).unwrap_err().to_string();
        assert!(message.contains("could not be checked"), "{message}");
    }

    #[test]
    fn share_from_forces_a_connection_by_name_ignoring_case() {
        let all = [wifi("Home Wi-Fi", true), wifi("Phone", false)];
        assert_eq!(choose(&all, Some("phone")).unwrap(), 1);
        assert_eq!(choose(&all, Some("Home Wi-Fi")).unwrap(), 0);
    }

    #[test]
    fn share_from_reports_unknown_connections() {
        let all = [wifi("Home Wi-Fi", true), blocked("WARP", false)];
        let message = choose(&all, Some("Cafe")).unwrap_err().to_string();
        assert!(message.contains("\"Cafe\""), "{message}");
        assert!(message.contains("Home Wi-Fi, WARP"), "{message}");
        assert!(find(&all, "cafe").is_err());
        assert_eq!(find(&all, "warp").unwrap().name, "WARP");
    }

    #[test]
    fn an_unshareable_share_from_runs_mobile_hotspot_on_another_connection() {
        // tetherlink relays through WARP itself; Mobile Hotspot needs some
        // connection it may share to start at all.
        let all = [wifi("Home Wi-Fi", false), blocked("WARP", true)];
        assert_eq!(choose(&all, Some("warp")).unwrap(), 0);
        let nothing = [blocked("WARP", true)];
        assert!(choose(&nothing, Some("WARP")).is_err());
    }

    #[test]
    fn capability_codes_map_to_reasons() {
        assert_eq!(Tethering::from_code(0), Tethering::Enabled);
        assert_eq!(
            Tethering::from_code(1),
            Tethering::Disabled("disabled by group policy")
        );
        assert!(matches!(Tethering::from_code(99), Tethering::Disabled(_)));
    }

    #[test]
    fn level_and_state_codes_map() {
        assert_eq!(Level::from_code(3), Level::Internet);
        assert_eq!(Level::from_code(1), Level::Local);
        assert_eq!(Level::from_code(0), Level::None);
        assert_eq!(State::from_code(1), State::On);
        assert_eq!(State::from_code(2), State::Off);
        assert_eq!(State::from_code(3), State::InTransition);
        assert_eq!(State::from_code(0), State::Unknown);
    }

    #[test]
    fn failure_statuses_are_explained_with_windows_own_message() {
        let message = failure_message(3, "");
        assert!(message.contains("Wi-Fi radio is off"), "{message}");
        let message = failure_message(6, "  busy  ");
        assert!(message.contains("in progress"), "{message}");
        assert!(message.ends_with("(busy)"), "{message}");
        assert!(failure_message(10, "").contains("radio restriction"));
        assert!(failure_message(11, "").contains("band"));
        assert_eq!(failure_message(1, ""), "unknown error");
    }

    #[test]
    fn band_plan_uses_a_supported_band_and_falls_back_to_auto() {
        use HotspotBand::*;
        let all = |_| Some(true);
        for band in HotspotBand::ALL {
            let plan = plan_band(band, all);
            assert_eq!((plan.apply, plan.fell_back), (Some(band), false));
        }
        // 6 GHz is not supported: automatic instead, and the caller warns.
        let no_6 = |band| Some(band != Ghz6);
        let plan = plan_band(Ghz6, no_6);
        assert_eq!((plan.apply, plan.fell_back), (Some(Auto), true));
        assert_eq!(plan_band(Ghz5, no_6).apply, Some(Ghz5));
        // Nothing is supported, or Windows has no band API: leave it alone.
        for none in [|_| Some(false), |_| None] {
            let plan = plan_band(Ghz5, none);
            assert_eq!((plan.apply, plan.fell_back), (None, true));
            let plan = plan_band(Auto, none);
            assert_eq!((plan.apply, plan.fell_back), (None, false));
        }
    }
}
