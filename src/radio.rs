//! Keeping the Wi-Fi radio steady while the hotspot shares it.
//!
//! The Wi-Fi Direct hotspot runs on the same radio as the PC's own Wi-Fi
//! connection, and two things on that connection disturb the hotspot's
//! clients: the adapter's background scans (the radio leaves the hotspot's
//! channel to look for other networks) and Wi-Fi power saving (it sleeps
//! between beacons). While a session runs, `apply` therefore
//!
//! - opens a WLAN client handle, kept open until the guard is dropped, and on
//!   every connected physical Wi-Fi interface turns the driver's media
//!   streaming mode on and background scanning off;
//! - sets the active power scheme's "Wireless Adapter Settings, Power Saving
//!   Mode" (AC and DC) to Maximum Performance.
//!
//! Dropping the guard undoes both. The WLAN settings belong to the client
//! handle (Windows keeps them only while a client asks for them, and resets
//! them when the interface disconnects), so they also end with a crash. The
//! power setting is a stored value: like forwarding, a small marker file with
//! the previous values is written before it is changed and removed after it
//! is restored, and `recover` undoes what a run that did not exit cleanly left
//! behind. Nothing here may stop tetherlink from starting: every failure is
//! logged and the run goes on.
//!
//! Microsoft's documentation for `WLAN_INTF_OPCODE` (wlanapi.h): background
//! scan and media streaming mode are settable with `WlanSetInterface`, the
//! data is a `BOOL`; they can only be set while the interface is connected;
//! background scan is off if at least one client turns it off, streaming mode
//! is on if at least one client turns it on, and a disconnect resets both.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

/// File name of the crash marker, stored next to the lease file.
pub const MARKER_FILE: &str = "tetherlink-radio.json";

/// Wi-Fi "Power Saving Mode" values: 0 is Maximum Performance.
const MAXIMUM_PERFORMANCE: u32 = 0;

/// Bit of the adapter's `PnPCapabilities` value that, when set, stops Windows
/// from turning the device off to save power.
const PNP_NO_POWER_DOWN: u32 = 0x10;

pub fn marker_path(lease_path: &Path) -> PathBuf {
    lease_path.with_file_name(MARKER_FILE)
}

/// A physical Wi-Fi interface of this PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Station {
    /// The interface GUID, as a number (see `guid_text`).
    pub id: u128,
    pub name: String,
    pub connected: bool,
}

/// True for the virtual adapters Windows adds for Wi-Fi Direct and the hosted
/// network: they carry the hotspot, they are not the PC's own connection.
fn is_virtual(description: &str) -> bool {
    let description = description.to_lowercase();
    ["virtual", "wi-fi direct", "hosted network"]
        .iter()
        .any(|word| description.contains(word))
}

/// An interface GUID the way the registry spells it: `{XXXXXXXX-XXXX-...}`.
#[cfg(any(windows, test))]
fn guid_text(id: u128) -> String {
    let h = format!("{id:032X}");
    format!(
        "{{{}-{}-{}-{}-{}}}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Whether Windows may turn the adapter off to save power, from its
/// `PnPCapabilities` value (None: never set, which leaves the default, on).
fn may_power_down(pnp_capabilities: Option<u32>) -> bool {
    pnp_capabilities.is_none_or(|value| value & PNP_NO_POWER_DOWN == 0)
}

/// The Wi-Fi side: the WLAN service, through one client handle.
pub trait Wifi {
    /// A client handle of the WLAN service.
    type Handle;
    fn open(&self) -> Result<Self::Handle>;
    fn stations(&self, handle: &Self::Handle) -> Result<Vec<Station>>;
    fn background_scan(&self, handle: &Self::Handle, id: u128) -> Result<bool>;
    fn set_background_scan(&self, handle: &Self::Handle, id: u128, on: bool) -> Result<()>;
    fn set_streaming(&self, handle: &Self::Handle, id: u128, on: bool) -> Result<()>;
    /// The adapter's `PnPCapabilities` registry value: the outer `None` if the
    /// adapter cannot be found, the inner one if the value was never set.
    fn pnp_capabilities(&self, id: u128) -> Option<Option<u32>>;
    fn close(&self, handle: Self::Handle);
}

/// What the WLAN part changed on the interfaces.
struct WifiGuard<W: Wifi> {
    wifi: W,
    handle: Option<W::Handle>,
    /// Interfaces whose streaming mode is on because of this guard.
    streaming: Vec<u128>,
    /// Interfaces whose background scan was on and is off because of this guard.
    scan_off: Vec<u128>,
}

impl<W: Wifi> WifiGuard<W> {
    /// Tune the connected physical interfaces; `None` if there are none (or
    /// nothing could be changed), in which case the handle is closed again.
    fn apply(wifi: W) -> Result<Option<Self>> {
        let handle = wifi.open().context("opening the WLAN service")?;
        let stations = match wifi.stations(&handle) {
            Ok(stations) => stations,
            Err(e) => {
                wifi.close(handle);
                return Err(e.context("listing the Wi-Fi interfaces"));
            }
        };
        let mut guard = Self {
            wifi,
            handle: Some(handle),
            streaming: Vec::new(),
            scan_off: Vec::new(),
        };
        for station in stations
            .iter()
            .filter(|s| s.connected && !is_virtual(&s.name))
        {
            guard.tune(station);
        }
        Ok((!guard.streaming.is_empty() || !guard.scan_off.is_empty()).then_some(guard))
    }

    fn tune(&mut self, station: &Station) {
        let Some(handle) = &self.handle else {
            return;
        };
        let (wifi, id, name) = (&self.wifi, station.id, &station.name);
        match wifi.set_streaming(handle, id, true) {
            Ok(()) => self.streaming.push(id),
            Err(e) => debug!("media streaming mode not set on \"{name}\": {e:#}"),
        }
        match wifi.background_scan(handle, id) {
            Ok(true) => match wifi.set_background_scan(handle, id, false) {
                Ok(()) => self.scan_off.push(id),
                Err(e) => debug!("background scan not turned off on \"{name}\": {e:#}"),
            },
            Ok(false) => debug!("background scan is off already on \"{name}\""),
            Err(e) => debug!("background scan of \"{name}\" not readable: {e:#}"),
        }
        if wifi.pnp_capabilities(id).map(may_power_down) == Some(true) {
            warn!(
                "Windows may turn the Wi-Fi adapter \"{name}\" off to save power, which can drop \
                 the hotspot's devices: in Device Manager open the adapter's Properties, Power \
                 Management tab, and clear \"Allow the computer to turn off this device to save \
                 power\""
            );
        }
    }
}

impl<W: Wifi> Drop for WifiGuard<W> {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        for &id in &self.scan_off {
            if let Err(e) = self.wifi.set_background_scan(&handle, id, true) {
                debug!("background scan not turned back on: {e:#}");
            }
        }
        for &id in &self.streaming {
            if let Err(e) = self.wifi.set_streaming(&handle, id, false) {
                debug!("media streaming mode not turned off: {e:#}");
            }
        }
        self.wifi.close(handle);
    }
}

/// The values of the Wi-Fi power saving setting on a power scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerValues {
    pub ac: u32,
    pub dc: u32,
}

/// The power side: one setting of the power schemes.
pub trait Power {
    /// The active scheme, as a GUID number.
    fn active_scheme(&self) -> Result<u128>;
    /// The setting on `scheme`, `None` if the scheme has no such setting (no
    /// Wi-Fi adapter, or the scheme is gone).
    fn read(&self, scheme: u128) -> Result<Option<PowerValues>>;
    /// Set the given values on `scheme` (None: leave that one alone), and
    /// apply the scheme again if it is the active one.
    fn write(&self, scheme: u128, ac: Option<u32>, dc: Option<u32>) -> Result<()>;
}

/// The scheme tetherlink changed and the values it had before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    /// The scheme GUID as 32 hex digits.
    scheme: String,
    ac: u32,
    dc: u32,
}

impl Marker {
    fn scheme(&self) -> Option<u128> {
        u128::from_str_radix(&self.scheme, 16).ok()
    }
}

/// The values to put back for `before`: only those that were changed, that is
/// those that were not Maximum Performance.
fn changed(before: PowerValues) -> (Option<u32>, Option<u32>) {
    let differs = |value: u32| (value != MAXIMUM_PERFORMANCE).then_some(value);
    (differs(before.ac), differs(before.dc))
}

/// What to write to change the values that `changed` returned: Maximum
/// Performance for each of them.
fn tuned((ac, dc): (Option<u32>, Option<u32>)) -> (Option<u32>, Option<u32>) {
    (
        ac.map(|_| MAXIMUM_PERFORMANCE),
        dc.map(|_| MAXIMUM_PERFORMANCE),
    )
}

fn write_marker(path: &Path, marker: &Marker) -> Result<()> {
    let json = serde_json::to_string_pretty(marker)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()
    };
    write().with_context(|| format!("writing {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

fn remove_marker(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Wi-Fi power saving is at Maximum Performance until this is dropped.
struct PowerGuard<P: Power> {
    power: P,
    scheme: u128,
    restore: (Option<u32>, Option<u32>),
    marker: PathBuf,
}

impl<P: Power> PowerGuard<P> {
    /// Nothing is changed if this fails; `None` if there is nothing to change.
    fn apply(power: P, marker: &Path) -> Result<Option<Self>> {
        let scheme = power.active_scheme()?;
        let Some(before) = power.read(scheme)? else {
            debug!("the power scheme has no Wi-Fi power saving setting");
            return Ok(None);
        };
        let restore = changed(before);
        if restore == (None, None) {
            return Ok(None);
        }
        // Recorded first: if the process dies after the next step the next
        // start finds the marker and puts the values back.
        let record = Marker {
            scheme: format!("{scheme:032x}"),
            ac: before.ac,
            dc: before.dc,
        };
        write_marker(marker, &record)?;
        let (ac, dc) = tuned(restore);
        if let Err(e) = power.write(scheme, ac, dc) {
            let _ = remove_marker(marker);
            return Err(e.context("setting Wi-Fi power saving to maximum performance"));
        }
        Ok(Some(Self {
            power,
            scheme,
            restore,
            marker: marker.to_owned(),
        }))
    }
}

impl<P: Power> Drop for PowerGuard<P> {
    fn drop(&mut self) {
        let (ac, dc) = self.restore;
        match self.power.write(self.scheme, ac, dc) {
            Ok(()) => {
                if let Err(e) = remove_marker(&self.marker) {
                    warn!("could not remove {}: {e}", self.marker.display());
                }
            }
            // Keep the marker: the next start tries again.
            Err(e) => warn!("could not restore Wi-Fi power saving: {e:#}"),
        }
    }
}

/// At startup: if an earlier run left Wi-Fi power saving at Maximum
/// Performance (its marker is still there), put the previous values back.
pub fn recover(power: &impl Power, marker_path: &Path) -> Result<()> {
    let text = match fs::read_to_string(marker_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", marker_path.display())),
    };
    let marker = match serde_json::from_str::<Marker>(&text) {
        Ok(marker) => marker,
        Err(e) => {
            warn!("ignoring unreadable {}: {e}", marker_path.display());
            remove_marker(marker_path)?;
            return Ok(());
        }
    };
    let Some(scheme) = marker.scheme() else {
        warn!("ignoring {}: unknown power scheme", marker_path.display());
        remove_marker(marker_path)?;
        return Ok(());
    };
    match power.read(scheme)? {
        Some(now) => {
            // Only what is still at Maximum Performance: a value someone set
            // since is theirs.
            let (ac, dc) = changed(PowerValues {
                ac: marker.ac,
                dc: marker.dc,
            });
            let ac = ac.filter(|_| now.ac == MAXIMUM_PERFORMANCE);
            let dc = dc.filter(|_| now.dc == MAXIMUM_PERFORMANCE);
            if ac.is_some() || dc.is_some() {
                power.write(scheme, ac, dc)?;
                warn!(
                    "an earlier run did not exit cleanly: Wi-Fi power saving was still at \
                     maximum performance and has been put back"
                );
            } else {
                info!("an earlier run did not exit cleanly, but Wi-Fi power saving is as before");
            }
        }
        None => info!("an earlier run did not exit cleanly; its power scheme is gone"),
    }
    remove_marker(marker_path)?;
    Ok(())
}

/// The line logged after tuning, `None` if nothing was changed.
fn summary(streaming: bool, scan_off: bool, power: bool) -> Option<String> {
    let parts: Vec<&str> = [
        (streaming, "streaming mode on (Wi-Fi)"),
        (scan_off, "background scan off"),
        (power, "Wi-Fi power saving set to maximum performance"),
    ]
    .into_iter()
    .filter_map(|(applied, text)| applied.then_some(text))
    .collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "radio tuning: {} (restored on exit)",
        parts.join(", ")
    ))
}

/// The radio is tuned until this is dropped.
pub struct Guard<W: Wifi, P: Power> {
    wifi: Option<WifiGuard<W>>,
    power: Option<PowerGuard<P>>,
}

/// Tune the radio. Never fails: what cannot be done is logged and skipped.
pub fn apply<W: Wifi, P: Power>(wifi: W, power: P, marker: &Path) -> Guard<W, P> {
    let wifi = WifiGuard::apply(wifi).unwrap_or_else(|e| {
        warn!("radio tuning: Wi-Fi settings not changed: {e:#}");
        None
    });
    let power = PowerGuard::apply(power, marker).unwrap_or_else(|e| {
        warn!("radio tuning: Wi-Fi power saving not changed: {e:#}");
        None
    });
    let streaming = wifi.as_ref().is_some_and(|w| !w.streaming.is_empty());
    let scan_off = wifi.as_ref().is_some_and(|w| !w.scan_off.is_empty());
    match summary(streaming, scan_off, power.is_some()) {
        Some(line) => info!("{line}"),
        None => info!("radio tuning: nothing needed changing"),
    }
    Guard { wifi, power }
}

impl<W: Wifi, P: Power> Drop for Guard<W, P> {
    fn drop(&mut self) {
        // The WLAN settings first, then the power setting.
        let wifi = self.wifi.take();
        let power = self.power.take();
        let restored = wifi.is_some() || power.is_some();
        drop(wifi);
        drop(power);
        if restored {
            info!("radio tuning restored");
        }
    }
}

/// The Wi-Fi service and power schemes of this PC.
#[derive(Clone, Copy)]
pub struct SystemWifi;

#[derive(Clone, Copy)]
pub struct SystemPower;

/// `apply` for this PC.
pub fn apply_system(marker: &Path) -> Guard<SystemWifi, SystemPower> {
    apply(SystemWifi, SystemPower, marker)
}

#[cfg(windows)]
mod win {
    use std::{ffi::c_void, ptr};

    use anyhow::{bail, Result};
    use windows::{
        core::{w, GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{LocalFree, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE, HLOCAL},
            NetworkManagement::WiFi::{
                wlan_interface_state_connected, wlan_intf_opcode_background_scan_enabled,
                wlan_intf_opcode_media_streaming_mode, WlanCloseHandle, WlanEnumInterfaces,
                WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, WlanSetInterface,
                WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_INTF_OPCODE,
            },
            System::{
                Power::{
                    PowerGetActiveScheme, PowerReadACValueIndex, PowerReadDCValueIndex,
                    PowerSetActiveScheme, PowerWriteACValueIndex, PowerWriteDCValueIndex,
                },
                Registry::{
                    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY,
                    HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE,
                },
            },
        },
    };

    use super::{guid_text, Power, PowerValues, Station, SystemPower, SystemWifi, Wifi};

    /// Power setting subgroup "Wireless Adapter Settings" ...
    const WIFI_SUBGROUP: GUID = GUID::from_u128(0x19cbb8fa_5279_450e_9fac_8a3d5fedd0c1);
    /// ... and its setting "Power Saving Mode".
    const WIFI_POWER_SAVING: GUID = GUID::from_u128(0x12bbebe6_58d6_4636_95bb_3217ef867c1a);

    /// The WLAN client version that has the interface opcodes used here.
    const WLAN_CLIENT_VERSION: u32 = 2;

    fn check(code: u32, what: &str) -> Result<()> {
        if code == ERROR_SUCCESS.0 {
            Ok(())
        } else {
            bail!("{what} failed (error {code})")
        }
    }

    pub struct WlanHandle(HANDLE);

    impl Wifi for SystemWifi {
        type Handle = WlanHandle;

        fn open(&self) -> Result<WlanHandle> {
            let mut negotiated = 0u32;
            let mut handle = HANDLE::default();
            // SAFETY: both out-pointers are valid for writes; the handle is
            // closed by `close`.
            let code =
                unsafe { WlanOpenHandle(WLAN_CLIENT_VERSION, None, &mut negotiated, &mut handle) };
            check(code, "WlanOpenHandle")?;
            Ok(WlanHandle(handle))
        }

        fn stations(&self, handle: &WlanHandle) -> Result<Vec<Station>> {
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = ptr::null_mut();
            // SAFETY: `handle` is open and `list` is a valid out-pointer.
            let code = unsafe { WlanEnumInterfaces(handle.0, None, &mut list) };
            check(code, "WlanEnumInterfaces")?;
            // SAFETY: on success `list` points to a list of `dwNumberOfItems`
            // entries (the declared array only shows the first), which stays
            // valid until it is freed below.
            let stations = unsafe {
                let count = (*list).dwNumberOfItems as usize;
                let first = ptr::addr_of!((*list).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>();
                std::slice::from_raw_parts(first, count)
                    .iter()
                    .map(|info| {
                        let text = &info.strInterfaceDescription;
                        let len = text.iter().position(|&c| c == 0).unwrap_or(text.len());
                        Station {
                            id: info.InterfaceGuid.to_u128(),
                            name: String::from_utf16_lossy(&text[..len]),
                            connected: info.isState == wlan_interface_state_connected,
                        }
                    })
                    .collect()
            };
            // SAFETY: `list` came from WlanEnumInterfaces and is freed once.
            unsafe { WlanFreeMemory(list.cast::<c_void>()) };
            Ok(stations)
        }

        fn background_scan(&self, handle: &WlanHandle, id: u128) -> Result<bool> {
            let guid = GUID::from_u128(id);
            let mut size = 0u32;
            let mut data: *mut c_void = ptr::null_mut();
            // SAFETY: the out-pointers are valid for writes.
            let code = unsafe {
                WlanQueryInterface(
                    handle.0,
                    &guid,
                    wlan_intf_opcode_background_scan_enabled,
                    None,
                    &mut size,
                    &mut data,
                    None,
                )
            };
            check(code, "WlanQueryInterface")?;
            // SAFETY: for this opcode the data is a BOOL (a 32-bit integer),
            // valid until it is freed here; the size is checked first.
            let on = unsafe {
                let long_enough = size as usize >= size_of::<u32>();
                let on = long_enough && data.cast::<u32>().read_unaligned() != 0;
                WlanFreeMemory(data);
                on
            };
            Ok(on)
        }

        fn set_background_scan(&self, handle: &WlanHandle, id: u128, on: bool) -> Result<()> {
            set_bool(handle, id, wlan_intf_opcode_background_scan_enabled, on)
        }

        fn set_streaming(&self, handle: &WlanHandle, id: u128, on: bool) -> Result<()> {
            set_bool(handle, id, wlan_intf_opcode_media_streaming_mode, on)
        }

        fn pnp_capabilities(&self, id: u128) -> Option<Option<u32>> {
            pnp_capabilities(id)
        }

        fn close(&self, handle: WlanHandle) {
            // SAFETY: the handle came from WlanOpenHandle and is closed once.
            unsafe { WlanCloseHandle(handle.0, None) };
        }
    }

    /// `WlanSetInterface` with a `BOOL` value.
    fn set_bool(handle: &WlanHandle, id: u128, opcode: WLAN_INTF_OPCODE, on: bool) -> Result<()> {
        let guid = GUID::from_u128(id);
        let value = u32::from(on);
        // SAFETY: `value` is a 4-byte BOOL that lives through the call.
        let code = unsafe {
            WlanSetInterface(
                handle.0,
                &guid,
                opcode,
                size_of::<u32>() as u32,
                ptr::addr_of!(value).cast::<c_void>(),
                None,
            )
        };
        check(code, "WlanSetInterface")
    }

    impl Power for SystemPower {
        fn active_scheme(&self) -> Result<u128> {
            let mut scheme: *mut GUID = ptr::null_mut();
            // SAFETY: `scheme` is a valid out-pointer.
            let code = unsafe { PowerGetActiveScheme(None, &mut scheme) };
            check(code.0, "PowerGetActiveScheme")?;
            // SAFETY: on success `scheme` points to a GUID allocated with
            // LocalAlloc, which is freed once after it is copied.
            let id = unsafe {
                let id = (*scheme).to_u128();
                let _ = LocalFree(Some(HLOCAL(scheme.cast())));
                id
            };
            Ok(id)
        }

        fn read(&self, scheme: u128) -> Result<Option<PowerValues>> {
            let guid = GUID::from_u128(scheme);
            let (mut ac, mut dc) = (0u32, 0u32);
            // SAFETY: the GUIDs and the out-pointers are valid for the calls.
            let (ac_code, dc_code) = unsafe {
                let ac_code = PowerReadACValueIndex(
                    None,
                    Some(ptr::from_ref(&guid)),
                    Some(ptr::from_ref(&WIFI_SUBGROUP)),
                    Some(ptr::from_ref(&WIFI_POWER_SAVING)),
                    &mut ac,
                );
                let dc_code = PowerReadDCValueIndex(
                    None,
                    Some(ptr::from_ref(&guid)),
                    Some(ptr::from_ref(&WIFI_SUBGROUP)),
                    Some(ptr::from_ref(&WIFI_POWER_SAVING)),
                    &mut dc,
                );
                (ac_code.0, dc_code)
            };
            if ac_code == ERROR_FILE_NOT_FOUND.0 || dc_code == ERROR_FILE_NOT_FOUND.0 {
                return Ok(None);
            }
            check(ac_code, "PowerReadACValueIndex")?;
            check(dc_code, "PowerReadDCValueIndex")?;
            Ok(Some(PowerValues { ac, dc }))
        }

        fn write(&self, scheme: u128, ac: Option<u32>, dc: Option<u32>) -> Result<()> {
            let guid = GUID::from_u128(scheme);
            if let Some(value) = ac {
                // SAFETY: the GUIDs are valid for the call.
                let code = unsafe {
                    PowerWriteACValueIndex(
                        None,
                        &guid,
                        Some(ptr::from_ref(&WIFI_SUBGROUP)),
                        Some(ptr::from_ref(&WIFI_POWER_SAVING)),
                        value,
                    )
                };
                check(code.0, "PowerWriteACValueIndex")?;
            }
            if let Some(value) = dc {
                // SAFETY: as above.
                let code = unsafe {
                    PowerWriteDCValueIndex(
                        None,
                        &guid,
                        Some(ptr::from_ref(&WIFI_SUBGROUP)),
                        Some(ptr::from_ref(&WIFI_POWER_SAVING)),
                        value,
                    )
                };
                check(code, "PowerWriteDCValueIndex")?;
            }
            // The new values count once the scheme is applied again; only
            // when it is the active one (it must not be switched to).
            if self.active_scheme()? == scheme {
                // SAFETY: the GUID is valid for the call.
                let code = unsafe { PowerSetActiveScheme(None, Some(ptr::from_ref(&guid))) };
                check(code.0, "PowerSetActiveScheme")?;
            }
            Ok(())
        }
    }

    /// Closes the registry key when dropped.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the key was opened by `open_key` and is closed once.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }

    fn open_key(parent: HKEY, name: PCWSTR) -> Option<Key> {
        let mut key = HKEY::default();
        // SAFETY: `name` is NUL-terminated and `key` is a valid out-pointer.
        let code = unsafe { RegOpenKeyExW(parent, name, None, KEY_READ, &mut key) };
        (code == ERROR_SUCCESS).then_some(Key(key))
    }

    /// A REG_SZ value, up to 127 characters.
    fn read_string(key: &Key, name: PCWSTR) -> Option<String> {
        let mut buffer = [0u16; 128];
        let mut bytes = size_of_val(&buffer) as u32;
        let mut kind = REG_VALUE_TYPE::default();
        // SAFETY: the buffer and the sizes describe the same memory.
        let code = unsafe {
            RegQueryValueExW(
                key.0,
                name,
                None,
                Some(ptr::from_mut(&mut kind)),
                Some(buffer.as_mut_ptr().cast::<u8>()),
                Some(ptr::from_mut(&mut bytes)),
            )
        };
        if code != ERROR_SUCCESS || kind != REG_SZ {
            return None;
        }
        let units = (bytes as usize / 2).min(buffer.len());
        let text = buffer[..units].split(|&c| c == 0).next().unwrap_or(&[]);
        Some(String::from_utf16_lossy(text))
    }

    fn read_dword(key: &Key, name: PCWSTR) -> Option<u32> {
        let mut value = 0u32;
        let mut bytes = size_of::<u32>() as u32;
        let mut kind = REG_VALUE_TYPE::default();
        // SAFETY: `value` is a 4-byte buffer and `bytes` says so.
        let code = unsafe {
            RegQueryValueExW(
                key.0,
                name,
                None,
                Some(ptr::from_mut(&mut kind)),
                Some(ptr::addr_of_mut!(value).cast::<u8>()),
                Some(ptr::from_mut(&mut bytes)),
            )
        };
        (code == ERROR_SUCCESS && kind == REG_DWORD).then_some(value)
    }

    /// `PnPCapabilities` of the network adapter whose `NetCfgInstanceId` is the
    /// interface GUID: the outer `None` if no such adapter is found, the inner
    /// one if the value was never set.
    fn pnp_capabilities(id: u128) -> Option<Option<u32>> {
        let wanted = guid_text(id);
        let class_key =
            w!("SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}");
        let class = open_key(HKEY_LOCAL_MACHINE, class_key)?;
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: `name` and `len` describe the same buffer.
            let code = unsafe {
                RegEnumKeyExW(
                    class.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if code != ERROR_SUCCESS {
                break;
            }
            let Some(adapter) = open_key(class.0, PCWSTR(name.as_ptr())) else {
                continue;
            };
            let matches = read_string(&adapter, w!("NetCfgInstanceId"))
                .is_some_and(|found| found.eq_ignore_ascii_case(&wanted));
            if matches {
                return Some(read_dword(&adapter, w!("PnPCapabilities")));
            }
        }
        None
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    use super::{Power, PowerValues, Station, SystemPower, SystemWifi, Wifi};

    impl Wifi for SystemWifi {
        type Handle = ();

        fn open(&self) -> Result<()> {
            bail!("tetherlink runs on Windows only")
        }

        fn stations(&self, _handle: &()) -> Result<Vec<Station>> {
            bail!("tetherlink runs on Windows only")
        }

        fn background_scan(&self, _handle: &(), _id: u128) -> Result<bool> {
            bail!("tetherlink runs on Windows only")
        }

        fn set_background_scan(&self, _handle: &(), _id: u128, _on: bool) -> Result<()> {
            bail!("tetherlink runs on Windows only")
        }

        fn set_streaming(&self, _handle: &(), _id: u128, _on: bool) -> Result<()> {
            bail!("tetherlink runs on Windows only")
        }

        fn pnp_capabilities(&self, _id: u128) -> Option<Option<u32>> {
            None
        }

        fn close(&self, _handle: ()) {}
    }

    impl Power for SystemPower {
        fn active_scheme(&self) -> Result<u128> {
            bail!("tetherlink runs on Windows only")
        }

        fn read(&self, _scheme: u128) -> Result<Option<PowerValues>> {
            bail!("tetherlink runs on Windows only")
        }

        fn write(&self, _scheme: u128, _ac: Option<u32>, _dc: Option<u32>) -> Result<()> {
            bail!("tetherlink runs on Windows only")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use anyhow::bail;

    use super::*;

    const PHYSICAL: u128 = 0x11;
    const IDLE: u128 = 0x12;
    const VIRTUAL: u128 = 0x13;
    const SCHEME: u128 = 0xabc;

    #[derive(Default)]
    struct WifiState {
        stations: Vec<Station>,
        scan: HashMap<u128, bool>,
        calls: Vec<String>,
        fail_open: bool,
        fail_streaming: bool,
        fail_scan_set: bool,
        pnp: Option<Option<u32>>,
    }

    /// A WLAN service in memory, with a log of the calls made.
    #[derive(Clone, Default)]
    struct FakeWifi(Arc<Mutex<WifiState>>);

    impl FakeWifi {
        fn with(stations: &[(u128, &str, bool)]) -> Self {
            let fake = Self::default();
            {
                let mut state = fake.0.lock().unwrap();
                for &(id, name, connected) in stations {
                    state.stations.push(Station {
                        id,
                        name: name.to_owned(),
                        connected,
                    });
                    state.scan.insert(id, true);
                }
            }
            fake
        }

        fn calls(&self) -> Vec<String> {
            self.0.lock().unwrap().calls.clone()
        }

        fn scan(&self, id: u128) -> bool {
            self.0.lock().unwrap().scan[&id]
        }
    }

    impl Wifi for FakeWifi {
        type Handle = u8;

        fn open(&self) -> Result<u8> {
            let mut state = self.0.lock().unwrap();
            if state.fail_open {
                bail!("service not running");
            }
            state.calls.push("open".into());
            Ok(7)
        }

        fn stations(&self, handle: &u8) -> Result<Vec<Station>> {
            assert_eq!(*handle, 7);
            Ok(self.0.lock().unwrap().stations.clone())
        }

        fn background_scan(&self, _handle: &u8, id: u128) -> Result<bool> {
            Ok(self.scan(id))
        }

        fn set_background_scan(&self, handle: &u8, id: u128, on: bool) -> Result<()> {
            assert_eq!(*handle, 7, "settings are made through the open handle");
            let mut state = self.0.lock().unwrap();
            if state.fail_scan_set {
                bail!("invalid parameter");
            }
            state.calls.push(format!("scan {id:x} {on}"));
            state.scan.insert(id, on);
            Ok(())
        }

        fn set_streaming(&self, handle: &u8, id: u128, on: bool) -> Result<()> {
            assert_eq!(*handle, 7, "settings are made through the open handle");
            let mut state = self.0.lock().unwrap();
            if state.fail_streaming {
                bail!("not supported");
            }
            state.calls.push(format!("streaming {id:x} {on}"));
            Ok(())
        }

        fn pnp_capabilities(&self, _id: u128) -> Option<Option<u32>> {
            self.0.lock().unwrap().pnp
        }

        fn close(&self, handle: u8) {
            assert_eq!(handle, 7);
            self.0.lock().unwrap().calls.push("close".into());
        }
    }

    #[derive(Default)]
    struct PowerState {
        values: HashMap<u128, PowerValues>,
        active: u128,
        writes: Vec<(u128, Option<u32>, Option<u32>)>,
        fail_write: bool,
    }

    /// Power schemes in memory.
    #[derive(Clone, Default)]
    struct FakePower(Arc<Mutex<PowerState>>);

    impl FakePower {
        fn with(ac: u32, dc: u32) -> Self {
            let fake = Self::default();
            {
                let mut state = fake.0.lock().unwrap();
                state.active = SCHEME;
                state.values.insert(SCHEME, PowerValues { ac, dc });
            }
            fake
        }

        fn values(&self) -> PowerValues {
            self.0.lock().unwrap().values[&SCHEME]
        }

        fn writes(&self) -> Vec<(u128, Option<u32>, Option<u32>)> {
            self.0.lock().unwrap().writes.clone()
        }

        fn fail_writes(&self) {
            self.0.lock().unwrap().fail_write = true;
        }

        fn set(&self, ac: u32, dc: u32) {
            let values = PowerValues { ac, dc };
            self.0.lock().unwrap().values.insert(SCHEME, values);
        }
    }

    impl Power for FakePower {
        fn active_scheme(&self) -> Result<u128> {
            Ok(self.0.lock().unwrap().active)
        }

        fn read(&self, scheme: u128) -> Result<Option<PowerValues>> {
            Ok(self.0.lock().unwrap().values.get(&scheme).copied())
        }

        fn write(&self, scheme: u128, ac: Option<u32>, dc: Option<u32>) -> Result<()> {
            let mut state = self.0.lock().unwrap();
            if state.fail_write {
                bail!("access denied");
            }
            state.writes.push((scheme, ac, dc));
            let Some(values) = state.values.get_mut(&scheme) else {
                bail!("no such scheme");
            };
            values.ac = ac.unwrap_or(values.ac);
            values.dc = dc.unwrap_or(values.dc);
            Ok(())
        }
    }

    fn marker_in_temp(name: &str) -> PathBuf {
        let unique = format!("tetherlink-radio-test-{}-{name}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        marker_path(&dir.join("tetherlink-leases.json"))
    }

    fn cleanup(marker: &Path) {
        let _ = fs::remove_dir_all(marker.parent().unwrap());
    }

    #[test]
    fn marker_sits_next_to_the_lease_file() {
        assert_eq!(
            marker_path(Path::new("conf/tetherlink-leases.json")),
            Path::new("conf/tetherlink-radio.json")
        );
    }

    #[test]
    fn virtual_adapters_are_recognised_by_their_description() {
        assert!(is_virtual("Microsoft Wi-Fi Direct Virtual Adapter #2"));
        assert!(is_virtual("Microsoft Hosted Network Virtual Adapter"));
        assert!(!is_virtual("Realtek RTL8822CE 802.11ac PCIe Adapter"));
    }

    #[test]
    fn guids_are_spelled_the_way_the_registry_does() {
        let id = 0x4d36e972_e325_11ce_bfc1_08002be10318_u128;
        assert_eq!(guid_text(id), "{4D36E972-E325-11CE-BFC1-08002BE10318}");
        assert_eq!(guid_text(1), "{00000000-0000-0000-0000-000000000001}");
    }

    #[test]
    fn the_power_down_bit_decides_the_adapter_check() {
        assert!(may_power_down(None), "never set: Windows' default is on");
        assert!(may_power_down(Some(0)));
        assert!(!may_power_down(Some(24)), "what Device Manager writes");
        assert!(!may_power_down(Some(0x10)));
        assert!(may_power_down(Some(0x08)));
    }

    #[test]
    fn only_values_that_are_not_maximum_performance_are_changed() {
        let before = |ac, dc| changed(PowerValues { ac, dc });
        assert_eq!(before(0, 0), (None, None));
        assert_eq!(before(2, 0), (Some(2), None));
        assert_eq!(before(0, 3), (None, Some(3)));
        assert_eq!(before(2, 2), (Some(2), Some(2)));
        assert_eq!(tuned((Some(2), None)), (Some(0), None));
        assert_eq!(tuned((None, None)), (None, None));
    }

    #[test]
    fn the_summary_names_what_was_applied() {
        assert_eq!(
            summary(true, true, true).unwrap(),
            "radio tuning: streaming mode on (Wi-Fi), background scan off, Wi-Fi power saving \
             set to maximum performance (restored on exit)"
        );
        assert_eq!(
            summary(false, false, true).unwrap(),
            "radio tuning: Wi-Fi power saving set to maximum performance (restored on exit)"
        );
        assert_eq!(summary(false, false, false), None);
    }

    #[test]
    fn wifi_tuning_touches_connected_physical_interfaces_only() {
        let fake = FakeWifi::with(&[
            (PHYSICAL, "Realtek RTL8822CE", true),
            (IDLE, "Intel Wi-Fi", false),
            (VIRTUAL, "Microsoft Wi-Fi Direct Virtual Adapter", true),
        ]);
        let guard = WifiGuard::apply(fake.clone()).unwrap().unwrap();
        assert_eq!(fake.calls(), ["open", "streaming 11 true", "scan 11 false"]);
        assert!(!fake.scan(PHYSICAL));
        assert!(fake.scan(IDLE) && fake.scan(VIRTUAL));
        drop(guard);
        let calls = fake.calls();
        assert_eq!(&calls[3..], ["scan 11 true", "streaming 11 false", "close"]);
        assert!(fake.scan(PHYSICAL));
    }

    #[test]
    fn a_background_scan_that_was_off_is_not_touched_or_restored() {
        let fake = FakeWifi::with(&[(PHYSICAL, "Realtek", true)]);
        fake.0.lock().unwrap().scan.insert(PHYSICAL, false);
        let guard = WifiGuard::apply(fake.clone()).unwrap().unwrap();
        assert_eq!(fake.calls(), ["open", "streaming 11 true"]);
        drop(guard);
        assert_eq!(&fake.calls()[2..], ["streaming 11 false", "close"]);
        assert!(!fake.scan(PHYSICAL), "left as it was");
    }

    #[test]
    fn rejected_opcodes_are_skipped_and_the_handle_is_closed_if_nothing_applied() {
        let fake = FakeWifi::with(&[(PHYSICAL, "Realtek", true)]);
        {
            let mut state = fake.0.lock().unwrap();
            state.fail_streaming = true;
            state.fail_scan_set = true;
        }
        assert!(WifiGuard::apply(fake.clone()).unwrap().is_none());
        assert_eq!(fake.calls(), ["open", "close"]);
        // One of the two still counts.
        fake.0.lock().unwrap().fail_streaming = false;
        assert!(WifiGuard::apply(fake.clone()).unwrap().is_some());
    }

    #[test]
    fn without_a_connected_station_there_is_nothing_to_do() {
        let fake = FakeWifi::with(&[(IDLE, "Intel Wi-Fi", false)]);
        assert!(WifiGuard::apply(fake.clone()).unwrap().is_none());
        assert_eq!(fake.calls(), ["open", "close"]);
        let closed = FakeWifi::default();
        closed.0.lock().unwrap().fail_open = true;
        assert!(WifiGuard::apply(closed).is_err());
    }

    #[test]
    fn power_saving_is_set_to_maximum_performance_and_put_back() {
        let marker = marker_in_temp("power");
        let power = FakePower::with(2, 0);
        let guard = PowerGuard::apply(power.clone(), &marker).unwrap().unwrap();
        assert_eq!(power.values(), PowerValues { ac: 0, dc: 0 });
        assert_eq!(power.writes(), [(SCHEME, Some(0), None)]);
        let text = fs::read_to_string(&marker).unwrap();
        let record: Marker = serde_json::from_str(&text).unwrap();
        assert_eq!(record.scheme(), Some(SCHEME));
        assert_eq!((record.ac, record.dc), (2, 0));
        drop(guard);
        assert_eq!(power.values(), PowerValues { ac: 2, dc: 0 });
        assert_eq!(power.writes()[1], (SCHEME, Some(2), None));
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[test]
    fn nothing_is_written_when_power_saving_is_off_already() {
        let marker = marker_in_temp("already");
        let power = FakePower::with(0, 0);
        assert!(PowerGuard::apply(power.clone(), &marker).unwrap().is_none());
        assert!(power.writes().is_empty());
        assert!(!marker.exists());
        // A PC without the setting.
        let none = FakePower::default();
        none.0.lock().unwrap().active = SCHEME;
        assert!(PowerGuard::apply(none, &marker).unwrap().is_none());
        cleanup(&marker);
    }

    #[test]
    fn a_refused_write_leaves_no_marker_and_a_failed_restore_keeps_it() {
        let marker = marker_in_temp("refused");
        let power = FakePower::with(1, 1);
        power.fail_writes();
        assert!(PowerGuard::apply(power.clone(), &marker).is_err());
        assert!(!marker.exists());
        power.0.lock().unwrap().fail_write = false;
        let guard = PowerGuard::apply(power.clone(), &marker).unwrap().unwrap();
        power.fail_writes();
        drop(guard);
        assert!(marker.exists(), "the next start tries again");
        cleanup(&marker);
    }

    #[test]
    fn recover_puts_back_what_a_killed_run_left() {
        let marker = marker_in_temp("recover");
        let killed = FakePower::with(2, 3);
        std::mem::forget(PowerGuard::apply(killed.clone(), &marker).unwrap());
        assert_eq!(killed.values(), PowerValues { ac: 0, dc: 0 });
        assert!(marker.exists());
        recover(&killed, &marker).unwrap();
        assert_eq!(killed.values(), PowerValues { ac: 2, dc: 3 });
        assert!(!marker.exists());
        // Nothing to do the second time.
        let writes = killed.writes().len();
        recover(&killed, &marker).unwrap();
        assert_eq!(killed.writes().len(), writes);
        cleanup(&marker);
    }

    #[test]
    fn recover_leaves_values_someone_changed_since() {
        let marker = marker_in_temp("changed");
        let power = FakePower::with(2, 3);
        std::mem::forget(PowerGuard::apply(power.clone(), &marker).unwrap());
        power.set(1, 0);
        recover(&power, &marker).unwrap();
        // AC was set to 1 by the user, DC is still ours: only DC goes back.
        assert_eq!(power.values(), PowerValues { ac: 1, dc: 3 });
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[test]
    fn recover_copes_with_a_gone_scheme_and_a_broken_marker() {
        let marker = marker_in_temp("gone");
        let power = FakePower::with(2, 2);
        let record = Marker {
            scheme: format!("{:032x}", 0x999u128),
            ac: 2,
            dc: 2,
        };
        write_marker(&marker, &record).unwrap();
        recover(&power, &marker).unwrap();
        assert!(!marker.exists());
        assert!(power.writes().is_empty());
        fs::write(&marker, "{ not json").unwrap();
        recover(&power, &marker).unwrap();
        assert!(!marker.exists());
        let unknown = Marker {
            scheme: "zz".into(),
            ac: 2,
            dc: 2,
        };
        write_marker(&marker, &unknown).unwrap();
        recover(&power, &marker).unwrap();
        assert!(!marker.exists());
        assert!(power.writes().is_empty());
        cleanup(&marker);
    }

    #[test]
    fn recover_without_a_marker_does_nothing() {
        let marker = marker_in_temp("none");
        let power = FakePower::with(2, 2);
        recover(&power, &marker).unwrap();
        assert!(power.writes().is_empty());
        cleanup(&marker);
    }

    #[test]
    fn apply_tunes_both_and_restores_both() {
        let marker = marker_in_temp("both");
        let wifi = FakeWifi::with(&[(PHYSICAL, "Realtek", true)]);
        let power = FakePower::with(2, 2);
        let guard = apply(wifi.clone(), power.clone(), &marker);
        assert!(!wifi.scan(PHYSICAL));
        assert_eq!(power.values(), PowerValues { ac: 0, dc: 0 });
        drop(guard);
        assert!(wifi.scan(PHYSICAL));
        assert_eq!(power.values(), PowerValues { ac: 2, dc: 2 });
        assert_eq!(wifi.calls().last().map(String::as_str), Some("close"));
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[test]
    fn a_failure_in_one_part_does_not_stop_the_other_or_the_run() {
        let marker = marker_in_temp("partial");
        let wifi = FakeWifi::default();
        wifi.0.lock().unwrap().fail_open = true;
        let power = FakePower::with(2, 2);
        let guard = apply(wifi, power.clone(), &marker);
        assert_eq!(power.values(), PowerValues { ac: 0, dc: 0 });
        drop(guard);
        assert_eq!(power.values(), PowerValues { ac: 2, dc: 2 });
        // And the other way round.
        let wifi = FakeWifi::with(&[(PHYSICAL, "Realtek", true)]);
        let broken = FakePower::with(2, 2);
        broken.fail_writes();
        let guard = apply(wifi.clone(), broken, &marker);
        assert!(!wifi.scan(PHYSICAL));
        drop(guard);
        assert!(wifi.scan(PHYSICAL));
        cleanup(&marker);
    }
}
