//! IPv4 forwarding on the hotspot interface for `capture.mode = "forward"`.
//!
//! Windows only hands the packets it would forward to the forward-layer
//! capture when forwarding is enabled on the interface they arrive on. The
//! setting is changed on the hotspot interface alone, for as long as the
//! session runs, and put back when the `Guard` is dropped. Because a crash or
//! kill would skip that, a small marker file is written before forwarding is
//! turned on and removed after it is restored; `recover` undoes what a run
//! that did not exit cleanly left behind.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// File name of the crash marker, stored next to the lease file.
pub const MARKER_FILE: &str = "tetherlink-forwarding.json";

pub fn marker_path(lease_path: &Path) -> PathBuf {
    lease_path.with_file_name(MARKER_FILE)
}

/// Read and change the IPv4 forwarding flag of one interface.
pub trait Interfaces {
    /// The flag, or `None` if there is no such interface (any more).
    fn forwarding(&self, luid: u64) -> Result<Option<bool>>;
    fn set_forwarding(&self, luid: u64, enabled: bool) -> Result<()>;
}

/// The interface that has forwarding turned on by tetherlink. The marker only
/// exists while forwarding was off before, so restoring means turning it off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    luid: u64,
    if_index: u32,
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

/// Forwarding is enabled on the hotspot interface until this is dropped.
pub struct Guard<I: Interfaces> {
    interfaces: I,
    luid: u64,
    if_index: u32,
    /// True if tetherlink turned it on (it was off), so it has to turn it off.
    changed: bool,
    marker: PathBuf,
}

impl<I: Interfaces> Guard<I> {
    /// Enable forwarding on the interface `luid`/`if_index` and nowhere else.
    /// Nothing is changed if this fails. If forwarding is on already it is left
    /// alone, now and when the guard is dropped.
    pub fn enable(interfaces: I, luid: u64, if_index: u32, marker: &Path) -> Result<Self> {
        let Some(was_enabled) = interfaces.forwarding(luid)? else {
            bail!("the hotspot interface {if_index} was not found when enabling forwarding");
        };
        if was_enabled {
            info!(
                if_index,
                "forwarding was already enabled on the hotspot interface, leaving it as it is"
            );
        } else {
            // Recorded first: if the process dies after the next step the next
            // start finds the marker and turns forwarding off again.
            write_marker(marker, &Marker { luid, if_index })?;
            if let Err(e) = interfaces.set_forwarding(luid, true) {
                let _ = remove_marker(marker);
                return Err(e.context(format!(
                    "enabling IP forwarding on the hotspot interface {if_index}"
                )));
            }
            info!(
                if_index,
                "IP forwarding enabled on the hotspot interface only (it is restored on exit; \
                 tetherlink takes every forwarded packet, Windows forwards nothing itself)"
            );
        }
        Ok(Self {
            interfaces,
            luid,
            if_index,
            changed: !was_enabled,
            marker: marker.to_owned(),
        })
    }
}

impl<I: Interfaces> Drop for Guard<I> {
    fn drop(&mut self) {
        if !self.changed {
            return;
        }
        match self.interfaces.set_forwarding(self.luid, false) {
            Ok(()) => {
                if let Err(e) = remove_marker(&self.marker) {
                    warn!("could not remove {}: {e}", self.marker.display());
                }
                info!(
                    if_index = self.if_index,
                    "IP forwarding restored on the hotspot interface"
                );
            }
            // Keep the marker: the next start tries again.
            Err(e) => warn!(
                if_index = self.if_index,
                "could not restore IP forwarding on the hotspot interface: {e:#}"
            ),
        }
    }
}

/// At startup: if an earlier run left forwarding enabled (its marker is still
/// there), turn it off again.
pub fn recover(interfaces: &impl Interfaces, marker_path: &Path) -> Result<()> {
    let text = match fs::read_to_string(marker_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", marker_path.display())),
    };
    let marker: Marker = match serde_json::from_str(&text) {
        Ok(marker) => marker,
        Err(e) => {
            warn!("ignoring unreadable {}: {e}", marker_path.display());
            remove_marker(marker_path)?;
            return Ok(());
        }
    };
    match interfaces.forwarding(marker.luid)? {
        Some(true) => {
            interfaces.set_forwarding(marker.luid, false)?;
            warn!(
                if_index = marker.if_index,
                "an earlier run did not exit cleanly: IP forwarding on its hotspot interface \
                 was still enabled and has been turned off"
            );
        }
        Some(false) => info!("an earlier run did not exit cleanly, but forwarding is already off"),
        None => info!("an earlier run did not exit cleanly; its hotspot interface is gone"),
    }
    remove_marker(marker_path)?;
    Ok(())
}

/// The system's interfaces, through the IP Helper API.
#[derive(Clone, Copy)]
pub struct SystemInterfaces;

#[cfg(windows)]
mod win {
    use anyhow::{bail, Result};
    use windows::Win32::{
        Foundation::{ERROR_NOT_FOUND, ERROR_SUCCESS},
        NetworkManagement::{
            IpHelper::{
                GetIpInterfaceEntry, InitializeIpInterfaceEntry, SetIpInterfaceEntry,
                MIB_IPINTERFACE_ROW,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::AF_INET,
    };

    use super::{Interfaces, SystemInterfaces};

    fn row(luid: u64) -> MIB_IPINTERFACE_ROW {
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: `row` is a valid, writable MIB_IPINTERFACE_ROW.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = AF_INET;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row
    }

    fn read(luid: u64) -> Result<Option<MIB_IPINTERFACE_ROW>> {
        let mut row = row(luid);
        // SAFETY: `row` identifies the interface and is valid for the call.
        let err = unsafe { GetIpInterfaceEntry(&mut row) };
        if err == ERROR_NOT_FOUND {
            Ok(None)
        } else if err == ERROR_SUCCESS {
            Ok(Some(row))
        } else {
            bail!("reading the IP interface failed (error {})", err.0)
        }
    }

    impl Interfaces for SystemInterfaces {
        fn forwarding(&self, luid: u64) -> Result<Option<bool>> {
            Ok(read(luid)?.map(|row| row.ForwardingEnabled))
        }

        fn set_forwarding(&self, luid: u64, enabled: bool) -> Result<()> {
            let Some(mut row) = read(luid)? else {
                bail!("the IP interface is gone");
            };
            row.ForwardingEnabled = enabled;
            // Required for IPv4 when setting an interface entry.
            row.SitePrefixLength = 0;
            // SAFETY: `row` was filled in by GetIpInterfaceEntry.
            let err = unsafe { SetIpInterfaceEntry(&mut row) };
            if err == ERROR_SUCCESS {
                Ok(())
            } else {
                bail!("changing the IP interface failed (error {})", err.0)
            }
        }
    }
}

#[cfg(not(windows))]
impl Interfaces for SystemInterfaces {
    fn forwarding(&self, _luid: u64) -> Result<Option<bool>> {
        bail!("tetherlink runs on Windows only")
    }

    fn set_forwarding(&self, _luid: u64, _enabled: bool) -> Result<()> {
        bail!("tetherlink runs on Windows only")
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    use super::*;

    const LUID: u64 = 0x1234;
    const OTHER: u64 = 0x5678;

    /// Interfaces held in memory, with a log of the changes made.
    #[derive(Clone, Default)]
    struct Fake {
        state: Arc<Mutex<State>>,
    }

    #[derive(Default)]
    struct State {
        forwarding: HashMap<u64, bool>,
        sets: Vec<(u64, bool)>,
        fail_set: bool,
    }

    impl Fake {
        fn with(interfaces: &[(u64, bool)]) -> Self {
            let fake = Self::default();
            fake.state.lock().unwrap().forwarding = interfaces.iter().copied().collect();
            fake
        }

        fn get(&self, luid: u64) -> Option<bool> {
            self.state.lock().unwrap().forwarding.get(&luid).copied()
        }

        fn sets(&self) -> Vec<(u64, bool)> {
            self.state.lock().unwrap().sets.clone()
        }
    }

    impl Interfaces for Fake {
        fn forwarding(&self, luid: u64) -> Result<Option<bool>> {
            Ok(self.get(luid))
        }

        fn set_forwarding(&self, luid: u64, enabled: bool) -> Result<()> {
            let mut state = self.state.lock().unwrap();
            if state.fail_set {
                bail!("refused");
            }
            state.sets.push((luid, enabled));
            state.forwarding.insert(luid, enabled);
            Ok(())
        }
    }

    fn marker_in_temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("tetherlink-fwd-test-{}-{name}", std::process::id()));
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
            Path::new("conf/tetherlink-forwarding.json")
        );
    }

    #[test]
    fn enabling_touches_only_the_hotspot_interface_and_drop_restores_it() {
        let marker = marker_in_temp("enable");
        let fake = Fake::with(&[(LUID, false), (OTHER, false)]);
        let guard = Guard::enable(fake.clone(), LUID, 5, &marker).unwrap();
        assert_eq!(fake.get(LUID), Some(true));
        assert_eq!(
            fake.get(OTHER),
            Some(false),
            "other interfaces are untouched"
        );
        assert!(
            marker.is_file(),
            "the crash marker exists while forwarding is on"
        );
        drop(guard);
        assert_eq!(fake.get(LUID), Some(false));
        assert!(!marker.exists());
        assert_eq!(fake.sets(), [(LUID, true), (LUID, false)]);
        cleanup(&marker);
    }

    #[test]
    fn forwarding_that_was_already_on_is_left_alone() {
        let marker = marker_in_temp("already");
        let fake = Fake::with(&[(LUID, true)]);
        let guard = Guard::enable(fake.clone(), LUID, 5, &marker).unwrap();
        assert!(!marker.exists());
        drop(guard);
        assert_eq!(fake.get(LUID), Some(true));
        assert!(fake.sets().is_empty());
        cleanup(&marker);
    }

    #[test]
    fn enabling_fails_cleanly_for_a_missing_interface_or_a_refused_change() {
        let marker = marker_in_temp("fail");
        let fake = Fake::with(&[]);
        assert!(Guard::enable(fake.clone(), LUID, 5, &marker).is_err());
        assert!(!marker.exists());

        let fake = Fake::with(&[(LUID, false)]);
        fake.state.lock().unwrap().fail_set = true;
        assert!(Guard::enable(fake.clone(), LUID, 5, &marker).is_err());
        assert!(
            !marker.exists(),
            "no marker for a change that never happened"
        );
        assert_eq!(fake.get(LUID), Some(false));
        cleanup(&marker);
    }

    #[test]
    fn a_failed_restore_keeps_the_marker_for_the_next_start() {
        let marker = marker_in_temp("keep");
        let fake = Fake::with(&[(LUID, false)]);
        let guard = Guard::enable(fake.clone(), LUID, 5, &marker).unwrap();
        fake.state.lock().unwrap().fail_set = true;
        drop(guard);
        assert_eq!(fake.get(LUID), Some(true));
        assert!(marker.is_file());

        fake.state.lock().unwrap().fail_set = false;
        recover(&fake, &marker).unwrap();
        assert_eq!(fake.get(LUID), Some(false));
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[test]
    fn recovery_turns_off_forwarding_an_earlier_run_left_on() {
        let marker = marker_in_temp("recover");
        let fake = Fake::with(&[(LUID, false), (OTHER, true)]);
        // A run that crashed while forwarding was on.
        let crashed = Guard::enable(fake.clone(), LUID, 5, &marker).unwrap();
        std::mem::forget(crashed);
        assert_eq!(fake.get(LUID), Some(true));

        recover(&fake, &marker).unwrap();
        assert_eq!(fake.get(LUID), Some(false));
        assert_eq!(
            fake.get(OTHER),
            Some(true),
            "other interfaces are untouched"
        );
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[test]
    fn recovery_handles_missing_marker_gone_interface_and_garbage() {
        let marker = marker_in_temp("edge");
        let fake = Fake::with(&[(LUID, false)]);
        // No marker: nothing to do.
        recover(&fake, &marker).unwrap();
        assert!(fake.sets().is_empty());

        // The interface is gone.
        write_marker(
            &marker,
            &Marker {
                luid: OTHER,
                if_index: 9,
            },
        )
        .unwrap();
        recover(&fake, &marker).unwrap();
        assert!(!marker.exists());

        // Already off.
        write_marker(
            &marker,
            &Marker {
                luid: LUID,
                if_index: 5,
            },
        )
        .unwrap();
        recover(&fake, &marker).unwrap();
        assert!(fake.sets().is_empty());
        assert!(!marker.exists());

        // Unreadable marker is discarded.
        fs::write(&marker, "not json").unwrap();
        recover(&fake, &marker).unwrap();
        assert!(!marker.exists());
        cleanup(&marker);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reports_unsupported() {
        assert!(SystemInterfaces.forwarding(1).is_err());
        assert!(SystemInterfaces.set_forwarding(1, true).is_err());
    }
}
