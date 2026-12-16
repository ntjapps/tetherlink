//! Unloading the WinDivert kernel driver once tetherlink is done with it.
//!
//! `WinDivertOpen` installs and starts a kernel driver service named
//! "WinDivert" when none is running, and the driver then stays loaded after
//! the last handle is closed (and after the process exits). While it is
//! loaded Windows keeps `WinDivert64.sys` locked, so the file cannot be
//! replaced when updating. After the capture handles are closed,
//! `stop_service` asks the service control manager to stop the service. The
//! service is not deleted: WinDivert manages that itself, and the next
//! `WinDivertOpen` starts it again.
//!
//! This is best effort: another program may still hold WinDivert handles, or
//! access may be denied, and the driver then simply stays loaded. That is
//! logged at debug level only and never delays the exit for long.

use std::time::{Duration, Instant};

/// How long to wait for the service to report that it has stopped.
#[cfg_attr(not(windows), allow(dead_code))]
const STOP_WAIT: Duration = Duration::from_secs(2);
#[cfg_attr(not(windows), allow(dead_code))]
const STOP_POLL: Duration = Duration::from_millis(50);

#[cfg_attr(not(windows), allow(dead_code))]
const ERROR_ACCESS_DENIED: u32 = 5;
#[cfg_attr(not(windows), allow(dead_code))]
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
#[cfg_attr(not(windows), allow(dead_code))]
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

/// What asking the service control manager to stop the driver came to.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopOutcome {
    /// The driver is unloaded.
    Stopped,
    /// The stop was requested but the driver had not finished unloading when
    /// the wait ended (it unloads once the last handle on it goes away).
    Pending,
    /// The service was not running (an earlier stop, or the driver was never
    /// loaded).
    NotRunning,
    /// There is no WinDivert service.
    NotInstalled,
    /// The request was refused or a call failed, with the Win32 error code.
    Refused(u32),
}

#[cfg_attr(not(windows), allow(dead_code))]
impl StopOutcome {
    /// The outcome for a failed service control call.
    fn from_error(code: u32) -> Self {
        match code {
            ERROR_SERVICE_DOES_NOT_EXIST => Self::NotInstalled,
            ERROR_SERVICE_NOT_ACTIVE => Self::NotRunning,
            _ => Self::Refused(code),
        }
    }

    /// For the debug log.
    fn describe(self) -> String {
        match self {
            Self::Stopped => "the WinDivert driver was stopped".into(),
            Self::Pending => {
                "the WinDivert driver is stopping; it unloads once nothing holds it".into()
            }
            Self::NotRunning => "the WinDivert driver was not running".into(),
            Self::NotInstalled => "there is no WinDivert driver service to stop".into(),
            Self::Refused(ERROR_ACCESS_DENIED) => {
                "the WinDivert driver was left loaded: access denied".into()
            }
            Self::Refused(code) => format!(
                "the WinDivert driver was left loaded (it may be in use by another program): \
                 Win32 code {code}"
            ),
        }
    }
}

/// The Win32 error code inside an `HRESULT` made by `HRESULT_FROM_WIN32`;
/// any other value is returned as it is.
#[cfg_attr(not(windows), allow(dead_code))]
fn win32_code(hresult: i32) -> u32 {
    let value = hresult as u32;
    if value >> 16 == 0x8007 {
        value & 0xffff
    } else {
        value
    }
}

/// Call `probe` every `interval` until it returns true or `timeout` has
/// passed. True if the probe succeeded; it runs at least once.
#[cfg_attr(not(windows), allow(dead_code))]
fn poll_until(timeout: Duration, interval: Duration, mut probe: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if probe() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

/// Ask Windows to stop the WinDivert driver service, and log the outcome at
/// debug level. Call it only after every WinDivert handle of this process is
/// closed, and only if this process opened WinDivert. Never fails and waits
/// for 2 s at most.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn stop_service() {
    #[cfg(windows)]
    tracing::debug!("{}", win::stop().describe());
}

#[cfg(windows)]
mod win {
    use windows::{
        core::{w, PCWSTR},
        Win32::System::Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
            SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
        },
    };

    use super::{poll_until, win32_code, StopOutcome, STOP_POLL, STOP_WAIT};

    pub fn stop() -> StopOutcome {
        // SAFETY: plain service-control-manager calls; every handle that is
        // opened is closed before returning.
        unsafe {
            let manager = match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(manager) => manager,
                Err(e) => return StopOutcome::from_error(win32_code(e.code().0)),
            };
            let outcome = match OpenServiceW(
                manager,
                w!("WinDivert"),
                SERVICE_STOP | SERVICE_QUERY_STATUS,
            ) {
                Ok(service) => {
                    let outcome = request_stop(service);
                    let _ = CloseServiceHandle(service);
                    outcome
                }
                Err(e) => StopOutcome::from_error(win32_code(e.code().0)),
            };
            let _ = CloseServiceHandle(manager);
            outcome
        }
    }

    /// # Safety
    /// `service` must be an open service handle with the stop and
    /// query-status rights.
    unsafe fn request_stop(service: SC_HANDLE) -> StopOutcome {
        let mut status = SERVICE_STATUS::default();
        if let Err(e) = unsafe { ControlService(service, SERVICE_CONTROL_STOP, &mut status) } {
            return StopOutcome::from_error(win32_code(e.code().0));
        }
        let stopped = poll_until(STOP_WAIT, STOP_POLL, || {
            let mut status = SERVICE_STATUS::default();
            unsafe { QueryServiceStatus(service, &mut status) }.is_ok()
                && status.dwCurrentState == SERVICE_STOPPED
        });
        if stopped {
            StopOutcome::Stopped
        } else {
            StopOutcome::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_stopped_service_is_not_a_failure() {
        assert_eq!(StopOutcome::from_error(1060), StopOutcome::NotInstalled);
        assert_eq!(StopOutcome::from_error(1062), StopOutcome::NotRunning);
    }

    #[test]
    fn other_errors_keep_their_code() {
        assert_eq!(StopOutcome::from_error(5), StopOutcome::Refused(5));
        assert_eq!(StopOutcome::from_error(1051), StopOutcome::Refused(1051));
    }

    #[test]
    fn every_outcome_describes_itself() {
        for outcome in [
            StopOutcome::Stopped,
            StopOutcome::Pending,
            StopOutcome::NotRunning,
            StopOutcome::NotInstalled,
            StopOutcome::Refused(5),
            StopOutcome::Refused(1051),
        ] {
            assert!(!outcome.describe().is_empty());
        }
        assert!(StopOutcome::Refused(5).describe().contains("access denied"));
        assert!(StopOutcome::Refused(1051).describe().contains("1051"));
    }

    #[test]
    fn win32_error_codes_are_taken_out_of_an_hresult() {
        // HRESULT_FROM_WIN32(5), ERROR_ACCESS_DENIED.
        assert_eq!(win32_code(0x8007_0005_u32 as i32), 5);
        assert_eq!(win32_code(0x8007_0424_u32 as i32), 1060);
        // Not the Win32 facility: kept whole.
        assert_eq!(win32_code(0x8000_4005_u32 as i32), 0x8000_4005);
        assert_eq!(win32_code(5), 5);
    }

    #[test]
    fn polling_stops_as_soon_as_the_probe_succeeds() {
        let mut calls = 0;
        let ok = poll_until(Duration::from_secs(5), Duration::from_millis(1), || {
            calls += 1;
            calls == 3
        });
        assert!(ok);
        assert_eq!(calls, 3);
    }

    #[test]
    fn polling_gives_up_at_the_timeout() {
        let start = Instant::now();
        let ok = poll_until(Duration::from_millis(30), Duration::from_millis(5), || {
            false
        });
        assert!(!ok);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn polling_probes_once_even_with_no_time() {
        let mut calls = 0;
        assert!(poll_until(Duration::ZERO, Duration::ZERO, || {
            calls += 1;
            true
        }));
        assert_eq!(calls, 1);
    }
}
