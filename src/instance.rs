//! One engine and one GUI window at a time.
//!
//! Two programs that both bring up the hotspot would fight over the Wi-Fi
//! hardware, the adapter address and the capture driver, so each run takes a
//! named system mutex first (`start` for the engine, the GUI also for its own
//! window) and gives it back on exit. Windows removes the mutex if the process
//! dies, so a crash never leaves a stale lock. On other platforms nothing is
//! locked: the engine does not run there.

use std::fmt;

/// What is being limited to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Anything that runs the hotspot: `tetherlink start` or the GUI's engine.
    Engine,
    /// The GUI window (and its tray icon).
    Gui,
}

impl Kind {
    fn what(self) -> &'static str {
        match self {
            Kind::Engine => "another tetherlink is already running the hotspot",
            Kind::Gui => "the tetherlink window is already open",
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// Another process holds the lock.
    AlreadyRunning(Kind),
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::AlreadyRunning(kind) => f.write_str(kind.what()),
            Error::Failed(reason) => write!(f, "single-instance lock failed: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// Holds the lock until dropped.
pub struct Guard {
    _handle: imp::Handle,
}

/// Take the lock for `kind`, or say that someone else has it.
pub fn acquire(kind: Kind) -> Result<Guard, Error> {
    imp::acquire(kind).map(|_handle| Guard { _handle })
}

#[cfg(windows)]
mod imp {
    use windows::{
        core::{w, HRESULT, PCWSTR},
        Win32::{
            Foundation::{
                CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
            },
            System::Threading::CreateMutexW,
        },
    };

    use super::{Error, Kind};

    pub struct Handle(HANDLE);

    // SAFETY: a mutex handle is just an id the kernel resolves; it may be used
    // and closed from any thread.
    unsafe impl Send for Handle {}

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from CreateMutexW and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub fn acquire(kind: Kind) -> Result<Handle, Error> {
        let name: PCWSTR = match kind {
            Kind::Engine => w!("Global\\tetherlink-engine"),
            Kind::Gui => w!("Global\\tetherlink-gui"),
        };
        // SAFETY: `name` is a static NUL-terminated string; no security
        // attributes are passed; the handle is closed by `Handle::drop`.
        let created = unsafe { CreateMutexW(None, false, name) };
        match created {
            Ok(handle) => {
                // SAFETY: reads the error code of the call just made.
                let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
                let handle = Handle(handle);
                if existed {
                    Err(Error::AlreadyRunning(kind))
                } else {
                    Ok(handle)
                }
            }
            // The mutex exists and belongs to a process this one may not open.
            Err(e) if e.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) => {
                Err(Error::AlreadyRunning(kind))
            }
            Err(e) => Err(Error::Failed(e.message())),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Error, Kind};

    pub struct Handle;

    pub fn acquire(_: Kind) -> Result<Handle, Error> {
        Ok(Handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_say_what_is_already_running() {
        assert_eq!(
            Error::AlreadyRunning(Kind::Engine).to_string(),
            "another tetherlink is already running the hotspot"
        );
        assert_eq!(
            Error::AlreadyRunning(Kind::Gui).to_string(),
            "the tetherlink window is already open"
        );
        assert!(Error::Failed("boom".into()).to_string().ends_with("boom"));
    }

    #[cfg(not(windows))]
    #[test]
    fn nothing_is_locked_off_windows() {
        let first = acquire(Kind::Engine).unwrap();
        assert!(acquire(Kind::Engine).is_ok());
        drop(first);
    }
}
