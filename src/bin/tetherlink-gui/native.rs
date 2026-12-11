//! The few Win32 calls the window needs that eframe does not offer: loading
//! DLLs from the system folder only, showing the window while eframe is not
//! drawing it, and stopping the engine when the user logs off or Windows shuts
//! down.

use std::{
    ffi::c_void,
    sync::{
        atomic::{AtomicIsize, Ordering},
        OnceLock,
    },
    time::Duration,
};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tetherlink::controller::Controller;
use tracing::warn;
use windows::{
    core::Result,
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32},
        UI::WindowsAndMessaging::{
            CallWindowProcW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, GWLP_WNDPROC,
            SW_RESTORE, WM_ENDSESSION, WNDPROC,
        },
    },
};

/// Windows gives a program a few seconds once the session is ending, so the
/// engine gets less than the usual wait to wind down.
const SESSION_END_WAIT: Duration = Duration::from_secs(4);

/// From now on a DLL is loaded from the system folder or by a full path only,
/// never from the application folder or the working directory. Call it before
/// anything else; the linker flag in `build.rs` does the same for the DLLs
/// that load before `main`.
pub fn harden_dll_search() -> Result<()> {
    // SAFETY: a plain call with a documented flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

/// The window's handle, for acting on it from a tray handler while eframe is
/// not drawing a hidden window.
#[derive(Clone, Copy)]
pub struct Window(isize);

impl Window {
    pub fn of(cc: &eframe::CreationContext<'_>) -> Option<Self> {
        match cc.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(handle) => Some(Self(handle.hwnd.get())),
            _ => None,
        }
    }

    fn hwnd(self) -> HWND {
        HWND(self.0 as *mut c_void)
    }

    /// Show the window (restored if minimized) and bring it to the front.
    /// Windows lets a program do that in answer to a click on its own tray
    /// icon.
    pub fn reveal(self) {
        // SAFETY: the handle belongs to this process's window, which lives as
        // long as the event loop that runs these calls.
        unsafe {
            let _ = ShowWindow(self.hwnd(), SW_RESTORE);
            let _ = SetForegroundWindow(self.hwnd());
        }
    }
}

static ENGINE: OnceLock<Controller> = OnceLock::new();
static WINDOW_PROC: AtomicIsize = AtomicIsize::new(0);

/// Stop the engine, with a bounded wait, when the session ends (logoff or
/// shutdown). Windows sends `WM_ENDSESSION` straight to the window procedure,
/// past anything an event loop could observe, so the procedure itself is
/// wrapped. Call it on the thread that owns the window.
pub fn stop_engine_when_the_session_ends(window: Window, controller: Controller) {
    if ENGINE.set(controller).is_err() {
        return;
    }
    let procedure = session_proc as *const () as isize;
    // SAFETY: `session_proc` has the window procedure signature and forwards
    // everything to the procedure it replaces.
    let previous = unsafe { SetWindowLongPtrW(window.hwnd(), GWLP_WNDPROC, procedure) };
    if previous == 0 {
        warn!("could not watch for logoff and shutdown: the hotspot may be left up");
        return;
    }
    // Messages for the window are handled on this thread only, so none can
    // arrive before the previous procedure is stored.
    WINDOW_PROC.store(previous, Ordering::Release);
}

unsafe extern "system" fn session_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // A non-zero `wparam` says the session really is ending (it can also be a
    // shutdown that another program cancelled).
    if message == WM_ENDSESSION && wparam.0 != 0 {
        if let Some(controller) = ENGINE.get() {
            controller.stop_and_wait(SESSION_END_WAIT);
        }
    }
    let previous = WINDOW_PROC.load(Ordering::Acquire);
    // SAFETY: `previous` is what `SetWindowLongPtrW` returned for this window:
    // the procedure that was installed before this one.
    unsafe {
        let previous: WNDPROC = std::mem::transmute::<isize, WNDPROC>(previous);
        CallWindowProcW(previous, hwnd, message, wparam, lparam)
    }
}
