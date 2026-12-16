//! tetherlink-gui: a small window and a tray icon around the tetherlink
//! engine. Windows only; it runs elevated (its manifest asks for it).

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod tray;

#[cfg(windows)]
fn main() {
    use tetherlink::{config, controller::Controller, icon, instance, logbuf, settings::Settings};

    // Before anything loads a DLL.
    let dll_search = native::harden_dll_search();
    let logs = logbuf::LogBuffer::new(logbuf::DEFAULT_LINES);
    let log_level = logbuf::install(&logs);
    if let Err(e) = dll_search {
        tracing::warn!("could not restrict where DLLs are loaded from: {e}");
    }

    // The engine takes its own lock when it starts; this one keeps a second
    // window (and a second tray icon) from opening at all.
    let _window_lock = match instance::acquire(instance::Kind::Gui) {
        Ok(lock) => lock,
        Err(instance::Error::AlreadyRunning(_)) => {
            message_box(
                "tetherlink is already open. Look for its icon in the notification area \
                 (it may be under the arrow).",
            );
            return;
        }
        Err(e) => {
            message_box(&format!("tetherlink could not start: {e}"));
            return;
        }
    };

    let config_path = match std::env::current_exe() {
        Ok(exe) => config::default_path(&exe),
        Err(e) => {
            message_box(&format!("Could not locate the program folder: {e}"));
            return;
        }
    };
    let controller = Controller::new(config_path.clone());
    let settings = Settings::load(&config_path);

    let size = 64;
    let window_icon = eframe::egui::IconData {
        rgba: icon::rgba(size, false),
        width: size,
        height: size,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("tetherlink")
            .with_inner_size([720.0, 560.0])
            .with_min_inner_size([520.0, 400.0])
            .with_icon(window_icon),
        ..Default::default()
    };
    let created = eframe::run_native(
        "tetherlink",
        options,
        Box::new(move |cc| {
            let app = app::App::new(cc, controller, logs, log_level, settings);
            Ok(Box::new(app))
        }),
    );
    if let Err(e) = created {
        message_box(&format!("The window could not be opened: {e}"));
    }
}

/// A plain message box: there is no console to print to.
#[cfg(windows)]
fn message_box(text: &str) {
    use windows::{
        core::{w, HSTRING},
        Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK},
    };

    let text = HSTRING::from(text);
    // SAFETY: both strings outlive the call and there is no owner window.
    unsafe { MessageBoxW(None, &text, w!("tetherlink"), MB_OK | MB_ICONINFORMATION) };
}

#[cfg(not(windows))]
fn main() {
    eprintln!("tetherlink-gui runs on Windows only");
    std::process::exit(1);
}
