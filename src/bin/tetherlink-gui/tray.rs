//! The notification-area icon: left click opens the window, the menu offers
//! Open, Start/Stop and Quit, and the tooltip says what the engine is doing.
//!
//! The handlers run on the event-loop thread whether or not eframe is drawing
//! the window, and a hidden window is not drawn: so they do not wait for
//! `update`. Start/Stop goes straight to the controller, and Open and Quit show
//! the window natively; only then is a request queued for `update`, which
//! brings eframe's own idea of the window in line and does the closing.

use std::sync::mpsc::{channel, Receiver, Sender};

use anyhow::{Context, Result};
use eframe::egui;
use tetherlink::{
    controller::Controller,
    icon,
    status::{Phase, Snapshot},
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

use crate::native::Window;

const ICON_SIZE: u32 = 32;

/// What the window has still to do after a tray click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Open,
    /// The engine is stopping; close the window once it is done.
    Quit,
}

/// What a tray click does, from any thread.
#[derive(Clone)]
struct Responder {
    window: Option<Window>,
    controller: Controller,
    ctx: egui::Context,
    requests: Sender<Request>,
}

impl Responder {
    fn reveal(&self) {
        if let Some(window) = self.window {
            window.reveal();
        }
    }

    fn open(&self) {
        self.reveal();
        self.request(Request::Open);
    }

    /// Start the hotspot if it is stopped, stop it otherwise.
    fn toggle(&self) {
        self.controller.toggle();
        self.ctx.request_repaint();
    }

    fn quit(&self) {
        // The window comes up so that it runs again and can close itself.
        self.reveal();
        self.controller.stop();
        self.request(Request::Quit);
    }

    fn request(&self, request: Request) {
        let _ = self.requests.send(request);
        self.ctx.request_repaint();
    }
}

pub struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    requests: Receiver<Request>,
    tooltip: String,
    active: bool,
    toggle_text: &'static str,
}

impl Tray {
    /// Must run on the thread of the window's event loop.
    pub fn new(
        ctx: &egui::Context,
        window: Option<Window>,
        controller: Controller,
    ) -> Result<Self> {
        let open = MenuItem::with_id("open", "Open tetherlink", true, None);
        let toggle = MenuItem::with_id("toggle", "Start hotspot", true, None);
        let quit = MenuItem::with_id("quit", "Quit", true, None);
        let menu = Menu::new();
        let separator = PredefinedMenuItem::separator();
        menu.append_items(&[&open, &toggle, &separator, &quit])
            .context("building the tray menu")?;

        let (requests, queue) = channel();
        let responder = Responder {
            window,
            controller,
            ctx: ctx.clone(),
            requests,
        };
        let menu_responder = responder.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let id = event.id.0.as_str();
            match id {
                "open" => menu_responder.open(),
                "toggle" => menu_responder.toggle(),
                "quit" => menu_responder.quit(),
                _ => {}
            }
        }));
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                responder.open();
            }
        }));

        let tooltip = Snapshot::default().tooltip();
        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip(&tooltip);
        if let Some(image) = tray_image(false) {
            builder = builder.with_icon(image);
        }
        Ok(Self {
            icon: builder.build().context("creating the tray icon")?,
            toggle,
            requests: queue,
            tooltip,
            active: false,
            toggle_text: "Start hotspot",
        })
    }

    /// What the window is left to do since the last call.
    pub fn take_requests(&self) -> Vec<Request> {
        self.requests.try_iter().collect()
    }

    /// Bring the tooltip, the icon colour and the Start/Stop item in line with
    /// the engine's state. Only changes are sent to Windows.
    pub fn show(&mut self, snapshot: &Snapshot) {
        let tooltip = snapshot.tooltip();
        if tooltip != self.tooltip {
            let _ = self.icon.set_tooltip(Some(&tooltip));
            self.tooltip = tooltip;
        }
        let active = snapshot.phase == Phase::Running;
        if active != self.active {
            let _ = self.icon.set_icon(tray_image(active));
            self.active = active;
        }
        let (text, enabled) = match snapshot.phase {
            Phase::Stopped { .. } => ("Start hotspot", true),
            Phase::Stopping => ("Stopping...", false),
            _ => ("Stop hotspot", true),
        };
        if text != self.toggle_text {
            self.toggle.set_text(text);
            self.toggle.set_enabled(enabled);
            self.toggle_text = text;
        }
    }
}

fn tray_image(active: bool) -> Option<Icon> {
    Icon::from_rgba(icon::rgba(ICON_SIZE, active), ICON_SIZE, ICON_SIZE).ok()
}
