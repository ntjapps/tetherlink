//! The notification-area icon: left click opens the window, the menu offers
//! Open, Start/Stop and Quit, and the tooltip says what the engine is doing.
//!
//! Menu and icon events are queued and handled by the window's `update`; the
//! event handlers also ask egui to repaint so that happens at once.

use std::sync::mpsc::{channel, Receiver};

use anyhow::{Context, Result};
use eframe::egui;
use tetherlink::{
    icon,
    status::{Phase, Snapshot},
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

const ICON_SIZE: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Open,
    /// Start the hotspot if it is stopped, stop it otherwise.
    ToggleHotspot,
    Quit,
}

pub struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    actions: Receiver<Action>,
    tooltip: String,
    active: bool,
    toggle_text: &'static str,
}

impl Tray {
    /// Must run on the thread of the window's event loop.
    pub fn new(ctx: &egui::Context) -> Result<Self> {
        let open = MenuItem::with_id("open", "Open tetherlink", true, None);
        let toggle = MenuItem::with_id("toggle", "Start hotspot", true, None);
        let quit = MenuItem::with_id("quit", "Quit", true, None);
        let menu = Menu::new();
        let separator = PredefinedMenuItem::separator();
        menu.append_items(&[&open, &toggle, &separator, &quit])
            .context("building the tray menu")?;

        let (sender, actions) = channel();
        let menu_sender = sender.clone();
        let menu_ctx = ctx.clone();
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            let action = match event.id.0.as_str() {
                "open" => Action::Open,
                "toggle" => Action::ToggleHotspot,
                "quit" => Action::Quit,
                _ => return,
            };
            let _ = menu_sender.send(action);
            menu_ctx.request_repaint();
        }));
        let click_ctx = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = sender.send(Action::Open);
                click_ctx.request_repaint();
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
            actions,
            tooltip,
            active: false,
            toggle_text: "Start hotspot",
        })
    }

    /// What was clicked since the last call.
    pub fn take_actions(&self) -> Vec<Action> {
        self.actions.try_iter().collect()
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
