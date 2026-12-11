//! The window: state and Start/Stop in the header, the hotspot's name and
//! passphrase, the connected devices, the settings form and the log.
//!
//! `update` runs about once a second (and on every click or tray event). It
//! only reads the engine's `StatusHandle`; starting and stopping hand the work
//! to the engine thread and return at once.

use std::{path::PathBuf, time::Duration};

use anyhow::Result;
use eframe::egui::{self, Color32, RichText};
use tetherlink::{
    config::CaptureMode,
    controller::Controller,
    logbuf::LogBuffer,
    settings::Settings,
    status::{human_bytes, ClientRow, Phase, Snapshot, StatusHandle},
};

use crate::tray::{Action, Tray};

const REFRESH: Duration = Duration::from_secs(1);
const GREEN: Color32 = Color32::from_rgb(74, 190, 110);
const AMBER: Color32 = Color32::from_rgb(230, 170, 60);
const RED: Color32 = Color32::from_rgb(235, 100, 90);

/// A message under the settings form.
enum Notice {
    Saved,
    Failed(String),
}

pub struct App {
    controller: Controller,
    status: StatusHandle,
    logs: LogBuffer,
    config_path: PathBuf,
    /// None when Windows refused the tray icon: closing the window then quits.
    tray: Option<Tray>,
    /// The settings on disk, and the form being edited.
    saved: Settings,
    form: Settings,
    show_passphrase: bool,
    notice: Option<Notice>,
    /// Quit was chosen: the engine is stopping, then the window closes.
    quitting: bool,
}

impl App {
    pub fn new(
        ctx: &egui::Context,
        controller: Controller,
        logs: LogBuffer,
        settings: Result<Settings>,
    ) -> Self {
        let tray = match Tray::new(ctx) {
            Ok(tray) => Some(tray),
            Err(e) => {
                tracing::warn!("no tray icon: {e:#}");
                None
            }
        };
        let (saved, notice) = match settings {
            Ok(settings) => (settings, None),
            Err(e) => (Settings::default(), Some(Notice::Failed(format!("{e:#}")))),
        };
        Self {
            status: controller.status(),
            config_path: controller.config_path().to_path_buf(),
            controller,
            logs,
            tray,
            form: saved.clone(),
            saved,
            show_passphrase: false,
            notice,
            quitting: false,
        }
    }

    fn handle_tray(&mut self, ctx: &egui::Context, snapshot: &Snapshot) {
        let Some(tray) = &self.tray else {
            return;
        };
        for action in tray.take_actions() {
            match action {
                Action::Open => show_window(ctx),
                Action::ToggleHotspot => self.toggle(&snapshot.phase),
                Action::Quit => self.begin_quit(ctx),
            }
        }
    }

    fn toggle(&mut self, phase: &Phase) {
        match phase {
            Phase::Stopped { .. } => self.controller.start(),
            Phase::Stopping => {}
            _ => self.controller.stop(),
        }
    }

    /// Stop the engine (the window stays up to show it) and close when done.
    fn begin_quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        self.controller.stop();
        show_window(ctx);
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if self.quitting {
            if !self.controller.is_active() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return;
        }
        if ctx.input(|input| input.viewport().close_requested()) {
            if self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                self.begin_quit(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
        }
    }

    fn header(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        ui.horizontal(|ui| {
            ui.heading("tetherlink");
            let (color, text) = match &snapshot.phase {
                Phase::Running => (GREEN, "Running".to_owned()),
                Phase::Stopped { error: Some(_) } => (RED, "Stopped (error)".to_owned()),
                Phase::Stopped { error: None } => (Color32::GRAY, "Stopped".to_owned()),
                Phase::Restarting { attempt, .. } => (AMBER, format!("Restarting ({attempt})")),
                other => (AMBER, other.label().to_owned()),
            };
            ui.label(RichText::new(text).color(color).strong());
            let layout = egui::Layout::right_to_left(egui::Align::Center);
            ui.with_layout(layout, |ui| self.start_stop_button(ui, &snapshot.phase));
        });
        if let Some(detail) = snapshot.phase.detail() {
            let active = snapshot.phase.is_active();
            let color = if active { AMBER } else { RED };
            ui.label(RichText::new(detail).color(color));
        }
    }

    fn start_stop_button(&mut self, ui: &mut egui::Ui, phase: &Phase) {
        match phase {
            Phase::Stopped { .. } => {
                if ui.button("Start").clicked() {
                    self.controller.start();
                }
            }
            Phase::Stopping => {
                ui.add_enabled(false, egui::Button::new("Stopping..."));
            }
            _ => {
                if ui.button("Stop").clicked() {
                    self.controller.stop();
                }
            }
        }
    }

    fn hotspot(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let running_name = snapshot.phase.is_active() && !snapshot.ssid.is_empty();
        let name = if running_name {
            &snapshot.ssid
        } else {
            &self.saved.ssid
        };
        egui::Grid::new("hotspot").num_columns(2).show(ui, |ui| {
            ui.label("Network name");
            ui.label(RichText::new(name).strong());
            ui.end_row();

            ui.label("Passphrase");
            ui.horizontal(|ui| {
                let shown = if self.show_passphrase {
                    self.saved.passphrase.clone()
                } else {
                    "*".repeat(self.saved.passphrase.chars().count().min(16))
                };
                ui.monospace(shown);
                if ui.small_button(show_label(self.show_passphrase)).clicked() {
                    self.show_passphrase = !self.show_passphrase;
                }
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(self.saved.passphrase.clone());
                }
            });
            ui.end_row();

            if let Some(gateway) = snapshot.gateway.filter(|_| snapshot.phase.is_active()) {
                ui.label("Gateway");
                ui.monospace(gateway.to_string());
                ui.end_row();
            }
        });
    }

    fn devices(&self, ui: &mut egui::Ui, snapshot: &Snapshot) {
        let totals = &snapshot.totals;
        ui.horizontal(|ui| {
            ui.heading("Devices");
            if snapshot.phase == Phase::Running {
                ui.weak(format!(
                    "{} connected, up {}, down {}, {} active flows",
                    totals.clients,
                    human_bytes(totals.up_bytes),
                    human_bytes(totals.down_bytes),
                    totals.active_flows
                ));
            }
        });
        if snapshot.clients.is_empty() {
            let text = if snapshot.phase == Phase::Running {
                "No devices connected yet."
            } else {
                "Start the hotspot to see connected devices."
            };
            ui.weak(text);
            return;
        }
        egui::Grid::new("devices")
            .striped(true)
            .num_columns(6)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                for title in ["IP", "MAC", "Hostname", "Up", "Down", "Flows"] {
                    ui.strong(title);
                }
                ui.end_row();
                for row in &snapshot.clients {
                    device_row(ui, row);
                }
            });
    }

    fn settings(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Settings")
            .default_open(false)
            .show(ui, |ui| self.settings_form(ui));
    }

    fn settings_form(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("settings").num_columns(2).show(ui, |ui| {
            ui.label("Network name");
            let ssid = egui::TextEdit::singleline(&mut self.form.ssid);
            ui.add(ssid.desired_width(240.0));
            ui.end_row();

            ui.label("Passphrase");
            let passphrase = egui::TextEdit::singleline(&mut self.form.passphrase);
            let passphrase = passphrase.password(!self.show_passphrase);
            ui.add(passphrase.desired_width(240.0));
            ui.end_row();

            ui.label("Capture mode");
            capture_picker(ui, &mut self.form.capture);
            ui.end_row();
        });
        let problem = self.form.validate().err().map(|e| format!("{e:#}"));
        if let Some(problem) = &problem {
            ui.label(RichText::new(problem).color(RED));
        }
        ui.horizontal(|ui| {
            let save = egui::Button::new("Save");
            if ui.add_enabled(problem.is_none(), save).clicked() {
                self.save();
            }
            if ui.button("Revert").clicked() {
                self.form = self.saved.clone();
                self.notice = None;
            }
        });
        match &self.notice {
            Some(Notice::Saved) => {
                ui.label("Saved. Changes apply the next time the hotspot starts.");
            }
            Some(Notice::Failed(error)) => {
                ui.label(RichText::new(error).color(RED));
            }
            None => {}
        }
        ui.weak(format!("Config file: {}", self.config_path.display()));
    }

    fn save(&mut self) {
        match self.form.save(&self.config_path) {
            Ok(()) => {
                self.saved = self.form.clone();
                self.notice = Some(Notice::Saved);
            }
            Err(e) => self.notice = Some(Notice::Failed(format!("{e:#}"))),
        }
    }

    fn log(&self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Log")
            .default_open(false)
            .show(ui, |ui| self.log_lines(ui));
    }

    fn log_lines(&self, ui: &mut egui::Ui) {
        let area = egui::ScrollArea::vertical().id_salt("log");
        area.max_height(220.0).stick_to_bottom(true).show(ui, |ui| {
            for line in self.logs.lines() {
                ui.monospace(line);
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snapshot = self.status.snapshot();
        self.handle_tray(ctx, &snapshot);
        self.handle_close(ctx);
        let snapshot = self.status.snapshot();
        if let Some(tray) = &mut self.tray {
            tray.show(&snapshot);
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            self.header(ui, &snapshot);
            ui.add_space(4.0);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.quitting {
                ui.label("Stopping the hotspot before quitting...");
                return;
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.hotspot(ui, &snapshot);
                ui.separator();
                self.devices(ui, &snapshot);
                ui.separator();
                self.settings(ui);
                self.log(ui);
            });
        });
        ctx.request_repaint_after(REFRESH);
    }
}

impl Drop for App {
    /// However the window ends, the hotspot is torn down first.
    fn drop(&mut self) {
        self.controller.stop_and_wait();
    }
}

fn show_window(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
}

fn show_label(shown: bool) -> &'static str {
    if shown {
        "Hide"
    } else {
        "Show"
    }
}

fn capture_label(mode: CaptureMode) -> &'static str {
    match mode {
        CaptureMode::Forward => "forward (default)",
        CaptureMode::Local => "local (no system setting changed)",
    }
}

fn capture_picker(ui: &mut egui::Ui, capture: &mut CaptureMode) {
    egui::ComboBox::from_id_salt("capture")
        .selected_text(capture_label(*capture))
        .show_ui(ui, |ui| {
            for mode in [CaptureMode::Forward, CaptureMode::Local] {
                ui.selectable_value(capture, mode, capture_label(mode));
            }
        });
}

fn device_row(ui: &mut egui::Ui, row: &ClientRow) {
    ui.monospace(row.ip.to_string());
    ui.monospace(row.mac.as_deref().unwrap_or("-"));
    ui.label(row.hostname.as_deref().unwrap_or("-"));
    ui.label(human_bytes(row.up_bytes));
    ui.label(human_bytes(row.down_bytes));
    ui.label(row.active_flows.to_string());
    ui.end_row();
}
