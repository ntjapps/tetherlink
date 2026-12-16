//! The window: state and Start/Stop in the header, the hotspot's name and
//! passphrase, the connected devices, the settings form (with the network
//! connection to share) and the log.
//!
//! `update` runs about once a second (and on every click or tray event). It
//! only reads the engine's `StatusHandle`; starting and stopping hand the work
//! to the engine thread and return at once. The tray's Start/Stop acts on the
//! controller by itself, so it works while this window is hidden.

use std::{
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use anyhow::Result;
use eframe::egui::{self, Color32, RichText};
use tetherlink::{
    config::{CaptureMode, HotspotBand, HotspotMethod},
    controller::Controller,
    logbuf::{self, LevelControl, LogBuffer},
    mobile_hotspot::{self, Candidate},
    settings::Settings,
    speed::{human_speed, SpeedMeter},
    status::{
        human_bytes, ClientRow, Phase, Snapshot, StatusHandle, UpstreamHealth, UpstreamStatus,
    },
};

use crate::{
    native::{self, Window},
    tray::{Request, Tray},
};

const REFRESH: Duration = Duration::from_secs(1);
/// While quitting: how often to look whether the engine has stopped.
const QUIT_POLL: Duration = Duration::from_millis(100);
/// How long Quit (and closing the window) waits for the engine to tear the
/// hotspot down before exiting anyway.
const STOP_WAIT: Duration = Duration::from_secs(10);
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
    log_level: LevelControl,
    config_path: PathBuf,
    /// None when Windows refused the tray icon: closing the window then quits.
    tray: Option<Tray>,
    /// The settings on disk, and the form being edited.
    saved: Settings,
    form: Settings,
    /// What the running hotspot was started with, which is not what `saved`
    /// says once changes were saved meanwhile. None while stopped.
    running_with: Option<Settings>,
    /// The form as last validated, and what that found: validating parses the
    /// whole config, so it is redone only when the form changes.
    checked: Settings,
    problem: Option<String>,
    show_passphrase: bool,
    notice: Option<Notice>,
    /// The PC's connected network connections, offered as what to share.
    connections: Vec<Candidate>,
    /// Reading the connections runs on its own thread (WinRT calls that
    /// may take a moment); its answer arrives here.
    connections_rx: Option<mpsc::Receiver<Result<Vec<Candidate>, String>>>,
    connections_error: Option<String>,
    /// Upload and download speed, from the byte counters of each refresh.
    speed: SpeedMeter,
    /// The log lines on screen, and how many had been logged by then.
    shown_log: Vec<String>,
    shown_log_pushed: u64,
    /// Set once Quit was chosen: the engine is stopping, then the window
    /// closes, at the latest at this time.
    quit_deadline: Option<Instant>,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        controller: Controller,
        logs: LogBuffer,
        log_level: LevelControl,
        settings: Result<Settings>,
    ) -> Self {
        let window = Window::of(cc);
        if let Some(window) = window {
            native::stop_engine_when_the_session_ends(window, controller.clone());
        }
        let tray = match Tray::new(&cc.egui_ctx, window, controller.clone()) {
            Ok(tray) => Some(tray),
            Err(e) => {
                tracing::warn!("no tray icon: {e:#}");
                None
            }
        };
        let (saved, mut notice) = match settings {
            Ok(settings) => (settings, None),
            Err(e) => (Settings::default(), Some(Notice::Failed(format!("{e:#}")))),
        };
        if notice.is_none() && !controller.config_path().exists() {
            notice = create_config(&saved, controller.config_path());
        }
        let mut app = Self {
            status: controller.status(),
            config_path: controller.config_path().to_path_buf(),
            controller,
            logs,
            log_level,
            tray,
            form: saved.clone(),
            running_with: None,
            problem: problem_of(&saved),
            checked: saved.clone(),
            saved,
            show_passphrase: false,
            notice,
            shown_log: Vec::new(),
            shown_log_pushed: 0,
            quit_deadline: None,
            connections: Vec::new(),
            connections_rx: None,
            connections_error: None,
            speed: SpeedMeter::default(),
        };
        app.refresh_connections();
        app
    }

    /// Read the PC's network connections again, in the background.
    fn refresh_connections(&mut self) {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("connections".into())
            .spawn(move || {
                let read = mobile_hotspot::connections().map_err(|e| format!("{e:#}"));
                let _ = tx.send(read);
            });
        match spawned {
            Ok(_) => self.connections_rx = Some(rx),
            Err(e) => self.connections_error = Some(e.to_string()),
        }
    }

    /// Take the connections read in the background, once they are there.
    fn poll_connections(&mut self) {
        let Some(rx) = &self.connections_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(all)) => {
                self.connections = all.into_iter().filter(Candidate::connected).collect();
                self.connections_error = None;
                self.connections_rx = None;
            }
            Ok(Err(e)) => {
                self.connections_error = Some(e);
                self.connections_rx = None;
            }
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => self.connections_rx = None,
        }
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        let Some(tray) = &self.tray else {
            return;
        };
        for request in tray.take_requests() {
            match request {
                Request::Open => show_window(ctx),
                Request::Quit => self.begin_quit(ctx),
            }
        }
    }

    /// Remember what a run was started with, from when it is first seen until
    /// it has stopped. The engine reads the config file as it starts, so that
    /// is where to look (the file only lacks when the engine could not have
    /// started).
    fn track_run(&mut self, phase: &Phase) {
        if !phase.is_active() {
            self.running_with = None;
        } else if self.running_with.is_none() {
            let loaded = if self.config_path.is_file() {
                Settings::load(&self.config_path).ok()
            } else {
                None
            };
            self.running_with = Some(loaded.unwrap_or_else(|| self.saved.clone()));
        }
    }

    /// True if the running hotspot was started with other settings than the
    /// ones saved now.
    fn saved_since_start(&self) -> bool {
        match &self.running_with {
            Some(run) => *run != self.saved,
            None => false,
        }
    }

    /// Stop the engine (the window stays up to show it) and close when done.
    fn begin_quit(&mut self, ctx: &egui::Context) {
        let deadline = Instant::now() + STOP_WAIT;
        self.quit_deadline.get_or_insert(deadline);
        self.controller.stop();
        show_window(ctx);
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if let Some(deadline) = self.quit_deadline {
            if !self.controller.is_active() || Instant::now() >= deadline {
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
        if snapshot.phase == Phase::Running {
            if let Some(upstream) = &snapshot.upstream {
                upstream_line(ui, upstream);
            }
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
        // While it runs: what it was started with, not what was saved since.
        let (ssid, passphrase) = {
            let shown = self.running_with.as_ref().unwrap_or(&self.saved);
            (shown.ssid.clone(), shown.passphrase.clone())
        };
        let running_name = snapshot.phase.is_active() && !snapshot.ssid.is_empty();
        let name = if running_name {
            snapshot.ssid.clone()
        } else {
            ssid
        };
        egui::Grid::new("hotspot").num_columns(2).show(ui, |ui| {
            ui.label("Network name");
            ui.label(RichText::new(name).strong());
            ui.end_row();

            ui.label("Passphrase");
            ui.horizontal(|ui| {
                if passphrase.is_empty() {
                    ui.weak("not set");
                    return;
                }
                let shown = if self.show_passphrase {
                    passphrase.clone()
                } else {
                    "*".repeat(passphrase.chars().count().min(16))
                };
                ui.monospace(shown);
                if ui.small_button(show_label(self.show_passphrase)).clicked() {
                    self.show_passphrase = !self.show_passphrase;
                }
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(passphrase.clone());
                }
            });
            ui.end_row();

            if let Some(gateway) = snapshot.gateway.filter(|_| snapshot.phase.is_active()) {
                ui.label("Gateway");
                ui.monospace(gateway.to_string());
                ui.end_row();
            }
        });
        if self.saved_since_start() {
            ui.weak("Saved changes apply the next time the hotspot starts.");
        }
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
        if snapshot.phase == Phase::Running {
            let (now, peak) = (self.speed.total(), self.speed.peak());
            ui.horizontal(|ui| {
                ui.label("Download");
                ui.label(RichText::new(human_speed(now.down)).strong().color(GREEN));
                ui.add_space(12.0);
                ui.label("Upload");
                ui.label(RichText::new(human_speed(now.up)).strong().color(AMBER));
                ui.add_space(12.0);
                ui.weak(format!(
                    "peak {} down, {} up",
                    human_speed(peak.down),
                    human_speed(peak.up)
                ));
            });
        }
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
            .num_columns(9)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                let titles = [
                    "IP",
                    "MAC",
                    "Hostname",
                    "Download",
                    "Upload",
                    "Total down",
                    "Total up",
                    "Flows",
                    "Last seen",
                ];
                for title in titles {
                    ui.strong(title);
                }
                ui.end_row();
                for row in &snapshot.clients {
                    device_row(ui, row, &self.speed);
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

            ui.label("Hotspot method");
            method_picker(ui, &mut self.form.method);
            ui.end_row();

            ui.label("Wi-Fi band");
            band_picker(ui, &mut self.form.band);
            ui.end_row();

            ui.label("Capture mode");
            capture_picker(ui, &mut self.form.capture);
            ui.end_row();

            ui.label("Shared connection");
            ui.horizontal(|ui| {
                share_picker(ui, &mut self.form.share_from, &self.connections);
                let reading = self.connections_rx.is_some();
                let refresh = egui::Button::new(if reading { "Reading..." } else { "Refresh" });
                if ui.add_enabled(!reading, refresh).clicked() {
                    self.refresh_connections();
                }
            });
            ui.end_row();
        });
        if let Some(error) = &self.connections_error {
            ui.label(RichText::new(format!("Network connections not read: {error}")).color(AMBER));
        }
        ui.weak(BAND_HINT);
        if let Some(hint) = share_hint(&self.form, &self.connections) {
            ui.weak(hint);
        }
        if self.form != self.checked {
            self.checked = self.form.clone();
            self.problem = problem_of(&self.form);
        }
        if let Some(problem) = &self.problem {
            ui.label(RichText::new(problem).color(RED));
        }
        ui.horizontal(|ui| {
            let save = egui::Button::new("Save");
            if ui.add_enabled(self.problem.is_none(), save).clicked() {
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

    fn log(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Log")
            .default_open(false)
            .show(ui, |ui| self.log_lines(ui));
    }

    fn log_lines(&mut self, ui: &mut egui::Ui) {
        // Copy the lines only when there are new ones.
        let pushed = self.logs.pushed();
        if pushed != self.shown_log_pushed {
            self.shown_log = self.logs.lines();
            self.shown_log_pushed = pushed;
        }
        ui.horizontal(|ui| {
            ui.label("Level");
            self.level_picker(ui);
            ui.weak(format!("{} lines", self.shown_log.len()));
            if ui
                .small_button("Copy all")
                .on_hover_text("Copy every log line shown, with the version, to the clipboard")
                .clicked()
            {
                let header = format!("tetherlink {}", tetherlink::version::display());
                ui.ctx().copy_text(self.logs.text(&header));
            }
        });
        // Only the rows in view are laid out: the log keeps thousands of
        // lines at debug level.
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
        let area = egui::ScrollArea::vertical().id_salt("log");
        area.max_height(220.0).stick_to_bottom(true).show_rows(
            ui,
            row_height,
            self.shown_log.len(),
            |ui, rows| {
                for line in &self.shown_log[rows] {
                    ui.monospace(line.as_str());
                }
            },
        );
    }

    fn level_picker(&mut self, ui: &mut egui::Ui) {
        let current = self.log_level.current();
        let selected = current.map_or("RUST_LOG", logbuf::Level::label);
        let mut chosen = None;
        egui::ComboBox::from_id_salt("log_level")
            .selected_text(selected)
            .show_ui(ui, |ui| {
                for level in logbuf::Level::ALL {
                    if ui
                        .selectable_label(current == Some(level), level.label())
                        .clicked()
                    {
                        chosen = Some(level);
                    }
                }
            })
            .response
            .on_hover_text(
                "Debug also logs every failed connection and DNS query; use it to find why \
                 something does not work, then switch back to Info",
            );
        if let Some(level) = chosen.filter(|&level| Some(level) != current) {
            match self.log_level.set(level) {
                Ok(()) => tracing::info!("log level set to {}", level.label()),
                Err(e) => tracing::warn!("could not change the log level: {e}"),
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_tray(ctx);
        self.poll_connections();
        self.handle_close(ctx);
        let snapshot = self.status.snapshot();
        self.track_run(&snapshot.phase);
        self.speed.update(&snapshot, Instant::now());
        if let Some(tray) = &mut self.tray {
            tray.show(&snapshot);
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            self.header(ui, &snapshot);
            ui.add_space(4.0);
        });
        egui::TopBottomPanel::bottom("footer").show(ctx, |ui| {
            ui.add_space(2.0);
            ui.weak(format!("tetherlink {}", tetherlink::version::display()));
            ui.add_space(2.0);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.quit_deadline.is_some() {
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
        let wait = if self.quit_deadline.is_some() {
            QUIT_POLL
        } else {
            REFRESH
        };
        ctx.request_repaint_after(wait);
    }
}

impl Drop for App {
    /// However the window ends, the hotspot is torn down first (for as long as
    /// Quit allows, at most).
    fn drop(&mut self) {
        let wait = self
            .quit_deadline
            .map_or(STOP_WAIT, |at| at.saturating_duration_since(Instant::now()));
        self.controller.stop_and_wait(wait);
    }
}

/// A first run has no config file: write the one the window shows.
fn create_config(settings: &Settings, path: &Path) -> Option<Notice> {
    match settings.save(path) {
        Ok(()) => {
            tracing::info!("created {}", path.display());
            None
        }
        Err(e) => Some(Notice::Failed(format!("{e:#}"))),
    }
}

/// Why the settings would be refused, if they would.
fn problem_of(settings: &Settings) -> Option<String> {
    settings.validate().err().map(|e| format!("{e:#}"))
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

fn method_label(method: HotspotMethod) -> &'static str {
    match method {
        HotspotMethod::MobileHotspot => "Mobile Hotspot (default)",
        HotspotMethod::WifiDirect => "Wi-Fi Direct",
    }
}

fn method_picker(ui: &mut egui::Ui, method: &mut HotspotMethod) {
    egui::ComboBox::from_id_salt("method")
        .selected_text(method_label(*method))
        .show_ui(ui, |ui| {
            for choice in [HotspotMethod::MobileHotspot, HotspotMethod::WifiDirect] {
                ui.selectable_value(method, choice, method_label(choice));
            }
        });
}

const BAND_HINT: &str =
    "Wi-Fi band applies to Mobile Hotspot only. 2.4 GHz is the most compatible; \
     5 GHz is faster but may conflict when this PC is itself connected on another 5 GHz channel.";

fn band_label(band: HotspotBand) -> &'static str {
    match band {
        HotspotBand::Auto => "Automatic",
        HotspotBand::Ghz2_4 => "2.4 GHz",
        HotspotBand::Ghz5 => "5 GHz",
        HotspotBand::Ghz6 => "6 GHz",
    }
}

fn band_picker(ui: &mut egui::Ui, band: &mut HotspotBand) {
    egui::ComboBox::from_id_salt("band")
        .selected_text(band_label(*band))
        .show_ui(ui, |ui| {
            for choice in HotspotBand::ALL {
                ui.selectable_value(band, choice, band_label(choice));
            }
        });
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

const AUTOMATIC_SHARE: &str = "Automatic (Windows' internet connection)";

/// How a connection is listed in the picker.
fn connection_label(connection: &Candidate) -> String {
    if connection.is_internet {
        format!("{} (internet)", connection.name)
    } else {
        connection.name.clone()
    }
}

/// The connection to share: automatic, or one of the PC's connections. A
/// saved choice that is not connected now stays selectable.
fn share_picker(ui: &mut egui::Ui, share_from: &mut Option<String>, connections: &[Candidate]) {
    let find = |name: &str| {
        connections
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    };
    let selected = match share_from.as_deref() {
        None => AUTOMATIC_SHARE.to_owned(),
        Some(name) => {
            find(name).map_or_else(|| format!("{name} (not connected)"), connection_label)
        }
    };
    egui::ComboBox::from_id_salt("share_from")
        .selected_text(selected)
        .width(280.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(share_from, None, AUTOMATIC_SHARE);
            if let Some(name) = share_from.clone().filter(|name| find(name).is_none()) {
                let label = format!("{name} (not connected)");
                ui.selectable_value(share_from, Some(name), label);
            }
            for connection in connections {
                let choice = Some(connection.name.clone());
                ui.selectable_value(share_from, choice, connection_label(connection));
            }
        });
}

/// What to know about the chosen connection, if anything.
fn share_hint(form: &Settings, connections: &[Candidate]) -> Option<&'static str> {
    let name = form.share_from.as_deref()?;
    let connection = connections
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(name))?;
    (form.method == HotspotMethod::MobileHotspot && !connection.can_tether()).then_some(
        "Windows cannot share this connection itself: Mobile Hotspot runs on another one, \
         and the devices' traffic still leaves through this one.",
    )
}

/// How long ago a device was last heard from: "now" while it is talking, then
/// "idle 75 s" or "idle 2 min" until it drops off the list.
fn last_seen_label(row: &ClientRow) -> String {
    match row.idle_secs {
        0..=9 => "now".to_owned(),
        s if !row.is_idle() => format!("{s} s ago"),
        s if s < 120 => format!("idle {s} s"),
        s => format!("idle {} min", s / 60),
    }
}

/// Where the devices' traffic leaves through, and a warning when that does not
/// work: a shared connection that is down, or connections that keep failing.
fn upstream_line(ui: &mut egui::Ui, upstream: &UpstreamStatus) {
    match &upstream.health {
        UpstreamHealth::Healthy => {
            ui.weak(format!("Upstream: {}", upstream.description));
        }
        UpstreamHealth::NotConnected(why) => {
            let text = format!(
                "Upstream not connected: {why}. Devices have no internet until it is back."
            );
            ui.label(RichText::new(text).color(RED));
        }
        UpstreamHealth::Failing(error) => {
            let text = format!("Upstream errors ({}): {error}", upstream.description);
            ui.label(RichText::new(text).color(AMBER));
        }
    }
}

fn device_row(ui: &mut egui::Ui, row: &ClientRow, speed: &SpeedMeter) {
    let current = speed.client(row.ip);
    // A device that has gone quiet is greyed out until it leaves the list.
    let tint = |text: String| {
        let text = RichText::new(text);
        if row.is_idle() {
            text.weak()
        } else {
            text
        }
    };
    ui.label(tint(row.ip.to_string()).monospace());
    ui.label(tint(row.mac.as_deref().unwrap_or("-").to_owned()).monospace());
    ui.label(tint(row.hostname.as_deref().unwrap_or("-").to_owned()));
    ui.label(tint(human_speed(current.down)));
    ui.label(tint(human_speed(current.up)));
    ui.label(tint(human_bytes(row.up_bytes)));
    ui.label(tint(human_bytes(row.down_bytes)));
    ui.label(tint(row.active_flows.to_string()));
    ui.label(tint(last_seen_label(row)));
    ui.end_row();
}
