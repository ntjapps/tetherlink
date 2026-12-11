//! A read-only view of the running engine for front ends such as the GUI.
//!
//! `start` writes into a [`StatusHandle`] (phase, hotspot name, gateway, the
//! lease book and a live source of per-client traffic); a front end keeps a
//! clone of the handle and calls [`StatusHandle::snapshot`] whenever it wants
//! to draw. Everything behind the handle is a short critical section on one
//! mutex, so polling it once a second costs nothing. The passphrase is never
//! stored here.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::{Arc, Mutex, MutexGuard},
};

use crate::dhcp::{self, Lease};

/// Byte counts as shown in the devices table, e.g. `1.5 MB`.
pub use crate::relay::human_bytes;

/// A client counts as connected while its byte counters moved within this many
/// seconds (or it was given a lease during the run, see `Totals`).
const ACTIVE_WITHIN_SECS: u64 = 60;

/// Where the engine is in its life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Not running; `error` says why the last run ended, if it failed.
    Stopped { error: Option<String> },
    /// Bringing up the first hotspot session.
    Starting,
    /// Hotspot up and relaying.
    Running,
    /// The hotspot or capture failed and a new session is being built.
    Restarting { attempt: u32, reason: String },
    /// A stop was requested and the session is being torn down.
    Stopping,
}

impl Default for Phase {
    fn default() -> Self {
        Phase::Stopped { error: None }
    }
}

impl Phase {
    /// One word for a header or a tray tooltip.
    pub fn label(&self) -> &'static str {
        match self {
            Phase::Stopped { .. } => "Stopped",
            Phase::Starting => "Starting",
            Phase::Running => "Running",
            Phase::Restarting { .. } => "Restarting",
            Phase::Stopping => "Stopping",
        }
    }

    /// True for every phase but `Stopped`.
    pub fn is_active(&self) -> bool {
        !matches!(self, Phase::Stopped { .. })
    }

    /// The error text of a failed run, or the reason of a restart.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Phase::Stopped { error } => error.as_deref(),
            Phase::Restarting { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

/// Live counters of one client, as the relay keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub ip: Ipv4Addr,
    /// From the client toward the internet.
    pub up_bytes: u64,
    /// From the internet to the client.
    pub down_bytes: u64,
    /// Flows opened since the session began.
    pub flows: u64,
    /// Flows open right now.
    pub active_flows: usize,
}

/// What the relay offers while a session runs.
pub trait TrafficSource: Send + Sync {
    fn traffic(&self) -> Vec<Traffic>;
}

/// One device in the devices table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    pub ip: Ipv4Addr,
    /// Known from the DHCP lease (not with `dhcp.mode = "windows"`).
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub active_flows: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    /// Devices in use: with traffic in the last minute, or holding a lease
    /// that was granted or renewed during this run and has not expired.
    pub clients: usize,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub active_flows: u64,
}

/// A consistent copy of everything a front end shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub phase: Phase,
    /// The hotspot name of the current or last run (empty before the first).
    pub ssid: String,
    pub gateway: Option<Ipv4Addr>,
    /// Devices, by address; empty unless the phase is `Running`.
    pub clients: Vec<ClientRow>,
    pub totals: Totals,
}

impl Snapshot {
    /// Text for the tray icon's tooltip.
    pub fn tooltip(&self) -> String {
        match &self.phase {
            Phase::Running => {
                let n = self.totals.clients;
                let devices = if n == 1 { "device" } else { "devices" };
                format!("tetherlink: running, {n} {devices}")
            }
            Phase::Stopped { error: Some(_) } => "tetherlink: stopped (error)".to_owned(),
            other => format!("tetherlink: {}", other.label().to_lowercase()),
        }
    }
}

#[derive(Default)]
struct State {
    phase: Phase,
    ssid: String,
    gateway: Option<Ipv4Addr>,
    leases: Vec<Lease>,
    /// False until the lease book has been reported once in this run: that
    /// first report is what an earlier run left behind.
    leases_known: bool,
    /// Clients given or renewed a lease during this run.
    leased: BTreeSet<Ipv4Addr>,
    activity: BTreeMap<Ipv4Addr, Activity>,
    traffic: Option<Arc<dyn TrafficSource>>,
}

/// When a client's byte counters last moved.
struct Activity {
    bytes: u64,
    at: u64,
}

/// Shared status of one engine. Cloning shares it.
#[derive(Clone, Default)]
pub struct StatusHandle {
    state: Arc<Mutex<State>>,
}

impl StatusHandle {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn phase(&self) -> Phase {
        self.lock().phase.clone()
    }

    /// Move to `phase`. A stop in progress is only ever left for `Stopped`:
    /// the engine's own progress reports must not undo it.
    pub fn set_phase(&self, phase: Phase) {
        let mut state = self.lock();
        let stopping = state.phase == Phase::Stopping;
        if !stopping || matches!(phase, Phase::Stopped { .. }) {
            state.phase = phase;
        }
    }

    /// Show `Stopping` unless the engine has stopped already.
    pub fn mark_stopping(&self) {
        let mut state = self.lock();
        if state.phase.is_active() {
            state.phase = Phase::Stopping;
        }
    }

    /// A run begins: remember what it is called, forget the previous one.
    /// A stop requested meanwhile stays requested.
    pub(crate) fn begin(&self, ssid: &str, gateway: Ipv4Addr) {
        let state = &mut *self.lock();
        if state.phase != Phase::Stopping {
            state.phase = Phase::Starting;
        }
        state.ssid = ssid.to_owned();
        state.gateway = Some(gateway);
        state.leases.clear();
        state.leases_known = false;
        state.leased.clear();
        state.activity.clear();
        state.traffic = None;
    }

    /// The lease book changed (called with every change).
    pub(crate) fn set_leases(&self, leases: &[Lease]) {
        let state = &mut *self.lock();
        if state.leases_known {
            for lease in leases {
                if !state.leases.contains(lease) {
                    state.leased.insert(lease.ip);
                }
            }
        }
        state.leases_known = true;
        state.leases = leases.to_vec();
    }

    /// Make the relay's counters readable until the guard is dropped, which
    /// must happen before the relay goes away.
    pub(crate) fn attach_traffic(&self, source: Arc<dyn TrafficSource>) -> TrafficGuard {
        self.lock().traffic = Some(source);
        TrafficGuard(self.clone())
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_at(dhcp::now_secs())
    }

    fn snapshot_at(&self, now: u64) -> Snapshot {
        let state = &mut *self.lock();
        let mut snapshot = Snapshot {
            phase: state.phase.clone(),
            ssid: state.ssid.clone(),
            gateway: state.gateway,
            ..Snapshot::default()
        };
        if state.phase != Phase::Running {
            return snapshot;
        }
        let traffic = match &state.traffic {
            Some(source) => source.traffic(),
            None => Vec::new(),
        };
        for t in &traffic {
            let bytes = t.up_bytes.saturating_add(t.down_bytes);
            let seen = state
                .activity
                .entry(t.ip)
                .or_insert(Activity { bytes, at: now });
            if seen.bytes != bytes {
                *seen = Activity { bytes, at: now };
            }
        }
        let clients = rows(&traffic, &state.leases, now);
        let in_use = |row: &ClientRow| {
            let moved = state
                .activity
                .get(&row.ip)
                .is_some_and(|a| now.saturating_sub(a.at) < ACTIVE_WITHIN_SECS);
            // A row has a MAC only while its lease is active.
            moved || (row.mac.is_some() && state.leased.contains(&row.ip))
        };
        snapshot.totals = Totals {
            clients: clients.iter().filter(|c| in_use(c)).count(),
            up_bytes: clients.iter().map(|c| c.up_bytes).sum(),
            down_bytes: clients.iter().map(|c| c.down_bytes).sum(),
            active_flows: clients.iter().map(|c| c.active_flows as u64).sum(),
        };
        snapshot.clients = clients;
        snapshot
    }
}

/// Detaches the traffic source when dropped.
pub(crate) struct TrafficGuard(StatusHandle);

impl Drop for TrafficGuard {
    fn drop(&mut self) {
        self.0.lock().traffic = None;
    }
}

/// Devices seen by the relay joined with the active leases: a device with a
/// lease but no traffic yet is listed too.
fn rows(traffic: &[Traffic], leases: &[Lease], now: u64) -> Vec<ClientRow> {
    let mut rows: BTreeMap<Ipv4Addr, ClientRow> = BTreeMap::new();
    for t in traffic {
        rows.insert(
            t.ip,
            ClientRow {
                ip: t.ip,
                mac: None,
                hostname: None,
                up_bytes: t.up_bytes,
                down_bytes: t.down_bytes,
                active_flows: t.active_flows,
            },
        );
    }
    for lease in leases.iter().filter(|l| l.expires > now) {
        let row = rows.entry(lease.ip).or_insert_with(|| ClientRow {
            ip: lease.ip,
            mac: None,
            hostname: None,
            up_bytes: 0,
            down_bytes: 0,
            active_flows: 0,
        });
        row.mac = Some(lease.mac.to_string());
        row.hostname.clone_from(&lease.hostname);
    }
    rows.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::Mac;

    const NOW: u64 = 1_000;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 137, last)
    }

    fn lease(last: u8, host: Option<&str>, expires: u64) -> Lease {
        Lease {
            key: format!("k{last}"),
            mac: Mac([2, 0, 0, 0, 0, last]),
            ip: ip(last),
            hostname: host.map(str::to_owned),
            expires,
        }
    }

    fn traffic(last: u8, up: u64, down: u64, active: usize) -> Traffic {
        Traffic {
            ip: ip(last),
            up_bytes: up,
            down_bytes: down,
            flows: 5,
            active_flows: active,
        }
    }

    struct Fixed(Vec<Traffic>);

    impl TrafficSource for Fixed {
        fn traffic(&self) -> Vec<Traffic> {
            self.0.clone()
        }
    }

    /// A traffic source the test can change.
    struct Mutable(Mutex<Vec<Traffic>>);

    impl Mutable {
        fn new(traffic: Vec<Traffic>) -> Self {
            Self(Mutex::new(traffic))
        }

        fn set(&self, traffic: Vec<Traffic>) {
            *self.0.lock().unwrap() = traffic;
        }
    }

    impl TrafficSource for Mutable {
        fn traffic(&self) -> Vec<Traffic> {
            self.0.lock().unwrap().clone()
        }
    }

    fn running(status: &StatusHandle, source: Vec<Traffic>) -> TrafficGuard {
        status.begin("net", ip(1));
        status.set_phase(Phase::Running);
        status.attach_traffic(Arc::new(Fixed(source)))
    }

    #[test]
    fn a_fresh_handle_is_stopped_without_error() {
        let snapshot = StatusHandle::default().snapshot_at(NOW);
        assert_eq!(snapshot.phase, Phase::Stopped { error: None });
        assert!(!snapshot.phase.is_active());
        assert!(snapshot.clients.is_empty());
        assert_eq!(snapshot.totals, Totals::default());
        assert_eq!(snapshot.tooltip(), "tetherlink: stopped");
    }

    #[test]
    fn begin_records_the_hotspot_and_forgets_the_last_run() {
        let status = StatusHandle::default();
        status.set_leases(&[lease(10, None, NOW + 60)]);
        status.begin("my-net", ip(1));
        let snapshot = status.snapshot_at(NOW);
        assert_eq!(snapshot.phase, Phase::Starting);
        assert_eq!(snapshot.ssid, "my-net");
        assert_eq!(snapshot.gateway, Some(ip(1)));
        assert!(snapshot.phase.is_active());
        assert!(status.lock().leases.is_empty());
    }

    #[test]
    fn clients_combine_traffic_with_active_leases() {
        let status = StatusHandle::default();
        let source = vec![traffic(20, 100, 2000, 3), traffic(30, 1, 2, 0)];
        let _guard = running(&status, source);
        status.set_leases(&[
            lease(20, Some("tablet"), NOW + 60),
            lease(30, None, NOW), // expired: its traffic is shown, its lease is not
            lease(11, Some("idle-phone"), NOW + 60),
        ]);
        let snapshot = status.snapshot_at(NOW);
        let ips: Vec<_> = snapshot.clients.iter().map(|c| c.ip).collect();
        assert_eq!(ips, [ip(11), ip(20), ip(30)]);
        let tablet = &snapshot.clients[1];
        assert_eq!(tablet.mac.as_deref(), Some("02:00:00:00:00:14"));
        assert_eq!(tablet.hostname.as_deref(), Some("tablet"));
        assert_eq!((tablet.up_bytes, tablet.down_bytes), (100, 2000));
        assert_eq!(tablet.active_flows, 3);
        let idle = &snapshot.clients[0];
        assert_eq!(idle.up_bytes + idle.down_bytes, 0);
        assert_eq!(idle.active_flows, 0);
        assert_eq!(idle.hostname.as_deref(), Some("idle-phone"));
        assert_eq!(snapshot.clients[2].mac, None);
        // The idle phone's lease dates from before this run: it is listed, but
        // not counted as connected.
        let expected = Totals {
            clients: 2,
            up_bytes: 101,
            down_bytes: 2002,
            active_flows: 3,
        };
        assert_eq!(snapshot.totals, expected);
        assert_eq!(snapshot.tooltip(), "tetherlink: running, 2 devices");
    }

    fn connected(status: &StatusHandle, now: u64) -> usize {
        status.snapshot_at(now).totals.clients
    }

    #[test]
    fn a_client_is_connected_while_its_traffic_moves() {
        let status = StatusHandle::default();
        status.begin("net", ip(1));
        status.set_phase(Phase::Running);
        let source = Arc::new(Mutable::new(vec![traffic(20, 10, 10, 1)]));
        let _guard = status.attach_traffic(source.clone());
        assert_eq!(connected(&status, NOW), 1);
        // Counters standing still for a minute: no longer connected.
        assert_eq!(connected(&status, NOW + ACTIVE_WITHIN_SECS - 1), 1);
        assert_eq!(connected(&status, NOW + ACTIVE_WITHIN_SECS), 0);
        // But it is still listed, and counted again once bytes move.
        assert_eq!(status.snapshot_at(NOW + 100).clients.len(), 1);
        source.set(vec![traffic(20, 11, 10, 1)]);
        assert_eq!(connected(&status, NOW + 100), 1);
    }

    #[test]
    fn a_lease_granted_in_this_run_counts_until_it_expires() {
        let status = StatusHandle::default();
        let _guard = running(&status, Vec::new());
        // What the previous run left: listed, not connected.
        status.set_leases(&[lease(10, None, NOW + 600)]);
        assert_eq!(connected(&status, NOW), 0);
        // A new client and a renewal of the old one.
        let renewed = lease(10, None, NOW + 1200);
        status.set_leases(&[renewed, lease(11, Some("phone"), NOW + 900)]);
        assert_eq!(connected(&status, NOW + 500), 2);
        // The renewed one has run out; the other stays.
        assert_eq!(connected(&status, NOW + 1200), 0);
        assert_eq!(connected(&status, NOW + 899), 2);
    }

    #[test]
    fn begin_forgets_who_was_connected() {
        let status = StatusHandle::default();
        let guard = running(&status, vec![traffic(20, 1, 1, 0)]);
        status.set_leases(&[]);
        status.set_leases(&[lease(11, None, NOW + 60)]);
        assert_eq!(connected(&status, NOW), 2);
        drop(guard);
        let _guard = running(&status, Vec::new());
        status.set_leases(&[lease(11, None, NOW + 60)]);
        assert_eq!(connected(&status, NOW), 0);
    }

    #[test]
    fn clients_are_listed_only_while_running() {
        let status = StatusHandle::default();
        let _guard = running(&status, vec![traffic(20, 1, 1, 1)]);
        assert_eq!(status.snapshot_at(NOW).clients.len(), 1);
        status.set_phase(Phase::Restarting {
            attempt: 1,
            reason: "adapter gone".into(),
        });
        let snapshot = status.snapshot_at(NOW);
        assert!(snapshot.clients.is_empty());
        assert_eq!(snapshot.phase.detail(), Some("adapter gone"));
        assert_eq!(snapshot.tooltip(), "tetherlink: restarting");
    }

    #[test]
    fn dropping_the_guard_detaches_the_traffic_source() {
        let status = StatusHandle::default();
        let guard = running(&status, vec![traffic(20, 1, 1, 1)]);
        let source = status.lock().traffic.clone().unwrap();
        assert_eq!(Arc::strong_count(&source), 2);
        drop(guard);
        assert_eq!(Arc::strong_count(&source), 1);
        assert!(status.snapshot_at(NOW).clients.is_empty());
    }

    #[test]
    fn a_stopped_run_keeps_its_error_text() {
        let status = StatusHandle::default();
        status.set_phase(Phase::Stopped {
            error: Some("adapter did not come up".into()),
        });
        let snapshot = status.snapshot_at(NOW);
        assert_eq!(snapshot.phase.detail(), Some("adapter did not come up"));
        assert_eq!(snapshot.tooltip(), "tetherlink: stopped (error)");
    }

    #[test]
    fn tooltip_uses_the_singular_for_one_device() {
        let snapshot = Snapshot {
            phase: Phase::Running,
            totals: Totals {
                clients: 1,
                ..Totals::default()
            },
            ..Snapshot::default()
        };
        assert_eq!(snapshot.tooltip(), "tetherlink: running, 1 device");
    }

    #[test]
    fn mark_stopping_leaves_a_stopped_engine_alone() {
        let status = StatusHandle::default();
        status.mark_stopping();
        assert_eq!(status.phase(), Phase::Stopped { error: None });
        status.set_phase(Phase::Running);
        status.mark_stopping();
        assert_eq!(status.phase(), Phase::Stopping);
    }

    #[test]
    fn a_stop_in_progress_is_only_left_for_stopped() {
        let status = StatusHandle::default();
        status.set_phase(Phase::Running);
        status.mark_stopping();
        status.set_phase(Phase::Running);
        assert_eq!(status.phase(), Phase::Stopping);
        status.set_phase(Phase::Restarting {
            attempt: 1,
            reason: "late".into(),
        });
        assert_eq!(status.phase(), Phase::Stopping);
        status.set_phase(Phase::Starting);
        assert_eq!(status.phase(), Phase::Stopping);
        let stopped = Phase::Stopped {
            error: Some("boom".into()),
        };
        status.set_phase(stopped.clone());
        assert_eq!(status.phase(), stopped);
        // From there a new run can begin again.
        status.set_phase(Phase::Starting);
        assert_eq!(status.phase(), Phase::Starting);
    }

    #[test]
    fn begin_does_not_undo_a_stop_that_was_asked_for() {
        let status = StatusHandle::default();
        status.set_phase(Phase::Starting);
        status.mark_stopping();
        status.begin("net", ip(1));
        assert_eq!(status.phase(), Phase::Stopping);
        assert_eq!(status.snapshot_at(NOW).ssid, "net");
    }

    #[test]
    fn clones_share_one_state() {
        let a = StatusHandle::default();
        let b = a.clone();
        a.set_phase(Phase::Stopping);
        assert_eq!(b.phase(), Phase::Stopping);
    }
}
