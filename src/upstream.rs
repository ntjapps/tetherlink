//! The upstream: the network connection the relay's own sockets leave through,
//! kept up to date while the relay runs.
//!
//! With `hotspot.share_from` the traffic is tied to one connection (see
//! `egress`): its interface index and IPv4 address. Both change under a running
//! relay (Wi-Fi reconnects and roams, a new DHCP lease, sleep and resume, the
//! adapter coming back with another index), and a socket bound to an address
//! the PC no longer has fails every time. So the egress is not resolved once:
//! a resolver reads it again every `REFRESH_INTERVAL`, and at once (at most
//! every `MIN_FORCED_INTERVAL`) when an upstream error says the route is gone.
//!
//! The shared connection being down is a state of its own, not an error:
//! the relay waits for it (logging once per change) and fails connects fast
//! meanwhile, it never falls back to another network the user did not choose.
//! Without `share_from` the OS routing decides; the upstream then only tracks
//! the route for display, and for the DNS servers and the PC's own addresses
//! that go with it.
//!
//! Upstream failures are counted, summarised in a rate-limited WARN, and
//! turned into a health value the GUI shows.

use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpStream, UdpSocket},
    sync::Notify,
    time::{interval_at, MissedTickBehavior},
};
use tracing::{debug, info, warn};

use crate::{
    egress::{self, Egress},
    relay::Counter,
    status::{UpstreamHealth, UpstreamStatus},
};

/// How often the upstream is read from the system again.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);
/// A refresh asked for by a failing connection is skipped if one ran more
/// recently than this.
const MIN_FORCED_INTERVAL: Duration = Duration::from_secs(5);
/// The WARN about one kind of failure is logged at most this often.
const WARN_INTERVAL: Duration = Duration::from_secs(30);
/// Failures in a row (no success in between) before the upstream is reported
/// as failing: one slow or dead destination is not an upstream problem.
const FAILING_AFTER: u32 = 3;
/// A failing upstream is reported as such for this long after the last failure.
const FAILING_WINDOW: Duration = Duration::from_secs(60);

/// What the system says the upstream is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// No connection was chosen: Windows' routing decides. The interface and
    /// address its default route uses now, if known, are for display only.
    Automatic(Option<Egress>),
    /// The chosen connection, with its interface and address now.
    Connected(Egress),
    /// The chosen connection is not usable now (gone, down, no IPv4 address).
    Unavailable(String),
}

/// One reading of the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub lookup: Lookup,
    /// Addresses of this PC's interfaces other than the hotspot's, when they
    /// could be read.
    pub own: Option<HashSet<Ipv4Addr>>,
}

/// Reads the system. `None` when it could not be read: nothing changes then.
pub type Resolver = Box<dyn Fn() -> Option<Resolved> + Send + Sync>;

/// How the state moved when a reading was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    /// Another interface or address, both usable.
    Moved {
        from: Lookup,
        to: Lookup,
    },
    /// The chosen connection stopped being usable (only the first time).
    Lost(String),
    /// The chosen connection is usable again.
    Recovered(Lookup),
}

/// What an upstream operation was doing when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Failure {
    /// Forwarding a client's DNS query (every server failed).
    Dns,
    /// Opening a UDP socket for a client.
    UdpOpen,
    /// Connecting to a destination for a client.
    TcpConnect,
}

impl Failure {
    fn what(self) -> &'static str {
        match self {
            Failure::Dns => "forwarding a DNS query",
            Failure::UdpOpen => "opening a UDP socket",
            Failure::TcpConnect => "connecting to a destination",
        }
    }
}

/// Counts of upstream failures, shown in the periodic `details:` line.
#[derive(Debug, Default)]
pub struct Failures {
    /// DNS queries no server answered.
    pub dns: Counter,
    /// UDP sockets that could not be bound to the upstream.
    pub udp_open: Counter,
    /// Connects that hit the timeout (also counted in `tcp_connect_failed`).
    pub connect_timeout: Counter,
    /// Operations refused because the shared connection is not connected.
    pub unavailable: Counter,
}

/// This PC's own addresses, readable cheaply from every packet and replaced as
/// they change.
#[derive(Debug, Clone, Default)]
pub struct OwnAddrs(Arc<RwLock<HashSet<Ipv4Addr>>>);

impl OwnAddrs {
    #[cfg(test)]
    pub fn new(addrs: HashSet<Ipv4Addr>) -> Self {
        Self(Arc::new(RwLock::new(addrs)))
    }

    pub fn contains(&self, ip: &Ipv4Addr) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(ip)
    }

    fn replace(&self, addrs: HashSet<Ipv4Addr>) -> bool {
        let mut own = self.0.write().unwrap_or_else(|e| e.into_inner());
        let changed = *own != addrs;
        *own = addrs;
        changed
    }
}

#[derive(Debug, Default)]
struct WarnState {
    last: Option<Instant>,
    /// Failures of this kind since the last warning that were not logged.
    suppressed: u64,
}

pub struct Upstream {
    /// The chosen connection's name; None: automatic.
    name: Option<String>,
    resolver: Resolver,
    lookup: RwLock<Lookup>,
    own: OwnAddrs,
    /// Bumped whenever the lookup changes, so readers of derived data (the DNS
    /// servers) know to read it again.
    generation: AtomicU64,
    wake: Notify,
    last_forced: Mutex<Option<Instant>>,
    refreshing: AtomicBool,
    consecutive_faults: AtomicU32,
    last_fault: Mutex<Option<(Instant, String)>>,
    warnings: Mutex<HashMap<Failure, WarnState>>,
    pub failures: Arc<Failures>,
}

impl Upstream {
    /// An upstream starting from `initial`. `name` is the shared connection's
    /// name, None for automatic.
    pub fn new(
        name: Option<String>,
        initial: Resolved,
        own: OwnAddrs,
        resolver: Resolver,
    ) -> Arc<Self> {
        if let Some(addrs) = initial.own {
            own.replace(addrs);
        }
        Arc::new(Self {
            name,
            resolver,
            lookup: RwLock::new(initial.lookup),
            own,
            generation: AtomicU64::new(0),
            wake: Notify::new(),
            last_forced: Mutex::new(None),
            refreshing: AtomicBool::new(false),
            consecutive_faults: AtomicU32::new(0),
            last_fault: Mutex::new(None),
            warnings: Mutex::new(HashMap::new()),
            failures: Arc::new(Failures::default()),
        })
    }

    /// An upstream that never changes (tests, and anything with no system to
    /// read): `egress` or automatic routing.
    pub fn fixed(egress: Option<Egress>) -> Arc<Self> {
        let lookup = match egress {
            Some(egress) => Lookup::Connected(egress),
            None => Lookup::Automatic(None),
        };
        let name = egress.map(|e| format!("if {}", e.if_index));
        Self::new(
            name,
            Resolved { lookup, own: None },
            OwnAddrs::default(),
            Box::new(|| None),
        )
    }

    pub fn own_addrs(&self) -> OwnAddrs {
        self.own.clone()
    }

    pub fn current(&self) -> Lookup {
        self.lookup
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Changes whenever the upstream does.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// The interface of the chosen connection, for picking its DNS servers.
    pub fn preferred_interface(&self) -> Option<u32> {
        match self.current() {
            Lookup::Connected(egress) => Some(egress.if_index),
            _ => None,
        }
    }

    /// Where a new socket is to leave from: `Ok(None)` lets the routing
    /// decide, an error says the shared connection is not connected.
    pub fn egress(&self) -> io::Result<Option<Egress>> {
        match &*self.lookup.read().unwrap_or_else(|e| e.into_inner()) {
            Lookup::Automatic(_) => Ok(None),
            Lookup::Connected(egress) => Ok(Some(*egress)),
            Lookup::Unavailable(reason) => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("{} is not connected: {reason}", self.connection_name()),
            )),
        }
    }

    fn connection_name(&self) -> String {
        match &self.name {
            Some(name) => format!("shared connection \"{name}\""),
            None => "the upstream connection".to_owned(),
        }
    }

    /// `automatic, 192.168.1.5, if 7`: the upstream for the periodic log line
    /// and the GUI.
    pub fn describe(&self) -> String {
        describe(self.name.as_deref(), &self.current())
    }

    /// A socket of this PC connected to `dst` through the upstream.
    pub async fn connect_tcp(&self, dst: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
        let result = match self.egress() {
            Ok(egress) => egress::connect_tcp(egress, dst, limit).await,
            Err(e) => Err(e),
        };
        match &result {
            Ok(_) => self.note_ok(),
            Err(e) => self.note_failure(Failure::TcpConnect, e),
        }
        result
    }

    /// An unconnected UDP socket through the upstream, for a client.
    pub fn bind_udp(&self) -> io::Result<UdpSocket> {
        let result = self
            .egress()
            .and_then(|egress| egress::bind_udp(egress, false));
        match &result {
            Ok(_) => self.note_ok(),
            Err(e) => self.note_failure(Failure::UdpOpen, e),
        }
        result
    }

    /// Something worked through the upstream.
    pub fn note_ok(&self) {
        // Not stored when already zero: the hot path touches no shared line.
        if self.consecutive_faults.load(Ordering::Relaxed) != 0 {
            self.consecutive_faults.store(0, Ordering::Relaxed);
        }
    }

    /// An operation failed. Counts it, warns (rate limited), remembers it for
    /// the health and, if the error says the route may be gone, asks for the
    /// upstream to be read again.
    pub fn note_failure(&self, kind: Failure, error: &io::Error) {
        self.note_failure_at(Instant::now(), kind, error);
    }

    fn note_failure_at(&self, now: Instant, kind: Failure, error: &io::Error) {
        let waiting = error.kind() == io::ErrorKind::NotConnected;
        match kind {
            Failure::Dns => self.failures.dns.bump(),
            Failure::UdpOpen if !waiting => self.failures.udp_open.bump(),
            Failure::TcpConnect if error.kind() == io::ErrorKind::TimedOut => {
                self.failures.connect_timeout.bump();
            }
            _ => {}
        }
        if waiting {
            // The state change was logged when it happened.
            self.failures.unavailable.bump();
            self.request_refresh_at(now);
            return;
        }
        if kind != Failure::Dns && !is_upstream_fault(error) {
            // The destination refused or reset: not the upstream's doing.
            return;
        }
        self.consecutive_faults.fetch_add(1, Ordering::Relaxed);
        *self.last_fault.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((now, format!("{}: {error}", kind.what())));
        if let Some(suppressed) = self.warning_due(kind, now) {
            let more = if suppressed > 0 {
                format!(" ({suppressed} more of this kind since the last warning)")
            } else {
                String::new()
            };
            warn!(
                "{} failed: {error}{more}; upstream: {}",
                kind.what(),
                self.describe()
            );
        }
        if needs_refresh(error) {
            self.request_refresh_at(now);
        }
    }

    /// Whether a warning for `kind` is due at `now`; if so, how many were
    /// held back since the previous one.
    fn warning_due(&self, kind: Failure, now: Instant) -> Option<u64> {
        let mut warnings = self.warnings.lock().unwrap_or_else(|e| e.into_inner());
        let state = warnings.entry(kind).or_default();
        if state
            .last
            .is_none_or(|at| now.duration_since(at) >= WARN_INTERVAL)
        {
            state.last = Some(now);
            Some(std::mem::take(&mut state.suppressed))
        } else {
            state.suppressed += 1;
            None
        }
    }

    /// Ask the watcher to read the system now (rate limited).
    fn request_refresh_at(&self, now: Instant) {
        let mut last = self.last_forced.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|at| now.duration_since(at) >= MIN_FORCED_INTERVAL) {
            *last = Some(now);
            self.wake.notify_one();
        }
    }

    pub fn health(&self) -> UpstreamHealth {
        self.health_at(Instant::now())
    }

    fn health_at(&self, now: Instant) -> UpstreamHealth {
        if let Lookup::Unavailable(reason) = self.current() {
            return UpstreamHealth::NotConnected(format!(
                "{} is not connected: {reason}",
                self.connection_name()
            ));
        }
        let failing = self.consecutive_faults.load(Ordering::Relaxed) >= FAILING_AFTER;
        let last = self.last_fault.lock().unwrap_or_else(|e| e.into_inner());
        match &*last {
            Some((at, what)) if failing && now.duration_since(*at) < FAILING_WINDOW => {
                UpstreamHealth::Failing(what.clone())
            }
            _ => UpstreamHealth::Healthy,
        }
    }

    pub fn status(&self) -> UpstreamStatus {
        UpstreamStatus {
            description: self.describe(),
            health: self.health(),
        }
    }

    /// Apply a reading of the system and say how the state moved.
    pub(crate) fn apply(&self, resolved: Resolved) -> Change {
        if let Some(addrs) = resolved.own {
            if self.own.replace(addrs) {
                self.generation.fetch_add(1, Ordering::Relaxed);
            }
        }
        let new = resolved.lookup;
        let mut state = self.lookup.write().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::replace(&mut *state, new.clone());
        let change = match (&old, &new) {
            (Lookup::Unavailable(_), Lookup::Unavailable(_)) => Change::Unchanged,
            (_, Lookup::Unavailable(reason)) => Change::Lost(reason.clone()),
            (Lookup::Unavailable(_), _) => Change::Recovered(new),
            (a, b) if a == b => Change::Unchanged,
            _ => Change::Moved { from: old, to: new },
        };
        if change != Change::Unchanged {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        change
    }

    /// Read the system now (off the async threads) and log what changed.
    pub async fn refresh(self: &Arc<Self>) {
        if self.refreshing.swap(true, Ordering::Acquire) {
            return;
        }
        let this = self.clone();
        let read = tokio::task::spawn_blocking(move || (this.resolver)()).await;
        self.refreshing.store(false, Ordering::Release);
        match read {
            Ok(Some(resolved)) => self.log_change(self.apply(resolved)),
            Ok(None) => debug!("the upstream could not be read from the system"),
            Err(e) => warn!("reading the upstream failed: {e}"),
        }
    }

    fn log_change(&self, change: Change) {
        let name = self.name.as_deref();
        match change {
            Change::Unchanged => {}
            Change::Moved { from, to } => info!(
                "upstream changed: {} -> {}",
                describe(name, &from),
                describe(name, &to)
            ),
            Change::Lost(reason) => warn!(
                "{} is not connected ({reason}); waiting for it. Clients have no internet \
                 until it is back; tetherlink does not switch to another connection",
                self.connection_name()
            ),
            Change::Recovered(to) => info!(
                "{} is connected again: {}",
                self.connection_name(),
                describe(name, &to)
            ),
        }
    }

    /// Keeps the upstream current until dropped (run it as a task): reads the
    /// system every `REFRESH_INTERVAL` and whenever a failure asks for it.
    pub async fn watch(self: Arc<Self>) {
        let mut tick = interval_at(
            tokio::time::Instant::now() + REFRESH_INTERVAL,
            REFRESH_INTERVAL,
        );
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.wake.notified() => {}
            }
            self.refresh().await;
        }
    }

    /// Log the starting state: info when usable, a warning when the chosen
    /// connection is not connected yet.
    pub fn log_initial(&self) {
        match self.current() {
            Lookup::Unavailable(reason) => self.log_change(Change::Lost(reason)),
            lookup => info!(
                "clients' traffic leaves through: {}",
                describe(self.name.as_deref(), &lookup)
            ),
        }
    }
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("name", &self.name)
            .field("lookup", &self.current())
            .finish_non_exhaustive()
    }
}

fn describe(name: Option<&str>, lookup: &Lookup) -> String {
    let label = name.unwrap_or("automatic");
    match lookup {
        Lookup::Automatic(Some(e)) | Lookup::Connected(e) => {
            format!("{label}, {}, if {}", e.addr, e.if_index)
        }
        Lookup::Automatic(None) => format!("{label}, route unknown"),
        Lookup::Unavailable(reason) => format!("{label}, not connected ({reason})"),
    }
}

/// Whether an error says the route or address the sockets were set up with
/// may no longer exist, so the upstream should be read again at once. A
/// timeout counts: a socket pinned to a dead interface just goes silent.
pub fn needs_refresh(error: &io::Error) -> bool {
    use io::ErrorKind::{
        AddrNotAvailable, HostUnreachable, InvalidInput, NetworkDown, NetworkUnreachable, TimedOut,
    };
    matches!(
        error.kind(),
        AddrNotAvailable
            | NetworkDown
            | NetworkUnreachable
            | HostUnreachable
            | TimedOut
            | InvalidInput
    )
}

/// Whether a connect or bind error points at the upstream rather than at the
/// destination (which refusing or resetting is its own business).
pub fn is_upstream_fault(error: &io::Error) -> bool {
    needs_refresh(error)
        || matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied
                | io::ErrorKind::NotConnected
                | io::ErrorKind::AddrInUse
        )
}

#[cfg(test)]
mod tests {
    use io::ErrorKind;

    use super::*;

    fn egress(index: u32, last: u8) -> Egress {
        Egress {
            if_index: index,
            addr: Ipv4Addr::new(192, 168, 1, last),
        }
    }

    fn resolved(lookup: Lookup) -> Resolved {
        Resolved { lookup, own: None }
    }

    fn shared(initial: Lookup) -> Arc<Upstream> {
        Upstream::new(
            Some("Home Wi-Fi".into()),
            resolved(initial),
            OwnAddrs::default(),
            Box::new(|| None),
        )
    }

    fn err(kind: ErrorKind) -> io::Error {
        io::Error::from(kind)
    }

    #[test]
    fn a_new_address_is_used_for_new_sockets() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        assert_eq!(up.egress().unwrap(), Some(egress(7, 50)));
        let before = up.generation();
        let change = up.apply(resolved(Lookup::Connected(egress(9, 61))));
        assert_eq!(
            change,
            Change::Moved {
                from: Lookup::Connected(egress(7, 50)),
                to: Lookup::Connected(egress(9, 61)),
            }
        );
        assert_eq!(up.egress().unwrap(), Some(egress(9, 61)));
        assert_eq!(up.preferred_interface(), Some(9));
        assert_ne!(up.generation(), before);
        // The same reading again changes nothing.
        let now = up.generation();
        assert_eq!(
            up.apply(resolved(Lookup::Connected(egress(9, 61)))),
            Change::Unchanged
        );
        assert_eq!(up.generation(), now);
    }

    #[test]
    fn a_disconnected_connection_is_reported_once_and_recovers() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        let gone = |why: &str| resolved(Lookup::Unavailable(why.into()));
        assert_eq!(
            up.apply(gone("no IPv4 address")),
            Change::Lost("no IPv4 address".into())
        );
        // Still down, even for another reason: no second report.
        assert_eq!(up.apply(gone("adapter not found")), Change::Unchanged);
        assert_eq!(up.apply(gone("adapter not found")), Change::Unchanged);
        // Connects fail fast and say why; nothing falls back to the routing.
        let e = up.egress().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotConnected);
        assert!(e.to_string().contains("Home Wi-Fi"), "{e}");
        assert_eq!(up.preferred_interface(), None);
        match up.health() {
            UpstreamHealth::NotConnected(text) => assert!(text.contains("Home Wi-Fi"), "{text}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            up.apply(resolved(Lookup::Connected(egress(7, 77)))),
            Change::Recovered(Lookup::Connected(egress(7, 77)))
        );
        assert_eq!(up.egress().unwrap(), Some(egress(7, 77)));
        assert_eq!(up.health(), UpstreamHealth::Healthy);
    }

    #[test]
    fn automatic_mode_follows_the_route_but_never_refuses() {
        let up = Upstream::new(
            None,
            resolved(Lookup::Automatic(None)),
            OwnAddrs::default(),
            Box::new(|| None),
        );
        assert_eq!(up.describe(), "automatic, route unknown");
        let change = up.apply(resolved(Lookup::Automatic(Some(egress(4, 8)))));
        assert!(matches!(change, Change::Moved { .. }));
        assert_eq!(up.egress().unwrap(), None);
        assert_eq!(up.preferred_interface(), None);
        assert_eq!(up.describe(), "automatic, 192.168.1.8, if 4");
    }

    #[test]
    fn the_description_names_the_connection_address_and_interface() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        assert_eq!(up.describe(), "Home Wi-Fi, 192.168.1.50, if 7");
        up.apply(resolved(Lookup::Unavailable("no IPv4 address".into())));
        assert_eq!(up.describe(), "Home Wi-Fi, not connected (no IPv4 address)");
    }

    #[test]
    fn own_addresses_follow_the_readings() {
        let own = OwnAddrs::new(HashSet::from([Ipv4Addr::new(10, 0, 0, 5)]));
        let up = Upstream::new(
            None,
            resolved(Lookup::Automatic(None)),
            own.clone(),
            Box::new(|| None),
        );
        let new = Ipv4Addr::new(10, 0, 0, 9);
        assert!(!own.contains(&new));
        let before = up.generation();
        let change = up.apply(Resolved {
            lookup: Lookup::Automatic(None),
            own: Some(HashSet::from([new])),
        });
        assert_eq!(change, Change::Unchanged);
        assert!(own.contains(&new));
        assert!(!own.contains(&Ipv4Addr::new(10, 0, 0, 5)));
        assert_ne!(up.generation(), before, "readers of derived data re-read");
        // A reading that could not list the adapters leaves them alone.
        up.apply(resolved(Lookup::Automatic(None)));
        assert!(own.contains(&new));
    }

    #[test]
    fn only_route_errors_ask_for_an_immediate_refresh() {
        for kind in [
            ErrorKind::AddrNotAvailable,
            ErrorKind::NetworkDown,
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
            ErrorKind::TimedOut,
            ErrorKind::InvalidInput,
        ] {
            assert!(needs_refresh(&err(kind)), "{kind:?}");
            assert!(is_upstream_fault(&err(kind)), "{kind:?}");
        }
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::Other,
        ] {
            assert!(!needs_refresh(&err(kind)), "{kind:?}");
            assert!(!is_upstream_fault(&err(kind)), "{kind:?}");
        }
        // Not a route error, but still the upstream's fault.
        assert!(!needs_refresh(&err(ErrorKind::PermissionDenied)));
        assert!(is_upstream_fault(&err(ErrorKind::PermissionDenied)));
        assert!(is_upstream_fault(&err(ErrorKind::AddrInUse)));
    }

    #[tokio::test]
    async fn a_route_error_wakes_the_watcher_but_not_more_than_every_few_seconds() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        let t0 = Instant::now();
        let woken = |up: &Upstream| {
            use std::future::Future;
            let mut wake = std::pin::pin!(up.wake.notified());
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            wake.as_mut().poll(&mut cx).is_ready()
        };
        up.note_failure_at(t0, Failure::TcpConnect, &err(ErrorKind::AddrNotAvailable));
        assert!(woken(&up));
        // Within the minimum interval: no second wake-up.
        up.note_failure_at(
            t0 + Duration::from_secs(1),
            Failure::TcpConnect,
            &err(ErrorKind::AddrNotAvailable),
        );
        assert!(!woken(&up));
        up.note_failure_at(
            t0 + MIN_FORCED_INTERVAL,
            Failure::TcpConnect,
            &err(ErrorKind::NetworkUnreachable),
        );
        assert!(woken(&up));
        // A refused connection is the destination's business.
        up.note_failure_at(
            t0 + Duration::from_secs(60),
            Failure::TcpConnect,
            &err(ErrorKind::ConnectionRefused),
        );
        assert!(!woken(&up));
    }

    #[test]
    fn warnings_are_limited_per_kind_and_count_what_was_held_back() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        let t0 = Instant::now();
        assert_eq!(up.warning_due(Failure::Dns, t0), Some(0));
        assert_eq!(
            up.warning_due(Failure::Dns, t0 + Duration::from_secs(1)),
            None
        );
        assert_eq!(
            up.warning_due(Failure::Dns, t0 + Duration::from_secs(29)),
            None
        );
        // Another kind has its own allowance.
        assert_eq!(
            up.warning_due(Failure::UdpOpen, t0 + Duration::from_secs(2)),
            Some(0)
        );
        assert_eq!(up.warning_due(Failure::Dns, t0 + WARN_INTERVAL), Some(2));
        assert_eq!(up.warning_due(Failure::Dns, t0 + WARN_INTERVAL), None);
    }

    #[test]
    fn failures_are_counted_by_kind() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        up.note_failure(Failure::Dns, &err(ErrorKind::TimedOut));
        up.note_failure(Failure::UdpOpen, &err(ErrorKind::AddrNotAvailable));
        up.note_failure(Failure::TcpConnect, &err(ErrorKind::TimedOut));
        up.note_failure(Failure::TcpConnect, &err(ErrorKind::ConnectionRefused));
        let f = &up.failures;
        assert_eq!(f.dns.get(), 1);
        assert_eq!(f.udp_open.get(), 1);
        assert_eq!(f.connect_timeout.get(), 1, "a refusal is not a timeout");
        assert_eq!(f.unavailable.get(), 0);
        // Asking while the connection is down is counted apart, not as a bind failure.
        up.apply(resolved(Lookup::Unavailable("down".into())));
        let e = up.bind_udp().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotConnected);
        assert_eq!(f.unavailable.get(), 1);
        assert_eq!(f.udp_open.get(), 1);
    }

    #[test]
    fn repeated_failures_make_the_upstream_failing_until_something_works() {
        let up = shared(Lookup::Connected(egress(7, 50)));
        let t0 = Instant::now();
        let fail = |at| up.note_failure_at(at, Failure::Dns, &err(ErrorKind::TimedOut));
        fail(t0);
        fail(t0);
        assert_eq!(
            up.health_at(t0),
            UpstreamHealth::Healthy,
            "two are not enough"
        );
        fail(t0);
        match up.health_at(t0 + Duration::from_secs(1)) {
            UpstreamHealth::Failing(text) => assert!(text.contains("DNS"), "{text}"),
            other => panic!("{other:?}"),
        }
        // The report fades once the failures stop, and a success ends it.
        assert_eq!(up.health_at(t0 + FAILING_WINDOW), UpstreamHealth::Healthy);
        up.note_ok();
        assert_eq!(
            up.health_at(t0 + Duration::from_secs(1)),
            UpstreamHealth::Healthy
        );
        // Destinations that refuse never make the upstream look failing.
        for _ in 0..10 {
            up.note_failure_at(t0, Failure::TcpConnect, &err(ErrorKind::ConnectionRefused));
        }
        assert_eq!(up.health_at(t0), UpstreamHealth::Healthy);
    }

    #[tokio::test]
    async fn refresh_reads_the_system_and_applies_it() {
        let reading = Arc::new(Mutex::new(Some(resolved(Lookup::Connected(egress(7, 50))))));
        let source = reading.clone();
        let up = Upstream::new(
            Some("Home Wi-Fi".into()),
            resolved(Lookup::Connected(egress(7, 50))),
            OwnAddrs::default(),
            Box::new(move || source.lock().unwrap().clone()),
        );
        *reading.lock().unwrap() = Some(resolved(Lookup::Connected(egress(8, 51))));
        up.refresh().await;
        assert_eq!(up.egress().unwrap(), Some(egress(8, 51)));
        // The system cannot be read: nothing changes.
        *reading.lock().unwrap() = None;
        up.refresh().await;
        assert_eq!(up.egress().unwrap(), Some(egress(8, 51)));
        *reading.lock().unwrap() = Some(resolved(Lookup::Unavailable("down".into())));
        up.refresh().await;
        assert!(up.egress().is_err());
        assert!(matches!(up.health(), UpstreamHealth::NotConnected(_)));
    }

    #[tokio::test]
    async fn sockets_leave_through_the_current_address_after_a_change() {
        // The old address is no longer on this machine: binding to it fails.
        let gone = Egress {
            if_index: 1,
            addr: Ipv4Addr::new(203, 0, 113, 77),
        };
        let up = shared(Lookup::Connected(gone));
        let e = up.bind_udp().unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AddrNotAvailable);
        assert_eq!(up.failures.udp_open.get(), 1);
        // Once the system says the connection has another address, it works.
        let now = Egress {
            if_index: 1,
            addr: Ipv4Addr::LOCALHOST,
        };
        up.apply(resolved(Lookup::Connected(now)));
        let socket = up.bind_udp().unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }
}
