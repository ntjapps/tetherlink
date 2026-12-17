//! `tetherlink start`: bring up the hotspot, give its adapter the gateway
//! address and relay its clients' traffic until Ctrl+C.
//!
//! The same engine runs behind the GUI: `run_until` takes any future as the
//! stop request instead of the console signals, and reports its progress to a
//! `StatusHandle`.
//!
//! The work is split into sessions. A session is everything that depends on
//! one running access point: the publisher, the address on its adapter and the
//! packet capture with the relay (and, with `capture.mode = "forward"`, IP
//! forwarding on the hotspot interface). When Windows takes the access point
//! away or the capture dies, the session is torn down completely (forwarding
//! is restored, the capture stops, then the relay's tasks end, then the
//! address and the access point go) and a new one is built after a backoff.
//! The lease book outlives sessions.

use std::{
    collections::HashSet,
    convert::Infallible,
    future::Future,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tokio::time::{sleep, Instant};
use tracing::{debug, info, warn};

use crate::{
    config::{CaptureMode, Config, DhcpMode, HotspotMethod, Subnet},
    dhcp::{self, ClientFilter, Engine, Params, Pool},
    divert,
    dns::{self, Dns},
    egress::Egress,
    forwarding::{self, SystemInterfaces},
    hotspot::{Hotspot, RestartPolicy},
    instance::{self, Kind},
    mobile_hotspot::{self, Candidate},
    netif, radio,
    relay::{Relay, RelayConfig},
    status::{Phase, StatusHandle},
    upstream::{Lookup, OwnAddrs, Resolved, Upstream},
    version,
};

/// How long to wait for the hotspot's virtual adapter to come up.
const ADAPTER_TIMEOUT: Duration = Duration::from_secs(15);

/// `tetherlink start`: run until Ctrl+C, console close, logoff or shutdown.
pub fn run(config_path: &Path) -> Result<()> {
    let (cfg, lease_path, runtime, _instance) = prepare(config_path)?;
    let result = runtime.block_on(async {
        let mut signals = Shutdown::new()?;
        serve(&cfg, lease_path, signals.wait(), &StatusHandle::default()).await
    });
    // The binding above would drop the lock first; it must go last.
    drop(runtime);
    result
}

/// Run until `shutdown` completes (its output says why, for the log), with
/// the same cleanup as `run`. Progress and the outcome, an error included, are
/// also recorded in `status`; the final `Stopped` is set only once the runtime
/// and the single-run lock are gone, so a new run can follow at once. Blocks
/// the calling thread.
pub fn run_until(
    config_path: &Path,
    status: &StatusHandle,
    shutdown: impl Future<Output = &'static str>,
) -> Result<()> {
    status.set_phase(Phase::Starting);
    let result = {
        let (cfg, lease_path, runtime, _instance) = match prepare(config_path) {
            Ok(parts) => parts,
            Err(e) => {
                status.set_phase(Phase::Stopped {
                    error: Some(format!("{e:#}")),
                });
                return Err(e);
            }
        };
        let result = runtime.block_on(serve_inner(&cfg, lease_path, shutdown, status));
        // The binding above would drop the lock first; it must go last, and
        // before the final phase is reported.
        drop(runtime);
        result
    };
    finish(status, &result);
    result
}

/// Everything that can fail before the async part: the platform, elevation,
/// the single-run lock, the config and the runtime.
fn prepare(
    config_path: &Path,
) -> Result<(Config, PathBuf, tokio::runtime::Runtime, instance::Guard)> {
    if cfg!(not(windows)) {
        bail!("tetherlink runs on Windows only");
    }
    netif::ensure_elevated()?;
    let instance = instance::acquire(Kind::Engine)?;
    let cfg = Config::load(config_path)?;
    // Several threads: with one, the capture loop, the user-space stack and
    // every relayed connection shared a single core, and under load the
    // capture queue overflowed (packets lost, latency spikes in games).
    let workers = std::thread::available_parallelism()
        .map_or(2, usize::from)
        .clamp(2, 4);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("tetherlink-worker")
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    Ok((cfg, dhcp::lease_path(config_path), runtime, instance))
}

/// `serve_inner` plus the final phase: stopped, with the error if it failed.
async fn serve(
    cfg: &Config,
    lease_path: PathBuf,
    shutdown: impl Future<Output = &'static str>,
    status: &StatusHandle,
) -> Result<()> {
    let result = serve_inner(cfg, lease_path, shutdown, status).await;
    finish(status, &result);
    result
}

fn finish(status: &StatusHandle, result: &Result<()>) {
    status.set_phase(Phase::Stopped {
        error: result.as_ref().err().map(|e| format!("{e:#}")),
    });
}

async fn serve_inner(
    cfg: &Config,
    lease_path: PathBuf,
    shutdown: impl Future<Output = &'static str>,
    status: &StatusHandle,
) -> Result<()> {
    // `shutdown` is raced against the whole startup and run, so a stop request
    // at any point still unwinds through every cleanup guard.
    info!("tetherlink {} starting", version::display());

    // A run that was killed in forward mode may have left forwarding enabled.
    if let Err(e) = forwarding::recover(&SystemInterfaces, &forwarding::marker_path(&lease_path)) {
        warn!("could not restore IP forwarding left on by an earlier run: {e:#}");
    }
    // Likewise Wi-Fi power saving: put back whatever the setting is, even if
    // radio tuning is off now.
    if let Err(e) = radio::recover(&radio::SystemPower, &radio::marker_path(&lease_path)) {
        warn!("could not restore the Wi-Fi power saving left by an earlier run: {e:#}");
    }

    let subnet = cfg.network.subnet()?;
    status.begin(&cfg.hotspot.ssid, subnet.gateway());
    let mut engine = build_engine(cfg, subnet, &lease_path)?;
    let lease_status = status.clone();
    engine.observe_leases(move |leases| lease_status.set_leases(leases));

    if cfg.hotspot.method == HotspotMethod::MobileHotspot {
        info!(
            "hotspot.method is \"mobile-hotspot\": Windows' Internet Connection Sharing is \
             switched on for the hotspot by Mobile Hotspot and may still route the clients' \
             traffic; tetherlink relays it itself and drops every packet toward the clients \
             that it did not send"
        );
    }
    match cfg.dhcp.mode {
        DhcpMode::Tetherlink => {
            if netif::ics_service_running() {
                info!(
                    "the Internet Connection Sharing service is running; tetherlink answers \
                     DHCP itself, the requests are captured before the service sees them"
                );
            }
        }
        DhcpMode::Windows => {
            info!("dhcp.mode is \"windows\": addressing is left to Windows");
            if !cfg.clients.allow.is_empty() || !cfg.clients.block.is_empty() {
                warn!(
                    "clients.allow and clients.block are not enforced with dhcp.mode = \
                     \"windows\": tetherlink never sees the DHCP requests"
                );
            }
        }
    }

    let stop_requested = async {
        let reason = shutdown.await;
        // Still inside the race, so before the cleanup below starts.
        status.set_phase(Phase::Stopping);
        reason
    };
    let outcome = tokio::select! {
        biased;
        reason = stop_requested => {
            info!("{reason} received, shutting down");
            Ok(())
        }
        result = supervise(cfg, subnet, &mut engine, &lease_path, status) => result,
    };
    // Anything a failed save left behind.
    dhcp::save_if_changed(&mut engine, &lease_path, dhcp::now_secs());
    outcome
}

fn build_engine(cfg: &Config, subnet: Subnet, lease_path: &Path) -> Result<Engine> {
    let net = &cfg.network;
    let mut pool = Pool::new(
        net.dhcp_range_start,
        net.dhcp_range_end,
        subnet.gateway(),
        net.lease_hours,
    );
    match dhcp::load_leases(lease_path) {
        Ok(saved) => pool.restore(saved),
        Err(e) => warn!("ignoring unreadable lease file: {e:#}"),
    }
    let params = Params {
        server_ip: subnet.gateway(),
        mask: subnet.mask(),
        broadcast: subnet.broadcast(),
    };
    let filter = ClientFilter::new(cfg.clients.allow_macs()?, cfg.clients.block_macs()?);
    Ok(Engine::new(params, pool, filter))
}

/// Run sessions back to back. Returns only with an error: the first session
/// failing to come up (a configuration or environment problem, reported at
/// once), or too many consecutive failures later on.
async fn supervise(
    cfg: &Config,
    subnet: Subnet,
    engine: &mut Engine,
    lease_path: &Path,
    status: &StatusHandle,
) -> Result<()> {
    let mut policy = RestartPolicy::new();
    let mut ever_up = false;
    loop {
        let began = Instant::now();
        let mut up = false;
        let error = match session(cfg, subnet, engine, lease_path, status, &mut up).await {
            Err(error) => error,
            Ok(never) => match never {},
        };
        if !ever_up && !up {
            return Err(error);
        }
        ever_up = true;
        policy.session_ended(began.elapsed());
        warn!("hotspot session ended: {error:#}");
        let Some(delay) = policy.next_delay() else {
            return Err(error.context(format!(
                "giving up after {} consecutive failed restarts",
                policy.attempts()
            )));
        };
        warn!(
            attempt = policy.attempts(),
            "rebuilding the hotspot in {delay:?}"
        );
        status.set_phase(Phase::Restarting {
            attempt: policy.attempts(),
            reason: format!("{error:#}"),
        });
        sleep(delay).await;
    }
}

/// One access point from start to teardown. `up` is set once clients can be
/// served. Everything created here is dropped, in reverse order, on return or
/// cancellation.
async fn session(
    cfg: &Config,
    subnet: Subnet,
    engine: &mut Engine,
    lease_path: &Path,
    status: &StatusHandle,
    up: &mut bool,
) -> Result<Infallible> {
    let gateway = subnet.gateway();
    let adapters_before = netif::list_adapters()?;
    let mut hotspot = Hotspot::start(&cfg.hotspot).await?;

    // Mobile Hotspot gives its adapter 192.168.137.1 itself (and may reuse an
    // adapter from an earlier run): look for the adapter that holds the
    // gateway. A Wi-Fi Direct hotspot's adapter has no address yet.
    let expected = match cfg.hotspot.method {
        HotspotMethod::MobileHotspot => Some(gateway),
        HotspotMethod::WifiDirect => None,
    };
    let waiting = netif::wait_for_hotspot_adapter(&adapters_before, expected, ADAPTER_TIMEOUT);
    let adapter = waiting.await?;
    let luid = format!("{:#x}", adapter.luid);
    info!(
        if_index = adapter.if_index,
        %luid,
        name = %adapter.name,
        description = %adapter.description,
        "hotspot adapter found"
    );
    netif::warn_on_subnet_overlap(&adapter, subnet);
    // Removes the address again when the session ends.
    let _address = netif::assign_address(&adapter, gateway, subnet.prefix)?;

    let adapters_now = netif::list_adapters()?;
    let share_from = cfg.hotspot.share_from.clone();
    if let Some(name) = share_from.as_deref() {
        // A name that matches no connection is a configuration error, reported
        // at once. A connection that exists but is not connected is not: the
        // relay waits for it (see `upstream`).
        mobile_hotspot::find(&mobile_hotspot::connections()?, name)?;
    }
    let resolver = {
        let (name, hotspot) = (share_from.clone(), adapter.clone());
        move || read_upstream(name.as_deref(), &hotspot, gateway)
    };
    let initial = resolver().unwrap_or_else(|| Resolved {
        own: Some(own_addresses(&adapters_now, &adapter)),
        ..Resolved::of(match &share_from {
            Some(_) => Lookup::Unavailable("the network configuration could not be read".into()),
            None => Lookup::Automatic(None),
        })
    });
    let upstream = Upstream::new(share_from, initial, OwnAddrs::default(), Box::new(resolver));
    upstream.log_initial();
    let egress_guard = cfg.capture.ics_guard();
    let egress_ttl = egress_guard.then(netif::pc_default_ttl);
    match egress_ttl {
        Some(ttl) => info!(
            ttl,
            "egress guard on: Internet Connection Sharing's copies of the clients' packets \
             are kept from leaving this PC"
        ),
        None => debug!("egress guard off"),
    }
    let filters = divert::Filters::new(
        cfg.capture.mode,
        adapter.if_index,
        subnet,
        cfg.dhcp.mode,
        egress_ttl,
    );
    let (wire, capture) = divert::open(&filters, adapter.if_index)?;
    let dns = Arc::new(Dns::new(upstream.clone()));
    info!(
        servers = %dns.servers().iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        "DNS servers clients' queries are forwarded to"
    );
    // Declared after the address and the access point, so it is dropped before
    // them: the capture stops first. The traffic handle and forwarding below
    // are declared after it and so are dropped even earlier.
    let mut relay = Relay::new(
        wire,
        Some(capture),
        RelayConfig {
            gateway,
            subnet,
            dhcp: cfg.dhcp.mode,
            capture: cfg.capture.mode,
            egress_guard,
            udp_idle: Duration::from_secs(cfg.udp.idle_timeout_secs),
            upstream,
        },
        dns,
    )?;

    // Declared after the relay, so it is dropped before it: the status handle
    // lets go of the relay's counters first.
    let _traffic = status.attach_traffic(relay.traffic_source());

    // Declared after the relay, so it is dropped before it: forwarding is
    // restored first, then the capture stops. It is enabled only now that the
    // capture is running, so no forwarded packet can slip past it.
    let _forwarding = match cfg.capture.mode {
        CaptureMode::Local => {
            info!("capture mode \"local\": no system setting is changed");
            None
        }
        CaptureMode::Forward => {
            info!(
                "capture mode \"forward\": IP forwarding is enabled on the hotspot interface \
                 only and restored on exit; every forwarded packet is taken by tetherlink"
            );
            Some(forwarding::Guard::enable(
                SystemInterfaces,
                adapter.luid,
                adapter.if_index,
                &forwarding::marker_path(lease_path),
            )?)
        }
    };

    // Declared after forwarding, so it is dropped before it; everything here
    // goes before the hotspot stops. It never fails: what cannot be done is
    // logged and skipped.
    let _radio = cfg
        .radio
        .tune
        .then(|| radio::apply_system(&radio::marker_path(lease_path)));

    match cfg.dhcp.mode {
        DhcpMode::Tetherlink => info!(
            %gateway,
            first = %cfg.network.dhcp_range_start,
            last = %cfg.network.dhcp_range_end,
            "relay running with tetherlink DHCP, press Ctrl+C to stop"
        ),
        DhcpMode::Windows => info!(%gateway, "relay running, press Ctrl+C to stop"),
    }
    *up = true;
    status.set_phase(Phase::Running);

    tokio::select! {
        result = relay.run(engine, lease_path) => result,
        error = hotspot.down() => Err(error),
    }
}

/// Addresses of this PC's network interfaces other than the hotspot's: clients
/// are not relayed to them.
fn own_addresses(
    adapters: &[netif::AdapterInfo],
    hotspot: &netif::AdapterInfo,
) -> HashSet<Ipv4Addr> {
    adapters
        .iter()
        .filter(|a| a.luid != hotspot.luid)
        .flat_map(|a| a.ipv4.iter().map(|(addr, _)| *addr))
        .collect()
}

/// An address of an adapter fit to send from: the adapter is up, the address
/// is not link-local, unspecified or loopback, and it is not still tentative
/// or a duplicate.
fn usable_address(adapter: &netif::AdapterInfo) -> Option<Ipv4Addr> {
    if !adapter.oper_up {
        return None;
    }
    adapter.ipv4.iter().map(|(addr, _)| *addr).find(|addr| {
        !addr.is_link_local()
            && !addr.is_unspecified()
            && !addr.is_loopback()
            && !adapter.not_ready.contains(addr)
    })
}

/// The interface and address of the network connection named `name`, which
/// the relayed traffic is to leave through; the reason in words when it cannot
/// be used now.
fn shared_egress(
    name: &str,
    connections: &[Candidate],
    adapters: &[netif::AdapterInfo],
) -> std::result::Result<Egress, String> {
    let connection = mobile_hotspot::find(connections, name).map_err(|e| e.to_string())?;
    let adapter = connection
        .luid
        .and_then(|luid| adapters.iter().find(|a| a.luid == luid))
        .ok_or_else(|| {
            format!(
                "the network adapter of \"{}\" was not found",
                connection.name
            )
        })?;
    let addr = usable_address(adapter).ok_or_else(|| {
        format!(
            "\"{}\" has no IPv4 address (not connected, or still getting one)",
            connection.name
        )
    })?;
    Ok(Egress {
        if_index: adapter.if_index,
        addr,
    })
}

/// The interface and address the default route uses, for display and for
/// noticing that it moved; never the hotspot's own adapter.
fn route_egress(
    default_if: Option<u32>,
    adapters: &[netif::AdapterInfo],
    hotspot: &netif::AdapterInfo,
) -> Option<Egress> {
    let adapter = adapters
        .iter()
        .find(|a| Some(a.if_index) == default_if && a.luid != hotspot.luid)?;
    Some(Egress {
        if_index: adapter.if_index,
        addr: usable_address(adapter)?,
    })
}

/// What the system says the upstream is now (see `upstream`), read on a
/// blocking thread: the adapter list, with a shared connection only the name
/// to adapter mapping of its profile, and the DNS servers that go with the
/// result. None when the adapters cannot be read.
fn read_upstream(
    share_from: Option<&str>,
    hotspot: &netif::AdapterInfo,
    gateway: Ipv4Addr,
) -> Option<Resolved> {
    let adapters = netif::list_adapters().ok()?;
    let lookup = match share_from {
        Some(name) => {
            let connections = mobile_hotspot::connections_named(name).ok()?;
            match shared_egress(name, &connections, &adapters) {
                Ok(egress) => Lookup::Connected(egress),
                Err(reason) => Lookup::Unavailable(reason),
            }
        }
        None => Lookup::Automatic(route_egress(dns::default_route_if(), &adapters, hotspot)),
    };
    let preferred = match &lookup {
        Lookup::Connected(egress) => Some(egress.if_index),
        _ => None,
    };
    Some(Resolved {
        lookup,
        own: Some(own_addresses(&adapters, hotspot)),
        dns: Some(dns::system_servers(hotspot.if_index, gateway, preferred)),
    })
}

/// Everything that asks the process to stop.
#[cfg(windows)]
struct Shutdown {
    ctrl_c: tokio::signal::windows::CtrlC,
    ctrl_close: tokio::signal::windows::CtrlClose,
    ctrl_logoff: tokio::signal::windows::CtrlLogoff,
    ctrl_shutdown: tokio::signal::windows::CtrlShutdown,
}

#[cfg(windows)]
impl Shutdown {
    fn new() -> Result<Self> {
        use tokio::signal::windows;
        Ok(Self {
            ctrl_c: windows::ctrl_c().context("listening for Ctrl+C")?,
            ctrl_close: windows::ctrl_close().context("listening for console close")?,
            ctrl_logoff: windows::ctrl_logoff().context("listening for logoff")?,
            ctrl_shutdown: windows::ctrl_shutdown().context("listening for shutdown")?,
        })
    }

    /// Completes with a description of the request that arrived.
    async fn wait(&mut self) -> &'static str {
        tokio::select! {
            _ = self.ctrl_c.recv() => "Ctrl+C",
            _ = self.ctrl_close.recv() => "console close",
            _ = self.ctrl_logoff.recv() => "logoff",
            _ = self.ctrl_shutdown.recv() => "system shutdown",
        }
    }
}

#[cfg(not(windows))]
struct Shutdown;

#[cfg(not(windows))]
impl Shutdown {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn wait(&mut self) -> &'static str {
        let _ = tokio::signal::ctrl_c().await;
        "Ctrl+C"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netif::AdapterInfo;

    const CONFIG: &str = "[hotspot]\nssid = \"test-net\"\npassphrase = \"long-enough-pass\"\n";

    /// A lease path in a fresh directory (nothing is read from it besides
    /// the files the engine itself keeps there).
    fn lease_path(name: &str) -> PathBuf {
        let unique = format!("tetherlink-start-{name}-{}", std::process::id());
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        dhcp::lease_path(&dir.join("tetherlink.toml"))
    }

    fn adapter(luid: u64, addrs: &[[u8; 4]]) -> netif::AdapterInfo {
        netif::AdapterInfo {
            if_index: luid as u32,
            luid,
            name: format!("a{luid}"),
            description: String::new(),
            oper_up: true,
            ipv4: addrs.iter().map(|a| (Ipv4Addr::from(*a), 24)).collect(),
            not_ready: Vec::new(),
        }
    }

    fn connection(name: &str, luid: Option<u64>) -> Candidate {
        Candidate {
            name: name.into(),
            is_internet: false,
            level: mobile_hotspot::Level::Internet,
            tethering: mobile_hotspot::Tethering::Enabled,
            luid,
        }
    }

    #[test]
    fn the_shared_connection_is_found_by_name_through_its_adapter() {
        let adapters = [
            adapter(7, &[[169, 254, 3, 4], [192, 168, 1, 50]]),
            adapter(9, &[[10, 0, 0, 2]]),
            adapter(11, &[]),
        ];
        let connections = [
            connection("Home Wi-Fi", Some(7)),
            connection("Phone", Some(9)),
            connection("Cable", Some(11)),
            connection("Ghost", None),
        ];
        let egress = shared_egress("home wi-fi", &connections, &adapters).unwrap();
        assert_eq!(
            egress,
            Egress {
                if_index: 7,
                addr: Ipv4Addr::new(192, 168, 1, 50)
            }
        );
        assert_eq!(
            shared_egress("Phone", &connections, &adapters)
                .unwrap()
                .addr,
            Ipv4Addr::new(10, 0, 0, 2)
        );
        let err = shared_egress("Cable", &connections, &adapters).unwrap_err();
        assert!(err.contains("no IPv4 address"), "{err}");
        let err = shared_egress("Ghost", &connections, &adapters).unwrap_err();
        assert!(err.contains("adapter"), "{err}");
        let err = shared_egress("Cafe", &connections, &adapters).unwrap_err();
        assert!(err.contains("Home Wi-Fi, Phone"), "{err}");
    }

    #[test]
    fn a_reconnect_with_a_new_address_or_index_is_seen_by_the_next_reading() {
        let connections = [connection("Home Wi-Fi", Some(7))];
        let before = [adapter(7, &[[192, 168, 1, 50]])];
        let first = shared_egress("Home Wi-Fi", &connections, &before).unwrap();
        // New lease.
        let leased = [adapter(7, &[[192, 168, 1, 77]])];
        let second = shared_egress("Home Wi-Fi", &connections, &leased).unwrap();
        assert_eq!(second.addr, Ipv4Addr::new(192, 168, 1, 77));
        assert_eq!(second.if_index, first.if_index);
        // The adapter came back with another index and the profile followed it.
        let moved = [AdapterInfo {
            if_index: 12,
            ..adapter(7, &[[192, 168, 1, 77]])
        }];
        assert_eq!(
            shared_egress("Home Wi-Fi", &connections, &moved)
                .unwrap()
                .if_index,
            12
        );
        // Disconnected: the adapter has no address any more.
        let down = [adapter(7, &[])];
        assert!(shared_egress("Home Wi-Fi", &connections, &down).is_err());
        // Or it is down, or the new address is not usable yet.
        let mut off = adapter(7, &[[192, 168, 1, 77]]);
        off.oper_up = false;
        assert!(shared_egress("Home Wi-Fi", &connections, &[off]).is_err());
        let mut tentative = adapter(7, &[[192, 168, 1, 77]]);
        tentative.not_ready.push(Ipv4Addr::new(192, 168, 1, 77));
        let err = shared_egress("Home Wi-Fi", &connections, &[tentative]).unwrap_err();
        assert!(err.contains("no IPv4 address"), "{err}");
    }

    #[test]
    fn the_route_is_the_default_route_adapter_but_never_the_hotspot() {
        let hotspot = adapter(1, &[[192, 168, 137, 1]]);
        let adapters = [
            hotspot.clone(),
            adapter(2, &[[192, 168, 1, 50]]),
            adapter(3, &[[169, 254, 1, 1]]),
        ];
        let got = route_egress(Some(2), &adapters, &hotspot).unwrap();
        assert_eq!(got.addr, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(route_egress(Some(1), &adapters, &hotspot), None);
        assert_eq!(route_egress(Some(3), &adapters, &hotspot), None);
        assert_eq!(route_egress(None, &adapters, &hotspot), None);
    }

    #[test]
    fn own_addresses_exclude_the_hotspot_adapter() {
        let hotspot = adapter(1, &[[192, 168, 137, 1]]);
        let lan = adapter(2, &[[192, 168, 1, 50], [10, 0, 0, 5]]);
        let loopback = adapter(3, &[[127, 0, 0, 1]]);
        let all = [hotspot.clone(), lan, loopback];
        let own = own_addresses(&all, &hotspot);
        assert_eq!(own.len(), 3);
        assert!(own.contains(&Ipv4Addr::new(192, 168, 1, 50)));
        assert!(own.contains(&Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!own.contains(&Ipv4Addr::new(192, 168, 137, 1)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_stop_request_ends_the_run_cleanly() {
        let cfg = Config::parse(CONFIG).unwrap();
        let status = StatusHandle::default();
        let stop = async { "test stop" };
        let result = serve(&cfg, lease_path("stop"), stop, &status).await;
        result.unwrap();
        let snapshot = status.snapshot();
        assert_eq!(snapshot.phase, Phase::Stopped { error: None });
        assert_eq!(snapshot.ssid, "test-net");
        assert_eq!(snapshot.gateway, Some(Ipv4Addr::new(192, 168, 137, 1)));
    }

    /// Off Windows the hotspot cannot start, which is what the first session
    /// failing looks like: the run ends with the error, in the status too.
    #[cfg(not(windows))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_failing_first_session_ends_the_run_with_its_error() {
        let cfg = Config::parse(CONFIG).unwrap();
        let status = StatusHandle::default();
        let never = std::future::pending::<&'static str>();
        let result = serve(&cfg, lease_path("fail"), never, &status).await;
        let error = result.unwrap_err();
        assert!(format!("{error:#}").contains("Windows only"));
        let phase = status.phase();
        assert!(!phase.is_active(), "{phase:?}");
        assert!(phase.detail().is_some_and(|d| d.contains("Windows only")));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_stop_request_can_be_a_cancellation_token() {
        let cfg = Config::parse(CONFIG).unwrap();
        let status = StatusHandle::default();
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let stop = async move {
            token.cancelled().await;
            "token"
        };
        let result = serve(&cfg, lease_path("token"), stop, &status).await;
        result.unwrap();
        assert!(!status.phase().is_active());
    }
}
