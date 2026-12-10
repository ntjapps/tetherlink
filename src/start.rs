//! `tetherlink start`: bring up the hotspot, give its adapter the gateway
//! address and serve DHCP until Ctrl+C.
//!
//! The work is split into sessions. A session is everything that depends on
//! one running access point: the publisher, the address on its adapter, the
//! firewall rule and the DHCP socket. When Windows takes the access point away
//! or the DHCP socket dies, the session is torn down completely and a new one
//! is built after a backoff. The lease book outlives sessions.

use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tokio::time::{sleep, Instant};
use tracing::{info, warn};

use crate::{
    config::{Config, Subnet},
    dhcp::{self, ClientFilter, Engine, Params, Pool},
    firewall,
    hotspot::{Hotspot, RestartPolicy},
    netif,
};

/// How long to wait for the hotspot's virtual adapter to come up.
const ADAPTER_TIMEOUT: Duration = Duration::from_secs(15);

pub fn run(config_path: &Path) -> Result<()> {
    if cfg!(not(windows)) {
        bail!("tetherlink runs on Windows only");
    }
    netif::ensure_elevated()?;
    let cfg = Config::load(config_path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    runtime.block_on(serve(&cfg, dhcp::lease_path(config_path)))
}

async fn serve(cfg: &Config, lease_path: PathBuf) -> Result<()> {
    // Registered first and raced against the whole startup and run, so a stop
    // request at any point still unwinds through every cleanup guard.
    let mut shutdown = Shutdown::new()?;

    let subnet = cfg.network.subnet()?;
    let mut engine = build_engine(cfg, subnet, &lease_path)?;

    if netif::ics_service_running() {
        warn!(
            "the Internet Connection Sharing service is running; if it serves DHCP on the \
             hotspot, tetherlink leaves addressing to it"
        );
    }

    let outcome = tokio::select! {
        result = supervise(cfg, subnet, &mut engine, &lease_path) => result,
        reason = shutdown.wait() => {
            info!("{reason} received, shutting down");
            Ok(())
        }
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
) -> Result<()> {
    let mut policy = RestartPolicy::new();
    let mut ever_up = false;
    loop {
        let began = Instant::now();
        let mut up = false;
        let error = match session(cfg, subnet, engine, lease_path, &mut up).await {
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
    up: &mut bool,
) -> Result<Infallible> {
    let gateway = subnet.gateway();
    let adapters_before = netif::list_adapters()?;
    let mut hotspot = Hotspot::start(&cfg.hotspot.ssid, &cfg.hotspot.passphrase).await?;

    let adapter = netif::wait_for_hotspot_adapter(&adapters_before, ADAPTER_TIMEOUT).await?;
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

    let socket = match dhcp::bind(gateway).await {
        Ok(socket) => Some(socket),
        Err(e) if e.downcast_ref::<dhcp::PortInUse>().is_some() => {
            warn!(
                "{e:#}; Windows is already giving out addresses on this hotspot, so \
                 tetherlink leaves DHCP to it (the client list and allow/block need \
                 tetherlink's own DHCP, which comes with packet capture)"
            );
            None
        }
        Err(e) => return Err(e),
    };

    // Removed again when the session ends. Without it the firewall may drop
    // the clients' DHCP broadcasts, so a failure is worth a warning only: the
    // server still runs where a rule already exists or the firewall is off.
    let _firewall = match &socket {
        Some(_) => match firewall::allow_dhcp() {
            Ok(rule) => Some(rule),
            Err(e) => {
                warn!("could not add the firewall rule for DHCP: {e:#}");
                None
            }
        },
        None => None,
    };

    match &socket {
        Some(_) => info!(
            %gateway,
            first = %cfg.network.dhcp_range_start,
            last = %cfg.network.dhcp_range_end,
            "DHCP server listening, press Ctrl+C to stop"
        ),
        None => info!(%gateway, "hotspot ready, press Ctrl+C to stop"),
    }
    *up = true;

    match &socket {
        Some(socket) => tokio::select! {
            result = dhcp::run(socket, engine, lease_path) => result,
            error = hotspot.down() => Err(error),
        },
        None => Err(hotspot.down().await),
    }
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
