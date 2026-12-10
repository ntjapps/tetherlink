//! `tetherlink start`: bring up the hotspot, give its adapter the gateway
//! address and serve DHCP until Ctrl+C.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tracing::{info, warn};

use crate::{
    config::{Config, Subnet},
    dhcp::{self, ClientFilter, Engine, Params, Pool},
    hotspot::Hotspot,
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
    let subnet = cfg.network.subnet()?;
    let gateway = subnet.gateway();

    let net = &cfg.network;
    let (first, last) = (net.dhcp_range_start, net.dhcp_range_end);
    let mut pool = Pool::new(first, last, gateway, net.lease_hours);
    match dhcp::load_leases(&lease_path) {
        Ok(saved) => pool.restore(saved),
        Err(e) => warn!("ignoring unreadable lease file: {e:#}"),
    }
    let params = Params {
        server_ip: gateway,
        mask: subnet.mask(),
        broadcast: subnet.broadcast(),
    };
    let filter = ClientFilter::new(cfg.clients.allow_macs()?, cfg.clients.block_macs()?);
    let engine = Engine::new(params, pool, filter);

    if netif::ics_service_running() {
        warn!(
            "the Internet Connection Sharing service is running; it runs its own DHCP server \
             and can clash with tetherlink (stop it, and turn off Mobile Hotspot, if clients \
             get wrong addresses or the DHCP port is reported as in use)"
        );
    }

    let adapters_before = netif::list_adapters()?;
    let mut hotspot = Hotspot::start(&cfg.hotspot.ssid, &cfg.hotspot.passphrase).await?;
    // `hotspot` is dropped (and stopped) after the services below have been
    // torn down, whether they ended cleanly or with an error.
    serve_clients(
        &mut hotspot,
        &adapters_before,
        cfg,
        subnet,
        engine,
        lease_path,
    )
    .await
}

async fn serve_clients(
    hotspot: &mut Hotspot,
    adapters_before: &[netif::AdapterInfo],
    cfg: &Config,
    subnet: Subnet,
    engine: Engine,
    lease_path: PathBuf,
) -> Result<()> {
    let gateway = subnet.gateway();
    let adapter = netif::wait_for_hotspot_adapter(adapters_before, ADAPTER_TIMEOUT).await?;
    let luid = format!("{:#x}", adapter.luid);
    info!(
        if_index = adapter.if_index,
        %luid,
        name = %adapter.name,
        description = %adapter.description,
        "hotspot adapter found"
    );
    // Removes the address again when this function returns.
    let _address = netif::assign_address(&adapter, gateway, subnet.prefix)?;

    let socket = dhcp::bind(gateway).await?;
    info!(
        %gateway,
        first = %cfg.network.dhcp_range_start,
        last = %cfg.network.dhcp_range_end,
        "DHCP server listening, press Ctrl+C to stop"
    );

    tokio::select! {
        result = dhcp::run(socket, engine, lease_path) => result,
        error = hotspot.failed() => Err(error),
        signal = tokio::signal::ctrl_c() => {
            signal.context("waiting for Ctrl+C")?;
            info!("Ctrl+C received, shutting down");
            Ok(())
        }
    }
}
