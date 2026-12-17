//! The internet relay: packets that hotspot clients send are captured, run
//! through a user-space TCP/IP stack and re-originated as ordinary sockets of
//! this PC, so they follow the PC's own routing, DNS and policy. Internet
//! Connection Sharing's NAT stays off, and so does Windows IP forwarding,
//! except that `capture.mode = "forward"` enables it on the hotspot interface
//! alone so that the packets Windows would forward reach the capture (see
//! `forwarding`); the relay takes every one of them.
//!
//! With `capture.block_ics_copies` (the egress guard) the capture also takes the
//! packets that leave this PC without being a client's or the PC's own, which is
//! where Internet Connection Sharing's NAT sends its copy of every client packet
//! (see `ics`): the copies are dropped, anything else is put back unchanged.
//!
//! Captured packets pass `classify` first: DHCP goes to tetherlink's DHCP
//! server (replies are built here and injected), everything the relay serves
//! goes to the stack, the rest is dropped. The stack yields TCP streams, UDP
//! flows and ICMP; each becomes a task:
//!
//! - TCP: connect from this PC to the destination and copy both ways. The
//!   stack answers the client's SYN itself, so a connection that then fails is
//!   shown to the client as an immediate close rather than a refusal.
//! - UDP: not through the stack but translated like a home router does it
//!   (see `udp`): one socket of this PC per client socket, closed after
//!   `udp.idle_timeout_secs` without traffic.
//! - DNS (port 53, any destination): queries are forwarded to the DNS servers
//!   this PC uses.
//! - ICMP echo: answered here for the gateway, sent with the Windows ICMP API
//!   for other hosts (other ICMP messages are dropped).

mod classify;
mod device;
mod flows;
mod ics;
mod reassembly;
mod stats;
mod udp;

use std::{
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{anyhow, bail, Result};
use dhcproto::{v4::Message, Decodable};
use ipstack::{
    IpNumber, IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream,
    IpStackUnknownTransport, TcpConfig,
};
use tokio::{
    sync::{mpsc, Semaphore},
    task::JoinSet,
    time::{interval, Instant, MissedTickBehavior},
};
use tracing::{debug, info, warn};

use self::{
    classify::{Action, Rules},
    device::StackDevice,
    flows::{FlowDenied, FlowLimits, FlowPermit, Flows},
    reassembly::Reassembler,
    stats::{ClientTable, Counters},
    udp::{Datagram, Mappings, Sent},
};
use crate::{
    config::{CaptureMode, DhcpMode, Subnet},
    dhcp::{self, Engine},
    divert::{self, Captured, Layer, Outgoing, Wire, WireIo},
    dns::Dns,
    packet, ping,
    status::{Traffic, TrafficSource, UpstreamStatus},
    upstream::{Failure, Upstream},
};

pub use self::stats::{human_bytes, Counter};

/// Link MTU of the hotspot network.
const MTU: usize = 1500;
/// Largest UDP payload that fits one hotspot packet.
const MAX_UDP_PAYLOAD: usize = MTU - 20 - 8;
/// A TCP connection with no traffic for this long is closed: the 2 h 4 min
/// RFC 5382 asks of a NAT, so idle connections of apps that ping rarely
/// (push notifications, chat, game lobbies) survive.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 3600 + 4 * 60);
/// Bytes the stack may have in flight toward a client, and buffer from one.
/// The stack's default (16 KiB) held a download to 16 KiB per round trip,
/// which on Wi-Fi with power-save latency spikes came down to a trickle.
const TCP_WINDOW: u32 = 256 * 1024;
/// MSS announced to clients: a full 1500-byte packet.
const TCP_MSS: u16 = (MTU - 40) as u16;
/// Extra time the stack waits on top of the relay's own UDP idle timeout, so
/// the relay is the one that ends a flow.
const STACK_UDP_GRACE: Duration = Duration::from_secs(10);
/// Packets queued between the capture loop and the stack.
const STACK_QUEUE: usize = 1024;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(10);
const STATS_INTERVAL: Duration = Duration::from_secs(60);
/// A client that has sent nothing for this long is forgotten (its counters
/// too), so the table follows the devices that are around. The status view
/// stops listing a device much earlier (`status::GONE_AFTER_SECS`).
const CLIENT_FORGET_AFTER: Duration = Duration::from_secs(10 * 60);
/// How long clients may be heard without any packet for a host other than the
/// gateway before the relay warns that the capture may not see them.
const NO_REMOTE_TRAFFIC_WARNING: Duration = Duration::from_secs(30);
const FLOW_LIMIT_WARN_INTERVAL: Duration = Duration::from_secs(60);
const MAX_PINGS: usize = 8;
const PING_TIMEOUT: Duration = Duration::from_secs(3);

pub struct RelayConfig {
    pub gateway: Ipv4Addr,
    pub subnet: Subnet,
    pub dhcp: DhcpMode,
    pub capture: CaptureMode,
    /// The egress guard is on: see `Rules::egress_guard`.
    pub egress_guard: bool,
    pub udp_idle: Duration,
    /// The connection the relayed traffic leaves through (kept current while
    /// the relay runs), and with it the addresses of this PC's own network
    /// interfaces other than the hotspot's.
    pub upstream: Arc<Upstream>,
}

/// State the flow tasks and the packet device share with the relay loop.
struct Shared {
    counters: Counters,
    clients: ClientTable,
    flows: Flows,
    dns: Arc<Dns>,
    io: Arc<WireIo>,
    gateway: Ipv4Addr,
    rules: Rules,
    udp_idle: Duration,
    pings: Arc<Semaphore>,
    upstream: Arc<Upstream>,
    /// IPv4 identification of the fragmented datagrams sent to clients.
    next_ip_id: AtomicU16,
}

impl TrafficSource for Shared {
    fn traffic(&self) -> Vec<Traffic> {
        self.clients
            .snapshot_at(std::time::Instant::now())
            .into_iter()
            .map(|(ip, c, idle)| Traffic {
                ip,
                up_bytes: c.up_bytes,
                down_bytes: c.down_bytes,
                flows: c.flows,
                active_flows: self.flows.active(ip),
                idle_secs: idle.as_secs(),
            })
            .collect()
    }

    fn upstream(&self) -> Option<UpstreamStatus> {
        Some(self.upstream.status())
    }
}

pub struct Relay {
    // Fields are dropped in order: the capture stops first, so no packet is
    // taken from Windows after that and nothing is left half-handled; then the
    // flow tasks and the stack go.
    _capture: Option<divert::Guard>,
    rx: mpsc::Receiver<Captured>,
    inject: mpsc::Sender<Outgoing>,
    to_stack: mpsc::Sender<Vec<u8>>,
    udp: Mappings,
    fragments: Reassembler,
    /// Destinations the clients sent to just now, to recognise ICS's copies.
    ics: ics::Registry,
    tasks: JoinSet<()>,
    stack: IpStack,
    shared: Arc<Shared>,
    health: Health,
}

/// Timers and flags of the periodic checks.
struct Health {
    first_client_packet: Option<Instant>,
    saw_remote_traffic: bool,
    warned_no_remote_traffic: bool,
    warned_foreign_reply: bool,
    last_stats: Instant,
    last_flow_limit_warning: Option<Instant>,
}

impl Relay {
    /// Build the relay around a packet capture. Must run inside the async
    /// runtime: the stack spawns its tasks. `capture` is stopped first when the
    /// relay is dropped.
    pub fn new(
        wire: Wire,
        capture: Option<divert::Guard>,
        config: RelayConfig,
        dns: Arc<Dns>,
    ) -> Result<Self> {
        let shared = Arc::new(Shared {
            counters: Counters::with_upstream(config.upstream.failures.clone()),
            clients: ClientTable::default(),
            flows: Flows::new(FlowLimits::default()),
            dns,
            io: wire.io,
            gateway: config.gateway,
            rules: Rules {
                subnet: config.subnet,
                gateway: config.gateway,
                mtu: MTU,
                dhcp: config.dhcp,
                capture: config.capture,
                own: config.upstream.own_addrs(),
                egress_guard: config.egress_guard,
            },
            udp_idle: config.udp_idle,
            pings: Arc::new(Semaphore::new(MAX_PINGS)),
            upstream: config.upstream.clone(),
            next_ip_id: AtomicU16::new(1),
        });
        let mut tasks = JoinSet::new();
        // Keeps the upstream (route, DNS servers, own addresses) current for as
        // long as the relay lives.
        tasks.spawn(config.upstream.clone().watch());
        let (to_stack, from_clients) = mpsc::channel(STACK_QUEUE);
        let device = StackDevice::new(from_clients, wire.tx.clone(), shared.clone());

        let mut stack_config = IpStackConfig::default();
        stack_config
            .mtu(MTU as u16)?
            .udp_timeout(config.udp_idle + STACK_UDP_GRACE);
        let mut tcp = TcpConfig::default();
        tcp.timeout = TCP_IDLE_TIMEOUT;
        tcp.max_unacked_bytes = TCP_WINDOW;
        tcp.read_buffer_size = TCP_WINDOW as usize;
        tcp.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(TCP_MSS)]);
        stack_config.with_tcp_config(tcp);

        Ok(Self {
            _capture: capture,
            rx: wire.rx,
            inject: wire.tx,
            to_stack,
            udp: Mappings::default(),
            fragments: Reassembler::default(),
            ics: ics::Registry::default(),
            tasks,
            stack: IpStack::new(stack_config, device),
            shared,
            health: Health {
                first_client_packet: None,
                saw_remote_traffic: false,
                warned_no_remote_traffic: false,
                warned_foreign_reply: false,
                last_stats: Instant::now(),
                last_flow_limit_warning: None,
            },
        })
    }

    /// Live per-client counters, for a status display. Drop it before the
    /// relay: it keeps the relay's shared state alive.
    pub fn traffic_source(&self) -> Arc<dyn TrafficSource> {
        self.shared.clone()
    }

    /// Relay until the capture or the stack stops (the error says why).
    pub async fn run(&mut self, engine: &mut Engine, lease_path: &Path) -> Result<Infallible> {
        let mut tick = interval(HOUSEKEEPING_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                packet = self.rx.recv() => match packet {
                    Some(packet) => self.on_packet(packet, engine, lease_path).await?,
                    None => bail!(self.capture_stopped()),
                },
                stream = self.stack.accept() => match stream {
                    Ok(stream) => self.on_stream(stream),
                    Err(e) => bail!("the user-space network stack stopped: {e}"),
                },
                Some(finished) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Err(e) = finished {
                        if e.is_panic() {
                            warn!("a relay task panicked: {e}");
                        }
                    }
                }
                _ = tick.tick() => self.housekeeping(),
            }
        }
    }

    fn capture_stopped(&self) -> String {
        let reason = self
            .shared
            .io
            .stop_reason
            .lock()
            .ok()
            .and_then(|reason| reason.clone());
        format!(
            "packet capture stopped: {}",
            reason.as_deref().unwrap_or("the capture channel closed")
        )
    }

    async fn on_packet(
        &mut self,
        captured: Captured,
        engine: &mut Engine,
        lease_path: &Path,
    ) -> Result<()> {
        let Captured {
            layer,
            mut packet,
            address,
        } = captured;
        let shared = self.shared.clone();
        shared.counters.captured.bump();
        if layer == Layer::Forward {
            shared.counters.captured_forward.bump();
        }
        // Before the packet goes anywhere: Internet Connection Sharing's copy
        // of it follows at once, and shows up as an egress packet to the same
        // destination. Packets the relay is about to drop count too, since ICS
        // sends them upstream regardless.
        if shared.rules.egress_guard {
            self.note_client_destination(&packet);
        }
        // Fragments are put back together first; the whole datagram then goes
        // through the same rules as any other packet.
        let fragment_from_client = packet::parse_ipv4(&packet)
            .is_some_and(|ip| ip.fragment && shared.rules.subnet.contains(ip.src));
        if fragment_from_client {
            shared.counters.fragments.bump();
            match self.fragments.push(&packet, std::time::Instant::now()) {
                Some(whole) => {
                    shared.counters.reassembled.bump();
                    packet = whole;
                }
                None => return Ok(()),
            }
        }
        let now = dhcp::now_secs();
        let action = shared
            .rules
            .classify(layer, &packet, |ip| engine.permits(ip, now));
        let (src, dst) =
            packet::parse_ipv4(&packet).map_or((None, None), |ip| (Some(ip.src), Some(ip.dst)));

        if let (Some(src), Some(dst)) = (src, dst) {
            // The PC's own hotspot address is in the subnet too: in forward
            // mode its packets can reach the forward layer (and are dropped),
            // but they are not a client's and prove nothing about the capture.
            if action != Action::Dhcp && shared.rules.subnet.contains(src) && src != shared.gateway
            {
                if shared.clients.record_up(src, packet.len()) {
                    info!(
                        client = %src,
                        to = %dst,
                        outcome = ?action,
                        "first packet from {src}: packet capture works"
                    );
                }
                let health = &mut self.health;
                health.first_client_packet.get_or_insert_with(Instant::now);
                if matches!(action, Action::Stack(_) | Action::Udp) && dst != shared.gateway {
                    health.saw_remote_traffic = true;
                }
            }
        }

        match action {
            Action::Dhcp => self.on_dhcp(&packet, engine, lease_path, now).await,
            Action::Drop(classify::Reason::ForeignReply) => {
                shared
                    .counters
                    .dropped(classify::Reason::ForeignReply)
                    .bump();
                if !self.health.warned_foreign_reply {
                    self.health.warned_foreign_reply = true;
                    info!(
                        ?src,
                        ?dst,
                        ?layer,
                        "dropped a reply that tetherlink did not send (Windows is also routing \
                         the hotspot clients); tetherlink stays the only router"
                    );
                }
                tracing::trace!("dropped foreign reply {}", packet::describe(&packet));
                Ok(())
            }
            Action::Drop(reason) => {
                shared.counters.dropped(reason).bump();
                debug!(?src, ?dst, ?reason, ?layer, "dropped a captured packet");
                Ok(())
            }
            Action::Egress => self.on_egress(layer, packet, address).await,
            Action::Udp => {
                self.on_udp(&packet);
                Ok(())
            }
            Action::Stack(kind) => {
                debug!(
                    ?src,
                    ?dst,
                    ?kind,
                    ?layer,
                    len = packet.len(),
                    "relaying a captured packet"
                );
                packet::fix_checksums(&mut packet);
                tracing::trace!("from client {}", packet::describe(&packet));
                self.to_stack
                    .send(packet)
                    .await
                    .map_err(|_| anyhow!("the user-space network stack stopped"))
            }
        }
    }

    /// Remember where a client packet is going, see [`ics::Registry`].
    fn note_client_destination(&mut self, packet: &[u8]) {
        let Some(ip) = packet::parse_ipv4(packet) else {
            return;
        };
        let rules = &self.shared.rules;
        // A multicast or broadcast destination is never forwarded upstream,
        // and the guard's filters do not capture it.
        if !rules.is_client(ip.src) || rules.subnet.contains(ip.dst) || ip.dst.octets()[0] >= 224 {
            return;
        }
        if let Some(key) = ics::flow_key(packet) {
            self.ics.record(key, std::time::Instant::now());
        }
    }

    /// A packet on its way out of this PC that is neither a client's nor the
    /// PC's own (see `Action::Egress`). Internet Connection Sharing's copy of a
    /// client packet is dropped; anything else (another VM's NATed traffic, an
    /// app with its own TTL, ...) is put back where it was going, unchanged and
    /// with the address it was captured with.
    async fn on_egress(
        &mut self,
        layer: Layer,
        packet: Vec<u8>,
        address: Option<divert::RawAddress>,
    ) -> Result<()> {
        let counters = &self.shared.counters;
        let is_copy = ics::flow_key(&packet)
            .is_some_and(|key| self.ics.is_live(&key, std::time::Instant::now()));
        if is_copy {
            counters.dropped_ics_copy(layer).bump();
            tracing::trace!(
                "dropped ICS copy ({}) {}",
                format!("{layer:?}").to_lowercase(),
                packet::describe(&packet)
            );
            return Ok(());
        }
        counters.egress_passed.bump();
        tracing::trace!(
            "egress passed on ({}) {}",
            format!("{layer:?}").to_lowercase(),
            packet::describe(&packet)
        );
        // Waits for room rather than dropping: only the capture queue may lose
        // a packet that is not ours to drop.
        self.inject
            .send(Outgoing::pass_through(layer, packet, address))
            .await
            .map_err(|_| anyhow!("packet injection stopped"))
    }

    /// Answer a DHCP message with the DHCP server and inject the reply as
    /// 192.168.137.1:67 -> 255.255.255.255:68 on the hotspot interface. DHCP
    /// replies come from this PC, so they are always injected on the network
    /// layer.
    async fn on_dhcp(
        &mut self,
        packet: &[u8],
        engine: &mut Engine,
        lease_path: &Path,
        now: u64,
    ) -> Result<()> {
        self.shared.counters.dhcp.bump();
        let message = packet::parse_ipv4(packet)
            .and_then(|ip| packet::udp_payload(ip.payload))
            .and_then(|payload| Message::from_bytes(payload).ok());
        let Some(message) = message else {
            debug!("ignoring an undecodable DHCP packet");
            return Ok(());
        };
        if let Some(reply) = engine.handle(&message, now) {
            match dhcp::encode(&reply) {
                Ok(bytes) => {
                    let reply_packet = packet::build_udp(
                        SocketAddrV4::new(self.shared.gateway, DHCP_SERVER_PORT),
                        SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT_PORT),
                        &bytes,
                    );
                    debug!(len = reply_packet.len(), "injecting a DHCP reply");
                    self.inject
                        .send(Outgoing::new(Layer::Network, reply_packet))
                        .await
                        .map_err(|_| anyhow!("packet injection stopped"))?;
                }
                Err(e) => warn!("{e:#}"),
            }
        }
        dhcp::save_if_changed(engine, lease_path, now);
        Ok(())
    }

    /// Hand a client's UDP datagram to its mapping, opening one if needed.
    fn on_udp(&mut self, packet: &[u8]) {
        let Some(ip) = packet::parse_ipv4(packet) else {
            return;
        };
        let (Some(payload), Some(ports)) = (packet::udp_payload(ip.payload), ip.payload.get(..4))
        else {
            return;
        };
        let client = SocketAddrV4::new(ip.src, u16::from_be_bytes([ports[0], ports[1]]));
        let dst = SocketAddrV4::new(ip.dst, u16::from_be_bytes([ports[2], ports[3]]));
        let datagram = Datagram {
            dst,
            payload: payload.to_vec(),
        };
        let datagram = match self.udp.send(client, datagram) {
            Sent::Queued => return,
            Sent::Full => {
                self.shared.counters.udp_queue_full.bump();
                return;
            }
            Sent::NoMapping(datagram) => datagram,
        };
        let Some(permit) = self.admit(SocketAddr::V4(client)) else {
            return;
        };
        let shared = self.shared.clone();
        let context = udp::Context {
            shared: shared.clone(),
            inject: self.inject.clone(),
            idle: shared.udp_idle,
            permit,
        };
        match self.udp.open(client, datagram, context) {
            Ok(task) => {
                shared.counters.udp_flows.bump();
                self.tasks.spawn(task);
            }
            Err(e) => {
                shared.counters.udp_send_failed.bump();
                debug!(%client, "could not open a UDP socket: {e}");
            }
        }
    }

    fn on_stream(&mut self, stream: IpStackStream) {
        match stream {
            IpStackStream::Tcp(stream) => self.start_tcp(stream),
            IpStackStream::Udp(stream) => self.start_udp(stream),
            IpStackStream::UnknownTransport(packet) => self.start_icmp(packet),
            IpStackStream::UnknownNetwork(_) => {}
        }
    }

    /// Reserve a flow slot for `client`, or count and report the refusal.
    fn admit(&mut self, client: SocketAddr) -> Option<FlowPermit> {
        let SocketAddr::V4(client) = client else {
            return None;
        };
        let shared = &self.shared;
        match shared.flows.try_acquire(*client.ip()) {
            Ok(permit) => {
                shared.clients.note_flow(*client.ip());
                Some(permit)
            }
            Err(denied) => {
                shared.counters.flow_limit.bump();
                let due = self
                    .health
                    .last_flow_limit_warning
                    .is_none_or(|at| at.elapsed() >= FLOW_LIMIT_WARN_INTERVAL);
                if due {
                    self.health.last_flow_limit_warning = Some(Instant::now());
                    match denied {
                        FlowDenied::Client => {
                            warn!(client = %client.ip(), "too many open flows for this client, refusing new ones")
                        }
                        FlowDenied::Total => {
                            warn!("too many open flows in total, refusing new ones")
                        }
                    }
                }
                None
            }
        }
    }

    fn start_tcp(&mut self, mut stream: IpStackTcpStream) {
        let (client, dst) = (stream.local_addr(), stream.peer_addr());
        let Some(permit) = self.admit(client) else {
            return;
        };
        let shared = self.shared.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            if dst.port() == 53 {
                shared.counters.dns_tcp.bump();
                match shared.dns.connect_tcp().await {
                    Ok(mut server) => {
                        finish_tcp(&client, dst, flows::pipe(&mut stream, &mut server).await)
                    }
                    Err(e) => {
                        shared.counters.tcp_connect_failed.bump();
                        debug!(%client, "no DNS server reachable over TCP: {e}");
                    }
                }
            } else {
                shared.counters.tcp_flows.bump();
                match flows::connect_tcp(&shared.upstream, dst).await {
                    Ok(mut server) => {
                        finish_tcp(&client, dst, flows::pipe(&mut stream, &mut server).await)
                    }
                    // The upstream has counted and, if due, warned about it.
                    Err(e) => {
                        shared.counters.tcp_connect_failed.bump();
                        debug!(%client, %dst, "could not connect: {e}");
                    }
                }
            }
            // Dropping the stream closes the client side.
        });
    }

    fn start_udp(&mut self, mut stream: IpStackUdpStream) {
        let (client, dst) = (stream.local_addr(), stream.peer_addr());
        let Some(permit) = self.admit(client) else {
            return;
        };
        let shared = self.shared.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            let result = if dst.port() == 53 {
                shared.counters.dns_udp.bump();
                flows::dns_udp_flow(&mut stream, &shared.dns, shared.udp_idle, MAX_UDP_PAYLOAD)
                    .await
            } else {
                shared.counters.udp_flows.bump();
                flows::udp_flow(&mut stream, dst, shared.udp_idle, MAX_UDP_PAYLOAD).await
            };
            match result {
                Ok(()) => debug!(%client, %dst, "udp flow closed"),
                // The stack's own idle timer, which only runs a little later
                // than ours.
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    debug!(%client, %dst, "udp flow closed (idle)")
                }
                Err(e) => debug!(%client, %dst, "udp flow ended: {e}"),
            }
        });
    }

    /// ICMP echo requests: answered here for the gateway, sent to the real
    /// host with the ICMP API otherwise. Other ICMP messages are ignored.
    fn start_icmp(&mut self, packet: IpStackUnknownTransport) {
        if packet.ip_protocol() != IpNumber::ICMP {
            return;
        }
        let Some(echo) = packet::parse_echo_request(packet.payload()) else {
            return;
        };
        let shared = self.shared.clone();
        shared.counters.icmp.bump();
        let (id, seq) = (echo.id, echo.seq);
        if packet.dst_addr() == std::net::IpAddr::V4(shared.gateway) {
            let _ = packet.send(packet::echo_reply_message(id, seq, echo.data));
            return;
        }
        let std::net::IpAddr::V4(dst) = packet.dst_addr() else {
            return;
        };
        let Ok(slot) = shared.pings.clone().try_acquire_owned() else {
            debug!(%dst, "too many pings in flight, dropping one");
            return;
        };
        let data = echo.data.to_vec();
        // No fallback to the routing while the shared connection is down.
        let source = match shared.upstream.egress() {
            Ok(egress) => egress.map(|egress| egress.addr),
            Err(e) => {
                shared.upstream.note_failure(Failure::Ping, &e);
                debug!(%dst, "ping not sent: {e}");
                return;
            }
        };
        self.tasks.spawn(async move {
            let _slot = slot;
            match ping::echo(dst, data, PING_TIMEOUT, source).await {
                Ok(Some(reply)) => {
                    let _ = packet.send(packet::echo_reply_message(id, seq, &reply));
                }
                Ok(None) => debug!(%dst, "no echo reply"),
                Err(e) => debug!(%dst, "ping failed: {e:#}"),
            }
        });
    }

    fn housekeeping(&mut self) {
        self.udp.prune();
        let forgotten = self
            .shared
            .clients
            .prune(std::time::Instant::now(), CLIENT_FORGET_AFTER);
        if forgotten > 0 {
            debug!(forgotten, "forgot clients that went silent");
        }
        self.fragments.expire(std::time::Instant::now());
        self.ics.prune(std::time::Instant::now());
        let health = &mut self.health;
        if !health.warned_no_remote_traffic
            && !health.saw_remote_traffic
            && health
                .first_client_packet
                .is_some_and(|at| at.elapsed() >= NO_REMOTE_TRAFFIC_WARNING)
        {
            health.warned_no_remote_traffic = true;
            warn!(
                "clients have been heard, but no packet addressed to another host has been \
                 captured. If clients have no internet access, the packet capture may not see \
                 packets for destinations other than this PC on this system (see README, \
                 troubleshooting)"
            );
        }
        if health.last_stats.elapsed() >= STATS_INTERVAL {
            health.last_stats = Instant::now();
            self.log_stats("relay stats");
        }
    }

    fn log_stats(&self, what: &str) {
        let s = &self.shared;
        let io = &s.io;
        info!(
            "{what}: captured {} packets ({} on the forward layer; dropped {}, capture queue \
             overflow {}), injected {} (errors {}, last error {}), {} flows open ({} UDP \
             mappings)",
            s.counters.captured.get(),
            s.counters.captured_forward.get(),
            s.counters.dropped_total(),
            io.capture_overflow.load(Ordering::Relaxed),
            io.injected.load(Ordering::Relaxed),
            io.inject_errors.load(Ordering::Relaxed),
            io.last_inject_error.load(Ordering::Relaxed),
            s.flows.total(),
            self.udp.len(),
        );
        if s.rules.egress_guard {
            info!("  {}", s.counters.egress_guard_summary());
        }
        if let Some(losses) = s.counters.losses() {
            info!("  details: {losses}");
        }
        info!("  upstream: {}", s.upstream.describe());
        for line in stats::client_lines(&s.clients.snapshot(), |ip| s.flows.active(ip)) {
            info!("  {line}");
        }
        debug!("relay counters: {}", s.counters.breakdown());
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.log_stats("relay stopped");
    }
}

fn finish_tcp(client: &SocketAddr, dst: SocketAddr, result: std::io::Result<(u64, u64)>) {
    match result {
        Ok((up, down)) => debug!(%client, %dst, up, down, "tcp flow closed"),
        Err(e) => debug!(%client, %dst, "tcp flow ended: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use dhcproto::{
        v4::{DhcpOption, MessageType, OptionCode},
        Encodable,
    };
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use tokio::{net::UdpSocket, time::timeout};

    use super::*;
    use crate::{
        dhcp::{ClientFilter, Params, Pool},
        egress::Egress,
    };

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    const STEP: Duration = Duration::from_secs(5);

    /// The sending end of the capture: packets are tagged with a layer.
    #[derive(Clone)]
    struct CaptureTx {
        tx: mpsc::Sender<Captured>,
        layer: Layer,
        /// The WinDivert address every packet is tagged with.
        address: Option<divert::RawAddress>,
    }

    impl CaptureTx {
        /// The same capture, as seen by the handle of another layer.
        fn on(&self, layer: Layer) -> Self {
            Self {
                tx: self.tx.clone(),
                layer,
                address: self.address,
            }
        }

        async fn send(&self, packet: Vec<u8>) -> Result<(), mpsc::error::SendError<Captured>> {
            self.tx
                .send(Captured {
                    layer: self.layer,
                    packet,
                    address: self.address,
                })
                .await
        }
    }

    struct Fixture {
        relay: Relay,
        engine: Engine,
        lease_path: std::path::PathBuf,
        /// Captures on the network layer; see `CaptureTx::on`.
        capture: CaptureTx,
        injected: mpsc::Receiver<Outgoing>,
        io: Arc<WireIo>,
    }

    fn fixture(dns: Dns, dhcp: DhcpMode) -> Fixture {
        fixture_with(dns, dhcp, CaptureMode::Local)
    }

    fn fixture_with(dns: Dns, dhcp: DhcpMode, mode: CaptureMode) -> Fixture {
        fixture_upstream(dns, dhcp, mode, Upstream::fixed(None))
    }

    fn fixture_upstream(
        dns: Dns,
        dhcp: DhcpMode,
        mode: CaptureMode,
        upstream: Arc<Upstream>,
    ) -> Fixture {
        fixture_guard(dns, dhcp, mode, upstream, false)
    }

    fn fixture_guard(
        dns: Dns,
        dhcp: DhcpMode,
        mode: CaptureMode,
        upstream: Arc<Upstream>,
        egress_guard: bool,
    ) -> Fixture {
        let subnet = Subnet::parse("192.168.137.0/24").unwrap();
        let (capture, rx) = mpsc::channel(64);
        let (tx, injected) = mpsc::channel(64);
        let io = Arc::new(WireIo::default());
        let wire = Wire {
            rx,
            tx,
            io: io.clone(),
        };
        let relay = Relay::new(
            wire,
            None,
            RelayConfig {
                gateway: GATEWAY,
                subnet,
                dhcp,
                capture: mode,
                egress_guard,
                udp_idle: Duration::from_secs(30),
                upstream,
            },
            Arc::new(dns),
        )
        .unwrap();
        let pool = Pool::new(
            Ipv4Addr::new(192, 168, 137, 10),
            Ipv4Addr::new(192, 168, 137, 20),
            GATEWAY,
            12,
        );
        let params = Params {
            server_ip: GATEWAY,
            mask: subnet.mask(),
            broadcast: subnet.broadcast(),
        };
        let engine = Engine::new(params, pool, ClientFilter::default());
        let lease_path = std::env::temp_dir().join(format!(
            "tetherlink-relay-test-{}-{:?}.json",
            std::process::id(),
            std::thread::current().id()
        ));
        Fixture {
            relay,
            engine,
            lease_path,
            capture: CaptureTx {
                tx: capture,
                layer: Layer::Network,
                address: None,
            },
            injected,
            io,
        }
    }

    fn no_dns() -> Dns {
        Dns::for_test(Vec::new(), 53)
    }

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

    fn dhcp_packet(kind: MessageType, requested: Option<Ipv4Addr>) -> Vec<u8> {
        let unset = Ipv4Addr::UNSPECIFIED;
        let mut message = Message::new_with_id(0x1234, unset, unset, unset, unset, &MAC);
        message.opts_mut().insert(DhcpOption::MessageType(kind));
        if let Some(ip) = requested {
            message
                .opts_mut()
                .insert(DhcpOption::RequestedIpAddress(ip));
            message
                .opts_mut()
                .insert(DhcpOption::ServerIdentifier(GATEWAY));
        }
        packet::build_udp(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
            &message.to_vec().unwrap(),
        )
    }

    fn dhcp_reply(packet: &[u8]) -> Message {
        let ip = packet::parse_ipv4(packet).unwrap();
        assert_eq!(ip.src, GATEWAY);
        assert_eq!(ip.dst, Ipv4Addr::BROADCAST);
        assert_eq!(packet::checksum(&[&packet[..20]]), 0);
        assert_eq!(&ip.payload[..4], &[0, 67, 0, 68], "ports 67 -> 68");
        let payload = packet::udp_payload(ip.payload).unwrap();
        assert!(payload.len() >= 300, "padded to the BOOTP minimum");
        Message::from_bytes(payload).unwrap()
    }

    async fn recv_out(injected: &mut mpsc::Receiver<Outgoing>) -> Outgoing {
        timeout(STEP, injected.recv()).await.unwrap().unwrap()
    }

    async fn recv(injected: &mut mpsc::Receiver<Outgoing>) -> Vec<u8> {
        recv_out(injected).await.packet
    }

    /// DHCP discover and request over the capture; returns the leased address.
    async fn lease(f: &mut Fixture) -> Ipv4Addr {
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let address = {
            let driver = async {
                capture
                    .send(dhcp_packet(MessageType::Discover, None))
                    .await
                    .unwrap();
                let offer = dhcp_reply(&recv(injected).await);
                assert_eq!(offer.opts().msg_type(), Some(MessageType::Offer));
                let address = offer.yiaddr();
                capture
                    .send(dhcp_packet(MessageType::Request, Some(address)))
                    .await
                    .unwrap();
                let ack = dhcp_reply(&recv(injected).await);
                assert_eq!(ack.opts().msg_type(), Some(MessageType::Ack));
                assert_eq!(ack.yiaddr(), address);
                address
            };
            tokio::select! {
                result = f.relay.run(&mut f.engine, &f.lease_path) => panic!("relay ended: {result:?}"),
                out = driver => out,
            }
        };
        assert!(f.engine.permits(address, dhcp::now_secs()));
        address
    }

    fn cleanup(f: &Fixture) {
        let _ = std::fs::remove_file(&f.lease_path);
    }

    #[tokio::test]
    async fn dhcp_over_the_capture_leases_an_address_and_answers_by_broadcast() {
        let mut f = fixture(no_dns(), DhcpMode::Tetherlink);
        let address = lease(&mut f).await;
        assert_eq!(address, Ipv4Addr::new(192, 168, 137, 10));
        let message = {
            // The reply carries the usual configuration.
            let capture = f.capture.clone();
            let injected = &mut f.injected;
            let driver = async {
                capture
                    .send(dhcp_packet(MessageType::Discover, None))
                    .await
                    .unwrap();
                dhcp_reply(&recv(injected).await)
            };
            drive_with(&mut f.relay, &mut f.engine, &f.lease_path, driver).await
        };
        assert_eq!(
            message.opts().get(OptionCode::Router),
            Some(&DhcpOption::Router(vec![GATEWAY]))
        );
        assert_eq!(f.relay.shared.counters.dhcp.get(), 3);
        // The lease was written out.
        assert!(f.lease_path.is_file());
        cleanup(&f);
    }

    async fn drive_with<T>(
        relay: &mut Relay,
        engine: &mut Engine,
        lease_path: &Path,
        driver: impl std::future::Future<Output = T>,
    ) -> T {
        tokio::select! {
            result = relay.run(engine, lease_path) => panic!("relay ended: {result:?}"),
            out = driver => out,
        }
    }

    #[tokio::test]
    async fn gateway_answers_ping_after_a_lease() {
        let mut f = fixture(no_dns(), DhcpMode::Tetherlink);
        let client = lease(&mut f).await;
        let mut request = Vec::new();
        PacketBuilder::ipv4(client.octets(), GATEWAY.octets(), 64)
            .icmpv4_echo_request(0x42, 7)
            .write(&mut request, b"tetherlink")
            .unwrap();
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let reply = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(request).await.unwrap();
            recv(injected).await
        })
        .await;
        let ip = packet::parse_ipv4(&reply).unwrap();
        assert_eq!(
            (ip.src, ip.dst, ip.protocol),
            (GATEWAY, client, packet::PROTO_ICMP)
        );
        assert_eq!(packet::checksum(&[&reply[..20]]), 0);
        assert_eq!(packet::checksum(&[ip.payload]), 0);
        assert_eq!(ip.payload[0], 0, "echo reply");
        assert_eq!(&ip.payload[4..8], &[0, 0x42, 0, 7]);
        assert_eq!(&ip.payload[8..], b"tetherlink");
        assert_eq!(f.relay.shared.counters.icmp.get(), 1);
        cleanup(&f);
    }

    #[tokio::test]
    async fn dns_over_udp_is_forwarded_whatever_the_destination() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                reply.extend_from_slice(b"answer");
                let _ = server.send_to(&reply, from).await;
            }
        });
        let dns = Dns::for_test(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port);
        let mut f = fixture(dns, DhcpMode::Tetherlink);
        let client = lease(&mut f).await;

        let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 0, 0, 1, 0, 1]);
        let mut packet = Vec::new();
        PacketBuilder::ipv4(client.octets(), [203, 0, 113, 8], 64)
            .udp(40001, 53)
            .write(&mut packet, &query)
            .unwrap();
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let out = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(packet).await.unwrap();
            recv_out(injected).await
        })
        .await;
        // Local mode: everything is injected as an outbound packet of this PC.
        assert_eq!(out.layer, Layer::Network);
        let reply = out.packet;
        let sliced = SlicedPacket::from_ip(&reply).unwrap();
        let Some(TransportSlice::Udp(udp)) = sliced.transport else {
            panic!("expected UDP");
        };
        assert_eq!((udp.source_port(), udp.destination_port()), (53, 40001));
        let ip = packet::parse_ipv4(&reply).unwrap();
        assert_eq!((ip.src, ip.dst), (Ipv4Addr::new(203, 0, 113, 8), client));
        assert_eq!(&udp.payload()[..2], &[0xab, 0xcd]);
        assert!(udp.payload().ends_with(b"answer"));
        assert_eq!(f.relay.shared.counters.dns_udp.get(), 1);
        cleanup(&f);
    }

    /// The TCP segment in an injected packet: (flags as (syn, ack), seq, ack number, payload).
    fn tcp_segment(packet: &[u8]) -> (bool, bool, u32, u32, Vec<u8>) {
        let sliced = SlicedPacket::from_ip(packet).unwrap();
        let Some(TransportSlice::Tcp(tcp)) = sliced.transport else {
            panic!("expected TCP");
        };
        (
            tcp.syn(),
            tcp.ack(),
            tcp.sequence_number(),
            tcp.acknowledgment_number(),
            tcp.payload().to_vec(),
        )
    }

    #[tokio::test]
    async fn tcp_stream_is_terminated_and_relayed_from_this_pc() {
        // DNS over TCP, forwarded to a local server, exercises the whole TCP
        // path (handshake in the stack, data, relay socket) without leaving
        // the machine.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 5];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut request)
                .await
                .unwrap();
            assert_eq!(&request, b"hello");
            tokio::io::AsyncWriteExt::write_all(&mut socket, b"world")
                .await
                .unwrap();
            // Keep the connection open until the test is done.
            tokio::time::sleep(STEP).await;
        });
        let dns = Dns::for_test(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port);
        let mut f = fixture(dns, DhcpMode::Tetherlink);
        let client = lease(&mut f).await;

        let segment = |seq: u32, ack: Option<u32>, syn: bool, payload: &[u8]| {
            let mut builder = PacketBuilder::ipv4(client.octets(), [203, 0, 113, 9], 64)
                .tcp(50000, 53, seq, 8192);
            if syn {
                builder = builder.syn();
            }
            if let Some(ack) = ack {
                builder = builder.ack(ack);
            }
            let mut out = Vec::new();
            builder.write(&mut out, payload).unwrap();
            out
        };
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let data = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(segment(1000, None, true, &[])).await.unwrap();
            let (syn, ack, server_seq, ack_number, _) = tcp_segment(&recv(injected).await);
            assert!(syn && ack, "SYN-ACK expected");
            assert_eq!(ack_number, 1001);
            capture
                .send(segment(
                    1001,
                    Some(server_seq.wrapping_add(1)),
                    false,
                    b"hello",
                ))
                .await
                .unwrap();
            // Packets for the client until the relayed answer arrives.
            loop {
                let (_, _, _, _, payload) = tcp_segment(&recv(injected).await);
                if !payload.is_empty() {
                    return payload;
                }
            }
        })
        .await;
        assert_eq!(data, b"world");
        assert_eq!(f.relay.shared.counters.dns_tcp.get(), 1);
        assert_eq!(f.relay.shared.flows.active(client), 1);
        let clients = f.relay.shared.clients.snapshot();
        assert_eq!(clients.len(), 1);
        assert!(clients[0].1.down_bytes > 0 && clients[0].1.up_bytes > 0);
        cleanup(&f);
    }

    fn unavailable_upstream() -> Arc<Upstream> {
        use crate::upstream::{Lookup, OwnAddrs, Resolved};
        Upstream::new(
            Some("Home Wi-Fi".into()),
            Resolved::of(Lookup::Unavailable("no IPv4 address".into())),
            OwnAddrs::default(),
            Box::new(|| None),
        )
    }

    #[tokio::test]
    async fn pings_are_refused_while_the_shared_connection_is_down() {
        let mut f = fixture_upstream(
            no_dns(),
            DhcpMode::Tetherlink,
            CaptureMode::Local,
            unavailable_upstream(),
        );
        let client = lease(&mut f).await;
        let mut request = Vec::new();
        PacketBuilder::ipv4(client.octets(), [203, 0, 113, 9], 64)
            .icmpv4_echo_request(0x42, 7)
            .write(&mut request, b"x")
            .unwrap();
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(request).await.unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "no ping may leave through another connection");
        let counters = &f.relay.shared.counters;
        assert_eq!(counters.icmp.get(), 1);
        assert_eq!(counters.upstream.unavailable.get(), 1);
        cleanup(&f);
    }

    #[tokio::test]
    async fn a_udp_mapping_ends_when_the_upstream_it_was_opened_on_goes_away() {
        use crate::upstream::{Lookup, OwnAddrs, Resolved};
        let egress = |last: u8| Egress {
            if_index: 1,
            addr: Ipv4Addr::new(127, 0, 0, last),
        };
        let upstream = Upstream::new(
            Some("Loopback".into()),
            Resolved::of(Lookup::Connected(egress(1))),
            OwnAddrs::default(),
            Box::new(|| None),
        );
        let mut f = fixture_upstream(
            no_dns(),
            DhcpMode::Tetherlink,
            CaptureMode::Local,
            upstream.clone(),
        );
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dst = match server.local_addr().unwrap() {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(_) => unreachable!(),
        };
        let datagram = || Datagram {
            dst,
            payload: b"ping".to_vec(),
        };
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 20), 5000);
        let shared = f.relay.shared.clone();
        let context = udp::Context {
            shared: shared.clone(),
            inject: f.relay.inject.clone(),
            idle: Duration::from_secs(30),
            permit: shared.flows.try_acquire(*client.ip()).unwrap(),
        };
        let task = f.relay.udp.open(client, datagram(), context).unwrap();
        let handle = tokio::spawn(task);
        // The first datagram goes out from the address it was opened with.
        let mut buf = [0u8; 16];
        let (n, from) = timeout(STEP, server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from.ip(), std::net::IpAddr::V4(egress(1).addr));
        // Nothing changed: the mapping carries on.
        assert!(matches!(f.relay.udp.send(client, datagram()), Sent::Queued));
        timeout(STEP, server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(!handle.is_finished());
        // The connection comes back with another address: the next datagram
        // finds the old socket out of date and ends the mapping, so the one
        // after that opens a socket on the new address.
        upstream.apply(Resolved::of(Lookup::Connected(egress(2))));
        assert!(matches!(f.relay.udp.send(client, datagram()), Sent::Queued));
        timeout(STEP, handle).await.unwrap().unwrap();
        assert!(matches!(
            f.relay.udp.send(client, datagram()),
            Sent::NoMapping(_)
        ));
        cleanup(&f);
    }

    #[tokio::test]
    async fn clients_without_a_lease_are_dropped_in_tetherlink_mode() {
        let mut f = fixture(no_dns(), DhcpMode::Tetherlink);
        let mut syn = Vec::new();
        PacketBuilder::ipv4([192, 168, 137, 99], [198, 51, 100, 7], 64)
            .tcp(50000, 443, 1, 8192)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(syn).await.unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "nothing may be sent back");
        let counters = &f.relay.shared.counters;
        assert_eq!(counters.dropped(classify::Reason::NotLeased).get(), 1);
        assert_eq!(counters.tcp_flows.get(), 0);
        // The attempt still counts as the client's first packet.
        assert_eq!(f.relay.shared.clients.snapshot().len(), 1);
        cleanup(&f);
    }

    #[tokio::test]
    async fn packets_from_the_gateway_address_are_dropped_and_not_a_client() {
        let mut f = fixture_with(no_dns(), DhcpMode::Tetherlink, CaptureMode::Forward);
        let mut syn = Vec::new();
        PacketBuilder::ipv4(GATEWAY.octets(), [198, 51, 100, 7], 64)
            .tcp(50000, 443, 1, 8192)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        let capture = f.capture.on(Layer::Forward);
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(syn).await.unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "nothing may be sent back");
        let relay = &f.relay;
        assert_eq!(
            relay
                .shared
                .counters
                .dropped(classify::Reason::BadSource)
                .get(),
            1
        );
        assert!(relay.shared.clients.snapshot().is_empty());
        assert!(relay.health.first_client_packet.is_none());
        cleanup(&f);
    }

    #[tokio::test]
    async fn replies_that_tetherlink_did_not_send_are_dropped_and_not_a_client() {
        let mut f = fixture_with(no_dns(), DhcpMode::Tetherlink, CaptureMode::Forward);
        let mut reply = Vec::new();
        PacketBuilder::ipv4([93, 184, 216, 34], [192, 168, 137, 20], 62)
            .tcp(443, 50000, 1, 8192)
            .syn()
            .write(&mut reply, &[])
            .unwrap();
        let capture = f.capture.on(Layer::Forward);
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(reply).await.unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "nothing may be sent back");
        let relay = &f.relay;
        let counters = &relay.shared.counters;
        assert_eq!(counters.dropped(classify::Reason::ForeignReply).get(), 1);
        assert_eq!(counters.dropped(classify::Reason::BadSource).get(), 0);
        assert!(relay.shared.clients.snapshot().is_empty());
        assert!(relay.health.first_client_packet.is_none());
        assert!(relay.health.warned_foreign_reply);
        cleanup(&f);
    }

    #[tokio::test]
    async fn windows_mode_relays_without_leases_and_ignores_dhcp() {
        let mut f = fixture(no_dns(), DhcpMode::Windows);
        let mut ping = Vec::new();
        PacketBuilder::ipv4([192, 168, 137, 92], GATEWAY.octets(), 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut ping, b"x")
            .unwrap();
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let reply = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(ping).await.unwrap();
            recv(injected).await
        })
        .await;
        assert_eq!(
            packet::parse_ipv4(&reply).unwrap().dst,
            Ipv4Addr::new(192, 168, 137, 92)
        );
        assert_eq!(f.relay.shared.counters.dhcp.get(), 0);
        cleanup(&f);
    }

    #[tokio::test]
    async fn relay_ends_with_the_reason_when_the_capture_stops() {
        let f = fixture(no_dns(), DhcpMode::Tetherlink);
        *f.io.stop_reason.lock().unwrap() = Some("WinDivertRecv failed: test".into());
        let Fixture {
            mut relay,
            mut engine,
            lease_path,
            capture,
            ..
        } = f;
        // The capture thread ending closes its end of the channel.
        drop(capture);
        let err = relay.run(&mut engine, &lease_path).await.unwrap_err();
        assert!(err.to_string().contains("packet capture stopped"), "{err}");
        assert!(
            err.to_string().contains("WinDivertRecv failed: test"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn malformed_dhcp_is_ignored() {
        let mut f = fixture(no_dns(), DhcpMode::Tetherlink);
        let junk = packet::build_udp(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
            b"not dhcp",
        );
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        let silent = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(junk).await.unwrap();
            timeout(Duration::from_millis(200), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silent);
        assert_eq!(f.relay.shared.counters.dhcp.get(), 1);
        cleanup(&f);
    }
    /// A DNS query to `dst`:53 from `client`, which the relay answers from the
    /// test server.
    fn dns_query_packet(client: Ipv4Addr, dst: [u8; 4]) -> Vec<u8> {
        let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[3, b'w', b'w', b'w', 0, 0, 1, 0, 1]);
        let mut packet = Vec::new();
        PacketBuilder::ipv4(client.octets(), dst, 64)
            .udp(40001, 53)
            .write(&mut packet, &query)
            .unwrap();
        packet
    }

    async fn dns_test_server() -> Dns {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = server.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                let _ = server.send_to(&reply, from).await;
            }
        });
        Dns::for_test(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port)
    }

    #[tokio::test]
    async fn forward_mode_takes_forwarded_packets_and_injects_their_replies_as_forwarded() {
        let mut f = fixture_with(
            dns_test_server().await,
            DhcpMode::Tetherlink,
            CaptureMode::Forward,
        );
        // DHCP is answered from this PC: injected on the network layer.
        let client = {
            let capture = f.capture.clone();
            let injected = &mut f.injected;
            let driver = async {
                capture
                    .send(dhcp_packet(MessageType::Discover, None))
                    .await
                    .unwrap();
                let offer = recv_out(injected).await;
                assert_eq!(offer.layer, Layer::Network);
                dhcp_reply(&offer.packet).yiaddr()
            };
            drive_with(&mut f.relay, &mut f.engine, &f.lease_path, driver).await
        };
        // Lease the offered address.
        let capture = f.capture.clone();
        let injected = &mut f.injected;
        drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture
                .send(dhcp_packet(MessageType::Request, Some(client)))
                .await
                .unwrap();
            let ack = recv_out(injected).await;
            assert_eq!(ack.layer, Layer::Network);
        })
        .await;

        // A packet for another host arrives on the forward layer; its answer
        // comes from that host's address and is injected as a forwarded packet.
        let forward = capture.on(Layer::Forward);
        let out = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            forward
                .send(dns_query_packet(client, [203, 0, 113, 8]))
                .await
                .unwrap();
            recv_out(injected).await
        })
        .await;
        assert_eq!(out.layer, Layer::Forward);
        let ip = packet::parse_ipv4(&out.packet).unwrap();
        assert_eq!((ip.src, ip.dst), (Ipv4Addr::new(203, 0, 113, 8), client));

        // A ping to the gateway arrives on the network layer and is answered
        // from this PC.
        let mut ping = Vec::new();
        PacketBuilder::ipv4(client.octets(), GATEWAY.octets(), 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut ping, b"x")
            .unwrap();
        let out = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture.send(ping).await.unwrap();
            recv_out(injected).await
        })
        .await;
        assert_eq!(out.layer, Layer::Network);
        assert_eq!(packet::parse_ipv4(&out.packet).unwrap().src, GATEWAY);

        // DNS addressed to the gateway is answered with the gateway as the
        // source, so on the network layer too.
        let out = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            capture
                .send(dns_query_packet(client, GATEWAY.octets()))
                .await
                .unwrap();
            recv_out(injected).await
        })
        .await;
        assert_eq!(out.layer, Layer::Network);

        let counters = &f.relay.shared.counters;
        assert_eq!(counters.captured_forward.get(), 1);
        assert_eq!(counters.dns_udp.get(), 2);
        cleanup(&f);
    }

    #[tokio::test]
    async fn forward_layer_packets_follow_the_lease_and_destination_rules() {
        let mut f = fixture_with(no_dns(), DhcpMode::Tetherlink, CaptureMode::Forward);
        let client = lease(&mut f).await;
        let forward = f.capture.on(Layer::Forward);
        let unleased = Ipv4Addr::new(192, 168, 137, 99);
        let mut to_pc = Vec::new();
        PacketBuilder::ipv4(client.octets(), [192, 168, 137, 77], 64)
            .tcp(50000, 80, 1, 8192)
            .syn()
            .write(&mut to_pc, &[])
            .unwrap();
        let mut from_unleased = Vec::new();
        PacketBuilder::ipv4(unleased.octets(), [198, 51, 100, 7], 64)
            .tcp(50000, 443, 1, 8192)
            .syn()
            .write(&mut from_unleased, &[])
            .unwrap();
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            forward.send(from_unleased).await.unwrap();
            forward.send(to_pc).await.unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "nothing may be sent back");
        let counters = &f.relay.shared.counters;
        assert_eq!(counters.dropped(classify::Reason::NotLeased).get(), 1);
        assert_eq!(
            counters.dropped(classify::Reason::BlockedDestination).get(),
            1
        );
        assert_eq!(counters.tcp_flows.get(), 0);
        cleanup(&f);
    }

    fn udp_packet(src: [u8; 4], dst: [u8; 4], ttl: u8, dst_port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, ttl)
            .udp(40099, dst_port)
            .write(&mut out, b"quic")
            .unwrap();
        out
    }

    const UNLEASED_CLIENT: [u8; 4] = [192, 168, 137, 99];
    const PC_UPSTREAM: [u8; 4] = [192, 168, 1, 50];
    const SERVER: [u8; 4] = [57, 144, 192, 192];

    #[tokio::test]
    async fn the_egress_guard_drops_ics_copies_of_client_packets_on_both_layers() {
        let mut f = fixture_guard(
            no_dns(),
            DhcpMode::Tetherlink,
            CaptureMode::Forward,
            Upstream::fixed(None),
            true,
        );
        let forward = f.capture.on(Layer::Forward);
        let network = f.capture.on(Layer::Network);
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            // The client's packet (dropped here for lack of a lease, which ICS does
            // not care about), then ICS's translated copies: the PC's address as
            // the source, the client's TTL.
            forward
                .send(udp_packet(UNLEASED_CLIENT, SERVER, 64, 443))
                .await
                .unwrap();
            forward
                .send(udp_packet(PC_UPSTREAM, SERVER, 63, 443))
                .await
                .unwrap();
            network
                .send(udp_packet(PC_UPSTREAM, SERVER, 63, 443))
                .await
                .unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence, "nothing may be injected for a dropped copy");
        let relay = &f.relay;
        let counters = &relay.shared.counters;
        assert_eq!(counters.dropped_ics_copy(Layer::Forward).get(), 1);
        assert_eq!(counters.dropped_ics_copy(Layer::Network).get(), 1);
        assert_eq!(counters.egress_passed.get(), 0);
        assert_eq!(counters.dropped(classify::Reason::NotLeased).get(), 1);
        assert_eq!(counters.dropped(classify::Reason::BadSource).get(), 0);
        // The copies are not a client's packets.
        assert_eq!(relay.shared.clients.snapshot().len(), 1);
        assert!(counters
            .egress_guard_summary()
            .contains("dropped_ics_copy=2 (forward=1 network=1) egress_passed=0"));
        cleanup(&f);
    }

    #[tokio::test]
    async fn other_egress_is_put_back_unchanged_with_its_own_address() {
        let mut f = fixture_guard(
            no_dns(),
            DhcpMode::Tetherlink,
            CaptureMode::Forward,
            Upstream::fixed(None),
            true,
        );
        let mut address = [0u8; 80];
        for (i, byte) in address.iter_mut().enumerate() {
            *byte = i as u8 + 1;
        }
        let tagged = |layer| CaptureTx {
            address: Some(divert::RawAddress(address)),
            ..f.capture.on(layer)
        };
        let (forward, network) = (tagged(Layer::Forward), tagged(Layer::Network));
        // A client sent to the server, but the VM's packet goes elsewhere (and a
        // packet to the same host on another port is not a copy either).
        let client = udp_packet(UNLEASED_CLIENT, SERVER, 64, 443);
        let vm = udp_packet([172, 20, 0, 5], [198, 51, 100, 7], 63, 443);
        let other_port = udp_packet(PC_UPSTREAM, SERVER, 63, 8443);
        let injected = &mut f.injected;
        let (a, b, c) = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            f.capture.send(client).await.unwrap();
            forward.send(vm.clone()).await.unwrap();
            network.send(other_port.clone()).await.unwrap();
            (
                recv_out(injected).await,
                recv_out(injected).await,
                timeout(Duration::from_millis(200), injected.recv())
                    .await
                    .is_err(),
            )
        })
        .await;
        assert!(c, "nothing else is injected");
        assert_eq!(a.layer, Layer::Forward);
        assert_eq!(a.packet, vm, "bytes unchanged, checksums included");
        assert_eq!(a.address, Some(divert::RawAddress(address)));
        assert_eq!(b.layer, Layer::Network);
        assert_eq!(b.packet, other_port);
        assert_eq!(b.address, Some(divert::RawAddress(address)));
        let counters = &f.relay.shared.counters;
        assert_eq!(counters.egress_passed.get(), 2);
        assert_eq!(counters.dropped_ics_copy(Layer::Forward).get(), 0);
        assert_eq!(counters.dropped_ics_copy(Layer::Network).get(), 0);
        // Not a client's packets nor a foreign reply.
        assert_eq!(f.relay.shared.clients.snapshot().len(), 1);
        assert_eq!(counters.dropped(classify::Reason::ForeignReply).get(), 0);
        cleanup(&f);
    }

    #[tokio::test]
    async fn egress_with_no_client_packet_before_it_is_passed_on() {
        let mut f = fixture_guard(
            no_dns(),
            DhcpMode::Windows,
            CaptureMode::Forward,
            Upstream::fixed(None),
            true,
        );
        // Nothing was sent by a client, so this is not a copy of anything.
        let forward = f.capture.on(Layer::Forward);
        let copy = udp_packet(PC_UPSTREAM, SERVER, 63, 443);
        let injected = &mut f.injected;
        let passed = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            forward.send(copy.clone()).await.unwrap();
            recv_out(injected).await
        })
        .await;
        assert_eq!(passed.packet, copy, "no client packet came first");
        assert_eq!(f.relay.shared.counters.egress_passed.get(), 1);
        cleanup(&f);
    }

    #[tokio::test]
    async fn without_the_guard_an_egress_packet_is_a_bad_source() {
        let mut f = fixture_with(no_dns(), DhcpMode::Tetherlink, CaptureMode::Forward);
        let forward = f.capture.on(Layer::Forward);
        let injected = &mut f.injected;
        let silence = drive_with(&mut f.relay, &mut f.engine, &f.lease_path, async {
            forward
                .send(udp_packet(PC_UPSTREAM, SERVER, 63, 443))
                .await
                .unwrap();
            timeout(Duration::from_millis(300), injected.recv())
                .await
                .is_err()
        })
        .await;
        assert!(silence);
        let counters = &f.relay.shared.counters;
        assert_eq!(counters.dropped(classify::Reason::BadSource).get(), 1);
        assert_eq!(counters.egress_passed.get(), 0);
        cleanup(&f);
    }
}
