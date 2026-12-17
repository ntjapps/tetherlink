//! UDP for hotspot clients, translated like a home router does it rather than
//! through the user-space stack.
//!
//! Each client socket (address and port) gets ONE socket of this PC, whatever
//! it talks to ("endpoint-independent mapping"), so games, voice and video
//! calls that discover their public address through one server and are then
//! reached by others keep working (a "moderate"/type 2 NAT instead of a
//! strict one). Datagrams from the internet are let through from any address
//! the client has sent to, on any port ("address-dependent filtering").
//! Datagrams of any size are relayed: ones that do not fit a hotspot packet
//! reach the client in fragments.

use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::mpsc::{self, error::TrySendError},
    time::Instant,
};
use tracing::debug;

use super::{
    flows::{is_icmp_feedback, FlowPermit},
    Shared, MTU,
};
use crate::{divert::Outgoing, packet, upstream::Binding};

/// Datagrams queued from the capture loop to one mapping before more are
/// dropped (the capture loop never waits on a single client).
const QUEUE: usize = 512;
/// Remote addresses one mapping lets datagrams in from.
const MAX_PEERS: usize = 1024;
const RECV_BUFFER: usize = 65_535;

/// A client datagram for the internet.
#[derive(Debug)]
pub struct Datagram {
    pub dst: SocketAddrV4,
    pub payload: Vec<u8>,
}

/// The open mappings, by client socket.
#[derive(Default)]
pub struct Mappings {
    by_client: HashMap<SocketAddrV4, mpsc::Sender<Datagram>>,
}

/// What became of a datagram handed to `Mappings::send`.
#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    Queued,
    /// The mapping's queue is full; the datagram was dropped.
    Full,
    /// No mapping exists yet: open one with `open`.
    NoMapping(Datagram),
}

impl PartialEq for Datagram {
    fn eq(&self, other: &Self) -> bool {
        self.dst == other.dst && self.payload == other.payload
    }
}

impl Eq for Datagram {}

impl Mappings {
    pub fn send(&mut self, client: SocketAddrV4, datagram: Datagram) -> Sent {
        let Some(tx) = self.by_client.get(&client) else {
            return Sent::NoMapping(datagram);
        };
        match tx.try_send(datagram) {
            Ok(()) => Sent::Queued,
            Err(TrySendError::Full(_)) => Sent::Full,
            Err(TrySendError::Closed(datagram)) => {
                self.by_client.remove(&client);
                Sent::NoMapping(datagram)
            }
        }
    }

    /// Open a mapping for `client` with its first datagram; returns the task
    /// that runs it, to be spawned.
    pub fn open(
        &mut self,
        client: SocketAddrV4,
        first: Datagram,
        context: Context,
    ) -> std::io::Result<impl std::future::Future<Output = ()> + Send + 'static> {
        let (socket, binding) = context.shared.upstream.bind_udp()?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let _ = tx.try_send(first);
        self.by_client.insert(client, tx);
        Ok(run(client, socket, binding, rx, context))
    }

    /// Forget the mappings that have ended.
    pub fn prune(&mut self) {
        self.by_client.retain(|_, tx| !tx.is_closed());
    }

    pub fn len(&self) -> usize {
        self.by_client.len()
    }
}

/// What a mapping task needs besides its socket.
pub struct Context {
    pub shared: Arc<Shared>,
    pub inject: mpsc::Sender<Outgoing>,
    pub idle: Duration,
    pub permit: FlowPermit,
}

/// A mapping ends (and the client's next datagram opens a new one) when its
/// socket no longer matches the upstream, or a send says the route is gone.
async fn run(
    client: SocketAddrV4,
    socket: UdpSocket,
    binding: Binding,
    mut from_client: mpsc::Receiver<Datagram>,
    context: Context,
) {
    let Context {
        shared,
        inject,
        idle,
        permit: _permit,
    } = context;
    let mut peers: HashSet<Ipv4Addr> = HashSet::new();
    let mut buffer = vec![0u8; RECV_BUFFER];
    let expiry = tokio::time::sleep(idle);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            datagram = from_client.recv() => {
                let Some(Datagram { dst, payload }) = datagram else {
                    return;
                };
                if shared.upstream.is_stale(&binding) {
                    debug!(%client, "udp mapping closed (the upstream changed)");
                    return;
                }
                if peers.len() < MAX_PEERS {
                    peers.insert(*dst.ip());
                }
                if let Err(e) = socket.send_to(&payload, dst).await {
                    shared.counters.udp_send_failed.bump();
                    debug!(%client, %dst, "udp send failed: {e}");
                    if shared.upstream.udp_send_failed(&e) {
                        return;
                    }
                    // ICMP feedback for an earlier datagram, a full send
                    // buffer: the mapping stays, but a failed send is not
                    // activity (a client that keeps sending into a dead
                    // socket must not keep it alive).
                    continue;
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (n, from) = match received {
                    Ok((n, SocketAddr::V4(from))) => (n, from),
                    Ok(_) => continue,
                    // Reported for an earlier datagram: not the mapping's end.
                    Err(e) if is_icmp_feedback(&e) => continue,
                    Err(e) => {
                        debug!(%client, "udp mapping ended: {e}");
                        return;
                    }
                };
                if !peers.contains(from.ip()) {
                    shared.counters.udp_filtered.bump();
                    continue;
                }
                let ident = shared.next_ip_id.fetch_add(1, Ordering::Relaxed);
                let packets = packet::build_udp_packets(from, client, &buffer[..n], MTU, ident);
                if packets.len() > 1 {
                    shared.counters.udp_fragmented.bump();
                }
                let layer = shared.rules.reply_layer(*from.ip());
                for packet in packets {
                    shared.clients.record_down(*client.ip(), packet.len());
                    if inject.send(Outgoing::new(layer, packet)).await.is_err() {
                        return;
                    }
                }
            }
            _ = &mut expiry => {
                debug!(%client, "udp mapping closed (idle)");
                return;
            }
        }
        expiry.as_mut().reset(Instant::now() + idle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dgram(port: u16) -> Datagram {
        Datagram {
            dst: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), port),
            payload: vec![1, 2, 3],
        }
    }

    #[test]
    fn datagrams_without_a_mapping_are_handed_back() {
        let mut m = Mappings::default();
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 20), 5000);
        assert_eq!(m.send(client, dgram(1)), Sent::NoMapping(dgram(1)));
    }

    #[test]
    fn a_full_queue_drops_and_a_closed_one_is_forgotten() {
        let mut m = Mappings::default();
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 20), 5000);
        let (tx, rx) = mpsc::channel(1);
        m.by_client.insert(client, tx);
        assert_eq!(m.send(client, dgram(1)), Sent::Queued);
        assert_eq!(m.send(client, dgram(2)), Sent::Full);
        drop(rx);
        assert_eq!(m.send(client, dgram(3)), Sent::NoMapping(dgram(3)));
        assert_eq!(m.len(), 0);
        let (tx, rx) = mpsc::channel(1);
        m.by_client.insert(client, tx);
        drop(rx);
        m.prune();
        assert_eq!(m.len(), 0);
    }
}
