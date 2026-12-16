//! Flows: what happens to a TCP stream or UDP flow that the user-space stack
//! has terminated. Each is re-originated as an ordinary socket of this PC, so
//! it follows the PC's own routing and policy.

use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::Instant,
};

use crate::{dns::Dns, upstream::Upstream};

/// How long connecting to the destination may take.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A DNS flow is one query and its answer in practice, so it is closed after a
/// short silence; a long idle time would use up the client's flow allowance.
const DNS_IDLE: Duration = Duration::from_secs(5);
/// Queries of one DNS flow that may be waiting for an answer at the same time.
const MAX_PENDING_QUERIES: usize = 16;
const DATAGRAM_BUFFER: usize = 2048;
const REPLY_BUFFER: usize = 65_535;

/// Flows allowed per client and in total.
#[derive(Debug, Clone, Copy)]
pub struct FlowLimits {
    pub per_client: usize,
    pub total: usize,
}

impl Default for FlowLimits {
    fn default() -> Self {
        Self {
            per_client: 1024,
            total: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDenied {
    /// This client has too many flows.
    Client,
    /// The relay has too many flows altogether.
    Total,
}

#[derive(Debug, Default)]
struct Table {
    per_client: HashMap<Ipv4Addr, usize>,
    total: usize,
}

/// Counts the open flows. Cloning shares the table.
#[derive(Debug, Clone)]
pub struct Flows {
    limits: FlowLimits,
    table: Arc<Mutex<Table>>,
}

/// One open flow; the slot is given back on drop.
#[derive(Debug)]
pub struct FlowPermit {
    client: Ipv4Addr,
    table: Arc<Mutex<Table>>,
}

impl Flows {
    pub fn new(limits: FlowLimits) -> Self {
        Self {
            limits,
            table: Arc::default(),
        }
    }

    pub fn try_acquire(&self, client: Ipv4Addr) -> Result<FlowPermit, FlowDenied> {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if table.total >= self.limits.total {
            return Err(FlowDenied::Total);
        }
        let count = table.per_client.entry(client).or_default();
        if *count >= self.limits.per_client {
            return Err(FlowDenied::Client);
        }
        *count += 1;
        table.total += 1;
        Ok(FlowPermit {
            client,
            table: self.table.clone(),
        })
    }

    pub fn active(&self, client: Ipv4Addr) -> usize {
        let table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.per_client.get(&client).copied().unwrap_or(0)
    }

    pub fn total(&self) -> usize {
        self.table.lock().unwrap_or_else(|e| e.into_inner()).total
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.total = table.total.saturating_sub(1);
        if let Some(count) = table.per_client.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                table.per_client.remove(&self.client);
            }
        }
    }
}

/// Open the connection to `dst` from this PC, through the upstream. A connect
/// that hangs ends with a `TimedOut` error after `TCP_CONNECT_TIMEOUT`; the
/// upstream counts it and warns about it.
pub async fn connect_tcp(upstream: &Upstream, dst: SocketAddr) -> io::Result<TcpStream> {
    upstream.connect_tcp(dst, TCP_CONNECT_TIMEOUT).await
}

/// Pass data both ways until both sides are done; a half-close on one side is
/// passed on to the other. Returns the bytes sent to the server and to the
/// client.
pub async fn pipe<C>(client: &mut C, server: &mut TcpStream) -> io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional(client, server).await
}

/// Relay datagrams between the client and `dst` through one UDP socket of this
/// PC. The flow ends after `idle` without traffic in either direction, or
/// when the client side ends. Datagrams from the server that do not fit
/// `max_payload` bytes are dropped.
pub async fn udp_flow<C>(
    client: &mut C,
    dst: SocketAddr,
    idle: Duration,
    max_payload: usize,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let local: SocketAddr = if dst.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(dst).await?;
    let mut from_client = vec![0u8; DATAGRAM_BUFFER];
    let mut from_server = vec![0u8; REPLY_BUFFER];
    let expiry = tokio::time::sleep(idle);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            read = client.read(&mut from_client) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                match socket.send(&from_client[..n]).await {
                    Ok(_) => {}
                    Err(e) if is_icmp_feedback(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            received = socket.recv(&mut from_server) => {
                match received {
                    Ok(n) if n <= max_payload => client.write_all(&from_server[..n]).await?,
                    Ok(_) => {}
                    // An earlier datagram drew an ICMP error: not the end of the flow.
                    Err(e) if is_icmp_feedback(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            _ = &mut expiry => return Ok(()),
        }
        expiry.as_mut().reset(Instant::now() + idle);
    }
}

/// Errors a connected UDP socket reports after an ICMP error for an earlier datagram.
pub fn is_icmp_feedback(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

/// Answer DNS queries arriving on a UDP flow by forwarding each to the PC's
/// DNS servers. Queries are handled concurrently; the flow ends after a short
/// silence or when the client side ends.
pub async fn dns_udp_flow<C>(
    client: &mut C,
    dns: &Arc<Dns>,
    idle: Duration,
    max_payload: usize,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let idle = idle.min(DNS_IDLE);
    let mut buffer = vec![0u8; DATAGRAM_BUFFER];
    let mut pending: JoinSet<Option<Vec<u8>>> = JoinSet::new();
    let expiry = tokio::time::sleep(idle);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            read = client.read(&mut buffer) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                if pending.len() < MAX_PENDING_QUERIES {
                    let (query, dns) = (buffer[..n].to_vec(), dns.clone());
                    pending.spawn(async move { dns.forward_udp(&query, max_payload).await });
                }
            }
            Some(done) = pending.join_next(), if !pending.is_empty() => {
                if let Ok(Some(reply)) = done {
                    client.write_all(&reply).await?;
                }
            }
            // A query still waiting for its answer keeps the flow open.
            _ = &mut expiry, if pending.is_empty() => return Ok(()),
        }
        expiry.as_mut().reset(Instant::now() + idle);
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use tokio::{
        io::duplex,
        net::{TcpListener, UdpSocket},
        time::timeout,
    };

    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);
    const B: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 21);

    #[test]
    fn per_client_cap_is_enforced_and_slots_are_returned() {
        let flows = Flows::new(FlowLimits {
            per_client: 2,
            total: 10,
        });
        let first = flows.try_acquire(A).unwrap();
        let _second = flows.try_acquire(A).unwrap();
        assert_eq!(flows.try_acquire(A).unwrap_err(), FlowDenied::Client);
        // Another client is unaffected.
        let _other = flows.try_acquire(B).unwrap();
        assert_eq!(flows.active(A), 2);
        assert_eq!(flows.total(), 3);
        drop(first);
        assert_eq!(flows.active(A), 1);
        assert!(flows.try_acquire(A).is_ok());
    }

    #[test]
    fn total_cap_is_enforced_across_clients() {
        let flows = Flows::new(FlowLimits {
            per_client: 5,
            total: 3,
        });
        let held: Vec<_> = [A, B, A]
            .iter()
            .map(|c| flows.try_acquire(*c).unwrap())
            .collect();
        assert_eq!(flows.try_acquire(B).unwrap_err(), FlowDenied::Total);
        assert_eq!(flows.total(), 3);
        drop(held);
        assert_eq!(flows.total(), 0);
        assert_eq!(flows.active(A), 0);
        assert!(flows.try_acquire(B).is_ok());
    }

    #[test]
    fn default_limits_are_1024_per_client_and_4096_total() {
        let limits = FlowLimits::default();
        assert_eq!((limits.per_client, limits.total), (1024, 4096));
    }

    #[tokio::test]
    async fn tcp_flow_relays_both_ways_and_passes_half_close() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dst = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            // The client's half-close arrives as end of stream.
            socket.read_to_end(&mut request).await.unwrap();
            socket
                .write_all(&request.to_ascii_uppercase())
                .await
                .unwrap();
        });
        let (mut client, mut stack_side) = duplex(4096);
        let flow = tokio::spawn(async move {
            let mut server = connect_tcp(&Upstream::fixed(None), dst).await?;
            pipe(&mut stack_side, &mut server).await
        });
        client.write_all(b"hello relay").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"HELLO RELAY");
        let (up, down) = flow.await.unwrap().unwrap();
        assert_eq!((up, down), (11, 11));
    }

    #[tokio::test]
    async fn tcp_flow_to_a_closed_port_fails() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dst = listener.local_addr().unwrap();
        drop(listener);
        let err = connect_tcp(&Upstream::fixed(None), dst).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    async fn udp_echo_server() -> SocketAddr {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn udp_flow_relays_datagrams_and_expires_when_idle() {
        let dst = udp_echo_server().await;
        let (mut client, mut stack_side) = duplex(4096);
        let started = std::time::Instant::now();
        let flow = tokio::spawn(async move {
            udp_flow(&mut stack_side, dst, Duration::from_millis(300), 1472).await
        });
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        // Traffic keeps the flow alive past the idle time measured from the start.
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.write_all(b"again").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"again");
        // Then it is closed after the idle time with no traffic.
        flow.await.unwrap().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(500));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn udp_flow_drops_replies_that_do_not_fit_a_hotspot_packet() {
        let dst = udp_echo_server().await;
        let (mut client, mut stack_side) = duplex(8192);
        let flow = tokio::spawn(async move {
            udp_flow(&mut stack_side, dst, Duration::from_millis(300), 100).await
        });
        client.write_all(&[7u8; 200]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.write_all(&[8u8; 50]).await.unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            &[8u8; 50][..],
            "only the small reply is delivered"
        );
        flow.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_flow_ends_when_the_client_side_closes() {
        let dst = udp_echo_server().await;
        let (client, mut stack_side) = duplex(64);
        drop(client);
        let result = udp_flow(&mut stack_side, dst, Duration::from_secs(30), 1472).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn dns_udp_flow_answers_queries_through_the_pc_resolver() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                let _ = socket.send_to(&reply, from).await;
            }
        });
        let dns = Arc::new(Dns::for_test(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port));
        let (mut client, mut stack_side) = duplex(4096);
        let flow = tokio::spawn(async move {
            dns_udp_flow(&mut stack_side, &dns, Duration::from_secs(60), 1472).await
        });
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        client.write_all(&query).await.unwrap();
        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..2], &[0x12, 0x34]);
        assert_eq!(buf[2] & 0x80, 0x80);
        assert_eq!(n, query.len());
        // The DNS flow closes itself soon after the answer (well before the
        // 60 s UDP idle time).
        let ended = timeout(Duration::from_secs(10), flow).await.unwrap();
        assert!(ended.unwrap().is_ok());
    }
}
