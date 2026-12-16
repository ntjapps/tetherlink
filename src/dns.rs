//! DNS for hotspot clients: their queries are forwarded unchanged to the DNS
//! servers this PC itself uses. Forwarding the raw message keeps every record
//! type and extension working, and the answers are the ones the PC would get.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use tokio::{net::TcpStream, time::timeout};
use tracing::{debug, info};

use crate::{
    egress::{self, Egress},
    upstream::{Failure, Upstream},
};

/// How long the list of servers is reused before it is read from the system again.
const REFRESH_AFTER: Duration = Duration::from_secs(30);
/// After a failure to reach any server the list is read again, but not more
/// often than this.
const FORCED_REFRESH_AFTER: Duration = Duration::from_secs(3);
/// How long one server gets to answer a UDP query before the next is tried.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_PORT: u16 = 53;
/// Larger than any UDP reply a server can send.
const REPLY_BUFFER: usize = 65_535;
/// At most this many servers are kept.
const MAX_SERVERS: usize = 6;
const HEADER_LEN: usize = 12;

type ServerSource = Box<dyn Fn() -> Vec<IpAddr> + Send + Sync>;

/// The list of servers as last read, and what it was read for.
struct Cached {
    read_at: Instant,
    /// The upstream's generation at the time: a change of network means the
    /// list is read again at once.
    generation: u64,
    servers: Arc<[IpAddr]>,
}

/// Forwards DNS queries to the PC's own DNS servers.
pub struct Dns {
    source: ServerSource,
    cache: Mutex<Option<Cached>>,
    /// Set when no server could be reached: read the list again soon.
    stale: AtomicBool,
    port: u16,
    upstream: Arc<Upstream>,
}

impl Dns {
    /// `source` reads the current list of servers; it is called again every
    /// 30 seconds or so, when the upstream changes and when no server answers,
    /// so a change of network is picked up.
    pub fn new(source: impl Fn() -> Vec<IpAddr> + Send + Sync + 'static) -> Self {
        Self {
            source: Box::new(source),
            cache: Mutex::new(None),
            stale: AtomicBool::new(false),
            port: DNS_PORT,
            upstream: Upstream::fixed(None),
        }
    }

    /// Ask the servers through `upstream` (see `upstream` and `egress`).
    pub fn with_upstream(mut self, upstream: Arc<Upstream>) -> Self {
        self.upstream = upstream;
        self
    }

    #[cfg(test)]
    pub fn for_test(servers: Vec<IpAddr>, port: u16) -> Self {
        Self::new(move || servers.clone()).with_port(port)
    }

    #[cfg(test)]
    fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// The servers to ask, in order of preference. An empty read of the system
    /// configuration keeps the previous list.
    pub fn servers(&self) -> Arc<[IpAddr]> {
        let generation = self.upstream.generation();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.as_ref() {
            let age = cached.read_at.elapsed();
            let forced = self.stale.load(Ordering::Relaxed) && age >= FORCED_REFRESH_AFTER;
            if age < REFRESH_AFTER && cached.generation == generation && !forced {
                return cached.servers.clone();
            }
        }
        self.stale.store(false, Ordering::Relaxed);
        let fresh: Arc<[IpAddr]> = (self.source)().into();
        let servers = match cache.as_ref() {
            Some(old) if fresh.is_empty() => old.servers.clone(),
            Some(old) if old.servers != fresh => {
                info!(servers = %list(&fresh), "DNS servers changed");
                fresh
            }
            _ => fresh,
        };
        *cache = Some(Cached {
            read_at: Instant::now(),
            generation,
            servers: servers.clone(),
        });
        servers
    }

    /// Forward one UDP query and return the first reply. A reply that does not
    /// fit `max_reply` bytes (a hotspot packet) is replaced by an empty answer
    /// with the truncated flag, which makes the client retry over TCP.
    pub async fn forward_udp(&self, query: &[u8], max_reply: usize) -> Option<Vec<u8>> {
        if query.len() < HEADER_LEN {
            return None;
        }
        let egress = match self.upstream.egress() {
            Ok(egress) => egress,
            Err(e) => {
                self.upstream.note_failure(Failure::Dns, &e);
                return None;
            }
        };
        let servers = self.servers();
        let mut last = io::Error::other("no DNS servers are known");
        for &server in servers.iter() {
            match ask(egress, SocketAddr::new(server, self.port), query).await {
                Ok(reply) => {
                    self.upstream.note_ok();
                    return if reply.len() <= max_reply {
                        Some(reply)
                    } else {
                        truncated_reply(query)
                    };
                }
                Err(e) => {
                    debug!(%server, "DNS server did not answer: {e}");
                    last = e;
                }
            }
        }
        self.failed(&last);
        None
    }

    /// Open a TCP connection to the first DNS server that accepts one.
    pub async fn connect_tcp(&self) -> io::Result<TcpStream> {
        let result = self.connect_tcp_inner().await;
        match &result {
            Ok(_) => self.upstream.note_ok(),
            Err(e) => self.failed(e),
        }
        result
    }

    async fn connect_tcp_inner(&self) -> io::Result<TcpStream> {
        let egress = self.upstream.egress()?;
        let servers = self.servers();
        if servers.is_empty() {
            return Err(io::Error::other("no DNS servers are configured on this PC"));
        }
        let mut last = io::Error::other("no DNS server reachable");
        for &server in servers.iter() {
            let addr = SocketAddr::new(server, self.port);
            match egress::connect_tcp(egress, addr, TCP_CONNECT_TIMEOUT).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
            debug!(%server, "could not connect to DNS server: {last}");
        }
        Err(last)
    }

    /// No server could be used: count it, and read the list (and, through the
    /// upstream, the route) again soon.
    fn failed(&self, error: &io::Error) {
        self.stale.store(true, Ordering::Relaxed);
        self.upstream.note_failure(Failure::Dns, error);
    }
}

fn list(servers: &[IpAddr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Send `query` to `server` and wait for a reply with the same message id.
async fn ask(egress: Option<Egress>, server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let socket = egress::bind_udp(egress, server.is_ipv6())?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buffer = vec![0u8; REPLY_BUFFER];
    let wait = async {
        loop {
            let n = socket.recv(&mut buffer).await?;
            if is_reply_to(&buffer[..n], query) {
                return Ok::<usize, io::Error>(n);
            }
        }
    };
    let n = timeout(QUERY_TIMEOUT, wait)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    buffer.truncate(n);
    Ok(buffer)
}

/// A response (QR bit set) carrying the query's message id.
fn is_reply_to(reply: &[u8], query: &[u8]) -> bool {
    reply.len() >= HEADER_LEN && reply[..2] == query[..2] && reply[2] & 0x80 != 0
}

/// A response to `query` that carries no answers and has the truncated (TC)
/// flag set: the client is expected to repeat the query over TCP.
fn truncated_reply(query: &[u8]) -> Option<Vec<u8>> {
    let mut end = HEADER_LEN;
    loop {
        let len = usize::from(*query.get(end)?);
        if len == 0 {
            end += 1;
            break;
        }
        // Compression pointers do not occur in a question.
        if len & 0xc0 != 0 {
            return None;
        }
        end += len + 1;
    }
    end += 4; // QTYPE and QCLASS
    let mut reply = query.get(..end)?.to_vec();
    let recursion_desired = reply[2] & 0x01;
    reply[2] = 0x80 | 0x02 | recursion_desired; // QR, TC
    reply[3] = 0x80; // RA, RCODE 0
    reply[4..6].copy_from_slice(&1u16.to_be_bytes());
    reply[6..12].fill(0);
    Some(reply)
}

/// One adapter's DNS configuration, as read from the system.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct AdapterDns {
    pub if_index: u32,
    pub up: bool,
    pub servers: Vec<IpAddr>,
}

/// Addresses that are never a usable DNS server: unspecified, multicast, the
/// IPv6 link-local and (deprecated) site-local addresses Windows lists as
/// placeholders, and the hotspot's own address.
fn usable_server(ip: IpAddr, hotspot_gateway: Ipv4Addr) -> bool {
    match ip {
        IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4 == hotspot_gateway),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_unspecified()
                || v6.is_multicast()
                || first & 0xffc0 == 0xfe80
                || first & 0xffc0 == 0xfec0)
        }
    }
}

/// The DNS servers to forward to: those of the interface the default route
/// uses first, then those of the other adapters that are up (lowest interface
/// index first). The hotspot's own adapter and address are skipped, as are
/// duplicates.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn select_servers(
    adapters: &[AdapterDns],
    default_route_if: Option<u32>,
    hotspot_if: u32,
    hotspot_gateway: Ipv4Addr,
) -> Vec<IpAddr> {
    let mut candidates: Vec<&AdapterDns> = adapters
        .iter()
        .filter(|a| a.up && a.if_index != hotspot_if)
        .collect();
    candidates.sort_by_key(|a| (Some(a.if_index) != default_route_if, a.if_index));
    let mut servers: Vec<IpAddr> = Vec::new();
    for ip in candidates.iter().flat_map(|a| a.servers.iter().copied()) {
        if usable_server(ip, hotspot_gateway) && !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    servers.truncate(MAX_SERVERS);
    servers
}

/// The DNS servers this PC uses, read from the system. Those of `preferred_if`
/// (the shared connection, when one is chosen) come first, otherwise those of
/// the interface the default route uses.
pub fn system_servers(
    hotspot_if: u32,
    hotspot_gateway: Ipv4Addr,
    preferred_if: Option<u32>,
) -> Vec<IpAddr> {
    #[cfg(windows)]
    {
        let adapters = win::read_adapters();
        select_servers(
            &adapters,
            preferred_if.or_else(win::default_route_interface),
            hotspot_if,
            hotspot_gateway,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (hotspot_if, hotspot_gateway, preferred_if);
        Vec::new()
    }
}

/// The interface Windows' default route uses (None off Windows, or when it
/// cannot be told).
pub fn default_route_if() -> Option<u32> {
    #[cfg(windows)]
    {
        win::default_route_interface()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS},
        NetworkManagement::{
            IpHelper::{
                GetAdaptersAddresses, GetBestInterface, GAA_FLAG_SKIP_ANYCAST,
                GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
                IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };

    use super::AdapterDns;

    /// A documentation address (RFC 5737): only used to ask which interface
    /// the default route would send it out of; nothing is sent.
    const ROUTE_PROBE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    pub fn default_route_interface() -> Option<u32> {
        let mut index = 0u32;
        // SAFETY: `index` is a valid out parameter.
        let rc = unsafe { GetBestInterface(u32::from_ne_bytes(ROUTE_PROBE.octets()), &mut index) };
        (rc == ERROR_SUCCESS.0).then_some(index)
    }

    pub fn read_adapters() -> Vec<AdapterDns> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size: u32 = 16 * 1024;
        for _ in 0..5 {
            // u64 elements give the 8-byte alignment the structures need.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `first` points at a zeroed buffer of at least `size` bytes.
            let rc = unsafe {
                GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size)
            };
            if rc == ERROR_BUFFER_OVERFLOW.0 {
                continue;
            }
            if rc != ERROR_SUCCESS.0 {
                return Vec::new();
            }
            // SAFETY: the call succeeded, so `first` heads a valid list that
            // lives in `buffer` until the end of this iteration.
            return unsafe { read_list(first) };
        }
        Vec::new()
    }

    /// # Safety
    /// `first` must head a list returned by `GetAdaptersAddresses` whose
    /// backing buffer outlives this call.
    unsafe fn read_list(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<AdapterDns> {
        let mut adapters = Vec::new();
        let mut current = first;
        while !current.is_null() {
            let a = unsafe { &*current };
            let mut servers = Vec::new();
            let mut dns: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP = a.FirstDnsServerAddress;
            while !dns.is_null() {
                let entry = unsafe { &*dns };
                if let Some(ip) = unsafe { sockaddr_ip(entry.Address.lpSockaddr) } {
                    servers.push(ip);
                }
                dns = entry.Next;
            }
            adapters.push(AdapterDns {
                if_index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                up: a.OperStatus == IfOperStatusUp,
                servers,
            });
            current = a.Next;
        }
        adapters
    }

    /// # Safety
    /// `sockaddr` must be null or point at a valid socket address structure.
    unsafe fn sockaddr_ip(
        sockaddr: *const windows::Win32::Networking::WinSock::SOCKADDR,
    ) -> Option<IpAddr> {
        if sockaddr.is_null() {
            return None;
        }
        let family = unsafe { (*sockaddr).sa_family };
        if family == AF_INET {
            let sin = unsafe { &*sockaddr.cast::<SOCKADDR_IN>() };
            let raw = unsafe { sin.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        } else if family == AF_INET6 {
            let sin6 = unsafe { &*sockaddr.cast::<SOCKADDR_IN6>() };
            let bytes = unsafe { sin6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::UdpSocket;

    use super::*;

    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn adapter(if_index: u32, up: bool, servers: &[IpAddr]) -> AdapterDns {
        AdapterDns {
            if_index,
            up,
            servers: servers.to_vec(),
        }
    }

    #[test]
    fn default_route_adapter_comes_first() {
        let adapters = [
            adapter(3, true, &[v4(10, 0, 0, 1)]),
            adapter(7, true, &[v4(192, 168, 1, 1), v4(192, 168, 1, 2)]),
            adapter(9, true, &[v4(172, 16, 0, 1)]),
        ];
        let got = select_servers(&adapters, Some(7), 99, GATEWAY);
        assert_eq!(
            got,
            [
                v4(192, 168, 1, 1),
                v4(192, 168, 1, 2),
                v4(10, 0, 0, 1),
                v4(172, 16, 0, 1)
            ]
        );
        // Without a default route: lowest interface index first.
        let got = select_servers(&adapters, None, 99, GATEWAY);
        assert_eq!(got[0], v4(10, 0, 0, 1));
    }

    #[test]
    fn skips_hotspot_down_adapters_placeholders_and_duplicates() {
        let site_local: IpAddr = "fec0:0:0:ffff::1".parse().unwrap();
        let link_local: IpAddr = "fe80::1".parse().unwrap();
        let global: IpAddr = "2001:db8::53".parse().unwrap();
        let adapters = [
            adapter(5, true, &[v4(203, 0, 113, 8)]), // the hotspot itself
            adapter(6, false, &[v4(203, 0, 113, 9)]), // not up
            adapter(7, true, &[GATEWAY.into(), v4(0, 0, 0, 0)]), // our own address, unspecified
            adapter(
                8,
                true,
                &[
                    site_local,
                    link_local,
                    global,
                    v4(1, 2, 3, 4),
                    v4(1, 2, 3, 4),
                ],
            ),
            adapter(9, true, &[v4(1, 2, 3, 4), "ff02::1".parse().unwrap()]),
        ];
        assert_eq!(
            select_servers(&adapters, Some(8), 5, GATEWAY),
            [global, v4(1, 2, 3, 4)]
        );
    }

    #[test]
    fn server_list_is_capped() {
        let servers: Vec<IpAddr> = (1..=20).map(|i| v4(10, 0, 0, i)).collect();
        let adapters = [adapter(2, true, &servers)];
        assert_eq!(
            select_servers(&adapters, Some(2), 99, GATEWAY).len(),
            MAX_SERVERS
        );
    }

    #[test]
    fn server_list_is_cached_and_an_empty_read_keeps_the_old_list() {
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = reads.clone();
        let dns = Dns::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            vec![v4(192, 0, 2, 53)]
        });
        assert_eq!(&*dns.servers(), &[v4(192, 0, 2, 53)]);
        assert_eq!(&*dns.servers(), &[v4(192, 0, 2, 53)]);
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        // Force a refresh that finds nothing.
        let empty = Dns::new(Vec::new);
        *empty.cache.lock().unwrap() = Some(Cached {
            read_at: Instant::now() - REFRESH_AFTER - Duration::from_secs(1),
            generation: 0,
            servers: vec![v4(2, 2, 2, 2)].into(),
        });
        assert_eq!(&*empty.servers(), &[v4(2, 2, 2, 2)]);
    }

    fn counting(reads: &Arc<AtomicUsize>) -> Dns {
        let counter = reads.clone();
        Dns::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            vec![v4(192, 0, 2, 53)]
        })
    }

    fn connected(last: u8) -> crate::upstream::Resolved {
        crate::upstream::Resolved {
            lookup: crate::upstream::Lookup::Connected(Egress {
                if_index: 3,
                addr: Ipv4Addr::new(192, 168, 1, last),
            }),
            own: None,
        }
    }

    fn upstream(resolved: crate::upstream::Resolved) -> Arc<Upstream> {
        Upstream::new(
            Some("Home".into()),
            resolved,
            crate::upstream::OwnAddrs::default(),
            Box::new(|| None),
        )
    }

    #[test]
    fn servers_are_read_again_when_the_upstream_changes() {
        let reads = Arc::new(AtomicUsize::new(0));
        let up = upstream(connected(5));
        let dns = counting(&reads).with_upstream(up.clone());
        dns.servers();
        dns.servers();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        up.apply(connected(6));
        dns.servers();
        dns.servers();
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "the new network is read at once"
        );
    }

    #[tokio::test]
    async fn no_answer_from_any_server_is_counted_and_the_list_is_read_again_soon() {
        // A UDP port nobody listens on: the loopback answers with a refusal.
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        drop(silent);
        let reads = Arc::new(AtomicUsize::new(0));
        let counter = reads.clone();
        let up = upstream(crate::upstream::Resolved {
            lookup: crate::upstream::Lookup::Automatic(None),
            own: None,
        });
        let dns = Dns::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            vec![v4(127, 0, 0, 1)]
        })
        .with_port(port)
        .with_upstream(up.clone());
        assert!(dns
            .forward_udp(&query(&["a", "b"], 1), 1472)
            .await
            .is_none());
        assert_eq!(up.failures.dns.get(), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // Too soon after the last read: the cached list is used.
        dns.servers();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // Later, the failure makes the next use read the list again.
        dns.cache.lock().unwrap().as_mut().unwrap().read_at =
            Instant::now() - FORCED_REFRESH_AFTER - Duration::from_secs(1);
        dns.servers();
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        // Without a failure in between, a list that age is still fresh.
        dns.cache.lock().unwrap().as_mut().unwrap().read_at =
            Instant::now() - FORCED_REFRESH_AFTER - Duration::from_secs(1);
        dns.servers();
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_disconnected_shared_connection_fails_dns_fast_and_is_counted() {
        let reads = Arc::new(AtomicUsize::new(0));
        let up = upstream(crate::upstream::Resolved {
            lookup: crate::upstream::Lookup::Unavailable("down".into()),
            own: None,
        });
        let dns = counting(&reads).with_upstream(up.clone());
        assert!(dns.forward_udp(&query(&["a"], 2), 1472).await.is_none());
        assert!(dns.connect_tcp().await.is_err());
        assert_eq!(up.failures.unavailable.get(), 2);
        assert_eq!(reads.load(Ordering::SeqCst), 0, "no server was asked");
    }

    fn query(name: &[&str], id: u16) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    #[test]
    fn reply_matching_requires_response_bit_and_id() {
        let q = query(&["example", "com"], 0xabcd);
        let mut reply = q.clone();
        assert!(!is_reply_to(&reply, &q), "a query is not a reply");
        reply[2] |= 0x80;
        assert!(is_reply_to(&reply, &q));
        reply[0] ^= 1;
        assert!(!is_reply_to(&reply, &q));
        assert!(!is_reply_to(&reply[..11], &q));
    }

    #[test]
    fn truncated_reply_keeps_the_question_and_sets_tc() {
        let q = query(&["example", "com"], 0x1234);
        let r = truncated_reply(&q).unwrap();
        assert_eq!(r.len(), q.len());
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80, "QR");
        assert_eq!(r[2] & 0x02, 0x02, "TC");
        assert_eq!(r[2] & 0x01, 0x01, "RD copied");
        assert_eq!(r[3], 0x80);
        assert_eq!(&r[4..6], &[0, 1]);
        assert_eq!(&r[6..12], &[0; 6]);
        assert_eq!(&r[12..], &q[12..]);
        // Anything after the first question (EDNS records) is dropped.
        let mut with_extra = q.clone();
        with_extra.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(truncated_reply(&with_extra).unwrap().len(), q.len());
        // Not a well-formed question.
        assert!(truncated_reply(&q[..14]).is_none());
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        assert!(truncated_reply(&pointer).is_none());
    }

    async fn udp_server(reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> u16 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if let Some(r) = reply(&buf[..n]) {
                    let _ = socket.send_to(&r, from).await;
                }
            }
        });
        port
    }

    fn answer(q: &[u8], extra: usize) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] |= 0x80;
        r.extend(std::iter::repeat_n(7u8, extra));
        r
    }

    #[tokio::test]
    async fn forwards_the_raw_query_and_returns_the_raw_reply() {
        let port = udp_server(|q| Some(answer(q, 3))).await;
        let dns = Dns::new(|| vec![v4(127, 0, 0, 1)]).with_port(port);
        let q = query(&["example", "org"], 77);
        let reply = dns.forward_udp(&q, 1472).await.unwrap();
        assert_eq!(reply, answer(&q, 3));
    }

    #[tokio::test]
    async fn oversized_reply_becomes_a_truncated_answer() {
        let port = udp_server(|q| Some(answer(q, 1600))).await;
        let dns = Dns::new(|| vec![v4(127, 0, 0, 1)]).with_port(port);
        let q = query(&["big", "test"], 5);
        let reply = dns.forward_udp(&q, 1472).await.unwrap();
        assert_eq!(reply[2] & 0x02, 0x02);
        assert_eq!(reply.len(), q.len());
    }

    #[tokio::test]
    async fn tries_the_next_server_when_one_is_silent() {
        // The same port is used for every server address, so the first server
        // is a loopback address nothing answers on and the second one works.
        let port = udp_server(|q| Some(answer(q, 0))).await;
        let dns = Dns::new(|| vec![v4(127, 0, 0, 2), v4(127, 0, 0, 1)]).with_port(port);
        let q = query(&["a", "b"], 9);
        let started = Instant::now();
        let reply = dns.forward_udp(&q, 1472).await;
        assert_eq!(reply, Some(answer(&q, 0)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn no_servers_or_garbage_gives_no_answer() {
        let dns = Dns::new(Vec::new);
        assert!(dns.forward_udp(&query(&["a"], 1), 1472).await.is_none());
        assert!(dns.forward_udp(&[1, 2, 3], 1472).await.is_none());
        assert!(dns.connect_tcp().await.is_err());
    }

    #[tokio::test]
    async fn tcp_connects_to_the_first_reachable_server() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let dns = Dns::new(|| vec![v4(127, 0, 0, 1)]).with_port(port);
        let (stream, accepted) = tokio::join!(dns.connect_tcp(), listener.accept());
        assert!(stream.is_ok());
        assert!(accepted.is_ok());
    }
}
