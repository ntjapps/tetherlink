//! DHCP message handling (`Engine`) and the UDP loop that drives it (`run`).
//!
//! Replies are always broadcast to 255.255.255.255:68: a client that is still
//! configuring has no IP address and cannot be ARPed, so unicasting to it is
//! not reliable.

use std::{io::ErrorKind, net::Ipv4Addr, path::PathBuf, time::Duration};

use anyhow::{bail, Context, Result};
use dhcproto::{
    v4::{DhcpOption, Message, MessageType, Opcode, OptionCode, CLIENT_PORT, SERVER_PORT},
    Decodable, Encodable,
};
use tokio::{net::UdpSocket, time::sleep};
use tracing::{debug, info, warn};

use super::{now_secs, save_leases, Access, ClientFilter, Lease, Pool};
use crate::mac::Mac;

/// Pad replies to the classic BOOTP minimum so strict relays and clients accept them.
const MIN_PACKET_LEN: usize = 300;
const MAX_HOSTNAME_LEN: usize = 63;

/// Addressing handed to clients.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// The hotspot's own address: server id, default gateway and DNS server.
    pub server_ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub broadcast: Ipv4Addr,
}

pub struct Engine {
    params: Params,
    pool: Pool,
    filter: ClientFilter,
}

impl Engine {
    pub fn new(params: Params, pool: Pool, filter: ClientFilter) -> Self {
        Self {
            params,
            pool,
            filter,
        }
    }

    /// Leases to persist if they changed since the last call.
    pub fn changed_leases(&mut self, now: u64) -> Option<&[Lease]> {
        self.pool.purge(now);
        if self.pool.take_dirty() {
            Some(self.pool.leases())
        } else {
            None
        }
    }

    /// Process one client message; `Some` is the reply to broadcast.
    pub fn handle(&mut self, req: &Message, now: u64) -> Option<Message> {
        if req.opcode() != Opcode::BootRequest {
            return None;
        }
        let kind = req.opts().msg_type()?;
        if !req.giaddr().is_unspecified() {
            debug!("ignoring relayed DHCP request");
            return None;
        }
        let Some(mac) = Mac::from_slice(req.chaddr()) else {
            debug!("ignoring DHCP request without an Ethernet hardware address");
            return None;
        };
        match self.filter.check(mac) {
            Access::Allowed => {}
            Access::Blocked => {
                info!(%mac, ?kind, "ignoring blocked client");
                return None;
            }
            Access::NotAllowed => {
                info!(%mac, ?kind, "ignoring client that is not on the allow list");
                return None;
            }
        }

        let key = client_key(req, mac);
        match kind {
            MessageType::Discover => self.on_discover(req, mac, &key, now),
            MessageType::Request => self.on_request(req, mac, &key, now),
            MessageType::Inform => Some(self.inform_ack(req)),
            MessageType::Release => {
                let ip = req.ciaddr();
                if self.pool.release(&key, ip, now) {
                    info!(%mac, %ip, "lease released");
                }
                None
            }
            MessageType::Decline => {
                if let Some(ip) = requested_ip(req) {
                    warn!(%mac, %ip, "client reported address already in use, quarantining it");
                    self.pool.decline(&key, ip, now);
                }
                None
            }
            _ => None,
        }
    }

    fn on_discover(&mut self, req: &Message, mac: Mac, key: &str, now: u64) -> Option<Message> {
        match self.pool.offer(key, requested_ip(req), now) {
            Some(ip) => {
                debug!(%mac, %ip, "offering address");
                let mut reply = self.reply(req, MessageType::Offer);
                reply.set_yiaddr(ip);
                self.add_config(&mut reply, Some(self.pool.lease_secs()));
                Some(reply)
            }
            None => {
                warn!(%mac, "address pool exhausted, no offer made");
                None
            }
        }
    }

    fn on_request(&mut self, req: &Message, mac: Mac, key: &str, now: u64) -> Option<Message> {
        if let Some(server) = server_id(req) {
            if server != self.params.server_ip {
                debug!(%mac, %server, "client chose another DHCP server");
                self.pool.drop_offer(key);
                return None;
            }
        }
        // Renewing/rebinding clients put their address in ciaddr; selecting and
        // init-reboot clients use the requested-address option.
        let ip = match req.ciaddr() {
            ip if !ip.is_unspecified() => ip,
            _ => requested_ip(req)?,
        };
        match self.pool.ack(key, mac, ip, hostname(req), now) {
            Some(bound) => {
                let lease = &bound.lease;
                if bound.is_new {
                    info!(
                        mac = %lease.mac,
                        ip = %lease.ip,
                        hostname = lease.hostname.as_deref().unwrap_or("-"),
                        "client lease"
                    );
                } else {
                    debug!(mac = %lease.mac, ip = %lease.ip, "client lease renewed");
                }
                let mut reply = self.reply(req, MessageType::Ack);
                reply.set_yiaddr(ip);
                self.add_config(&mut reply, Some(self.pool.lease_secs()));
                Some(reply)
            }
            None => {
                info!(%mac, %ip, "requested address not available, sending NAK");
                let mut reply = self.reply(req, MessageType::Nak);
                reply.set_flags(req.flags().set_broadcast());
                let text = "requested address is not available".to_owned();
                reply.opts_mut().insert(DhcpOption::Message(text));
                Some(reply)
            }
        }
    }

    /// INFORM: the client has its own address and only wants configuration.
    fn inform_ack(&self, req: &Message) -> Message {
        let mut reply = self.reply(req, MessageType::Ack);
        reply.set_ciaddr(req.ciaddr());
        self.add_config(&mut reply, None);
        reply
    }

    fn reply(&self, req: &Message, kind: MessageType) -> Message {
        let server = self.params.server_ip;
        let unset = Ipv4Addr::UNSPECIFIED;
        let mut reply =
            Message::new_with_id(req.xid(), unset, unset, server, req.giaddr(), req.chaddr());
        reply
            .set_opcode(Opcode::BootReply)
            .set_htype(req.htype())
            .set_flags(req.flags());
        let opts = reply.opts_mut();
        opts.insert(DhcpOption::MessageType(kind));
        opts.insert(DhcpOption::ServerIdentifier(server));
        reply
    }

    fn add_config(&self, reply: &mut Message, lease_secs: Option<u32>) {
        let p = &self.params;
        let opts = reply.opts_mut();
        opts.insert(DhcpOption::SubnetMask(p.mask));
        opts.insert(DhcpOption::BroadcastAddr(p.broadcast));
        opts.insert(DhcpOption::Router(vec![p.server_ip]));
        opts.insert(DhcpOption::DomainNameServer(vec![p.server_ip]));
        if let Some(secs) = lease_secs {
            opts.insert(DhcpOption::AddressLeaseTime(secs));
            opts.insert(DhcpOption::Renewal(secs / 2));
            opts.insert(DhcpOption::Rebinding(secs - secs / 8));
        }
    }
}

/// Stable client identity: the client-id option if present, else the MAC. The
/// usual Ethernet client id (type 1 + MAC) collapses to the MAC itself so a
/// client is the same whether or not it sends the option.
fn client_key(req: &Message, mac: Mac) -> String {
    match req.opts().get(OptionCode::ClientIdentifier) {
        Some(DhcpOption::ClientIdentifier(id)) if !id.is_empty() => match id.as_slice() {
            [1, rest @ ..] if rest.len() == 6 => Mac::from_slice(rest).unwrap_or(mac).to_string(),
            _ => {
                let hex: Vec<String> = id.iter().map(|b| format!("{b:02x}")).collect();
                format!("id-{}", hex.join(""))
            }
        },
        _ => mac.to_string(),
    }
}

fn requested_ip(req: &Message) -> Option<Ipv4Addr> {
    match req.opts().get(OptionCode::RequestedIpAddress) {
        Some(DhcpOption::RequestedIpAddress(ip)) => Some(*ip),
        _ => None,
    }
}

fn server_id(req: &Message) -> Option<Ipv4Addr> {
    match req.opts().get(OptionCode::ServerIdentifier) {
        Some(DhcpOption::ServerIdentifier(ip)) => Some(*ip),
        _ => None,
    }
}

/// The client-supplied host name with control characters removed and the
/// length capped; it is only used for display.
fn hostname(req: &Message) -> Option<String> {
    let Some(DhcpOption::Hostname(raw)) = req.opts().get(OptionCode::Hostname) else {
        return None;
    };
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_HOSTNAME_LEN)
        .collect();
    let clean = clean.trim().to_owned();
    (!clean.is_empty()).then_some(clean)
}

pub fn encode(msg: &Message) -> Result<Vec<u8>> {
    let mut bytes = msg.to_vec().context("encoding DHCP reply")?;
    if bytes.len() < MIN_PACKET_LEN {
        bytes.resize(MIN_PACKET_LEN, 0);
    }
    Ok(bytes)
}

/// Bind the DHCP server socket to the hotspot address, port 67.
///
/// Bound to the specific gateway address (not 0.0.0.0) so only traffic arriving
/// on the hotspot interface is seen and no other interface's DHCP chatter
/// reaches us. Windows delivers limited-broadcast DHCPDISCOVERs received on an
/// interface to a socket bound to that interface's unicast address.
pub async fn bind(ip: Ipv4Addr) -> Result<UdpSocket> {
    let mut retries = 0;
    let socket = loop {
        match UdpSocket::bind((ip, SERVER_PORT)).await {
            Ok(socket) => break socket,
            // A freshly added address is briefly unusable while Windows
            // checks it for duplicates.
            Err(e) if e.kind() == ErrorKind::AddrNotAvailable && retries < 20 => {
                retries += 1;
                sleep(Duration::from_millis(250)).await;
            }
            Err(e) if matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => {
                bail!(
                    "cannot bind UDP port {SERVER_PORT} on {ip} ({e}): another DHCP server \
                     (for example Windows Internet Connection Sharing or Mobile Hotspot) \
                     owns it. Stop that service and try again"
                );
            }
            Err(e) => return Err(e).with_context(|| format!("binding DHCP socket on {ip}")),
        }
    };
    socket
        .set_broadcast(true)
        .context("enabling broadcast on the DHCP socket")?;
    Ok(socket)
}

/// Serve DHCP until the socket fails persistently.
pub async fn run(socket: UdpSocket, mut engine: Engine, lease_path: PathBuf) -> Result<()> {
    let mut buf = vec![0u8; 2048];
    let mut failures = 0u32;
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(received) => {
                failures = 0;
                received
            }
            // Windows reports an earlier ICMP port-unreachable (a client that
            // vanished after our broadcast) as a reset on the next receive.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
            Err(e) => {
                failures += 1;
                if failures >= 20 {
                    bail!("DHCP socket receive keeps failing: {e}");
                }
                warn!("DHCP receive failed: {e}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let req = match Message::from_bytes(&buf[..len]) {
            Ok(req) => req,
            Err(e) => {
                debug!(%from, "ignoring undecodable packet: {e}");
                continue;
            }
        };
        let now = now_secs();
        if let Some(reply) = engine.handle(&req, now) {
            match encode(&reply) {
                Ok(bytes) => {
                    let dest = (Ipv4Addr::BROADCAST, CLIENT_PORT);
                    if let Err(e) = socket.send_to(&bytes, dest).await {
                        warn!("sending DHCP reply failed: {e}");
                    }
                }
                Err(e) => warn!("{e:#}"),
            }
        }
        if let Some(leases) = engine.changed_leases(now) {
            if let Err(e) = save_leases(&lease_path, leases) {
                warn!("could not save leases: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 137, last)
    }

    fn mac(last: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, last])
    }

    fn engine_with(filter: ClientFilter, pool_end: u8) -> Engine {
        let params = Params {
            server_ip: GATEWAY,
            mask: MASK,
            broadcast: ip(255),
        };
        let pool = Pool::new(ip(10), ip(pool_end), GATEWAY, 12);
        Engine::new(params, pool, filter)
    }

    fn engine() -> Engine {
        engine_with(ClientFilter::default(), 20)
    }

    fn msg(kind: MessageType, last: u8) -> Message {
        let unset = Ipv4Addr::UNSPECIFIED;
        let mut m = Message::new_with_id(0xdead_beef, unset, unset, unset, unset, &mac(last).0);
        set(&mut m, DhcpOption::MessageType(kind));
        m
    }

    fn set(m: &mut Message, opt: DhcpOption) {
        m.opts_mut().insert(opt);
    }

    fn discover(last: u8) -> Message {
        msg(MessageType::Discover, last)
    }

    fn selecting(last: u8, want: Ipv4Addr) -> Message {
        let mut m = msg(MessageType::Request, last);
        set(&mut m, DhcpOption::RequestedIpAddress(want));
        set(&mut m, DhcpOption::ServerIdentifier(GATEWAY));
        m
    }

    fn kind_of(m: &Message) -> MessageType {
        m.opts().msg_type().unwrap()
    }

    /// Run DISCOVER then REQUEST and return the ACKed address.
    fn bind_client(e: &mut Engine, last: u8, now: u64) -> Ipv4Addr {
        let offer = e.handle(&discover(last), now).unwrap();
        let ack = e.handle(&selecting(last, offer.yiaddr()), now).unwrap();
        assert_eq!(kind_of(&ack), MessageType::Ack);
        ack.yiaddr()
    }

    fn secs(m: &Message, code: OptionCode) -> u32 {
        match m.opts().get(code) {
            Some(DhcpOption::AddressLeaseTime(v))
            | Some(DhcpOption::Renewal(v))
            | Some(DhcpOption::Rebinding(v)) => *v,
            other => panic!("expected a time option, got {other:?}"),
        }
    }

    #[test]
    fn discover_gets_offer_with_full_configuration() {
        let mut e = engine();
        let req = discover(1);
        let offer = e.handle(&req, NOW).unwrap();
        assert_eq!(kind_of(&offer), MessageType::Offer);
        assert_eq!(offer.opcode(), Opcode::BootReply);
        assert_eq!(offer.xid(), req.xid());
        assert_eq!(offer.chaddr(), &mac(1).0);
        assert_eq!(offer.yiaddr(), ip(10));
        let opts = offer.opts();
        assert_eq!(
            opts.get(OptionCode::SubnetMask),
            Some(&DhcpOption::SubnetMask(MASK))
        );
        assert_eq!(
            opts.get(OptionCode::Router),
            Some(&DhcpOption::Router(vec![GATEWAY]))
        );
        assert_eq!(
            opts.get(OptionCode::DomainNameServer),
            Some(&DhcpOption::DomainNameServer(vec![GATEWAY]))
        );
        assert_eq!(
            opts.get(OptionCode::ServerIdentifier),
            Some(&DhcpOption::ServerIdentifier(GATEWAY))
        );
        assert_eq!(secs(&offer, OptionCode::AddressLeaseTime), 12 * 3600);
        assert_eq!(secs(&offer, OptionCode::Renewal), 6 * 3600);
        let t2 = secs(&offer, OptionCode::Rebinding);
        assert_eq!(t2, 12 * 3600 - 12 * 3600 / 8);
    }

    #[test]
    fn broadcast_flag_is_echoed() {
        let mut e = engine();
        let mut req = discover(1);
        req.set_flags(req.flags().set_broadcast());
        let offer = e.handle(&req, NOW).unwrap();
        assert!(offer.flags().broadcast());
    }

    #[test]
    fn full_exchange_records_lease_with_hostname() {
        let mut e = engine();
        let offer = e.handle(&discover(1), NOW).unwrap();
        let mut req = selecting(1, offer.yiaddr());
        set(&mut req, DhcpOption::Hostname("my-phone".into()));
        let ack = e.handle(&req, NOW).unwrap();
        assert_eq!(kind_of(&ack), MessageType::Ack);
        assert_eq!(ack.yiaddr(), ip(10));
        assert_eq!(secs(&ack, OptionCode::AddressLeaseTime), 12 * 3600);

        let leases = e.changed_leases(NOW).unwrap().to_vec();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].mac, mac(1));
        assert_eq!(leases[0].ip, ip(10));
        assert_eq!(leases[0].hostname.as_deref(), Some("my-phone"));
        assert!(e.changed_leases(NOW).is_none());
    }

    #[test]
    fn same_client_gets_same_address_across_exchanges() {
        let mut e = engine();
        let first = bind_client(&mut e, 1, NOW);
        bind_client(&mut e, 2, NOW);
        assert_eq!(bind_client(&mut e, 1, NOW + 100), first);
    }

    #[test]
    fn request_for_taken_address_is_nakked() {
        let mut e = engine();
        let taken = bind_client(&mut e, 1, NOW);
        let nak = e.handle(&selecting(2, taken), NOW).unwrap();
        assert_eq!(kind_of(&nak), MessageType::Nak);
        assert!(nak.yiaddr().is_unspecified());
        assert!(nak.flags().broadcast());
        assert!(nak.opts().get(OptionCode::Message).is_some());
        assert!(nak.opts().get(OptionCode::AddressLeaseTime).is_none());
    }

    #[test]
    fn request_outside_pool_is_nakked() {
        let mut e = engine();
        let nak = e.handle(&selecting(1, ip(200)), NOW).unwrap();
        assert_eq!(kind_of(&nak), MessageType::Nak);
    }

    #[test]
    fn request_for_another_server_is_ignored_and_frees_the_offer() {
        let mut e = engine_with(ClientFilter::default(), 10);
        let offer = e.handle(&discover(1), NOW).unwrap();
        let second = e.handle(&discover(2), NOW);
        assert!(second.is_none(), "only address is on offer");
        let mut req = selecting(1, offer.yiaddr());
        set(&mut req, DhcpOption::ServerIdentifier(ip(77)));
        assert!(e.handle(&req, NOW).is_none());
        assert!(e.handle(&discover(2), NOW).is_some());
    }

    #[test]
    fn init_reboot_request_without_server_id_is_acked() {
        let mut e = engine();
        let mut req = msg(MessageType::Request, 1);
        set(&mut req, DhcpOption::RequestedIpAddress(ip(15)));
        let ack = e.handle(&req, NOW).unwrap();
        assert_eq!(kind_of(&ack), MessageType::Ack);
        assert_eq!(ack.yiaddr(), ip(15));
    }

    #[test]
    fn renewal_uses_ciaddr_and_extends_the_lease() {
        let mut e = engine();
        let addr = bind_client(&mut e, 1, NOW);
        e.changed_leases(NOW);
        let mut req = msg(MessageType::Request, 1);
        req.set_ciaddr(addr);
        let ack = e.handle(&req, NOW + 6 * 3600).unwrap();
        assert_eq!(kind_of(&ack), MessageType::Ack);
        assert_eq!(ack.yiaddr(), addr);
        let leases = e.changed_leases(NOW + 6 * 3600).unwrap();
        assert_eq!(leases[0].expires, NOW + 6 * 3600 + 12 * 3600);
    }

    #[test]
    fn request_without_any_address_is_ignored() {
        let mut e = engine();
        assert!(e.handle(&msg(MessageType::Request, 1), NOW).is_none());
    }

    #[test]
    fn release_makes_the_address_available_again() {
        let mut e = engine_with(ClientFilter::default(), 10);
        let addr = bind_client(&mut e, 1, NOW);
        assert!(e.handle(&discover(2), NOW).is_none());
        let mut rel = msg(MessageType::Release, 1);
        rel.set_ciaddr(addr);
        assert!(e.handle(&rel, NOW + 1).is_none());
        assert_eq!(bind_client(&mut e, 2, NOW + 2), addr);
    }

    #[test]
    fn decline_removes_the_address_from_circulation() {
        let mut e = engine();
        let addr = bind_client(&mut e, 1, NOW);
        let mut dec = msg(MessageType::Decline, 1);
        set(&mut dec, DhcpOption::RequestedIpAddress(addr));
        assert!(e.handle(&dec, NOW + 1).is_none());
        let next = bind_client(&mut e, 1, NOW + 2);
        assert_ne!(next, addr);
    }

    #[test]
    fn inform_gets_configuration_without_a_lease() {
        let mut e = engine();
        let mut req = msg(MessageType::Inform, 1);
        req.set_ciaddr(ip(99));
        let ack = e.handle(&req, NOW).unwrap();
        assert_eq!(kind_of(&ack), MessageType::Ack);
        assert!(ack.yiaddr().is_unspecified());
        assert_eq!(ack.ciaddr(), ip(99));
        assert!(ack.opts().get(OptionCode::AddressLeaseTime).is_none());
        assert!(ack.opts().get(OptionCode::SubnetMask).is_some());
        assert!(e.changed_leases(NOW).is_none());
    }

    #[test]
    fn blocked_and_unlisted_clients_get_no_reply() {
        let filter = ClientFilter::new(vec![mac(1), mac(2)], vec![mac(2)]);
        let mut e = engine_with(filter, 20);
        assert!(e.handle(&discover(1), NOW).is_some());
        assert!(e.handle(&discover(2), NOW).is_none(), "blocked");
        assert!(e.handle(&discover(3), NOW).is_none(), "not on allow list");
        assert!(e.handle(&selecting(3, ip(15)), NOW).is_none());
        assert!(e.changed_leases(NOW).is_none());
    }

    #[test]
    fn block_list_alone_does_not_restrict_others() {
        let mut e = engine_with(ClientFilter::new(vec![], vec![mac(9)]), 20);
        assert!(e.handle(&discover(1), NOW).is_some());
        assert!(e.handle(&discover(9), NOW).is_none());
    }

    #[test]
    fn relayed_and_non_request_messages_are_ignored() {
        let mut e = engine();
        let mut relayed = discover(1);
        relayed.set_giaddr(ip(2));
        assert!(e.handle(&relayed, NOW).is_none());
        let mut reply = discover(1);
        reply.set_opcode(Opcode::BootReply);
        assert!(e.handle(&reply, NOW).is_none());
        assert!(e.handle(&msg(MessageType::Offer, 1), NOW).is_none());
        assert!(e.handle(&Message::default(), NOW).is_none());
    }

    #[test]
    fn client_id_option_identifies_the_client_across_mac_changes() {
        let mut e = engine();
        let id = vec![0xff, 1, 2, 3, 4];
        let mut a = discover(1);
        set(&mut a, DhcpOption::ClientIdentifier(id.clone()));
        let mut b = discover(2);
        set(&mut b, DhcpOption::ClientIdentifier(id));
        let first = e.handle(&a, NOW).unwrap().yiaddr();
        assert_eq!(e.handle(&b, NOW).unwrap().yiaddr(), first);
    }

    #[test]
    fn ethernet_client_id_matches_plain_mac_identity() {
        let mut with_id = discover(1);
        let mut id = vec![1];
        id.extend_from_slice(&mac(1).0);
        set(&mut with_id, DhcpOption::ClientIdentifier(id));
        assert_eq!(client_key(&with_id, mac(1)), mac(1).to_string());
        assert_eq!(client_key(&discover(1), mac(1)), mac(1).to_string());
    }

    #[test]
    fn hostname_is_sanitised() {
        let mut m = discover(1);
        set(&mut m, DhcpOption::Hostname("  lap\u{0}top\n ".into()));
        assert_eq!(hostname(&m).as_deref(), Some("laptop"));
        set(&mut m, DhcpOption::Hostname("\u{0}".into()));
        assert_eq!(hostname(&m), None);
        set(&mut m, DhcpOption::Hostname("x".repeat(200)));
        assert_eq!(hostname(&m).unwrap().len(), MAX_HOSTNAME_LEN);
        assert_eq!(hostname(&discover(1)), None);
    }

    #[test]
    fn encoded_reply_is_padded_and_decodes_back() {
        let mut e = engine();
        let offer = e.handle(&discover(1), NOW).unwrap();
        let bytes = encode(&offer).unwrap();
        assert!(bytes.len() >= MIN_PACKET_LEN);
        let decoded = Message::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.yiaddr(), offer.yiaddr());
        assert_eq!(kind_of(&decoded), MessageType::Offer);
        let router = offer.opts().get(OptionCode::Router);
        assert_eq!(decoded.opts().get(OptionCode::Router), router);
    }

    #[test]
    fn decoded_wire_request_is_handled() {
        let mut e = engine();
        let wire = discover(4).to_vec().unwrap();
        let req = Message::from_bytes(&wire).unwrap();
        assert!(e.handle(&req, NOW).is_some());
    }
}
