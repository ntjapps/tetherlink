//! The egress guard's memory of what the clients just sent.
//!
//! Internet Connection Sharing's NAT gets its own copy of every client packet
//! and sends it upstream next to the one the relay re-originates (see
//! `divert::capture_filter`). The copy is told apart from every other packet
//! that happens to pass the capture by where it goes: it carries the same
//! protocol, destination address and destination port as a client's packet
//! captured just before it. The registry holds those, so the relay can drop
//! the copy and put anything else back on its way.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use crate::packet::{self, PROTO_TCP, PROTO_UDP};

/// How long a client packet makes its destination count as live. Every
/// further packet to it refreshes the entry, and the ICS copy follows its
/// original at once, so this only has to cover the gap between the two.
pub const LIVE_FOR: Duration = Duration::from_secs(10);
/// Entries kept at most. Past it expired entries are dropped first, and if
/// the table is still full a new destination is not remembered (its ICS copy
/// then passes, which is what the guard does with anything it does not know).
pub const MAX_ENTRIES: usize = 16_384;

/// Protocol, destination address and destination port of a client packet.
pub type FlowKey = (u8, Ipv4Addr, u16);

/// The flow key of a TCP or UDP packet, or `None` for anything else, for a
/// packet that cannot be parsed and for a fragment that is not the first (it
/// has no transport header).
pub fn flow_key(packet: &[u8]) -> Option<FlowKey> {
    let ip = packet::parse_ipv4(packet)?;
    if !matches!(ip.protocol, PROTO_TCP | PROTO_UDP) {
        return None;
    }
    let fragment_offset = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1fff;
    if fragment_offset != 0 {
        return None;
    }
    Some((ip.protocol, ip.dst, packet::dst_port(ip.payload)?))
}

#[derive(Debug, Default)]
pub struct Registry {
    seen: HashMap<FlowKey, Instant>,
}

impl Registry {
    /// A client sent a packet for `key` at `now`.
    pub fn record(&mut self, key: FlowKey, now: Instant) {
        if self.seen.len() >= MAX_ENTRIES && !self.seen.contains_key(&key) {
            self.prune(now);
            if self.seen.len() >= MAX_ENTRIES {
                return;
            }
        }
        self.seen.insert(key, now);
    }

    /// Whether a client sent a packet for `key` less than [`LIVE_FOR`] before
    /// `now`.
    pub fn is_live(&self, key: &FlowKey, now: Instant) -> bool {
        self.seen
            .get(key)
            .is_some_and(|at| now.saturating_duration_since(*at) < LIVE_FOR)
    }

    /// Forget the expired entries.
    pub fn prune(&mut self, now: Instant) {
        self.seen
            .retain(|_, at| now.saturating_duration_since(*at) < LIVE_FOR);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const REMOTE: Ipv4Addr = Ipv4Addr::new(57, 144, 192, 192);

    fn key(port: u16) -> FlowKey {
        (PROTO_UDP, REMOTE, port)
    }

    #[test]
    fn a_recorded_destination_is_live_until_it_expires() {
        let mut registry = Registry::default();
        let t0 = Instant::now();
        assert!(!registry.is_live(&key(443), t0));
        registry.record(key(443), t0);
        assert!(registry.is_live(&key(443), t0));
        assert!(registry.is_live(&key(443), t0 + Duration::from_secs(9)));
        assert!(!registry.is_live(&key(443), t0 + LIVE_FOR));
        // Protocol, address and port all count.
        assert!(!registry.is_live(&key(444), t0));
        assert!(!registry.is_live(&(PROTO_TCP, REMOTE, 443), t0));
        assert!(!registry.is_live(&(PROTO_UDP, Ipv4Addr::new(57, 144, 192, 193), 443), t0));
    }

    #[test]
    fn every_client_packet_refreshes_the_entry() {
        let mut registry = Registry::default();
        let t0 = Instant::now();
        registry.record(key(443), t0);
        registry.record(key(443), t0 + Duration::from_secs(8));
        assert!(registry.is_live(&key(443), t0 + Duration::from_secs(15)));
        assert!(!registry.is_live(&key(443), t0 + Duration::from_secs(18)));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn a_time_before_the_record_is_not_a_panic() {
        let mut registry = Registry::default();
        let t0 = Instant::now();
        registry.record(key(1), t0 + Duration::from_secs(5));
        assert!(registry.is_live(&key(1), t0));
    }

    #[test]
    fn pruning_drops_only_the_expired_entries() {
        let mut registry = Registry::default();
        let t0 = Instant::now();
        registry.record(key(1), t0);
        registry.record(key(2), t0 + Duration::from_secs(8));
        registry.prune(t0 + Duration::from_secs(12));
        assert_eq!(registry.len(), 1);
        assert!(registry.is_live(&key(2), t0 + Duration::from_secs(12)));
    }

    #[test]
    fn the_table_is_bounded_and_makes_room_by_expiring_first() {
        let mut registry = Registry::default();
        let t0 = Instant::now();
        for port in 0..MAX_ENTRIES {
            registry.record((PROTO_UDP, REMOTE, port as u16), t0);
        }
        assert_eq!(registry.len(), MAX_ENTRIES);
        // Full of live entries: a new destination is not remembered, but a
        // known one is still refreshed.
        let later = t0 + Duration::from_secs(5);
        registry.record((PROTO_TCP, REMOTE, 1), later);
        assert_eq!(registry.len(), MAX_ENTRIES);
        assert!(!registry.is_live(&(PROTO_TCP, REMOTE, 1), later));
        registry.record((PROTO_UDP, REMOTE, 7), later);
        assert!(registry.is_live(&(PROTO_UDP, REMOTE, 7), later + Duration::from_secs(8)));
        // Once the old entries have expired the next record prunes them.
        let expired = t0 + LIVE_FOR + Duration::from_secs(1);
        registry.record((PROTO_TCP, REMOTE, 1), expired);
        assert!(registry.is_live(&(PROTO_TCP, REMOTE, 1), expired));
        assert!(registry.len() <= 2, "len {}", registry.len());
    }

    fn udp_packet(dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4([192, 168, 137, 20], dst, 64)
            .udp(40000, dst_port)
            .write(&mut out, b"quic")
            .unwrap();
        out
    }

    #[test]
    fn flow_keys_come_from_tcp_and_udp_packets_only() {
        assert_eq!(
            flow_key(&udp_packet([57, 144, 192, 192], 443)),
            Some((PROTO_UDP, REMOTE, 443))
        );
        let mut tcp = Vec::new();
        PacketBuilder::ipv4([192, 168, 137, 20], [57, 144, 192, 192], 64)
            .tcp(40000, 80, 1, 1000)
            .write(&mut tcp, &[])
            .unwrap();
        assert_eq!(flow_key(&tcp), Some((PROTO_TCP, REMOTE, 80)));
        let mut icmp = Vec::new();
        PacketBuilder::ipv4([192, 168, 137, 20], [57, 144, 192, 192], 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut icmp, b"x")
            .unwrap();
        assert_eq!(flow_key(&icmp), None);
        assert_eq!(flow_key(&[0x45, 0, 0]), None);
    }

    #[test]
    fn only_the_first_fragment_has_a_transport_header_to_key_on() {
        let mut first = udp_packet([57, 144, 192, 192], 443);
        first[6] = 0x20; // more fragments, offset 0
        assert_eq!(flow_key(&first), Some((PROTO_UDP, REMOTE, 443)));
        let mut later = udp_packet([57, 144, 192, 192], 443);
        later[6] = 0x00;
        later[7] = 0xb9; // offset 185
        assert_eq!(flow_key(&later), None);
    }
}
