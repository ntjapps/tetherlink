//! IPv4 reassembly of the fragmented datagrams clients send. Fragments used to
//! be dropped, which broke the (few, but real) apps and games that send UDP
//! datagrams larger than one Wi-Fi packet. Memory is bounded: a limited number
//! of datagrams may be pending at once, each at most 64 KiB, and an
//! incomplete one is forgotten after a few seconds.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

/// How long the fragments of one datagram may take to arrive.
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Datagrams being put together at the same time.
const MAX_PENDING: usize = 64;
/// Fragments of one datagram.
const MAX_FRAGMENTS: usize = 64;
const MAX_DATAGRAM: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    ident: u16,
}

#[derive(Debug)]
struct Pending {
    started: Instant,
    /// The IP header of the first fragment (offset 0), once it has arrived.
    header: Option<Vec<u8>>,
    /// Payload pieces by their byte offset.
    parts: Vec<(usize, Vec<u8>)>,
    /// Payload length, known once the last fragment has arrived.
    total: Option<usize>,
}

#[derive(Debug, Default)]
pub struct Reassembler {
    pending: HashMap<Key, Pending>,
}

impl Reassembler {
    /// Take one fragment. Returns the whole datagram, as one unfragmented
    /// IPv4 packet (header checksum not updated: the relay recomputes all
    /// checksums), once its last missing piece arrives.
    pub fn push(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        if packet.len() < 20 {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if header_len < 20 || total_len < header_len || total_len > packet.len() {
            return None;
        }
        let flags = u16::from_be_bytes([packet[6], packet[7]]);
        let more = flags & 0x2000 != 0;
        let offset = usize::from(flags & 0x1fff) * 8;
        let data = &packet[header_len..total_len];
        // Every fragment but the last carries a multiple of 8 bytes.
        if (more && data.len() % 8 != 0) || offset + data.len() > MAX_DATAGRAM - header_len {
            return None;
        }
        let key = Key {
            src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            protocol: packet[9],
            ident: u16::from_be_bytes([packet[4], packet[5]]),
        };
        self.expire(now);
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            return None;
        }
        let entry = self.pending.entry(key).or_insert_with(|| Pending {
            started: now,
            header: None,
            parts: Vec::new(),
            total: None,
        });
        if entry.parts.len() >= MAX_FRAGMENTS {
            self.pending.remove(&key);
            return None;
        }
        if offset == 0 {
            entry.header = Some(packet[..header_len].to_vec());
        }
        if !more {
            entry.total = Some(offset + data.len());
        }
        entry.parts.push((offset, data.to_vec()));
        let complete = complete(entry)?;
        self.pending.remove(&key);
        Some(complete)
    }

    /// Forget datagrams whose fragments did not all arrive in time.
    pub fn expire(&mut self, now: Instant) {
        self.pending
            .retain(|_, p| now.duration_since(p.started) < REASSEMBLY_TIMEOUT);
    }

    #[cfg(test)]
    fn pending(&self) -> usize {
        self.pending.len()
    }
}

/// The reassembled packet, if every byte has arrived.
fn complete(pending: &mut Pending) -> Option<Vec<u8>> {
    let total = pending.total?;
    let header = pending.header.as_ref()?;
    pending.parts.sort_by_key(|(offset, _)| *offset);
    let mut covered = 0;
    for (offset, data) in &pending.parts {
        if *offset > covered {
            return None;
        }
        covered = covered.max(offset + data.len());
    }
    if covered < total {
        return None;
    }
    let mut packet = header.clone();
    packet.resize(header.len() + total, 0);
    for (offset, data) in &pending.parts {
        let start = header.len() + offset;
        let end = (start + data.len()).min(packet.len());
        packet[start..end].copy_from_slice(&data[..end - start]);
    }
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    // Not a fragment any more; Don't Fragment and the reserved bit are kept.
    packet[6] &= 0xc0;
    packet[7] = 0;
    Some(packet)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use super::*;
    use crate::packet;

    fn datagram() -> (Vec<u8>, Vec<Vec<u8>>) {
        let src = SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 20), 50000);
        let dst = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 27015);
        let payload: Vec<u8> = (0..3000u32).map(|i| (i * 13) as u8).collect();
        let whole = packet::build_udp(src, dst, &payload);
        (
            whole,
            packet::build_udp_packets(src, dst, &payload, 1500, 99),
        )
    }

    /// The reassembled packet equals the original apart from the flags
    /// (which lose Don't Fragment in the fragments) and the header checksum.
    fn same_datagram(a: &[u8], b: &[u8]) {
        assert_eq!(a.len(), b.len());
        assert_eq!(a[..4], b[..4]);
        assert_eq!(a[8..10], b[8..10]);
        assert_eq!(a[12..], b[12..]);
        let ip = packet::parse_ipv4(a).unwrap();
        assert!(!ip.fragment);
    }

    #[test]
    fn fragments_in_order_give_the_datagram() {
        let (whole, fragments) = datagram();
        assert_eq!(fragments.len(), 3);
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.push(&fragments[0], now).is_none());
        assert!(r.push(&fragments[1], now).is_none());
        let out = r.push(&fragments[2], now).unwrap();
        same_datagram(&out, &whole);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn fragments_out_of_order_and_duplicated_give_the_datagram() {
        let (whole, fragments) = datagram();
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.push(&fragments[2], now).is_none());
        assert!(r.push(&fragments[0], now).is_none());
        assert!(r.push(&fragments[2], now).is_none());
        let out = r.push(&fragments[1], now).unwrap();
        same_datagram(&out, &whole);
    }

    #[test]
    fn incomplete_datagrams_expire() {
        let (_, fragments) = datagram();
        let mut r = Reassembler::default();
        let now = Instant::now();
        r.push(&fragments[0], now);
        assert_eq!(r.pending(), 1);
        r.expire(now + REASSEMBLY_TIMEOUT);
        assert_eq!(r.pending(), 0);
        // The rest arriving late does not complete anything.
        assert!(r.push(&fragments[1], now + REASSEMBLY_TIMEOUT).is_none());
        assert!(r.push(&fragments[2], now + REASSEMBLY_TIMEOUT).is_none());
    }

    #[test]
    fn pending_datagrams_are_capped() {
        let (_, fragments) = datagram();
        let mut r = Reassembler::default();
        let now = Instant::now();
        for ident in 0..(MAX_PENDING as u16 + 10) {
            let mut first = fragments[0].clone();
            first[4..6].copy_from_slice(&ident.to_be_bytes());
            r.push(&first, now);
        }
        assert_eq!(r.pending(), MAX_PENDING);
    }

    #[test]
    fn malformed_fragments_are_ignored() {
        let (_, fragments) = datagram();
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert!(r.push(&fragments[0][..10], now).is_none());
        // A middle fragment whose length is not a multiple of 8.
        let mut odd = fragments[0].clone();
        odd.pop();
        let len = odd.len() as u16;
        odd[2..4].copy_from_slice(&len.to_be_bytes());
        assert!(r.push(&odd, now).is_none());
        assert_eq!(r.pending(), 0);
    }
}
