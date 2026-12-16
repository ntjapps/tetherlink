//! IPv4 packet helpers: reading just enough of a captured packet to decide what
//! to do with it, building the few packets tetherlink originates itself (DHCP
//! replies, ICMP echo payloads) and the Internet checksum.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const IPV4_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;
const TTL: u8 = 128;
const FLAG_DONT_FRAGMENT: u16 = 0x4000;
const FLAG_MORE_FRAGMENTS: u16 = 0x2000;
/// More-fragments flag and the 13-bit fragment offset.
const FRAGMENT_BITS: u16 = 0x3fff;

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;

/// A parsed IPv4 header with the payload that follows it.
#[derive(Debug, Clone, Copy)]
pub struct Ipv4<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    /// Part of a fragmented datagram (first, middle or last fragment).
    pub fragment: bool,
    pub payload: &'a [u8],
}

/// Parse an IPv4 packet. Trailing bytes beyond the header's total length are
/// ignored; a packet shorter than its header claims is rejected.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4<'_>> {
    if packet.len() < IPV4_MIN_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if header_len < IPV4_MIN_HEADER || total_len < header_len || total_len > packet.len() {
        return None;
    }
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    Some(Ipv4 {
        src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol: packet[9],
        fragment: flags_and_offset & FRAGMENT_BITS != 0,
        payload: &packet[header_len..total_len],
    })
}

/// The payload of a UDP datagram (the IPv4 payload), checked against the
/// datagram's own length field.
pub fn udp_payload(segment: &[u8]) -> Option<&[u8]> {
    if segment.len() < UDP_HEADER {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
    if !(UDP_HEADER..=segment.len()).contains(&length) {
        return None;
    }
    Some(&segment[UDP_HEADER..length])
}

/// The destination port of a TCP or UDP segment (the IPv4 payload).
pub fn dst_port(segment: &[u8]) -> Option<u16> {
    segment
        .get(2..4)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// An ICMP echo request (the IPv4 payload) with a valid checksum.
#[derive(Debug, Clone, Copy)]
pub struct EchoRequest<'a> {
    pub id: u16,
    pub seq: u16,
    pub data: &'a [u8],
}

pub fn parse_echo_request(message: &[u8]) -> Option<EchoRequest<'_>> {
    if message.len() < ICMP_HEADER
        || message[0] != ICMP_ECHO_REQUEST
        || message[1] != 0
        || checksum(&[message]) != 0
    {
        return None;
    }
    Some(EchoRequest {
        id: u16::from_be_bytes([message[4], message[5]]),
        seq: u16::from_be_bytes([message[6], message[7]]),
        data: &message[ICMP_HEADER..],
    })
}

/// An ICMP echo reply message (no IP header).
pub fn echo_reply_message(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ICMP_HEADER + data.len());
    message.extend_from_slice(&[ICMP_ECHO_REPLY, 0, 0, 0]);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&seq.to_be_bytes());
    message.extend_from_slice(data);
    let sum = checksum(&[&message]);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

/// The Internet checksum (RFC 1071) of the concatenation of `parts`. Only the
/// last part may have an odd length. A correct message sums to zero.
pub fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        let mut words = part.chunks_exact(2);
        for word in &mut words {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        if let [last] = words.remainder() {
            sum += u32::from(*last) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, length: usize) -> [u8; 12] {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&(length as u16).to_be_bytes());
    pseudo
}

/// An IPv4 packet carrying one UDP datagram, with valid checksums.
pub fn build_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = UDP_HEADER + payload.len();
    let total = IPV4_MIN_HEADER + udp_len;
    let mut packet = Vec::with_capacity(total);
    packet.push(0x45);
    packet.push(0);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&FLAG_DONT_FRAGMENT.to_be_bytes());
    packet.push(TTL);
    packet.push(PROTO_UDP);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&src.ip().octets());
    packet.extend_from_slice(&dst.ip().octets());
    packet.extend_from_slice(&src.port().to_be_bytes());
    packet.extend_from_slice(&dst.port().to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    let ip_sum = checksum(&[&packet[..IPV4_MIN_HEADER]]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let pseudo = pseudo_header(*src.ip(), *dst.ip(), PROTO_UDP, udp_len);
    let mut udp_sum = checksum(&[&pseudo, &packet[IPV4_MIN_HEADER..]]);
    if udp_sum == 0 {
        udp_sum = 0xffff;
    }
    packet[26..28].copy_from_slice(&udp_sum.to_be_bytes());
    packet
}

/// One UDP datagram as the IPv4 packets that carry it on a link of `mtu`
/// bytes: a single packet (with Don't Fragment set, as `build_udp`) when it
/// fits, otherwise fragments sharing the identification `ident`. A datagram
/// larger than IPv4 allows gives no packets.
pub fn build_udp_packets(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
    mtu: usize,
    ident: u16,
) -> Vec<Vec<u8>> {
    let whole = build_udp(src, dst, payload);
    if whole.len() <= mtu {
        return vec![whole];
    }
    if whole.len() > usize::from(u16::MAX) || mtu < IPV4_MIN_HEADER + 8 {
        return Vec::new();
    }
    // Every fragment but the last carries a multiple of 8 bytes.
    let chunk = (mtu - IPV4_MIN_HEADER) & !7;
    let segment = &whole[IPV4_MIN_HEADER..];
    let mut packets = Vec::with_capacity(segment.len().div_ceil(chunk));
    let mut offset = 0;
    while offset < segment.len() {
        let end = (offset + chunk).min(segment.len());
        let more = end < segment.len();
        let total = IPV4_MIN_HEADER + end - offset;
        let mut packet = Vec::with_capacity(total);
        packet.extend_from_slice(&whole[..IPV4_MIN_HEADER]);
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&ident.to_be_bytes());
        let flags = if more { FLAG_MORE_FRAGMENTS } else { 0 } | (offset / 8) as u16;
        packet[6..8].copy_from_slice(&flags.to_be_bytes());
        packet[10..12].copy_from_slice(&[0, 0]);
        let sum = checksum(&[&packet[..IPV4_MIN_HEADER]]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend_from_slice(&segment[offset..end]);
        packets.push(packet);
        offset = end;
    }
    packets
}

/// The fields of a TCP segment that show how a connection is going, for the
/// trace log: ports, sequence and acknowledgement numbers, flags, window,
/// payload size, the MSS and window scale a SYN offers, and whether the TCP
/// checksum is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSummary {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: String,
    pub window: u16,
    pub payload: usize,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub checksum_ok: bool,
}

/// Summarise the TCP segment carried by `ip`, or None if it is not a whole,
/// well-formed TCP segment.
pub fn tcp_summary(ip: &Ipv4<'_>) -> Option<TcpSummary> {
    if ip.protocol != PROTO_TCP || ip.fragment {
        return None;
    }
    let segment = ip.payload;
    if segment.len() < 20 {
        return None;
    }
    let header_len = usize::from(segment[12] >> 4) * 4;
    if header_len < 20 || header_len > segment.len() {
        return None;
    }
    let word = |at: usize| {
        u32::from_be_bytes([
            segment[at],
            segment[at + 1],
            segment[at + 2],
            segment[at + 3],
        ])
    };
    let bits = segment[13];
    let names = [
        (0x02, "SYN"),
        (0x10, "ACK"),
        (0x08, "PSH"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x20, "URG"),
    ];
    let flags = names
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(",");
    let (mut mss, mut window_scale) = (None, None);
    let mut options = &segment[20..header_len];
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let Some(&len) = options.get(1) else { break };
                let len = usize::from(len);
                if len < 2 || len > options.len() {
                    break;
                }
                match (kind, len) {
                    (2, 4) => mss = Some(u16::from_be_bytes([options[2], options[3]])),
                    (3, 3) => window_scale = Some(options[2]),
                    _ => {}
                }
                options = &options[len..];
            }
        }
    }
    let pseudo = pseudo_header(ip.src, ip.dst, PROTO_TCP, segment.len());
    Some(TcpSummary {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: word(4),
        ack: word(8),
        flags,
        window: u16::from_be_bytes([segment[14], segment[15]]),
        payload: segment.len() - header_len,
        mss,
        window_scale,
        checksum_ok: checksum(&[&pseudo, segment]) == 0,
    })
}

/// One line describing any IPv4 packet for the trace log: addresses, IP
/// header checksum and length, then the TCP fields of [`tcp_summary`], the
/// UDP ports, length and checksum, or the ICMP type and code. An ICMP error
/// (destination unreachable, time exceeded, parameter problem, ...) carries
/// the start of the packet that caused it, exactly as its sender received
/// it; that embedded packet is decoded too.
pub fn describe(packet: &[u8]) -> String {
    let Some(ip) = parse_ipv4(packet) else {
        return format!("unparsed packet of {} bytes", packet.len());
    };
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let ip_ok = checksum(&[&packet[..header_len]]) == 0;
    let head = format!(
        "{} -> {} ip_len={} ip_csum_ok={ip_ok}{}",
        ip.src,
        ip.dst,
        packet.len(),
        if ip.fragment { " fragment" } else { "" }
    );
    let body = match ip.protocol {
        PROTO_TCP => match tcp_summary(&ip) {
            Some(t) => format!(
                "TCP {}->{} [{}] seq={} ack={} win={} len={} mss={:?} wscale={:?} csum_ok={}",
                t.src_port,
                t.dst_port,
                t.flags,
                t.seq,
                t.ack,
                t.window,
                t.payload,
                t.mss,
                t.window_scale,
                t.checksum_ok
            ),
            None => "TCP (unparsed)".into(),
        },
        PROTO_UDP => describe_udp(&ip),
        PROTO_ICMP => describe_icmp(ip.payload),
        other => format!("protocol {other}"),
    };
    format!("{head} {body}")
}

fn describe_udp(ip: &Ipv4<'_>) -> String {
    let d = ip.payload;
    if ip.fragment || d.len() < UDP_HEADER {
        return "UDP (fragment or short)".into();
    }
    let csum = u16::from_be_bytes([d[6], d[7]]);
    let csum_ok =
        csum == 0 || checksum(&[&pseudo_header(ip.src, ip.dst, PROTO_UDP, d.len()), d]) == 0;
    let (sport, dport) = (
        u16::from_be_bytes([d[0], d[1]]),
        u16::from_be_bytes([d[2], d[3]]),
    );
    let mut text = format!(
        "UDP {sport}->{dport} udp_len={} csum={csum:#06x} csum_ok={csum_ok}",
        u16::from_be_bytes([d[4], d[5]]),
    );
    if sport == 53 || dport == 53 {
        if let Some(dns) = dns_summary(&d[UDP_HEADER..]) {
            text.push_str(" | DNS ");
            text.push_str(&dns);
        }
    }
    text
}

/// A one-line summary of a DNS message: id, query or reply, response code,
/// section counts and the first question (name and type). None if the
/// message is too short to be DNS.
pub fn dns_summary(m: &[u8]) -> Option<String> {
    if m.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([m[0], m[1]]);
    let reply = m[2] & 0x80 != 0;
    let tc = m[2] & 0x02 != 0;
    let rcode = m[3] & 0x0f;
    let count = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]);
    let (qd, an, ns, ar) = (count(4), count(6), count(8), count(10));
    let rcode_name = match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "other",
    };
    let mut text = if reply {
        format!("reply id={id:#06x} rcode={rcode_name}({rcode}) tc={tc} qd={qd} an={an} ns={ns} ar={ar}")
    } else {
        format!("query id={id:#06x} qd={qd} an={an} ns={ns} ar={ar}")
    };
    if qd > 0 {
        let mut name = String::new();
        let mut i = 12;
        loop {
            let len = usize::from(*m.get(i)?);
            if len == 0 {
                i += 1;
                break;
            }
            if len & 0xc0 != 0 {
                return Some(text);
            }
            let label = m.get(i + 1..i + 1 + len)?;
            if !name.is_empty() {
                name.push('.');
            }
            name.extend(
                label
                    .iter()
                    .map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }),
            );
            i += 1 + len;
        }
        let qtype = m.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let qtype_name = match qtype {
            Some(1) => "A".to_string(),
            Some(28) => "AAAA".to_string(),
            Some(5) => "CNAME".to_string(),
            Some(65) => "HTTPS".to_string(),
            Some(12) => "PTR".to_string(),
            Some(t) => t.to_string(),
            None => "?".to_string(),
        };
        text.push_str(&format!(" name={name} type={qtype_name}"));
    }
    Some(text)
}

fn describe_icmp(m: &[u8]) -> String {
    if m.len() < ICMP_HEADER {
        return "ICMP (short)".into();
    }
    let (kind, code) = (m[0], m[1]);
    let name = match kind {
        0 => "echo reply",
        3 => "destination unreachable",
        4 => "source quench",
        5 => "redirect",
        8 => "echo request",
        11 => "time exceeded",
        12 => "parameter problem",
        _ => "other",
    };
    let csum_ok = checksum(&[m]) == 0;
    let mut out = format!(
        "ICMP type={kind} ({name}) code={code} len={} csum_ok={csum_ok}",
        m.len()
    );
    match kind {
        3 if code == 4 => {
            let mtu = u16::from_be_bytes([m[6], m[7]]);
            out.push_str(&format!(" next_hop_mtu={mtu}"));
        }
        12 => out.push_str(&format!(" pointer={}", m[4])),
        _ => {}
    }
    if matches!(kind, 3 | 4 | 5 | 11 | 12) {
        out.push_str(&format!(
            " | original: {}",
            describe_embedded(&m[ICMP_HEADER..])
        ));
    }
    out
}

/// The packet quoted inside an ICMP error: usually cut short, so its lengths
/// and checksums are reported as found, not checked against what is there.
fn describe_embedded(p: &[u8]) -> String {
    if p.len() < IPV4_MIN_HEADER || p[0] >> 4 != 4 {
        return format!("unparsed ({} bytes)", p.len());
    }
    let header_len = usize::from(p[0] & 0x0f) * 4;
    if header_len < IPV4_MIN_HEADER || header_len > p.len() {
        return format!("unparsed ({} bytes)", p.len());
    }
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let total = u16::from_be_bytes([p[2], p[3]]);
    let ip_ok = checksum(&[&p[..header_len]]) == 0;
    let mut out = format!(
        "{src} -> {dst} proto={} ip_total_len={total} ttl={} id={:#06x} ip_csum_ok={ip_ok} quoted={}",
        p[9],
        p[8],
        u16::from_be_bytes([p[4], p[5]]),
        p.len()
    );
    let t = &p[header_len..];
    match p[9] {
        PROTO_TCP if t.len() >= 8 => {
            out.push_str(&format!(
                " TCP {}->{} seq={}",
                u16::from_be_bytes([t[0], t[1]]),
                u16::from_be_bytes([t[2], t[3]]),
                u32::from_be_bytes([t[4], t[5], t[6], t[7]])
            ));
            if t.len() >= 18 {
                out.push_str(&format!(
                    " ack={} flags={:#04x} win={} csum={:#06x}",
                    u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
                    t[13],
                    u16::from_be_bytes([t[14], t[15]]),
                    u16::from_be_bytes([t[16], t[17]])
                ));
            }
        }
        PROTO_UDP if t.len() >= UDP_HEADER => {
            out.push_str(&format!(
                " UDP {}->{} udp_len={} csum={:#06x}",
                u16::from_be_bytes([t[0], t[1]]),
                u16::from_be_bytes([t[2], t[3]]),
                u16::from_be_bytes([t[4], t[5]]),
                u16::from_be_bytes([t[6], t[7]])
            ));
            let quoted = usize::from(total).saturating_sub(header_len);
            if t.len() >= quoted && quoted >= UDP_HEADER {
                let ok =
                    checksum(&[&pseudo_header(src, dst, PROTO_UDP, quoted), &t[..quoted]]) == 0;
                out.push_str(&format!(" csum_ok={ok}"));
            }
        }
        _ => {}
    }
    out
}

/// Recompute the IPv4 header checksum and the TCP/UDP checksum of a captured
/// packet in place. The capture driver may hand over packets whose checksums
/// were left for the network card to fill in. Returns false if the packet is
/// malformed. Fragments keep their transport checksum (it covers data that is
/// not all here), and a UDP checksum of zero ("none") stays zero.
pub fn fix_checksums(packet: &mut [u8]) -> bool {
    let Some(ip) = parse_ipv4(packet) else {
        return false;
    };
    let (src, dst, protocol, fragment) = (ip.src, ip.dst, ip.protocol, ip.fragment);
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    packet[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = checksum(&[&packet[..header_len]]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    if fragment {
        return true;
    }
    let segment = &mut packet[header_len..total_len];
    let offset = match protocol {
        PROTO_TCP if segment.len() >= 20 => 16,
        PROTO_UDP if segment.len() >= UDP_HEADER && segment[6..8] != [0, 0] => 6,
        _ => return true,
    };
    segment[offset..offset + 2].copy_from_slice(&[0, 0]);
    let pseudo = pseudo_header(src, dst, protocol, segment.len());
    let mut sum = checksum(&[&pseudo, segment]);
    if sum == 0 && protocol == PROTO_UDP {
        sum = 0xffff;
    }
    segment[offset..offset + 2].copy_from_slice(&sum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use etherparse::{
        IcmpEchoHeader, Icmpv4Header, Icmpv4Type, IpNumber, PacketBuilder, SlicedPacket,
    };

    use super::*;

    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);

    fn udp_packet(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(CLIENT.octets(), [198, 51, 100, 7], 64)
            .udp(5000, 53)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    fn tcp_packet(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(CLIENT.octets(), [198, 51, 100, 7], 64)
            .tcp(5000, 443, 1, 4096)
            .syn()
            .write(&mut out, payload)
            .unwrap();
        out
    }

    #[test]
    fn checksum_matches_rfc_1071_example() {
        // RFC 1071 section 3: the words sum to 0xddf2, whose complement is 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&[&data]), 0x220d);
        // An odd trailing byte is padded with zero, and parts concatenate.
        assert_eq!(
            checksum(&[&data[..4], &data[4..7]]),
            checksum(&[&data[..7]])
        );
        assert_eq!(checksum(&[&[0xab]]), !0xab00);
    }

    #[test]
    fn parses_ipv4_and_udp() {
        let packet = udp_packet(b"hello");
        let ip = parse_ipv4(&packet).unwrap();
        assert_eq!(ip.src, CLIENT);
        assert_eq!(ip.dst, Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(ip.protocol, PROTO_UDP);
        assert!(!ip.fragment);
        assert_eq!(udp_payload(ip.payload), Some(&b"hello"[..]));
        assert_eq!(dst_port(ip.payload), Some(53));
        assert_eq!(&ip.payload[..2], &5000u16.to_be_bytes());
    }

    #[test]
    fn rejects_malformed_ipv4() {
        let good = udp_packet(b"x");
        assert!(parse_ipv4(&good[..19]).is_none());
        // Shorter than its total length field says.
        assert!(parse_ipv4(&good[..good.len() - 1]).is_none());
        let mut v6 = good.clone();
        v6[0] = 0x65;
        assert!(parse_ipv4(&v6).is_none());
        let mut short_ihl = good.clone();
        short_ihl[0] = 0x44;
        assert!(parse_ipv4(&short_ihl).is_none());
        let mut bad_total = good.clone();
        bad_total[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert!(parse_ipv4(&bad_total).is_none());
        // Trailing padding is ignored.
        let mut padded = good.clone();
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(parse_ipv4(&padded).unwrap().payload, &good[20..]);
    }

    #[test]
    fn detects_fragments() {
        let mut packet = udp_packet(b"x");
        packet[6] = 0x20; // more fragments
        assert!(parse_ipv4(&packet).unwrap().fragment);
        packet[6] = 0x00;
        packet[7] = 0x08; // offset
        assert!(parse_ipv4(&packet).unwrap().fragment);
        packet[6] = 0x40; // don't fragment only
        packet[7] = 0x00;
        assert!(!parse_ipv4(&packet).unwrap().fragment);
    }

    #[test]
    fn rejects_malformed_udp() {
        assert!(udp_payload(&[0; 7]).is_none());
        let mut seg = vec![0u8; 12];
        seg[4..6].copy_from_slice(&13u16.to_be_bytes());
        assert!(udp_payload(&seg).is_none());
        seg[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert!(udp_payload(&seg).is_none());
        seg[4..6].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(udp_payload(&seg).unwrap().len(), 2);
        assert_eq!(dst_port(&[1, 2, 3]), None);
    }

    #[test]
    fn built_udp_packet_is_valid_for_an_independent_parser() {
        let src = SocketAddrV4::new(GW, 67);
        let dst = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);
        let payload: Vec<u8> = (0..301u16).map(|i| i as u8).collect();
        let packet = build_udp(src, dst, &payload);
        assert_eq!(packet.len(), 20 + 8 + 301);
        let sliced = SlicedPacket::from_ip(&packet).unwrap();
        let ip = match sliced.net.unwrap() {
            etherparse::NetSlice::Ipv4(ip) => ip,
            other => panic!("{other:?}"),
        };
        let header = ip.header().to_header();
        assert_eq!(header.header_checksum, header.calc_header_checksum());
        assert_eq!(header.source, GW.octets());
        assert_eq!(header.destination, [255; 4]);
        assert_eq!(header.time_to_live, 128);
        assert!(header.dont_fragment);
        let udp = match sliced.transport.unwrap() {
            etherparse::TransportSlice::Udp(udp) => udp,
            other => panic!("{other:?}"),
        };
        assert_eq!((udp.source_port(), udp.destination_port()), (67, 68));
        assert_eq!(udp.payload(), payload);
        let expected = udp
            .to_header()
            .calc_checksum_ipv4_raw(GW.octets(), [255; 4], &payload)
            .unwrap();
        assert_eq!(udp.checksum(), expected);
    }

    #[test]
    fn small_udp_datagrams_are_one_packet() {
        let src = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 3478);
        let dst = SocketAddrV4::new(CLIENT, 50000);
        let packets = build_udp_packets(src, dst, &[1; 1472], 1500, 7);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0], build_udp(src, dst, &[1; 1472]));
    }

    #[test]
    fn large_udp_datagrams_are_fragmented_and_reassemble() {
        let src = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 3478);
        let dst = SocketAddrV4::new(CLIENT, 50000);
        let payload: Vec<u8> = (0..4000u32).map(|i| (i * 7) as u8).collect();
        let packets = build_udp_packets(src, dst, &payload, 1500, 0x4242);
        assert_eq!(packets.len(), 3);
        let mut segment = Vec::new();
        for (i, packet) in packets.iter().enumerate() {
            assert!(packet.len() <= 1500);
            assert_eq!(checksum(&[&packet[..20]]), 0);
            assert_eq!(&packet[4..6], &[0x42, 0x42]);
            let ip = parse_ipv4(packet).unwrap();
            assert!(ip.fragment);
            let flags = u16::from_be_bytes([packet[6], packet[7]]);
            assert_eq!(flags & FLAG_DONT_FRAGMENT, 0);
            assert_eq!(flags & FLAG_MORE_FRAGMENTS != 0, i < 2);
            assert_eq!(usize::from(flags & 0x1fff) * 8, segment.len());
            segment.extend_from_slice(ip.payload);
        }
        // The pieces put together are the original datagram, checksum included.
        let whole = build_udp(src, dst, &payload);
        assert_eq!(segment, whole[20..]);
        assert_eq!(udp_payload(&segment).unwrap(), payload.as_slice());
        // Too large for IPv4.
        assert!(build_udp_packets(src, dst, &[0; 65_510], 1500, 1).is_empty());
    }

    #[test]
    fn echo_reply_message_has_a_valid_checksum_and_fields() {
        let message = echo_reply_message(0x1234, 7, b"abcde");
        assert_eq!(checksum(&[&message]), 0);
        let (header, data) = Icmpv4Header::from_slice(&message).unwrap();
        assert_eq!(
            header.icmp_type,
            Icmpv4Type::EchoReply(IcmpEchoHeader { id: 0x1234, seq: 7 })
        );
        assert_eq!(data, b"abcde");
        assert_eq!(header.checksum, header.icmp_type.calc_checksum(data));
    }

    #[test]
    fn echo_request_parsing_checks_type_and_checksum() {
        let header = Icmpv4Header::with_checksum(
            Icmpv4Type::EchoRequest(IcmpEchoHeader { id: 9, seq: 3 }),
            b"ping",
        );
        let mut message = header.to_bytes().to_vec();
        message.extend_from_slice(b"ping");
        let request = parse_echo_request(&message).unwrap();
        assert_eq!(
            (request.id, request.seq, request.data),
            (9, 3, &b"ping"[..])
        );
        let mut corrupt = message.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(parse_echo_request(&corrupt).is_none());
        // A reply is not a request.
        assert!(parse_echo_request(&echo_reply_message(9, 3, b"ping")).is_none());
        assert!(parse_echo_request(&message[..7]).is_none());
    }

    #[test]
    fn tcp_summary_reads_flags_numbers_options_and_checksum() {
        let mut out = Vec::new();
        PacketBuilder::ipv4(CLIENT.octets(), [198, 51, 100, 7], 64)
            .tcp(5000, 443, 77, 4096)
            .syn()
            .ack(9)
            .options(&[
                etherparse::TcpOptionElement::MaximumSegmentSize(1460),
                etherparse::TcpOptionElement::WindowScale(7),
            ])
            .unwrap()
            .write(&mut out, b"abc")
            .unwrap();
        let summary = tcp_summary(&parse_ipv4(&out).unwrap()).unwrap();
        assert_eq!(
            (summary.src_port, summary.dst_port, summary.seq, summary.ack),
            (5000, 443, 77, 9)
        );
        assert_eq!(summary.flags, "SYN,ACK");
        assert_eq!(summary.window, 4096);
        assert_eq!(summary.payload, 3);
        assert_eq!((summary.mss, summary.window_scale), (Some(1460), Some(7)));
        assert!(summary.checksum_ok);

        let last = out.len() - 1;
        out[last] ^= 0x01;
        assert!(!tcp_summary(&parse_ipv4(&out).unwrap()).unwrap().checksum_ok);
        assert!(tcp_summary(&parse_ipv4(&udp_packet(b"x")).unwrap()).is_none());
    }

    #[test]
    fn dns_summary_decodes_queries_and_replies() {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x06google\x03com\x00\x00\x01\x00\x01");
        let text = dns_summary(&q).unwrap();
        assert!(text.contains("query id=0x1234"), "{text}");
        assert!(text.contains("name=google.com type=A"), "{text}");
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x83;
        let text = dns_summary(&r).unwrap();
        assert!(text.contains("reply"), "{text}");
        assert!(text.contains("rcode=NXDOMAIN(3)"), "{text}");
        assert!(dns_summary(&[0; 5]).is_none());
    }

    #[test]
    fn describe_decodes_tcp_udp_and_the_packet_inside_an_icmp_error() {
        let tcp = describe(&tcp_packet(b"odd"));
        assert!(tcp.contains("ip_csum_ok=true"), "{tcp}");
        assert!(tcp.contains("TCP 5000->443 [SYN]"), "{tcp}");
        assert!(tcp.contains("csum_ok=true"), "{tcp}");

        let udp = udp_packet(b"payload!");
        assert!(describe(&udp).contains("UDP 5000->53 udp_len=16"));

        // Port unreachable from the client, quoting the whole datagram it got
        // but with a broken UDP checksum.
        let mut quoted = udp.clone();
        quoted[27] ^= 0x01;
        let mut message = vec![3, 3, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(&quoted);
        let sum = checksum(&[&message]);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut error = Vec::new();
        PacketBuilder::ipv4(CLIENT.octets(), [198, 51, 100, 7], 64)
            .write(&mut error, IpNumber::ICMP, &message)
            .unwrap();
        let text = describe(&error);
        assert!(
            text.contains("ICMP type=3 (destination unreachable) code=3"),
            "{text}"
        );
        assert!(
            text.contains("csum_ok=true | original: 192.168.137.20 -> 198.51.100.7 proto=17"),
            "{text}"
        );
        assert!(text.contains("UDP 5000->53 udp_len=16"), "{text}");
        assert!(text.ends_with("csum_ok=false"), "{text}");

        assert_eq!(describe(&[0u8; 3]), "unparsed packet of 3 bytes");
    }

    #[test]
    fn fix_checksums_repairs_ip_tcp_and_udp() {
        for good in [udp_packet(b"payload!"), tcp_packet(b"odd")] {
            let mut broken = good.clone();
            broken[10] ^= 0xff; // IP checksum
            let transport_checksum = if broken[9] == PROTO_TCP { 36 } else { 26 };
            broken[transport_checksum] ^= 0x55;
            assert!(fix_checksums(&mut broken));
            assert_eq!(broken, good);
        }
    }

    #[test]
    fn fix_checksums_leaves_zero_udp_checksum_and_fragments_alone() {
        let mut packet = udp_packet(b"abc");
        packet[26..28].copy_from_slice(&[0, 0]);
        assert!(fix_checksums(&mut packet));
        assert_eq!(&packet[26..28], &[0, 0]);

        let mut frag = tcp_packet(b"abc");
        frag[6] = 0x20;
        frag[10..12].copy_from_slice(&[0, 0]);
        let tcp_before = frag[36..38].to_vec();
        assert!(fix_checksums(&mut frag));
        assert_eq!(&frag[36..38], tcp_before.as_slice());
        assert_eq!(checksum(&[&frag[..20]]), 0);
    }

    #[test]
    fn fix_checksums_rejects_garbage_and_skips_other_protocols() {
        assert!(!fix_checksums(&mut [0u8; 10]));
        let mut icmp = udp_packet(b"abcd");
        icmp[9] = PROTO_ICMP;
        assert!(fix_checksums(&mut icmp));
        assert_eq!(checksum(&[&icmp[..20]]), 0);
    }
}
