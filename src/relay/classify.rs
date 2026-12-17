//! What to do with a captured packet: hand it to a gateway service (DHCP), to
//! the user-space stack, or drop it. Pure, so every rule is unit-tested.

use std::net::Ipv4Addr;

use crate::{
    config::{CaptureMode, DhcpMode, Subnet},
    divert::Layer,
    packet::{self, PROTO_ICMP, PROTO_TCP, PROTO_UDP},
    upstream::OwnAddrs,
};

const DNS_PORT: u16 = 53;
const DHCP_SERVER_PORT: u16 = 67;

/// Why a packet is not relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Malformed,
    Fragment,
    Oversize,
    /// Source address outside the hotspot subnet, or the gateway's own address.
    BadSource,
    /// A packet addressed to a client that does not come from a client: a
    /// reply that Windows (Internet Connection Sharing's NAT, DNS proxy, ...)
    /// sends or forwards to the client on its own. tetherlink delivers every
    /// reply itself and injects it past this capture, so anything captured on
    /// its way to a client is a second, unwanted copy and is dropped.
    ForeignReply,
    /// `dhcp.mode = "tetherlink"` relays only addresses with an active lease.
    NotLeased,
    /// Destination the relay never connects to, see `Rules::flow_denied`.
    BlockedDestination,
    /// Not TCP, UDP or ICMP echo.
    Protocol,
}

/// What kind of traffic a packet handed to the stack is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tcp,
    /// TCP or UDP port 53, whatever the destination.
    Dns,
    /// ICMP, to the gateway or another host.
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// A DHCP message for tetherlink's DHCP server.
    Dhcp,
    Stack(Kind),
    /// A UDP datagram (not DNS) for the relay's own UDP translation, which
    /// does not go through the stack and so is not limited to one packet.
    Udp,
    Drop(Reason),
    /// A TCP or UDP packet that is neither from nor to the hotspot's subnet:
    /// something on its way out of this PC that the egress guard captured, not
    /// a client's packet. Whether it is Internet Connection Sharing's copy of a
    /// client packet (to be dropped) or other traffic (to be put back as it was)
    /// depends on what the clients sent just before, which the relay knows.
    Egress,
}

pub struct Rules {
    pub subnet: Subnet,
    pub gateway: Ipv4Addr,
    pub mtu: usize,
    pub dhcp: DhcpMode,
    pub capture: CaptureMode,
    /// Addresses of this PC's own other interfaces (kept current).
    pub own: OwnAddrs,
    /// The egress guard is on (`capture.block_ics_copies`): packets with
    /// neither address in the subnet are captured and judged, see
    /// [`Action::Egress`]. Off, they are a bad source, as they always were.
    pub egress_guard: bool,
}

impl Rules {
    /// Whether `ip` is an address of this PC (the gateway or another
    /// interface's), as opposed to a host somewhere else.
    pub fn is_local(&self, ip: Ipv4Addr) -> bool {
        ip == self.gateway || self.own.contains(&ip)
    }

    /// Whether `ip` is the address of a hotspot client: in the subnet and not
    /// the PC's own hotspot address.
    pub fn is_client(&self, ip: Ipv4Addr) -> bool {
        self.subnet.contains(ip) && ip != self.gateway
    }

    /// The layer to inject a packet for a client on, by its source address.
    /// In forward mode a packet that does not come from this PC is injected as
    /// a forwarded one; everything else (and everything in local mode) as an
    /// outbound packet of this PC.
    pub fn reply_layer(&self, src: Ipv4Addr) -> Layer {
        if self.capture == CaptureMode::Forward && !self.is_local(src) {
            Layer::Forward
        } else {
            Layer::Network
        }
    }

    /// Classify one IPv4 packet captured on `layer`. `permitted` says whether
    /// a source address may use the relay (an active lease in `tetherlink`
    /// DHCP mode). The rules are the same on both layers, except that DHCP
    /// is only ever addressed to this PC, so a packet that Windows would have
    /// forwarded is never a DHCP message.
    pub fn classify(
        &self,
        layer: Layer,
        packet: &[u8],
        permitted: impl Fn(Ipv4Addr) -> bool,
    ) -> Action {
        let Some(ip) = packet::parse_ipv4(packet) else {
            return Action::Drop(Reason::Malformed);
        };
        // Addressed to a client but not sent by one: Windows is routing the
        // client too (or answering it). Checked before everything else, so
        // that these packets (fragments included) are not counted as bad
        // sources. A DHCP request that a client without an address sends to
        // the subnet is not one.
        let dhcp_request = ip.src.is_unspecified()
            && ip.protocol == PROTO_UDP
            && packet::dst_port(ip.payload) == Some(DHCP_SERVER_PORT);
        if self.subnet.contains(ip.dst) && !self.is_client(ip.src) && !dhcp_request {
            return Action::Drop(Reason::ForeignReply);
        }
        // On its way out of this PC: neither from nor to the hotspot (a client's
        // packet has its source in the subnet, and anything addressed to the
        // subnet was handled above). Only the guard's filters capture these.
        if self.egress_guard
            && !self.subnet.contains(ip.src)
            && matches!(ip.protocol, PROTO_TCP | PROTO_UDP)
            && !dhcp_request
        {
            return Action::Egress;
        }
        if ip.fragment {
            return Action::Drop(Reason::Fragment);
        }
        // Only what goes to the stack is limited to one packet: reassembled
        // UDP datagrams may be larger.
        let oversize = packet.len() > self.mtu;
        if ip.protocol == PROTO_UDP
            && layer == Layer::Network
            && self.dhcp == DhcpMode::Tetherlink
            && packet::dst_port(ip.payload) == Some(DHCP_SERVER_PORT)
        {
            let plausible = ip.src.is_unspecified() || self.subnet.contains(ip.src);
            return if oversize {
                Action::Drop(Reason::Oversize)
            } else if plausible && ip.src != self.gateway {
                Action::Dhcp
            } else {
                Action::Drop(Reason::BadSource)
            };
        }
        if !self.is_client(ip.src) {
            return Action::Drop(Reason::BadSource);
        }
        if self.dhcp == DhcpMode::Tetherlink && !permitted(ip.src) {
            return Action::Drop(Reason::NotLeased);
        }
        match ip.protocol {
            PROTO_TCP | PROTO_UDP => {
                let dns = packet::dst_port(ip.payload) == Some(DNS_PORT);
                if !dns && self.flow_denied(ip.dst) {
                    Action::Drop(Reason::BlockedDestination)
                } else if ip.protocol == PROTO_UDP && !dns {
                    Action::Udp
                } else if oversize {
                    Action::Drop(Reason::Oversize)
                } else if dns {
                    Action::Stack(Kind::Dns)
                } else {
                    Action::Stack(Kind::Tcp)
                }
            }
            PROTO_ICMP => {
                if oversize {
                    Action::Drop(Reason::Oversize)
                } else if ip.dst == self.gateway {
                    Action::Stack(Kind::Icmp)
                } else if self.echo_denied(ip.dst) {
                    Action::Drop(Reason::BlockedDestination)
                } else {
                    Action::Stack(Kind::Icmp)
                }
            }
            _ => Action::Drop(Reason::Protocol),
        }
    }

    /// Destinations a client may not open TCP or UDP flows to: this PC itself
    /// (loopback, the gateway address, the PC's other addresses), other
    /// hotspot clients, and addresses that are not unicast hosts. Otherwise a
    /// client could reach services the PC only offers to itself.
    fn flow_denied(&self, dst: Ipv4Addr) -> bool {
        dst == self.gateway || self.own.contains(&dst) || self.echo_denied(dst)
    }

    /// Destinations that cannot be pinged on a client's behalf.
    fn echo_denied(&self, dst: Ipv4Addr) -> bool {
        dst.is_loopback()
            || dst.is_unspecified()
            || dst.is_multicast()
            || dst.is_broadcast()
            || dst.is_link_local()
            || dst.octets()[0] >= 240
            || self.subnet.contains(dst)
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    const CLIENT: [u8; 4] = [192, 168, 137, 20];

    fn rules(dhcp: DhcpMode) -> Rules {
        Rules {
            subnet: Subnet::parse("192.168.137.0/24").unwrap(),
            gateway: GW,
            mtu: 1500,
            dhcp,
            capture: CaptureMode::Local,
            own: OwnAddrs::new(std::collections::HashSet::from([Ipv4Addr::new(
                192, 168, 1, 50,
            )])),
            egress_guard: false,
        }
    }

    fn guarded(dhcp: DhcpMode, capture: CaptureMode) -> Rules {
        Rules {
            capture,
            egress_guard: true,
            ..rules(dhcp)
        }
    }

    fn all(_: Ipv4Addr) -> bool {
        true
    }

    fn udp(src: [u8; 4], dst: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .udp(40000, dst_port)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    fn tcp(src: [u8; 4], dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .tcp(40000, dst_port, 1, 1000)
            .syn()
            .write(&mut out, &[])
            .unwrap();
        out
    }

    fn icmp(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut out, b"hi")
            .unwrap();
        out
    }

    #[test]
    fn ordinary_flows_go_to_the_stack() {
        let r = rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(Layer::Network, &tcp(CLIENT, [93, 184, 216, 34], 443), all),
            Action::Stack(Kind::Tcp)
        );
        assert_eq!(
            r.classify(
                Layer::Network,
                &udp(CLIENT, [93, 184, 216, 34], 443, b"quic"),
                all
            ),
            Action::Udp
        );
        assert_eq!(
            r.classify(Layer::Network, &icmp(CLIENT, [198, 51, 100, 7]), all),
            Action::Stack(Kind::Icmp)
        );
        // LAN hosts of the PC's network are reachable.
        assert_eq!(
            r.classify(Layer::Network, &tcp(CLIENT, [192, 168, 1, 10], 80), all),
            Action::Stack(Kind::Tcp)
        );
    }

    #[test]
    fn dns_goes_to_the_stack_for_any_destination() {
        let r = rules(DhcpMode::Tetherlink);
        for dst in [
            [192, 168, 137, 1],
            [203, 0, 113, 8],
            [127, 0, 0, 1],
            [192, 168, 1, 50],
        ] {
            assert_eq!(
                r.classify(Layer::Network, &udp(CLIENT, dst, 53, b"q"), all),
                Action::Stack(Kind::Dns)
            );
            assert_eq!(
                r.classify(Layer::Network, &tcp(CLIENT, dst, 53), all),
                Action::Stack(Kind::Dns)
            );
        }
    }

    #[test]
    fn dhcp_is_captured_only_in_tetherlink_mode() {
        let discover = udp([0, 0, 0, 0], [255, 255, 255, 255], 67, &[1; 240]);
        assert_eq!(
            rules(DhcpMode::Tetherlink).classify(Layer::Network, &discover, |_| false),
            Action::Dhcp
        );
        let renew = udp(CLIENT, [192, 168, 137, 1], 67, &[1; 240]);
        assert_eq!(
            rules(DhcpMode::Tetherlink).classify(Layer::Network, &renew, |_| false),
            Action::Dhcp
        );
        // In Windows mode such a packet is an ordinary (denied) flow to the gateway.
        assert_eq!(
            rules(DhcpMode::Windows).classify(Layer::Network, &renew, all),
            Action::Drop(Reason::BlockedDestination)
        );
        // Spoofed sources are not DHCP clients.
        let spoof = udp([10, 9, 8, 7], [255, 255, 255, 255], 67, &[1; 240]);
        assert_eq!(
            rules(DhcpMode::Tetherlink).classify(Layer::Network, &spoof, all),
            Action::Drop(Reason::BadSource)
        );
        let as_gateway = udp([192, 168, 137, 1], [255, 255, 255, 255], 67, &[1; 240]);
        assert_eq!(
            rules(DhcpMode::Tetherlink).classify(Layer::Network, &as_gateway, all),
            Action::Drop(Reason::BadSource)
        );
    }

    #[test]
    fn only_leased_addresses_are_relayed_in_tetherlink_mode() {
        let packet = tcp(CLIENT, [198, 51, 100, 7], 443);
        let leased = |ip: Ipv4Addr| ip == Ipv4Addr::from(CLIENT);
        let r = rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(Layer::Network, &packet, leased),
            Action::Stack(Kind::Tcp)
        );
        assert_eq!(
            r.classify(Layer::Network, &packet, |_| false),
            Action::Drop(Reason::NotLeased)
        );
        // Windows mode relays everything from the subnet and never asks.
        let w = rules(DhcpMode::Windows);
        assert_eq!(
            w.classify(Layer::Network, &packet, |_| false),
            Action::Stack(Kind::Tcp)
        );
    }

    #[test]
    fn foreign_and_gateway_sources_are_dropped() {
        for mode in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            let r = rules(mode);
            assert_eq!(
                r.classify(
                    Layer::Network,
                    &tcp([10, 0, 0, 5], [198, 51, 100, 7], 443),
                    all
                ),
                Action::Drop(Reason::BadSource)
            );
            assert_eq!(
                r.classify(
                    Layer::Network,
                    &tcp([192, 168, 137, 1], [198, 51, 100, 7], 443),
                    all
                ),
                Action::Drop(Reason::BadSource)
            );
        }
    }

    #[test]
    fn pc_local_and_non_unicast_destinations_are_blocked() {
        let r = rules(DhcpMode::Tetherlink);
        for dst in [
            [127, 0, 0, 1],
            [192, 168, 137, 1],   // gateway
            [192, 168, 137, 50],  // another client
            [192, 168, 137, 255], // subnet broadcast
            [192, 168, 1, 50],    // this PC's own LAN address
            [0, 0, 0, 0],
            [224, 0, 0, 251],
            [255, 255, 255, 255],
            [169, 254, 1, 1],
            [250, 0, 0, 1],
        ] {
            assert_eq!(
                r.classify(Layer::Network, &tcp(CLIENT, dst, 8080), all),
                Action::Drop(Reason::BlockedDestination),
                "{dst:?}"
            );
            assert_eq!(
                r.classify(Layer::Network, &udp(CLIENT, dst, 8080, b"x"), all),
                Action::Drop(Reason::BlockedDestination),
                "{dst:?}"
            );
        }
    }

    #[test]
    fn icmp_to_the_gateway_and_this_pcs_lan_address_is_allowed() {
        let r = rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(Layer::Network, &icmp(CLIENT, [192, 168, 137, 1]), all),
            Action::Stack(Kind::Icmp)
        );
        assert_eq!(
            r.classify(Layer::Network, &icmp(CLIENT, [192, 168, 1, 50]), all),
            Action::Stack(Kind::Icmp)
        );
        for dst in [
            [127, 0, 0, 1],
            [192, 168, 137, 77],
            [224, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            assert_eq!(
                r.classify(Layer::Network, &icmp(CLIENT, dst), all),
                Action::Drop(Reason::BlockedDestination),
                "{dst:?}"
            );
        }
    }

    #[test]
    fn malformed_fragmented_oversized_and_other_protocols_are_dropped() {
        let r = rules(DhcpMode::Windows);
        assert_eq!(
            r.classify(Layer::Network, &[0x45, 0, 0], all),
            Action::Drop(Reason::Malformed)
        );

        let mut fragment = tcp(CLIENT, [198, 51, 100, 7], 443);
        fragment[6] = 0x20;
        assert_eq!(
            r.classify(Layer::Network, &fragment, all),
            Action::Drop(Reason::Fragment)
        );

        let mut big = Vec::new();
        PacketBuilder::ipv4(CLIENT, [198, 51, 100, 7], 64)
            .tcp(40000, 443, 1, 1000)
            .write(&mut big, &[0; 1500])
            .unwrap();
        assert_eq!(
            r.classify(Layer::Network, &big, all),
            Action::Drop(Reason::Oversize)
        );
        let big_dns = udp(CLIENT, [198, 51, 100, 7], 53, &[0; 1500]);
        assert_eq!(
            r.classify(Layer::Network, &big_dns, all),
            Action::Drop(Reason::Oversize)
        );
        // A (reassembled) UDP datagram larger than one packet is relayed.
        let big_udp = udp(CLIENT, [198, 51, 100, 7], 443, &[0; 1500]);
        assert_eq!(r.classify(Layer::Network, &big_udp, all), Action::Udp);
        let fits = udp(CLIENT, [198, 51, 100, 7], 443, &[0; 1472]);
        assert_eq!(fits.len(), 1500);
        assert_eq!(r.classify(Layer::Network, &fits, all), Action::Udp);

        let mut gre = udp(CLIENT, [198, 51, 100, 7], 443, b"x");
        gre[9] = 47;
        assert_eq!(
            r.classify(Layer::Network, &gre, all),
            Action::Drop(Reason::Protocol)
        );
    }

    fn forward_rules(dhcp: DhcpMode) -> Rules {
        Rules {
            capture: CaptureMode::Forward,
            ..rules(dhcp)
        }
    }

    #[test]
    fn replies_are_injected_on_the_layer_their_source_calls_for() {
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let own = Ipv4Addr::new(192, 168, 1, 50);
        // Local mode: everything is an outbound packet of this PC.
        let local = rules(DhcpMode::Tetherlink);
        for src in [GW, own, remote] {
            assert_eq!(local.reply_layer(src), Layer::Network, "{src}");
        }
        // Forward mode: only packets from other hosts are forwarded ones.
        let forward = forward_rules(DhcpMode::Tetherlink);
        assert_eq!(forward.reply_layer(GW), Layer::Network);
        assert_eq!(forward.reply_layer(own), Layer::Network);
        assert_eq!(forward.reply_layer(remote), Layer::Forward);
        // A DNS answer sent from the address the client asked.
        assert_eq!(
            forward.reply_layer(Ipv4Addr::new(203, 0, 113, 8)),
            Layer::Forward
        );
    }

    #[test]
    fn policy_is_the_same_on_both_layers() {
        let r = forward_rules(DhcpMode::Tetherlink);
        let leased = |ip: Ipv4Addr| ip == Ipv4Addr::from(CLIENT);
        let cases = [
            tcp(CLIENT, [198, 51, 100, 7], 443),
            udp(CLIENT, [198, 51, 100, 7], 443, b"x"),
            udp(CLIENT, [203, 0, 113, 8], 53, b"q"),
            icmp(CLIENT, [198, 51, 100, 7]),
            tcp(CLIENT, [192, 168, 1, 50], 8080),
            tcp([192, 168, 137, 99], [198, 51, 100, 7], 443),
            tcp([10, 0, 0, 5], [198, 51, 100, 7], 443),
            tcp(CLIENT, [192, 168, 137, 50], 80),
        ];
        for packet in &cases {
            assert_eq!(
                r.classify(Layer::Forward, packet, leased),
                r.classify(Layer::Network, packet, leased)
            );
            assert_eq!(
                r.classify(Layer::Forward, packet, leased),
                rules(DhcpMode::Tetherlink).classify(Layer::Network, packet, leased)
            );
        }
        // Leases are enforced for forwarded packets too.
        assert_eq!(
            r.classify(
                Layer::Forward,
                &tcp([192, 168, 137, 99], [198, 51, 100, 7], 443),
                leased
            ),
            Action::Drop(Reason::NotLeased)
        );
        assert_eq!(
            r.classify(Layer::Forward, &tcp(CLIENT, [198, 51, 100, 7], 443), leased),
            Action::Stack(Kind::Tcp)
        );
    }

    #[test]
    fn dhcp_is_only_recognised_on_the_network_layer() {
        let r = forward_rules(DhcpMode::Tetherlink);
        let to_remote = udp(CLIENT, [198, 51, 100, 7], 67, &[1; 240]);
        assert_eq!(
            r.classify(Layer::Network, &to_remote, all),
            Action::Dhcp,
            "as in local mode"
        );
        assert_eq!(r.classify(Layer::Forward, &to_remote, all), Action::Udp);
    }

    #[test]
    fn forwarded_packets_to_this_pc_or_other_clients_are_still_blocked() {
        let r = forward_rules(DhcpMode::Tetherlink);
        for dst in [[192, 168, 137, 1], [192, 168, 1, 50], [192, 168, 137, 77]] {
            assert_eq!(
                r.classify(Layer::Forward, &tcp(CLIENT, dst, 8080), all),
                Action::Drop(Reason::BlockedDestination),
                "{dst:?}"
            );
        }
        // Other protocols are taken (so Windows does not forward them) and dropped.
        let mut gre = udp(CLIENT, [198, 51, 100, 7], 443, b"x");
        gre[9] = 47;
        assert_eq!(
            r.classify(Layer::Forward, &gre, all),
            Action::Drop(Reason::Protocol)
        );
    }

    #[test]
    fn replies_that_tetherlink_did_not_send_are_dropped() {
        let remote = [93, 184, 216, 34];
        for mode in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            let r = forward_rules(mode);
            // Windows forwarding the real server's reply to a client.
            assert_eq!(
                r.classify(Layer::Forward, &tcp(remote, CLIENT, 40001), all),
                Action::Drop(Reason::ForeignReply),
                "{mode:?}"
            );
            assert_eq!(
                r.classify(Layer::Forward, &udp(remote, CLIENT, 40001, b"r"), all),
                Action::Drop(Reason::ForeignReply)
            );
            assert_eq!(
                r.classify(Layer::Forward, &icmp(remote, CLIENT), all),
                Action::Drop(Reason::ForeignReply)
            );
            // The ICS DNS proxy (and anything else from the PC) on the network layer.
            assert_eq!(
                r.classify(
                    Layer::Network,
                    &udp([192, 168, 137, 1], CLIENT, 53, b"a"),
                    all
                ),
                Action::Drop(Reason::ForeignReply)
            );
            assert_eq!(
                r.classify(Layer::Network, &icmp([192, 168, 137, 1], CLIENT), all),
                Action::Drop(Reason::ForeignReply)
            );
            // To the subnet broadcast address, too.
            assert_eq!(
                r.classify(
                    Layer::Network,
                    &udp([192, 168, 137, 1], [192, 168, 137, 255], 1900, b"x"),
                    all
                ),
                Action::Drop(Reason::ForeignReply)
            );
            // Foreign fragments are not counted as fragments of a client.
            let mut fragment = tcp(remote, CLIENT, 40001);
            fragment[6] = 0x20;
            assert_eq!(
                r.classify(Layer::Forward, &fragment, all),
                Action::Drop(Reason::ForeignReply)
            );
        }
    }

    #[test]
    fn foreign_replies_win_over_the_lease_check_and_other_source_checks() {
        let r = rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(Layer::Network, &tcp([10, 0, 0, 5], CLIENT, 1), |_| false),
            Action::Drop(Reason::ForeignReply)
        );
        // Sent by the PC to a client address that was never leased.
        assert_eq!(
            r.classify(
                Layer::Network,
                &udp([192, 168, 137, 1], [192, 168, 137, 99], 53, b"a"),
                |_| false
            ),
            Action::Drop(Reason::ForeignReply)
        );
    }

    #[test]
    fn a_dhcp_request_without_an_address_is_not_a_foreign_reply() {
        let r = rules(DhcpMode::Tetherlink);
        let to_gateway = udp([0, 0, 0, 0], [192, 168, 137, 1], 67, &[1; 240]);
        assert_eq!(
            r.classify(Layer::Network, &to_gateway, |_| false),
            Action::Dhcp
        );
    }

    #[test]
    fn traffic_between_clients_is_not_a_foreign_reply() {
        let r = rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(Layer::Network, &tcp(CLIENT, [192, 168, 137, 50], 80), all),
            Action::Drop(Reason::BlockedDestination)
        );
    }

    const UPSTREAM_PC: [u8; 4] = [192, 168, 1, 50];

    #[test]
    fn packets_that_neither_come_from_nor_go_to_the_hotspot_are_egress_with_the_guard() {
        for dhcp in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            let r = guarded(dhcp, CaptureMode::Forward);
            for layer in [Layer::Forward, Layer::Network] {
                // What ICS sends upstream for a client: the PC's address as source.
                assert_eq!(
                    r.classify(
                        layer,
                        &udp(UPSTREAM_PC, [57, 144, 192, 192], 443, b"quic"),
                        |_| false
                    ),
                    Action::Egress,
                    "{dhcp:?} {layer:?}"
                );
                assert_eq!(
                    r.classify(layer, &tcp(UPSTREAM_PC, [57, 144, 192, 192], 443), |_| {
                        false
                    }),
                    Action::Egress
                );
                // Whatever the source, a spoofed one too; no lease is asked.
                assert_eq!(
                    r.classify(layer, &udp([10, 9, 8, 7], [8, 8, 8, 8], 53, b"q"), |_| {
                        false
                    }),
                    Action::Egress
                );
            }
        }
    }

    #[test]
    fn without_the_guard_such_packets_are_a_bad_source_as_before() {
        let r = forward_rules(DhcpMode::Tetherlink);
        assert_eq!(
            r.classify(
                Layer::Forward,
                &udp(UPSTREAM_PC, [57, 144, 192, 192], 443, b"quic"),
                all
            ),
            Action::Drop(Reason::BadSource)
        );
    }

    #[test]
    fn the_guard_leaves_every_other_decision_alone() {
        let remote = [93, 184, 216, 34];
        for dhcp in [DhcpMode::Tetherlink, DhcpMode::Windows] {
            for capture in [CaptureMode::Local, CaptureMode::Forward] {
                let on = guarded(dhcp, capture);
                let off = Rules {
                    capture,
                    ..rules(dhcp)
                };
                let leased = |ip: Ipv4Addr| ip == Ipv4Addr::from(CLIENT);
                let dhcp_discover = udp([0, 0, 0, 0], [255, 255, 255, 255], 67, &[1; 240]);
                let mut fragment = tcp(CLIENT, [198, 51, 100, 7], 443);
                fragment[6] = 0x20;
                let mut gre = udp(UPSTREAM_PC, remote, 443, b"x");
                gre[9] = 47;
                let cases = [
                    tcp(CLIENT, [198, 51, 100, 7], 443),
                    udp(CLIENT, [198, 51, 100, 7], 443, b"x"),
                    udp(CLIENT, [203, 0, 113, 8], 53, b"q"),
                    icmp(CLIENT, [198, 51, 100, 7]),
                    tcp(CLIENT, [192, 168, 137, 1], 8080),
                    tcp([192, 168, 137, 99], [198, 51, 100, 7], 443),
                    tcp([192, 168, 137, 1], [198, 51, 100, 7], 443),
                    // Foreign replies and the PC's own answers to clients.
                    tcp(remote, CLIENT, 40001),
                    udp(remote, CLIENT, 40001, b"r"),
                    udp([192, 168, 137, 1], CLIENT, 53, b"a"),
                    udp([192, 168, 137, 1], [192, 168, 137, 255], 1900, b"x"),
                    dhcp_discover,
                    udp(CLIENT, [192, 168, 137, 1], 67, &[1; 240]),
                    fragment,
                    // Not TCP or UDP: never captured by the guard, never egress.
                    icmp(UPSTREAM_PC, remote),
                    gre,
                ];
                for (i, packet) in cases.iter().enumerate() {
                    for layer in [Layer::Network, Layer::Forward] {
                        let expected = off.classify(layer, packet, leased);
                        let got = on.classify(layer, packet, leased);
                        assert_ne!(got, Action::Egress, "case {i}");
                        assert_eq!(got, expected, "case {i} {dhcp:?} {capture:?} {layer:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn foreign_replies_stay_foreign_replies_with_the_guard() {
        let r = guarded(DhcpMode::Tetherlink, CaptureMode::Forward);
        let remote = [93, 184, 216, 34];
        // ICS delivering the server's reply to a client: addressed to the subnet.
        assert_eq!(
            r.classify(Layer::Forward, &udp(remote, CLIENT, 40001, b"r"), all),
            Action::Drop(Reason::ForeignReply)
        );
        assert_eq!(
            r.classify(Layer::Forward, &tcp(remote, CLIENT, 40001), all),
            Action::Drop(Reason::ForeignReply)
        );
    }

    #[test]
    fn client_packets_are_never_egress() {
        let r = guarded(DhcpMode::Windows, CaptureMode::Forward);
        assert_eq!(
            r.classify(Layer::Forward, &tcp(CLIENT, [198, 51, 100, 7], 443), all),
            Action::Stack(Kind::Tcp)
        );
        assert_eq!(
            r.classify(
                Layer::Forward,
                &udp(CLIENT, [198, 51, 100, 7], 443, b"x"),
                all
            ),
            Action::Udp
        );
        // Client to client or to the PC is policy, not egress.
        assert_eq!(
            r.classify(Layer::Forward, &tcp(CLIENT, [192, 168, 137, 50], 80), all),
            Action::Drop(Reason::BlockedDestination)
        );
    }

    #[test]
    fn a_dhcp_request_without_an_address_is_not_egress() {
        let r = guarded(DhcpMode::Tetherlink, CaptureMode::Forward);
        let discover = udp([0, 0, 0, 0], [255, 255, 255, 255], 67, &[1; 240]);
        assert_eq!(
            r.classify(Layer::Network, &discover, |_| false),
            Action::Dhcp
        );
    }
}
