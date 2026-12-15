//! Packet and per-client counters, and the summary lines logged from them.

use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use super::classify::Reason;

#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn bump(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Packet counts by kind of traffic and by reason for dropping.
#[derive(Debug, Default)]
pub struct Counters {
    pub captured: Counter,
    /// Of `captured`, those taken on the forward layer.
    pub captured_forward: Counter,
    pub dhcp: Counter,
    pub tcp_flows: Counter,
    pub udp_flows: Counter,
    pub dns_udp: Counter,
    pub dns_tcp: Counter,
    pub icmp: Counter,
    /// Connections to the destination failed or timed out.
    pub tcp_connect_failed: Counter,
    /// Flows refused because a client or the relay reached its flow limit.
    pub flow_limit: Counter,
    /// Datagrams from the internet too large for one hotspot packet, sent to
    /// the client in fragments.
    pub udp_fragmented: Counter,
    /// Datagrams from the internet dropped because the client had not sent
    /// anything to that address (the NAT's filtering).
    pub udp_filtered: Counter,
    /// Client datagrams dropped because their UDP mapping could not keep up.
    pub udp_queue_full: Counter,
    /// Client datagrams whose UDP socket could not be opened or sent.
    pub udp_send_failed: Counter,
    /// Fragments taken, and datagrams put back together from them.
    pub fragments: Counter,
    pub reassembled: Counter,
    drop_malformed: Counter,
    drop_fragment: Counter,
    drop_oversize: Counter,
    drop_source: Counter,
    drop_not_leased: Counter,
    drop_blocked: Counter,
    drop_protocol: Counter,
}

impl Counters {
    pub fn dropped(&self, reason: Reason) -> &Counter {
        match reason {
            Reason::Malformed => &self.drop_malformed,
            Reason::Fragment => &self.drop_fragment,
            Reason::Oversize => &self.drop_oversize,
            Reason::BadSource => &self.drop_source,
            Reason::NotLeased => &self.drop_not_leased,
            Reason::BlockedDestination => &self.drop_blocked,
            Reason::Protocol => &self.drop_protocol,
        }
    }

    pub fn dropped_total(&self) -> u64 {
        [
            &self.drop_malformed,
            &self.drop_fragment,
            &self.drop_oversize,
            &self.drop_source,
            &self.drop_not_leased,
            &self.drop_blocked,
            &self.drop_protocol,
        ]
        .iter()
        .map(|c| c.get())
        .sum()
    }

    /// The counters that are not zero among those that explain lost or
    /// refused traffic, for the periodic info line; None when all are zero.
    pub fn losses(&self) -> Option<String> {
        let items = [
            ("udp_queue_full", &self.udp_queue_full),
            ("udp_send_failed", &self.udp_send_failed),
            ("udp_filtered", &self.udp_filtered),
            ("flow_limit", &self.flow_limit),
            ("tcp_connect_failed", &self.tcp_connect_failed),
            ("dropped_malformed", &self.drop_malformed),
            ("dropped_oversize", &self.drop_oversize),
            ("dropped_source", &self.drop_source),
            ("dropped_not_leased", &self.drop_not_leased),
            ("dropped_blocked_destination", &self.drop_blocked),
            ("dropped_protocol", &self.drop_protocol),
        ];
        let shown: Vec<String> = items
            .iter()
            .filter(|(_, c)| c.get() > 0)
            .map(|(name, c)| format!("{name}={}", c.get()))
            .collect();
        (!shown.is_empty()).then(|| shown.join(" "))
    }

    /// The breakdown logged at debug level.
    pub fn breakdown(&self) -> String {
        format!(
            "captured={} captured_forward={} dhcp={} tcp_flows={} udp_flows={} dns_udp={} dns_tcp={} icmp={} \
             tcp_connect_failed={} flow_limit={} udp_fragmented={} udp_filtered={} \
             udp_queue_full={} udp_send_failed={} fragments={} reassembled={} | dropped: malformed={} \
             fragment={} oversize={} source={} not_leased={} blocked_destination={} protocol={}",
            self.captured.get(),
            self.captured_forward.get(),
            self.dhcp.get(),
            self.tcp_flows.get(),
            self.udp_flows.get(),
            self.dns_udp.get(),
            self.dns_tcp.get(),
            self.icmp.get(),
            self.tcp_connect_failed.get(),
            self.flow_limit.get(),
            self.udp_fragmented.get(),
            self.udp_filtered.get(),
            self.udp_queue_full.get(),
            self.udp_send_failed.get(),
            self.fragments.get(),
            self.reassembled.get(),
            self.drop_malformed.get(),
            self.drop_fragment.get(),
            self.drop_oversize.get(),
            self.drop_source.get(),
            self.drop_not_leased.get(),
            self.drop_blocked.get(),
            self.drop_protocol.get(),
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientStats {
    /// From the client toward the internet.
    pub up_packets: u64,
    pub up_bytes: u64,
    /// From the internet to the client.
    pub down_packets: u64,
    pub down_bytes: u64,
    pub flows: u64,
}

/// Byte and flow counters per client address.
#[derive(Debug, Default)]
pub struct ClientTable {
    clients: Mutex<BTreeMap<Ipv4Addr, ClientStats>>,
}

impl ClientTable {
    fn with<R>(&self, ip: Ipv4Addr, f: impl FnOnce(&mut ClientStats) -> R) -> R {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        f(clients.entry(ip).or_default())
    }

    /// Count a packet from a client. True the first time the client is seen.
    pub fn record_up(&self, ip: Ipv4Addr, bytes: usize) -> bool {
        self.with(ip, |c| {
            let first = c.up_packets == 0 && c.down_packets == 0;
            c.up_packets += 1;
            c.up_bytes += bytes as u64;
            first
        })
    }

    pub fn record_down(&self, ip: Ipv4Addr, bytes: usize) {
        self.with(ip, |c| {
            c.down_packets += 1;
            c.down_bytes += bytes as u64;
        });
    }

    pub fn note_flow(&self, ip: Ipv4Addr) {
        self.with(ip, |c| c.flows += 1);
    }

    pub fn snapshot(&self) -> Vec<(Ipv4Addr, ClientStats)> {
        let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        clients.iter().map(|(ip, stats)| (*ip, *stats)).collect()
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// One line per client for the periodic summary. `active` gives a client's
/// current number of flows.
pub fn client_lines(
    clients: &[(Ipv4Addr, ClientStats)],
    active: impl Fn(Ipv4Addr) -> usize,
) -> Vec<String> {
    clients
        .iter()
        .map(|(ip, c)| {
            format!(
                "{ip}: up {} ({} packets), down {} ({} packets), {} flows ({} active)",
                human_bytes(c.up_bytes),
                c.up_packets,
                human_bytes(c.down_bytes),
                c.down_packets,
                c.flows,
                active(*ip)
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 20);
    const B: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 21);

    #[test]
    fn first_packet_is_reported_once_per_client() {
        let table = ClientTable::default();
        assert!(table.record_up(A, 100));
        assert!(!table.record_up(A, 50));
        assert!(table.record_up(B, 10));
        // Down traffic alone does not make a client "new" again.
        table.record_down(A, 1);
        assert!(!table.record_up(A, 1));
    }

    #[test]
    fn byte_packet_and_flow_counters_accumulate_per_client() {
        let table = ClientTable::default();
        table.record_up(A, 100);
        table.record_up(A, 50);
        table.record_down(A, 1400);
        table.note_flow(A);
        table.note_flow(A);
        table.record_up(B, 7);
        let snapshot = table.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(
            snapshot[0],
            (
                A,
                ClientStats {
                    up_packets: 2,
                    up_bytes: 150,
                    down_packets: 1,
                    down_bytes: 1400,
                    flows: 2
                }
            )
        );
        assert_eq!(snapshot[1].0, B);
    }

    #[test]
    fn drop_counters_are_kept_per_reason() {
        let counters = Counters::default();
        counters.dropped(Reason::NotLeased).bump();
        counters.dropped(Reason::NotLeased).bump();
        counters.dropped(Reason::Fragment).bump();
        assert_eq!(counters.dropped(Reason::NotLeased).get(), 2);
        assert_eq!(counters.dropped(Reason::Malformed).get(), 0);
        assert_eq!(counters.dropped_total(), 3);
        counters.captured.bump();
        let text = counters.breakdown();
        assert!(text.contains("captured=1"), "{text}");
        assert!(text.contains("not_leased=2"), "{text}");
        assert!(text.contains("fragment=1"), "{text}");
    }

    #[test]
    fn losses_list_only_nonzero_counters() {
        let counters = Counters::default();
        assert_eq!(counters.losses(), None);
        counters.udp_queue_full.bump();
        counters.dropped(Reason::BlockedDestination).bump();
        counters.dropped(Reason::BlockedDestination).bump();
        assert_eq!(
            counters.losses().as_deref(),
            Some("udp_queue_full=1 dropped_blocked_destination=2")
        );
    }

    #[test]
    fn byte_counts_are_human_readable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024 * 1024), "5120.0 GB");
    }

    #[test]
    fn client_lines_show_totals_and_active_flows() {
        let table = ClientTable::default();
        table.record_up(A, 2048);
        table.note_flow(A);
        let lines = client_lines(&table.snapshot(), |_| 3);
        assert_eq!(
            lines,
            ["192.168.137.20: up 2.0 KB (1 packets), down 0 B (0 packets), 1 flows (3 active)"]
        );
    }
}
