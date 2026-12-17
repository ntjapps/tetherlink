//! Packet and per-client counters, and the summary lines logged from them.

use std::{
    collections::{BTreeMap, HashSet},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use super::classify::Reason;
use crate::{divert::Layer, upstream::Failures};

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
    /// Egress guard: copies of client packets that Internet Connection Sharing
    /// sent upstream, dropped; by the layer they were captured on.
    pub dropped_ics_copy_forward: Counter,
    pub dropped_ics_copy_network: Counter,
    /// Egress guard: captured packets that were not such copies and were put
    /// back unchanged.
    pub egress_passed: Counter,
    /// What failed on the way to the upstream connection (shared with it).
    pub upstream: Arc<Failures>,
    drop_malformed: Counter,
    drop_fragment: Counter,
    drop_oversize: Counter,
    drop_source: Counter,
    drop_foreign_reply: Counter,
    drop_not_leased: Counter,
    drop_blocked: Counter,
    drop_protocol: Counter,
}

impl Counters {
    /// Counters whose upstream failures are the ones `upstream` keeps.
    pub fn with_upstream(upstream: Arc<Failures>) -> Self {
        Self {
            upstream,
            ..Self::default()
        }
    }

    pub fn dropped(&self, reason: Reason) -> &Counter {
        match reason {
            Reason::Malformed => &self.drop_malformed,
            Reason::Fragment => &self.drop_fragment,
            Reason::Oversize => &self.drop_oversize,
            Reason::BadSource => &self.drop_source,
            Reason::ForeignReply => &self.drop_foreign_reply,
            Reason::NotLeased => &self.drop_not_leased,
            Reason::BlockedDestination => &self.drop_blocked,
            Reason::Protocol => &self.drop_protocol,
        }
    }

    /// The counter of ICS copies dropped on `layer`.
    pub fn dropped_ics_copy(&self, layer: Layer) -> &Counter {
        match layer {
            Layer::Forward => &self.dropped_ics_copy_forward,
            Layer::Network => &self.dropped_ics_copy_network,
        }
    }

    /// The egress guard's counters for the periodic info line.
    pub fn egress_guard_summary(&self) -> String {
        let (forward, network) = (
            self.dropped_ics_copy_forward.get(),
            self.dropped_ics_copy_network.get(),
        );
        format!(
            "egress guard: dropped_ics_copy={} (forward={forward} network={network}) \
             egress_passed={}",
            forward + network,
            self.egress_passed.get()
        )
    }

    pub fn dropped_total(&self) -> u64 {
        [
            &self.drop_malformed,
            &self.drop_fragment,
            &self.drop_oversize,
            &self.drop_source,
            &self.drop_foreign_reply,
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
            ("tcp_connect_timeout", &self.upstream.connect_timeout),
            ("udp_open_failed", &self.upstream.udp_open),
            ("dns_failed", &self.upstream.dns),
            ("upstream_not_connected", &self.upstream.unavailable),
            ("dropped_malformed", &self.drop_malformed),
            ("dropped_oversize", &self.drop_oversize),
            ("dropped_source", &self.drop_source),
            ("dropped_foreign_reply", &self.drop_foreign_reply),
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
             udp_queue_full={} udp_send_failed={} fragments={} reassembled={} \
             connect_timeout={} udp_open_failed={} dns_failed={} upstream_not_connected={} \
             dropped_ics_copy_forward={} dropped_ics_copy_network={} egress_passed={} | dropped: malformed={} \
             fragment={} oversize={} source={} foreign_reply={} not_leased={} blocked_destination={} protocol={}",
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
            self.upstream.connect_timeout.get(),
            self.upstream.udp_open.get(),
            self.upstream.dns.get(),
            self.upstream.unavailable.get(),
            self.dropped_ics_copy_forward.get(),
            self.dropped_ics_copy_network.get(),
            self.egress_passed.get(),
            self.drop_malformed.get(),
            self.drop_fragment.get(),
            self.drop_oversize.get(),
            self.drop_source.get(),
            self.drop_foreign_reply.get(),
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

/// A client's counters and when it last sent a packet.
#[derive(Debug, Clone, Copy)]
struct Entry {
    stats: ClientStats,
    /// The last packet FROM the client. Traffic toward it does not count: the
    /// stack keeps retransmitting to a phone that has left.
    last_heard: Instant,
}

/// Addresses remembered as already announced (see `ClientTable`), at most.
const MAX_ANNOUNCED: usize = 4096;

#[derive(Debug, Default)]
struct Table {
    clients: BTreeMap<Ipv4Addr, Entry>,
    /// Addresses whose first packet was reported this run, so a client that
    /// was forgotten and comes back is not reported as new again. Bounded:
    /// past the cap an address is reported again, which is harmless.
    announced: HashSet<Ipv4Addr>,
}

/// Byte and flow counters per client address. A client is added by its first
/// packet and forgotten by `prune` once it has been silent for long enough, so
/// the table stays as small as the set of devices around.
#[derive(Debug, Default)]
pub struct ClientTable {
    table: Mutex<Table>,
}

impl ClientTable {
    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Count a packet from a client. True the first time the client is seen
    /// in this run (not again after it was forgotten and came back).
    pub fn record_up(&self, ip: Ipv4Addr, bytes: usize) -> bool {
        self.record_up_at(ip, bytes, Instant::now())
    }

    pub fn record_up_at(&self, ip: Ipv4Addr, bytes: usize, now: Instant) -> bool {
        let table = &mut *self.lock();
        let created = !table.clients.contains_key(&ip);
        let entry = table.clients.entry(ip).or_insert(Entry {
            stats: ClientStats::default(),
            last_heard: now,
        });
        entry.stats.up_packets += 1;
        entry.stats.up_bytes += bytes as u64;
        entry.last_heard = now;
        if !created {
            return false;
        }
        if table.announced.len() < MAX_ANNOUNCED {
            table.announced.insert(ip)
        } else {
            !table.announced.contains(&ip)
        }
    }

    /// Count a packet to a client. A client that is not in the table (never
    /// heard, or forgotten) is not added by traffic toward it.
    pub fn record_down(&self, ip: Ipv4Addr, bytes: usize) {
        if let Some(entry) = self.lock().clients.get_mut(&ip) {
            entry.stats.down_packets += 1;
            entry.stats.down_bytes += bytes as u64;
        }
    }

    pub fn note_flow(&self, ip: Ipv4Addr) {
        if let Some(entry) = self.lock().clients.get_mut(&ip) {
            entry.stats.flows += 1;
        }
    }

    pub fn snapshot(&self) -> Vec<(Ipv4Addr, ClientStats)> {
        self.lock()
            .clients
            .iter()
            .map(|(ip, entry)| (*ip, entry.stats))
            .collect()
    }

    /// The clients with how long ago each last sent a packet, as of `now`.
    pub fn snapshot_at(&self, now: Instant) -> Vec<(Ipv4Addr, ClientStats, Duration)> {
        self.lock()
            .clients
            .iter()
            .map(|(ip, e)| (*ip, e.stats, now.saturating_duration_since(e.last_heard)))
            .collect()
    }

    /// Forget the clients that sent nothing for `forget_after`; returns how
    /// many went.
    pub fn prune(&self, now: Instant, forget_after: Duration) -> usize {
        let clients = &mut self.lock().clients;
        let before = clients.len();
        clients.retain(|_, e| now.saturating_duration_since(e.last_heard) < forget_after);
        before - clients.len()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().clients.len()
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
    fn traffic_toward_a_client_does_not_keep_it_alive_or_bring_it_back() {
        let table = ClientTable::default();
        let t0 = Instant::now();
        table.record_up_at(A, 10, t0);
        // The stack keeps sending to a phone that left: no sign of life.
        table.record_down(A, 1400);
        let later = t0 + Duration::from_secs(200);
        let view = table.snapshot_at(later);
        assert_eq!(view[0].2, Duration::from_secs(200));
        assert_eq!(table.prune(later, Duration::from_secs(180)), 1);
        assert_eq!(table.len(), 0);
        // Late traffic or a late flow for a forgotten client adds nothing.
        table.record_down(A, 1400);
        table.note_flow(A);
        assert_eq!(table.len(), 0);
        // Its next packet starts fresh counters, but is not announced as a
        // first packet again.
        assert!(!table.record_up_at(A, 5, later));
        assert_eq!(table.snapshot()[0].1.up_bytes, 5);
    }

    #[test]
    fn prune_keeps_the_clients_heard_recently_and_bounds_the_table() {
        let table = ClientTable::default();
        let t0 = Instant::now();
        // A churn of many one-time devices never accumulates.
        for i in 0..=250u8 {
            table.record_up_at(Ipv4Addr::new(192, 168, 137, i), 1, t0);
        }
        let later = t0 + Duration::from_secs(100);
        table.record_up_at(A, 1, later);
        let forget = Duration::from_secs(60);
        assert_eq!(table.prune(later, forget), 250);
        assert_eq!(table.len(), 1, "only A, heard again at `later`, is left");
    }

    #[test]
    fn drop_counters_are_kept_per_reason() {
        let counters = Counters::default();
        counters.dropped(Reason::NotLeased).bump();
        counters.dropped(Reason::NotLeased).bump();
        counters.dropped(Reason::Fragment).bump();
        counters.dropped(Reason::ForeignReply).bump();
        assert_eq!(counters.dropped(Reason::NotLeased).get(), 2);
        assert_eq!(counters.dropped(Reason::Malformed).get(), 0);
        assert_eq!(counters.dropped_total(), 4);
        counters.captured.bump();
        let text = counters.breakdown();
        assert!(text.contains("captured=1"), "{text}");
        assert!(text.contains("not_leased=2"), "{text}");
        assert!(text.contains("fragment=1"), "{text}");
        assert!(text.contains("foreign_reply=1"), "{text}");
    }

    #[test]
    fn ics_copies_are_counted_by_layer_and_shown_with_the_passed_egress() {
        let counters = Counters::default();
        counters.dropped_ics_copy(Layer::Forward).bump();
        counters.dropped_ics_copy(Layer::Forward).bump();
        counters.dropped_ics_copy(Layer::Network).bump();
        counters.egress_passed.bump();
        assert_eq!(counters.dropped_ics_copy_forward.get(), 2);
        assert_eq!(counters.dropped_ics_copy_network.get(), 1);
        assert_eq!(
            counters.egress_guard_summary(),
            "egress guard: dropped_ics_copy=3 (forward=2 network=1) egress_passed=1"
        );
        let text = counters.breakdown();
        assert!(text.contains("dropped_ics_copy_forward=2"), "{text}");
        assert!(text.contains("dropped_ics_copy_network=1"), "{text}");
        assert!(text.contains("egress_passed=1"), "{text}");
        // Not drops by a classify reason, so not in the totals nor the losses.
        assert_eq!(counters.dropped_total(), 0);
        assert_eq!(counters.losses(), None);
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
    fn upstream_failures_appear_in_the_losses() {
        let counters = Counters::default();
        counters.tcp_connect_failed.bump();
        counters.upstream.dns.bump();
        counters.upstream.dns.bump();
        counters.upstream.udp_open.bump();
        counters.upstream.connect_timeout.bump();
        counters.upstream.unavailable.bump();
        assert_eq!(
            counters.losses().as_deref(),
            Some(
                "tcp_connect_failed=1 tcp_connect_timeout=1 udp_open_failed=1 dns_failed=2 \
                 upstream_not_connected=1"
            )
        );
        let text = counters.breakdown();
        assert!(text.contains("dns_failed=2"), "{text}");
        assert!(text.contains("connect_timeout=1"), "{text}");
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
