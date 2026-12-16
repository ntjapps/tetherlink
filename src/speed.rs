//! Live upload and download speed, worked out by a front end from the byte
//! counters of successive status snapshots.
//!
//! A sample is taken at most once per `SAMPLE_EVERY` (the GUI redraws more
//! often than that on clicks and tray events); each speed is smoothed over the
//! last few seconds so it does not jump with every Wi-Fi burst. The total is
//! the sum of the devices' speeds, so a device leaving the list does not look
//! like negative traffic; a device whose counters go back (a new hotspot
//! session starts from zero) counts as idle for that sample.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use crate::status::{Phase, Snapshot};

/// Samples closer together than this are skipped.
const SAMPLE_EVERY: Duration = Duration::from_millis(900);
/// Weight of the newest sample in the moving average (about 3 s of memory at
/// one sample a second).
const SMOOTHING: f64 = 0.5;
/// Speeds below this many bytes per second are shown as zero, so an idle
/// device settles at 0 instead of trailing off for a long time.
const FLOOR: f64 = 1.0;

/// Bytes per second in each direction.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Speed {
    /// From the devices toward the internet.
    pub up: f64,
    /// From the internet to the devices.
    pub down: f64,
}

impl Speed {
    fn blend(self, fresh: Speed, weight: f64) -> Speed {
        let mix = |old: f64, new: f64| {
            let value = old + (new - old) * weight;
            if value < FLOOR {
                0.0
            } else {
                value
            }
        };
        Speed {
            up: mix(self.up, fresh.up),
            down: mix(self.down, fresh.down),
        }
    }
}

#[derive(Debug, Default)]
pub struct SpeedMeter {
    last: Option<Sample>,
    total: Speed,
    /// Highest total speed of the current run, per direction.
    peak: Speed,
    per_client: HashMap<Ipv4Addr, Speed>,
}

#[derive(Debug)]
struct Sample {
    at: Instant,
    clients: HashMap<Ipv4Addr, (u64, u64)>,
}

impl SpeedMeter {
    /// Take the counters of `snapshot`, seen at `now`. Call it on every
    /// redraw; it only samples when enough time has passed.
    pub fn update(&mut self, snapshot: &Snapshot, now: Instant) {
        // Devices are only listed while the hotspot runs.
        if snapshot.phase != Phase::Running {
            *self = Self::default();
            return;
        }
        let sample = Sample {
            at: now,
            clients: snapshot
                .clients
                .iter()
                .map(|c| (c.ip, (c.up_bytes, c.down_bytes)))
                .collect(),
        };
        let Some(last) = &self.last else {
            self.last = Some(sample);
            return;
        };
        let elapsed = now.saturating_duration_since(last.at);
        if elapsed < SAMPLE_EVERY {
            return;
        }
        let seconds = elapsed.as_secs_f64();
        let mut fresh_total = Speed::default();
        let mut per_client = HashMap::with_capacity(sample.clients.len());
        for (ip, &(up, down)) in &sample.clients {
            let fresh = match last.clients.get(ip) {
                Some(&(old_up, old_down)) if up >= old_up && down >= old_down => Speed {
                    up: (up - old_up) as f64 / seconds,
                    down: (down - old_down) as f64 / seconds,
                },
                // New device (or its counters started over): no speed yet.
                _ => Speed::default(),
            };
            fresh_total.up += fresh.up;
            fresh_total.down += fresh.down;
            let old = self.per_client.get(ip).copied().unwrap_or_default();
            per_client.insert(*ip, old.blend(fresh, SMOOTHING));
        }
        self.per_client = per_client;
        self.total = self.total.blend(fresh_total, SMOOTHING);
        self.peak.up = self.peak.up.max(self.total.up);
        self.peak.down = self.peak.down.max(self.total.down);
        self.last = Some(sample);
    }

    /// All devices together.
    pub fn total(&self) -> Speed {
        self.total
    }

    /// The highest total speed seen during this run.
    pub fn peak(&self) -> Speed {
        self.peak
    }

    /// One device; zero when it is not known (yet).
    pub fn client(&self, ip: Ipv4Addr) -> Speed {
        self.per_client.get(&ip).copied().unwrap_or_default()
    }
}

/// A speed in bits per second, as network speeds are usually given, e.g.
/// `12.3 Mbit/s`.
pub fn human_speed(bytes_per_second: f64) -> String {
    let bits = bytes_per_second * 8.0;
    if bits < 1_000.0 {
        format!("{bits:.0} bit/s")
    } else if bits < 1_000_000.0 {
        format!("{:.0} kbit/s", bits / 1_000.0)
    } else if bits < 1_000_000_000.0 {
        format!("{:.1} Mbit/s", bits / 1_000_000.0)
    } else {
        format!("{:.2} Gbit/s", bits / 1_000_000_000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ClientRow, Totals};

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 10);
    const B: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 11);

    fn snapshot(clients: &[(Ipv4Addr, u64, u64)]) -> Snapshot {
        let rows: Vec<ClientRow> = clients
            .iter()
            .map(|&(ip, up, down)| ClientRow {
                ip,
                mac: None,
                hostname: None,
                up_bytes: up,
                down_bytes: down,
                active_flows: 0,
                idle_secs: 0,
            })
            .collect();
        Snapshot {
            phase: Phase::Running,
            totals: Totals {
                clients: rows.len(),
                up_bytes: rows.iter().map(|r| r.up_bytes).sum(),
                down_bytes: rows.iter().map(|r| r.down_bytes).sum(),
                active_flows: 0,
            },
            clients: rows,
            ..Snapshot::default()
        }
    }

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-3 * b.max(1.0)
    }

    #[test]
    fn steady_traffic_converges_to_its_rate() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        // A downloads 1 MB/s and uploads 100 KB/s; B is idle.
        for second in 0..20u64 {
            let s = snapshot(&[(A, second * 100_000, second * 1_000_000), (B, 500, 500)]);
            meter.update(&s, start + Duration::from_secs(second));
        }
        let total = meter.total();
        assert!(close(total.down, 1_000_000.0), "{total:?}");
        assert!(close(total.up, 100_000.0), "{total:?}");
        assert!(close(meter.client(A).down, 1_000_000.0));
        assert_eq!(meter.client(B), Speed::default());
        assert!(close(meter.peak().down, 1_000_000.0));
    }

    #[test]
    fn redraws_in_between_samples_change_nothing() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        meter.update(&snapshot(&[(A, 0, 0)]), start);
        meter.update(&snapshot(&[(A, 0, 1_000)]), start + Duration::from_secs(1));
        let after_one = meter.total();
        assert!(after_one.down > 0.0);
        // A click 100 ms later: not a new sample.
        meter.update(
            &snapshot(&[(A, 0, 5_000)]),
            start + Duration::from_millis(1_100),
        );
        assert_eq!(meter.total(), after_one);
    }

    #[test]
    fn idle_traffic_settles_at_zero() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        meter.update(&snapshot(&[(A, 0, 0)]), start);
        meter.update(
            &snapshot(&[(A, 0, 1_000_000)]),
            start + Duration::from_secs(1),
        );
        for second in 2..40 {
            meter.update(
                &snapshot(&[(A, 0, 1_000_000)]),
                start + Duration::from_secs(second),
            );
        }
        assert_eq!(meter.total(), Speed::default());
        assert_eq!(meter.client(A), Speed::default());
        // The peak is kept.
        assert!(meter.peak().down > 0.0);
    }

    #[test]
    fn counters_that_go_back_or_devices_that_leave_give_no_bogus_speed() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        meter.update(&snapshot(&[(A, 0, 10_000_000), (B, 0, 0)]), start);
        // A's counters start over, B leaves the list: nothing negative or huge.
        meter.update(&snapshot(&[(A, 0, 100)]), start + Duration::from_secs(1));
        assert_eq!(meter.total(), Speed::default());
        assert_eq!(meter.client(A), Speed::default());
        assert_eq!(meter.client(B), Speed::default());
    }

    #[test]
    fn stopping_forgets_everything() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        meter.update(&snapshot(&[(A, 0, 0)]), start);
        meter.update(
            &snapshot(&[(A, 0, 1_000_000)]),
            start + Duration::from_secs(1),
        );
        assert!(meter.peak().down > 0.0);
        meter.update(&Snapshot::default(), start + Duration::from_secs(2));
        assert_eq!(meter.total(), Speed::default());
        assert_eq!(meter.peak(), Speed::default());
        assert_eq!(meter.client(A), Speed::default());
    }

    #[test]
    fn a_device_that_just_appeared_has_no_speed_yet() {
        let mut meter = SpeedMeter::default();
        let start = Instant::now();
        meter.update(&snapshot(&[(A, 0, 0)]), start);
        meter.update(
            &snapshot(&[(A, 0, 0), (B, 0, 50_000_000)]),
            start + Duration::from_secs(1),
        );
        assert_eq!(meter.client(B), Speed::default());
    }

    #[test]
    fn speeds_are_shown_in_bits() {
        assert_eq!(human_speed(0.0), "0 bit/s");
        assert_eq!(human_speed(100.0), "800 bit/s");
        assert_eq!(human_speed(12_500.0), "100 kbit/s");
        assert_eq!(human_speed(1_250_000.0), "10.0 Mbit/s");
        assert_eq!(human_speed(125_000_000.0), "1.00 Gbit/s");
    }
}
