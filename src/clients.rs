//! `tetherlink clients`: list the leases recorded by the DHCP server.

use std::path::Path;

use anyhow::Result;

use crate::dhcp::{self, Lease};

pub fn run(config_path: &Path) -> Result<()> {
    let leases = dhcp::load_leases(&dhcp::lease_path(config_path))?;
    print!("{}", render(&leases, dhcp::now_secs()));
    Ok(())
}

/// Active leases as a table, oldest address first.
fn render(leases: &[Lease], now: u64) -> String {
    let mut active: Vec<&Lease> = leases.iter().filter(|l| l.expires > now).collect();
    active.sort_by_key(|l| l.ip);
    if active.is_empty() {
        return "no active leases\n".to_owned();
    }
    let mut out = row("MAC", "IP", "HOSTNAME", "EXPIRES IN");
    for lease in active {
        out.push_str(&row(
            &lease.mac.to_string(),
            &lease.ip.to_string(),
            lease.hostname.as_deref().unwrap_or("-"),
            &remaining(lease.expires - now),
        ));
    }
    out
}

fn row(mac: &str, ip: &str, hostname: &str, expires: &str) -> String {
    format!("{mac:<17} {ip:<15} {hostname:<24} {expires}\n")
}

fn remaining(secs: u64) -> String {
    let (hours, minutes) = (secs / 3600, secs % 3600 / 60);
    if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else {
        format!("{minutes}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::Mac;

    fn lease(last: u8, host: Option<&str>, expires: u64) -> Lease {
        Lease {
            key: format!("k{last}"),
            mac: Mac([2, 0, 0, 0, 0, last]),
            ip: std::net::Ipv4Addr::new(192, 168, 137, last),
            hostname: host.map(str::to_owned),
            expires,
        }
    }

    #[test]
    fn empty_and_expired_leases_report_none() {
        assert_eq!(render(&[], 100), "no active leases\n");
        assert_eq!(render(&[lease(10, None, 100)], 100), "no active leases\n");
    }

    #[test]
    fn lists_active_leases_sorted_by_address() {
        let leases = [
            lease(20, Some("tablet"), 100 + 2 * 3600 + 5 * 60),
            lease(11, None, 100 + 40 * 60),
            lease(15, Some("old"), 50),
        ];
        let text = render(&leases, 100);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("MAC"));
        assert!(lines[1].contains("02:00:00:00:00:0b"));
        assert!(lines[1].contains("192.168.137.11"));
        assert_eq!(lines[1].split_whitespace().nth(2), Some("-"));
        assert!(lines[1].ends_with("40m"));
        assert!(lines[2].contains("tablet"));
        assert!(lines[2].ends_with("2h 05m"));
    }

    #[test]
    fn remaining_formats_hours_and_minutes() {
        assert_eq!(remaining(59), "0m");
        assert_eq!(remaining(61 * 60), "1h 01m");
        assert_eq!(remaining(12 * 3600), "12h 00m");
    }
}
