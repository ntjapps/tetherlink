//! Address pool and lease book. Pure logic: no sockets, no clock (callers pass
//! `now` in unix seconds), so it is fully unit-testable.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

use serde::{Deserialize, Serialize};

use crate::mac::Mac;

/// How long an unanswered OFFER keeps its address reserved.
const OFFER_HOLD_SECS: u64 = 60;
/// How long a DECLINEd address (client found it in use) stays out of the pool.
const DECLINE_QUARANTINE_SECS: u64 = 3600;
/// Expired leases are kept (so a returning client gets its old address back)
/// for this long before being forgotten.
const EXPIRED_RETENTION_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Client identity: the MAC for ordinary Ethernet client ids, otherwise a
    /// hex dump of the client-id option.
    pub key: String,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Expiry as unix seconds.
    pub expires: u64,
}

#[derive(Debug)]
pub struct Bound {
    pub lease: Lease,
    /// False when this only renewed an existing, still-active lease.
    pub is_new: bool,
}

#[derive(Debug)]
struct Offer {
    ip: Ipv4Addr,
    expires: u64,
}

#[derive(Debug)]
pub struct Pool {
    start: u32,
    end: u32,
    gateway: Ipv4Addr,
    lease_secs: u32,
    leases: Vec<Lease>,
    offers: HashMap<String, Offer>,
    quarantine: HashMap<Ipv4Addr, u64>,
    dirty: bool,
}

impl Pool {
    pub fn new(start: Ipv4Addr, end: Ipv4Addr, gateway: Ipv4Addr, lease_hours: u32) -> Self {
        Self {
            start: start.into(),
            end: end.into(),
            gateway,
            lease_secs: lease_hours.saturating_mul(3600),
            leases: Vec::new(),
            offers: HashMap::new(),
            quarantine: HashMap::new(),
            dirty: false,
        }
    }

    pub fn lease_secs(&self) -> u32 {
        self.lease_secs
    }

    /// Restore persisted leases, dropping entries that no longer fit the pool
    /// (range changed) or that duplicate a key or an address.
    pub fn restore(&mut self, saved: Vec<Lease>) {
        let mut keys: HashSet<String> = self.leases.iter().map(|l| l.key.clone()).collect();
        let mut ips: HashSet<Ipv4Addr> = self.leases.iter().map(|l| l.ip).collect();
        for lease in saved {
            if self.in_range(lease.ip) && !keys.contains(&lease.key) && !ips.contains(&lease.ip) {
                keys.insert(lease.key.clone());
                ips.insert(lease.ip);
                self.leases.push(lease);
            }
        }
    }

    /// Every lease row, expired ones included, for persistence.
    pub fn leases(&self) -> &[Lease] {
        &self.leases
    }

    /// The active lease that holds `ip`, if any.
    pub fn lease_for_ip(&self, ip: Ipv4Addr, now: u64) -> Option<&Lease> {
        self.leases.iter().find(|l| l.ip == ip && l.expires > now)
    }

    /// True once if the persistent lease state changed since the last call.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Forget expired offers, quarantines and long-expired leases.
    pub fn purge(&mut self, now: u64) {
        self.offers.retain(|_, o| o.expires > now);
        self.quarantine.retain(|_, until| *until > now);
        let before = self.leases.len();
        self.leases
            .retain(|l| l.expires.saturating_add(EXPIRED_RETENTION_SECS) > now);
        if self.leases.len() != before {
            self.dirty = true;
        }
    }

    fn in_range(&self, ip: Ipv4Addr) -> bool {
        (self.start..=self.end).contains(&u32::from(ip)) && ip != self.gateway
    }

    fn is_free_for(&self, ip: Ipv4Addr, key: &str, now: u64) -> bool {
        let leased = self
            .leases
            .iter()
            .any(|l| l.ip == ip && l.key != key && l.expires > now);
        let offered = self
            .offers
            .iter()
            .any(|(k, o)| o.ip == ip && k != key && o.expires > now);
        // A quarantine never takes an address away from the client that holds
        // it: it only keeps other clients off an address that was reported bad.
        let quarantined = self.quarantine.get(&ip).is_some_and(|&until| until > now)
            && !self.holds_active_lease(key, ip, now);
        self.in_range(ip) && !leased && !offered && !quarantined
    }

    fn holds_active_lease(&self, key: &str, ip: Ipv4Addr, now: u64) -> bool {
        self.leases
            .iter()
            .any(|l| l.key == key && l.ip == ip && l.expires > now)
    }

    /// Never-used addresses first (lowest first), then the longest-expired
    /// one. One pass over the range with the used addresses in sets, so the
    /// cost does not grow with the number of leases times the pool size.
    fn pick_free(&self, key: &str, now: u64) -> Option<Ipv4Addr> {
        let mut taken: HashSet<Ipv4Addr> = HashSet::new();
        taken.extend(
            self.leases
                .iter()
                .filter(|l| l.key != key && l.expires > now)
                .map(|l| l.ip),
        );
        taken.extend(
            self.offers
                .iter()
                .filter(|(k, o)| k.as_str() != key && o.expires > now)
                .map(|(_, o)| o.ip),
        );
        taken.extend(
            self.quarantine
                .iter()
                .filter(|(_, &until)| until > now)
                .map(|(&ip, _)| ip),
        );
        let mut last_used: HashMap<Ipv4Addr, u64> = HashMap::new();
        for lease in &self.leases {
            let used = last_used.entry(lease.ip).or_insert(0);
            *used = (*used).max(lease.expires.saturating_add(1));
        }

        let mut oldest: Option<(u64, Ipv4Addr)> = None;
        for ip in (self.start..=self.end).map(Ipv4Addr::from) {
            if !self.in_range(ip) || taken.contains(&ip) {
                continue;
            }
            let Some(&used) = last_used.get(&ip) else {
                return Some(ip);
            };
            let better = match oldest {
                Some((best, _)) => used < best,
                None => true,
            };
            if better {
                oldest = Some((used, ip));
            }
        }
        oldest.map(|(_, ip)| ip)
    }

    /// Choose an address to OFFER and hold it briefly. Preference: the
    /// client's previous address, its requested address, then any free one.
    pub fn offer(&mut self, key: &str, requested: Option<Ipv4Addr>, now: u64) -> Option<Ipv4Addr> {
        let previous = self.leases.iter().find(|l| l.key == key).map(|l| l.ip);
        let ip = [previous, requested]
            .into_iter()
            .flatten()
            .find(|&ip| self.is_free_for(ip, key, now))
            .or_else(|| self.pick_free(key, now))?;
        let expires = now + OFFER_HOLD_SECS;
        self.offers.insert(key.to_owned(), Offer { ip, expires });
        Some(ip)
    }

    /// Commit `ip` to the client. `None` means the address cannot be granted
    /// (outside the pool or held by someone else) and the caller should NAK.
    pub fn ack(
        &mut self,
        key: &str,
        mac: Mac,
        ip: Ipv4Addr,
        hostname: Option<String>,
        now: u64,
    ) -> Option<Bound> {
        if !self.is_free_for(ip, key, now) {
            return None;
        }
        self.offers.remove(key);
        // Rows still holding this address belong to other, expired clients.
        self.leases.retain(|l| l.ip != ip || l.key == key);
        let expires = now + u64::from(self.lease_secs);
        let bound = match self.leases.iter_mut().find(|l| l.key == key) {
            Some(lease) => {
                let is_new = lease.ip != ip || lease.expires <= now;
                lease.ip = ip;
                lease.mac = mac;
                lease.expires = expires;
                if hostname.is_some() {
                    lease.hostname = hostname;
                }
                Bound {
                    lease: lease.clone(),
                    is_new,
                }
            }
            None => {
                let lease = Lease {
                    key: key.to_owned(),
                    mac,
                    ip,
                    hostname,
                    expires,
                };
                self.leases.push(lease.clone());
                Bound {
                    lease,
                    is_new: true,
                }
            }
        };
        self.dirty = true;
        Some(bound)
    }

    /// The client chose another server: free any address we were holding.
    pub fn drop_offer(&mut self, key: &str) {
        self.offers.remove(key);
    }

    /// DHCPRELEASE: the address is reusable now, but stays the client's first
    /// choice if nobody else takes it.
    pub fn release(&mut self, key: &str, ip: Ipv4Addr, now: u64) -> bool {
        self.offers.remove(key);
        match self.leases.iter_mut().find(|l| l.key == key && l.ip == ip) {
            Some(lease) if lease.expires > now => {
                lease.expires = now;
                self.dirty = true;
                true
            }
            _ => false,
        }
    }

    /// DHCPDECLINE: the client found `ip` already in use on the network. Only
    /// the address the client itself currently holds (its active lease or
    /// pending offer) is quarantined; a decline for anything else is ignored,
    /// so one client cannot take another client's address out of service.
    /// Returns whether the address was quarantined.
    pub fn decline(&mut self, key: &str, ip: Ipv4Addr, now: u64) -> bool {
        let offered = self
            .offers
            .get(key)
            .is_some_and(|o| o.ip == ip && o.expires > now);
        if !offered && !self.holds_active_lease(key, ip, now) {
            return false;
        }
        self.offers.remove(key);
        let before = self.leases.len();
        self.leases.retain(|l| !(l.key == key && l.ip == ip));
        if self.leases.len() != before {
            self.dirty = true;
        }
        self.quarantine.insert(ip, now + DECLINE_QUARANTINE_SECS);
        true
    }

    /// Take everything away from a client that is no longer permitted: its
    /// pending offer and every active lease for its key or hardware address.
    /// Returns whether a lease was released.
    pub fn revoke(&mut self, key: &str, mac: Mac, now: u64) -> bool {
        self.offers.remove(key);
        let mut released = false;
        for lease in &mut self.leases {
            if (lease.key == key || lease.mac == mac) && lease.expires > now {
                lease.expires = now;
                released = true;
            }
        }
        if released {
            self.dirty = true;
        }
        released
    }

    /// Persisting the leases failed: make sure the next save is attempted.
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 137, last)
    }

    fn mac(last: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, last])
    }

    fn key(last: u8) -> String {
        mac(last).to_string()
    }

    fn pool(start: u8, end: u8) -> Pool {
        Pool::new(ip(start), ip(end), ip(1), 1)
    }

    fn grant(p: &mut Pool, last: u8, now: u64) -> Ipv4Addr {
        let k = key(last);
        let addr = p.offer(&k, None, now).unwrap();
        p.ack(&k, mac(last), addr, None, now).unwrap();
        addr
    }

    /// Leases still valid at `now`, ordered by address.
    fn active(p: &Pool, now: u64) -> Vec<&Lease> {
        let mut active: Vec<&Lease> = p.leases().iter().filter(|l| l.expires > now).collect();
        active.sort_by_key(|l| l.ip);
        active
    }

    fn ack_host(p: &mut Pool, last: u8, addr: Ipv4Addr, host: Option<&str>, now: u64) -> Bound {
        let host = host.map(str::to_owned);
        p.ack(&key(last), mac(last), addr, host, now).unwrap()
    }

    #[test]
    fn allocates_lowest_free_address_first() {
        let mut p = pool(10, 12);
        assert_eq!(grant(&mut p, 1, NOW), ip(10));
        assert_eq!(grant(&mut p, 2, NOW), ip(11));
        assert_eq!(grant(&mut p, 3, NOW), ip(12));
    }

    #[test]
    fn exhausted_pool_gives_nothing() {
        let mut p = pool(10, 11);
        grant(&mut p, 1, NOW);
        grant(&mut p, 2, NOW);
        assert_eq!(p.offer(&key(3), None, NOW), None);
    }

    #[test]
    fn same_client_keeps_its_address() {
        let mut p = pool(10, 20);
        let first = grant(&mut p, 1, NOW);
        grant(&mut p, 2, NOW);
        assert_eq!(p.offer(&key(1), None, NOW + 5), Some(first));
        // Even if it asks for something else.
        assert_eq!(p.offer(&key(1), Some(ip(15)), NOW + 5), Some(first));
    }

    #[test]
    fn expired_lease_is_sticky_until_someone_else_needs_it() {
        let mut p = pool(10, 11);
        let first = grant(&mut p, 1, NOW);
        let later = NOW + 3600 + 1;
        // Client 1 returns after expiry: same address.
        assert_eq!(p.offer(&key(1), None, later), Some(first));
        // Client 2 arrives while 10 is expired but 11 was never used: gets 11.
        assert_eq!(p.offer(&key(2), None, later), Some(ip(11)));
    }

    #[test]
    fn expired_lease_is_reclaimed_when_pool_is_full() {
        let mut p = pool(10, 11);
        grant(&mut p, 1, NOW);
        grant(&mut p, 2, NOW + 100);
        let later = NOW + 3600 + 1;
        // Only client 1's lease has expired; client 3 takes its address.
        assert_eq!(grant(&mut p, 3, later), ip(10));
        // Client 1's stale row is gone, so it can no longer reclaim it.
        assert_eq!(p.offer(&key(1), None, later), None);
    }

    #[test]
    fn requested_address_honoured_when_free() {
        let mut p = pool(10, 20);
        assert_eq!(p.offer(&key(1), Some(ip(15)), NOW), Some(ip(15)));
        // Outside the range: ignored.
        assert_eq!(p.offer(&key(2), Some(ip(200)), NOW), Some(ip(10)));
        // The gateway is never handed out.
        assert_eq!(p.offer(&key(3), Some(ip(1)), NOW), Some(ip(11)));
    }

    #[test]
    fn pending_offer_blocks_other_clients_until_it_times_out() {
        let mut p = pool(10, 10);
        assert_eq!(p.offer(&key(1), None, NOW), Some(ip(10)));
        assert_eq!(p.offer(&key(2), None, NOW + 30), None);
        let later = NOW + OFFER_HOLD_SECS + 1;
        assert_eq!(p.offer(&key(2), None, later), Some(ip(10)));
    }

    #[test]
    fn ack_refuses_address_held_by_another_client() {
        let mut p = pool(10, 20);
        let taken = grant(&mut p, 1, NOW);
        assert!(p.ack(&key(2), mac(2), taken, None, NOW).is_none());
        assert!(p.ack(&key(2), mac(2), ip(1), None, NOW).is_none());
        assert!(p.ack(&key(2), mac(2), ip(250), None, NOW).is_none());
    }

    #[test]
    fn ack_without_prior_offer_accepts_free_address() {
        let mut p = pool(10, 20);
        let bound = p.ack(&key(1), mac(1), ip(17), None, NOW).unwrap();
        assert!(bound.is_new);
        assert_eq!(bound.lease.expires, NOW + 3600);
    }

    #[test]
    fn renewal_extends_expiry_and_is_not_new() {
        let mut p = pool(10, 20);
        let addr = grant(&mut p, 1, NOW);
        let bound = p.ack(&key(1), mac(1), addr, None, NOW + 1800).unwrap();
        assert!(!bound.is_new);
        assert_eq!(bound.lease.expires, NOW + 1800 + 3600);
        assert_eq!(p.leases().len(), 1);
    }

    #[test]
    fn hostname_recorded_and_kept_when_omitted_later() {
        let mut p = pool(10, 20);
        let addr = p.offer(&key(1), None, NOW).unwrap();
        ack_host(&mut p, 1, addr, Some("phone"), NOW);
        let bound = ack_host(&mut p, 1, addr, None, NOW + 10);
        assert_eq!(bound.lease.hostname.as_deref(), Some("phone"));
        let bound = ack_host(&mut p, 1, addr, Some("tablet"), NOW + 20);
        assert_eq!(bound.lease.hostname.as_deref(), Some("tablet"));
    }

    #[test]
    fn release_frees_the_address_for_others() {
        let mut p = pool(10, 10);
        let addr = grant(&mut p, 1, NOW);
        assert!(p.release(&key(1), addr, NOW + 5));
        assert!(active(&p, NOW + 5).is_empty());
        assert_eq!(grant(&mut p, 2, NOW + 6), addr);
    }

    #[test]
    fn release_of_unknown_or_mismatched_lease_is_ignored() {
        let mut p = pool(10, 20);
        let addr = grant(&mut p, 1, NOW);
        assert!(!p.release(&key(2), addr, NOW));
        assert!(!p.release(&key(1), ip(99), NOW));
        assert_eq!(active(&p, NOW).len(), 1);
    }

    #[test]
    fn decline_quarantines_the_address() {
        let mut p = pool(10, 11);
        let addr = grant(&mut p, 1, NOW);
        p.decline(&key(1), addr, NOW + 1);
        assert!(active(&p, NOW + 1).is_empty());
        assert_eq!(p.offer(&key(2), None, NOW + 2), Some(ip(11)));
        // After the quarantine it is usable again.
        let later = NOW + DECLINE_QUARANTINE_SECS + 10;
        assert_eq!(p.offer(&key(3), Some(addr), later), Some(addr));
    }

    #[test]
    fn dirty_flag_tracks_persistent_changes_only() {
        let mut p = pool(10, 20);
        assert!(!p.take_dirty());
        let addr = p.offer(&key(1), None, NOW).unwrap();
        assert!(!p.take_dirty(), "offers are not persisted");
        p.ack(&key(1), mac(1), addr, None, NOW).unwrap();
        assert!(p.take_dirty());
        assert!(!p.take_dirty());
    }

    #[test]
    fn restore_drops_out_of_range_and_duplicates() {
        let lease = |k: u8, a: u8| Lease {
            key: key(k),
            mac: mac(k),
            ip: ip(a),
            hostname: None,
            expires: NOW + 100,
        };
        let mut p = pool(10, 20);
        p.restore(vec![
            lease(1, 10),
            lease(2, 10),
            lease(1, 11),
            lease(3, 99),
            lease(4, 1),
            lease(5, 12),
        ]);
        let ips: Vec<Ipv4Addr> = p.leases().iter().map(|l| l.ip).collect();
        assert_eq!(ips, vec![ip(10), ip(12)]);
        // Restored leases are honoured.
        assert_eq!(p.offer(&key(5), None, NOW), Some(ip(12)));
        assert_eq!(p.offer(&key(9), None, NOW), Some(ip(11)));
    }

    #[test]
    fn purge_forgets_long_expired_leases_and_stale_holds() {
        let mut p = pool(10, 20);
        let addr = grant(&mut p, 1, NOW);
        p.offer(&key(2), None, NOW).unwrap();
        grant(&mut p, 3, NOW);
        let held = p.leases().iter().find(|l| l.key == key(3)).unwrap().ip;
        assert!(p.decline(&key(3), held, NOW));
        p.take_dirty();
        p.purge(NOW + 3600 + 10);
        assert_eq!(p.leases().len(), 1, "recently expired lease is kept");
        p.purge(NOW + 3600 + EXPIRED_RETENTION_SECS + 1);
        assert!(p.leases().is_empty());
        assert!(p.take_dirty());
        assert_eq!(p.offer(&key(4), Some(addr), NOW + 9_999_999), Some(addr));
    }

    #[test]
    fn active_lists_only_unexpired_sorted_by_address() {
        let mut p = pool(10, 20);
        grant(&mut p, 1, NOW);
        grant(&mut p, 2, NOW + 100);
        let mut all: Vec<Ipv4Addr> = active(&p, NOW + 50).iter().map(|l| l.ip).collect();
        assert_eq!(all, vec![ip(10), ip(11)]);
        all = active(&p, NOW + 3600 + 1).iter().map(|l| l.ip).collect();
        assert_eq!(all, vec![ip(11)]);
    }

    #[test]
    fn decline_of_an_address_the_client_does_not_hold_is_ignored() {
        let mut p = pool(10, 12);
        let victim = grant(&mut p, 1, NOW);
        p.take_dirty();
        // Client 2 holds nothing and "declines" client 1's address.
        assert!(!p.decline(&key(2), victim, NOW + 1));
        // Nor does an unrelated address in the pool get quarantined.
        assert!(!p.decline(&key(2), ip(12), NOW + 1));
        assert!(!p.take_dirty());
        assert_eq!(active(&p, NOW + 1).len(), 1);
        assert_eq!(p.offer(&key(2), None, NOW + 2), Some(ip(11)));
        assert_eq!(p.offer(&key(3), Some(ip(12)), NOW + 2), Some(ip(12)));
        // The real owner still renews without trouble.
        let bound = p.ack(&key(1), mac(1), victim, None, NOW + 3).unwrap();
        assert!(!bound.is_new);
    }

    #[test]
    fn decline_of_the_pending_offer_is_honoured() {
        let mut p = pool(10, 11);
        let offered = p.offer(&key(1), None, NOW).unwrap();
        assert!(p.decline(&key(1), offered, NOW + 1));
        assert_eq!(p.offer(&key(2), None, NOW + 2), Some(ip(11)));
        assert_eq!(p.offer(&key(3), None, NOW + 2), None);
    }

    #[test]
    fn decline_of_an_expired_lease_is_ignored() {
        let mut p = pool(10, 11);
        let addr = grant(&mut p, 1, NOW);
        assert!(!p.decline(&key(1), addr, NOW + 3601));
        assert_eq!(p.offer(&key(2), Some(addr), NOW + 3601), Some(addr));
    }

    #[test]
    fn quarantine_never_denies_the_current_lease_owner() {
        let mut p = pool(10, 12);
        let addr = grant(&mut p, 1, NOW);
        p.quarantine.insert(addr, NOW + DECLINE_QUARANTINE_SECS);
        // Renewal and re-offer for the owner still work...
        assert!(p.ack(&key(1), mac(1), addr, None, NOW + 10).is_some());
        assert_eq!(p.offer(&key(1), None, NOW + 11), Some(addr));
        // ...while everyone else is kept off the address.
        assert_ne!(p.offer(&key(2), Some(addr), NOW + 11), Some(addr));
        assert!(p.ack(&key(2), mac(2), addr, None, NOW + 11).is_none());
    }

    #[test]
    fn revoke_releases_leases_by_key_or_mac_and_drops_the_offer() {
        let mut p = pool(10, 12);
        let addr = grant(&mut p, 1, NOW);
        p.offer(&key(2), None, NOW).unwrap();
        p.take_dirty();
        assert!(p.revoke(&key(1), mac(1), NOW + 1));
        assert!(p.take_dirty());
        assert!(active(&p, NOW + 1).is_empty());
        assert!(
            !p.revoke(&key(1), mac(1), NOW + 2),
            "nothing left to release"
        );
        assert!(!p.revoke(&key(2), mac(2), NOW + 2));
        // The dropped offer and the released address are usable by others
        // (never-used addresses come first).
        assert_eq!(p.offer(&key(3), None, NOW + 3), Some(ip(11)));
        assert_eq!(p.offer(&key(4), None, NOW + 3), Some(ip(12)));
        assert_eq!(p.offer(&key(5), None, NOW + 3), Some(addr));
    }

    #[test]
    fn mark_dirty_requests_another_save() {
        let mut p = pool(10, 12);
        assert!(!p.take_dirty());
        p.mark_dirty();
        assert!(p.take_dirty());
    }

    #[test]
    fn pick_free_prefers_never_used_then_longest_expired() {
        let mut p = pool(10, 13);
        grant(&mut p, 1, NOW); // .10
        grant(&mut p, 2, NOW + 100); // .11
        grant(&mut p, 3, NOW + 50); // .12
        let later = NOW + 4000;
        // .13 was never used.
        assert_eq!(p.offer(&key(9), None, later), Some(ip(13)));
        p.drop_offer(&key(9));
        grant(&mut p, 4, later); // takes .13; the rest have expired
                                 // Longest expired is .10 (client 1's lease ended first).
        assert_eq!(p.offer(&key(9), None, later + 1), Some(ip(10)));
    }

    #[test]
    fn pick_free_skips_leased_offered_and_quarantined_addresses() {
        let mut p = pool(10, 14);
        grant(&mut p, 1, NOW); // .10 leased
        p.offer(&key(2), None, NOW).unwrap(); // .11 offered
        let held = grant(&mut p, 3, NOW); // .12
        assert!(p.decline(&key(3), held, NOW)); // .12 quarantined
        assert_eq!(p.offer(&key(4), None, NOW), Some(ip(13)));
        assert_eq!(p.offer(&key(5), None, NOW), Some(ip(14)));
        assert_eq!(p.offer(&key(6), None, NOW), None);
    }

    #[test]
    fn pick_free_handles_the_largest_pool_with_many_leases() {
        let first = u32::from(Ipv4Addr::new(10, 0, 0, 10));
        let mut p = Pool::new(
            Ipv4Addr::from(first),
            Ipv4Addr::from(first + 4095),
            Ipv4Addr::new(10, 0, 0, 1),
            1,
        );
        let leases: Vec<Lease> = (0..4000u32)
            .map(|n| Lease {
                key: format!("k{n}"),
                mac: Mac([2, 0, 0, 0, (n >> 8) as u8, n as u8]),
                ip: Ipv4Addr::from(first + n),
                hostname: None,
                expires: NOW + 100,
            })
            .collect();
        p.restore(leases);
        assert_eq!(p.leases().len(), 4000);
        assert_eq!(
            p.offer("new", None, NOW),
            Some(Ipv4Addr::from(first + 4000))
        );
    }

    #[test]
    fn lease_lookup_by_address_ignores_expired_leases() {
        let mut pool = Pool::new(ip(10), ip(20), ip(1), 1);
        let addr = pool.offer("k", None, NOW).unwrap();
        assert!(
            pool.lease_for_ip(addr, NOW).is_none(),
            "an offer is not a lease"
        );
        pool.ack("k", mac(1), addr, None, NOW).unwrap();
        assert_eq!(pool.lease_for_ip(addr, NOW + 1).unwrap().mac, mac(1));
        assert!(pool.lease_for_ip(ip(11), NOW).is_none());
        assert!(pool.lease_for_ip(addr, NOW + 3600).is_none());
    }
}
