use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use rust_extensions::date_time::DateTimeAsMicroseconds;

use crate::types::{ClientKey, ClientTable, WhiteListedIpList};

const WINDOW_SECS: i64 = 15;
/// Unambiguous abuse (e.g. non-TLS bytes on a TLS port, a wrong api key) — block quickly.
const HARD_FAIL_THRESHOLD: u16 = 5;
/// Noisier, possibly-benign failures on a real endpoint — must pile up.
/// 30 over the 15s window ≈ 2 requests/sec sustained.
const SOFT_FAIL_THRESHOLD: u16 = 30;
const BLOCK_SECS: i64 = 5 * 60;

/// How strong a signal a failed attempt is. Hard failures are unambiguous abuse
/// we want blocked fast; soft failures are noisy and must accumulate.
#[derive(Clone, Copy, Debug)]
pub enum FailureSeverity {
    Hard,
    Soft,
}

#[derive(Clone, Copy)]
struct IpEntry {
    hard_count: u16,
    soft_count: u16,
    window_start: DateTimeAsMicroseconds,
    blocked_until: Option<DateTimeAsMicroseconds>,
}

impl IpEntry {
    fn is_blocked_at(&self, now: DateTimeAsMicroseconds) -> bool {
        self.blocked_until.is_some_and(|until| until > now)
    }

    /// The failures of a window which is over count no more.
    fn tells_something_at(&self, now: DateTimeAsMicroseconds) -> bool {
        self.is_blocked_at(now)
            || now.duration_since(self.window_start).get_full_seconds() <= WINDOW_SECS
    }
}

/// The clients which are not served for a while: see [`FailureSeverity`]. A connection of such a
/// client is dropped as it is accepted, and a request of it - on a connection it already has, or
/// through Cloudflare - is answered `429`.
pub struct IpBlocklist {
    map: Mutex<ClientTable<IpEntry>>,
    /// Somebody is blocked - or was, until the next [`Self::cleanup`]. Every request asks about
    /// its client: while nobody is blocked, none of them takes the lock for that.
    somebody_is_blocked: AtomicBool,
    /// Global allow-list: IPs that are never auto-blocked and whose failures are
    /// never counted. `None` when not configured. Behind ArcSwap so it stays
    /// cheap to read on the hot accept path.
    white_list: ArcSwapOption<WhiteListedIpList>,
}

impl IpBlocklist {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(ClientTable::new()),
            somebody_is_blocked: AtomicBool::new(false),
            white_list: ArcSwapOption::empty(),
        }
    }

    /// Replace the global allow-list. `None` or an empty list disables it — an
    /// empty `WhiteListedIpList` would otherwise match every IP and silently
    /// switch the whole block-list off.
    pub fn set_white_list(&self, src: Option<Vec<String>>) {
        match src {
            Some(src) if !src.is_empty() => {
                self.white_list
                    .store(Some(Arc::new(WhiteListedIpList::new(&src))));
            }
            _ => self.white_list.store(None),
        }
    }

    pub fn is_white_listed(&self, ip: &IpAddr) -> bool {
        match self.white_list.load_full() {
            Some(white_list) => white_list.is_whitelisted(ip),
            None => false,
        }
    }

    /// An address no limit is kept for on its own: of `ip_blocklist_white_list`, of the
    /// `load_balancer` of an endpoint, or of Cloudflare - the last two bring the connections of
    /// all their clients.
    pub fn exempts(&self, ip: &IpAddr) -> bool {
        self.is_exempt(ip)
    }

    /// Never counted and never blocked: an address of the global allow-list, the load balancer of
    /// an endpoint and a server of Cloudflare - these two bring the requests of many clients at
    /// once, and blocking one would turn away every one of them. The client of a request which
    /// came through them is counted by its own address.
    fn is_exempt(&self, ip: &IpAddr) -> bool {
        self.is_white_listed(ip)
            || crate::app::APP_CTX
                .current_configuration
                .load_balancers()
                .contains(*ip)
            || crate::app::APP_CTX.cloudflare_ip_ranges.contains(*ip) == Some(true)
    }

    pub fn is_blocked(&self, ip: &IpAddr) -> bool {
        self.blocked_for(ip).is_some()
    }

    /// The seconds until `ip` is served again - at least one. `None`: it is not blocked.
    pub fn blocked_for(&self, ip: &IpAddr) -> Option<u64> {
        if !self.somebody_is_blocked.load(Ordering::Relaxed) {
            return None;
        }

        let blocked_until = self.map.lock().get(&ClientKey::of(*ip))?.blocked_until?;
        let left =
            blocked_until.unix_microseconds - DateTimeAsMicroseconds::now().unix_microseconds;

        if left <= 0 || self.is_exempt(ip) {
            return None;
        }

        Some(crate::types::retry_after_seconds(Duration::from_micros(
            left as u64,
        )))
    }

    /// A connection of `ip` got through to an endpoint: the noisy failures it had are forgiven -
    /// not the hard ones. Getting through takes nothing but a TLS handshake and a `Host`, so an
    /// address which tries one wrong api key or client secret after another, each on a connection
    /// of its own, would have its count taken back before every try, and never be blocked. A hard
    /// failure goes when its window is out.
    pub fn register_success(&self, ip: &IpAddr) {
        let client = ClientKey::of(*ip);
        let mut map = self.map.lock();

        let Some(entry) = map.get_mut(&client) else {
            return;
        };

        if entry.hard_count == 0 && entry.blocked_until.is_none() {
            map.remove(&client);
        } else {
            entry.soft_count = 0;
        }
    }

    pub fn unblock(&self, ip: &IpAddr) -> bool {
        self.map.lock().remove(&ClientKey::of(*ip)).is_some()
    }

    pub fn register_failure(&self, ip: IpAddr, severity: FailureSeverity) {
        if self.is_exempt(&ip) {
            return;
        }

        let client = ClientKey::of(ip);
        let now = DateTimeAsMicroseconds::now();

        let (newly_blocked, hard_count, soft_count) = {
            let mut map = self.map.lock();
            let entry = map.get_or_insert(
                client,
                IpEntry {
                    hard_count: 0,
                    soft_count: 0,
                    window_start: now,
                    blocked_until: None,
                },
                |entry| entry.tells_something_at(now),
                |entry| entry.window_start.unix_microseconds,
            );

            if now.duration_since(entry.window_start).get_full_seconds() > WINDOW_SECS {
                entry.hard_count = 0;
                entry.soft_count = 0;
                entry.window_start = now;
            }

            let was_blocked = entry.is_blocked_at(now);

            match severity {
                FailureSeverity::Hard => entry.hard_count = entry.hard_count.saturating_add(1),
                FailureSeverity::Soft => entry.soft_count = entry.soft_count.saturating_add(1),
            }

            if entry.hard_count >= HARD_FAIL_THRESHOLD || entry.soft_count >= SOFT_FAIL_THRESHOLD {
                let mut blocked_until = now;
                blocked_until.add_seconds(BLOCK_SECS);
                entry.blocked_until = Some(blocked_until);
                self.somebody_is_blocked.store(true, Ordering::Relaxed);
            }

            (
                entry.is_blocked_at(now) && !was_blocked,
                entry.hard_count,
                entry.soft_count,
            )
        };

        // One line per new block (not per failure), with the offending IP.
        if newly_blocked {
            crate::app::APP_CTX.proxy_logs.write_port(
                "ip-blocklist",
                Some(ip.to_string()),
                format!(
                    "Blocked IP {client} for {BLOCK_SECS}s ({hard_count} hard / {soft_count} soft failures within {WINDOW_SECS}s)"
                ),
            );
        }
    }

    pub fn cleanup(&self) -> usize {
        let now = DateTimeAsMicroseconds::now();
        let mut map = self.map.lock();
        map.retain(|entry| entry.tells_something_at(now));
        let blocked = map
            .records()
            .filter(|entry| entry.is_blocked_at(now))
            .count();

        self.somebody_is_blocked
            .store(blocked > 0, Ordering::Relaxed);

        blocked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 99, 0, last])
    }

    #[test]
    fn five_hard_failures_block_the_address() {
        let blocklist = IpBlocklist::new();

        for _ in 0..HARD_FAIL_THRESHOLD - 1 {
            blocklist.register_failure(ip(1), FailureSeverity::Hard);
        }
        assert!(!blocklist.is_blocked(&ip(1)));

        blocklist.register_failure(ip(1), FailureSeverity::Hard);
        assert!(blocklist.is_blocked(&ip(1)));
        assert!(!blocklist.is_blocked(&ip(2)));
    }

    /// One wrong key after another, each on a connection of its own which gets through to the
    /// endpoint first: the hard failures add up all the same.
    #[test]
    fn a_connection_which_gets_through_does_not_forgive_hard_failures() {
        let blocklist = IpBlocklist::new();

        for _ in 0..HARD_FAIL_THRESHOLD {
            blocklist.register_success(&ip(3));
            blocklist.register_failure(ip(3), FailureSeverity::Hard);
        }

        assert!(blocklist.is_blocked(&ip(3)));
    }

    #[test]
    fn a_connection_which_gets_through_forgives_soft_failures() {
        let blocklist = IpBlocklist::new();

        for _ in 0..SOFT_FAIL_THRESHOLD * 2 {
            blocklist.register_failure(ip(4), FailureSeverity::Soft);
            blocklist.register_success(&ip(4));
        }
        assert!(!blocklist.is_blocked(&ip(4)));

        // With a hard failure counted, the soft ones are still forgiven - and the hard one stays.
        blocklist.register_failure(ip(5), FailureSeverity::Hard);
        for _ in 0..SOFT_FAIL_THRESHOLD * 2 {
            blocklist.register_failure(ip(5), FailureSeverity::Soft);
            blocklist.register_success(&ip(5));
        }
        assert!(!blocklist.is_blocked(&ip(5)));

        for _ in 0..HARD_FAIL_THRESHOLD - 1 {
            blocklist.register_failure(ip(5), FailureSeverity::Hard);
        }
        assert!(blocklist.is_blocked(&ip(5)));
    }

    #[test]
    fn a_white_listed_address_is_never_counted() {
        let blocklist = IpBlocklist::new();
        blocklist.set_white_list(Some(vec!["10.99.0.6".to_string()]));

        for _ in 0..HARD_FAIL_THRESHOLD * 2 {
            blocklist.register_failure(ip(6), FailureSeverity::Hard);
        }

        assert!(!blocklist.is_blocked(&ip(6)));
    }

    #[test]
    fn a_blocked_client_is_told_when_it_may_come_again() {
        let blocklist = IpBlocklist::new();
        assert_eq!(blocklist.blocked_for(&ip(7)), None);

        for _ in 0..HARD_FAIL_THRESHOLD {
            blocklist.register_failure(ip(7), FailureSeverity::Hard);
        }

        let seconds = blocklist.blocked_for(&ip(7)).unwrap();
        assert!((BLOCK_SECS as u64 - 1..=BLOCK_SECS as u64).contains(&seconds));
        assert_eq!(blocklist.blocked_for(&ip(8)), None);

        assert!(blocklist.unblock(&ip(7)));
        assert_eq!(blocklist.blocked_for(&ip(7)), None);
    }

    /// An IPv6 client has a whole /64 network of addresses to try its keys from.
    #[test]
    fn an_ipv6_client_is_blocked_with_its_network() {
        let blocklist = IpBlocklist::new();
        let address = |text: &str| -> IpAddr { text.parse().unwrap() };

        for n in 0..HARD_FAIL_THRESHOLD {
            blocklist.register_failure(
                address(&format!("2001:db8:7:1::{n}")),
                FailureSeverity::Hard,
            );
        }

        assert!(blocklist.is_blocked(&address("2001:db8:7:1:ffff::1")));
        assert!(!blocklist.is_blocked(&address("2001:db8:7:2::1")));
    }

    #[test]
    fn the_blocks_which_are_over_are_forgotten() {
        let blocklist = IpBlocklist::new();

        for client in [9, 10] {
            for _ in 0..HARD_FAIL_THRESHOLD {
                blocklist.register_failure(ip(client), FailureSeverity::Hard);
            }
        }

        let end_the_block = |client: u8| {
            let mut map = blocklist.map.lock();
            let entry = map.get_mut(&ClientKey::of(ip(client))).unwrap();
            entry.window_start.add_seconds(-2 * BLOCK_SECS);
            entry
                .blocked_until
                .as_mut()
                .unwrap()
                .add_seconds(-2 * BLOCK_SECS);
        };

        end_the_block(9);
        assert!(!blocklist.is_blocked(&ip(9)));
        assert_eq!(blocklist.cleanup(), 1);
        assert!(blocklist.is_blocked(&ip(10)));

        end_the_block(10);
        assert_eq!(blocklist.cleanup(), 0);
        assert_eq!(blocklist.map.lock().records().count(), 0);
        assert!(!blocklist.somebody_is_blocked.load(Ordering::Relaxed));
    }
}
