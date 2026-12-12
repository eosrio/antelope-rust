//! Per-host admission for inbound P2P connections.
//!
//! Every penalty the listener applies to a peer ends in closing its connection. Without a
//! memory of who was closed, the penalty costs the peer one TCP connect and one handshake,
//! and a single host can also hold every one of the listener's `max_peers` slots. This module
//! adds both missing limits:
//!
//! - a cap on simultaneous inbound connections per host, and
//! - a cooldown after a connection is closed for misbehavior, during which new connections
//!   from that host are refused at accept time, before any frame is read. The cooldown
//!   doubles with each further strike up to a maximum, and strikes are forgotten after a
//!   quiet period.
//!
//! A "host" is an IPv4 address or an IPv6 `/64`, since one IPv6 subscriber controls a whole
//! `/64`. Loopback is exempt by default: a remote party cannot originate from it, and local
//! multi-node test networks and same-host proxies connect many peers from it.
//!
//! Outbound sessions to configured peers are not affected.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Default cap on simultaneous inbound connections from one host.
pub const DEFAULT_MAX_PEERS_PER_HOST: usize = 8;
/// Default cooldown after the first strike.
pub const DEFAULT_MISBEHAVIOR_COOLDOWN: Duration = Duration::from_secs(10);
/// Default upper bound of the cooldown. Strikes are forgotten once a host has gone twice this
/// long without a new one.
pub const DEFAULT_MISBEHAVIOR_COOLDOWN_MAX: Duration = Duration::from_secs(600);
/// Longest cooldown the limiter applies. Larger values are clamped, which also keeps every
/// deadline computed from them representable.
pub const MAX_MISBEHAVIOR_COOLDOWN: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Hosts remembered at once. Each entry is a few dozen bytes.
const MAX_TRACKED_HOSTS: usize = 4096;

/// Limits applied by [`InboundAdmission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundAdmissionConfig {
    /// Simultaneous inbound connections allowed from one host (`0` = no cap).
    pub max_peers_per_host: usize,
    /// Cooldown after the first strike (`0` = no cooldown).
    pub cooldown: Duration,
    /// Upper bound of the doubling cooldown. A host's strikes are cleared once it has gone
    /// twice this long without a new one, so the longest cooldown is always followed by an
    /// equally long period on probation.
    pub cooldown_max: Duration,
    /// Apply the limits to loopback addresses too.
    pub limit_loopback: bool,
}

impl Default for InboundAdmissionConfig {
    fn default() -> Self {
        Self {
            max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
            cooldown: DEFAULT_MISBEHAVIOR_COOLDOWN,
            cooldown_max: DEFAULT_MISBEHAVIOR_COOLDOWN_MAX,
            limit_loopback: false,
        }
    }
}

/// Why an inbound connection was refused at accept time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The host already holds `max_peers_per_host` connections.
    HostLimit,
    /// The host was recently closed for misbehavior.
    CoolingDown,
}

/// The unit the limits are keyed on: an IPv4 address or an IPv6 `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HostKey(IpAddr);

impl HostKey {
    fn new(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self(IpAddr::V6(Ipv6Addr::new(
                    s[0], s[1], s[2], s[3], 0, 0, 0, 0,
                )))
            }
            v4 @ IpAddr::V4(_) => Self(v4),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Strikes {
    count: u32,
    /// Start of the current cooldown, i.e. the time of the last strike.
    last: Instant,
    /// New connections are refused until this instant.
    until: Instant,
}

#[derive(Default)]
struct State {
    active: HashMap<HostKey, usize>,
    strikes: HashMap<HostKey, Strikes>,
}

/// Shared per-listener admission state. Each listener has its own: a host cooling down on
/// one listener of a node is not refused by another.
pub(crate) struct InboundAdmission {
    cfg: InboundAdmissionConfig,
    state: Mutex<State>,
}

/// One admitted inbound connection. Dropping it frees the host's slot.
pub(crate) struct HostSlot {
    admission: Arc<InboundAdmission>,
    /// `None` for an exempt address.
    key: Option<HostKey>,
    /// Set by the first strike, so a connection is struck at most once.
    struck: Arc<AtomicBool>,
}

/// Starts the cooldown of the host a connection came from. Unlike [`HostSlot`] it can be
/// cloned and outlives the connection: whoever reaches a verdict on the connection records
/// the strike, whether or not the connection is still open by then. The peer chooses when
/// its socket closes, so the strike must not depend on the connection task noticing.
#[derive(Clone)]
pub(crate) struct HostPenalty {
    admission: Arc<InboundAdmission>,
    key: Option<HostKey>,
    struck: Arc<AtomicBool>,
}

impl std::fmt::Debug for HostPenalty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostPenalty")
            .field("exempt", &self.key.is_none())
            .field("struck", &self.struck.load(Ordering::Acquire))
            .finish()
    }
}

impl InboundAdmission {
    pub(crate) fn new(mut cfg: InboundAdmissionConfig) -> Arc<Self> {
        cfg.cooldown = cfg.cooldown.min(MAX_MISBEHAVIOR_COOLDOWN);
        cfg.cooldown_max = cfg.cooldown_max.min(MAX_MISBEHAVIOR_COOLDOWN);
        Arc::new(Self {
            cfg,
            state: Mutex::new(State::default()),
        })
    }

    fn key(&self, ip: IpAddr) -> Option<HostKey> {
        (self.cfg.limit_loopback || !ip.to_canonical().is_loopback()).then(|| HostKey::new(ip))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Admits or refuses a connection that was just accepted from `ip`.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<HostSlot, Refusal> {
        self.admit_at(ip, Instant::now())
    }

    fn admit_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<HostSlot, Refusal> {
        let Some(key) = self.key(ip) else {
            return Ok(HostSlot {
                admission: Arc::clone(self),
                key: None,
                struck: Arc::default(),
            });
        };
        let mut state = self.lock();
        if state.strikes.get(&key).is_some_and(|s| now < s.until) {
            return Err(Refusal::CoolingDown);
        }
        let open = state.active.get(&key).copied().unwrap_or(0);
        if self.cfg.max_peers_per_host != 0 && open >= self.cfg.max_peers_per_host {
            return Err(Refusal::HostLimit);
        }
        *state.active.entry(key).or_insert(0) += 1;
        Ok(HostSlot {
            admission: Arc::clone(self),
            key: Some(key),
            struck: Arc::default(),
        })
    }

    fn strike_at(&self, key: HostKey, now: Instant) {
        if self.cfg.cooldown.is_zero() {
            return;
        }
        let max = self.cfg.cooldown_max.max(self.cfg.cooldown);
        let forget_after = max.saturating_mul(2);
        let mut state = self.lock();
        if !state.strikes.contains_key(&key) && state.strikes.len() >= MAX_TRACKED_HOSTS {
            // Forget hosts whose strikes have lapsed; failing that, the one whose cooldown
            // ends soonest. A party with thousands of hosts is not slowed by this table anyway.
            state
                .strikes
                .retain(|_, s| now.saturating_duration_since(s.last) < forget_after);
            if state.strikes.len() >= MAX_TRACKED_HOSTS
                && let Some(oldest) = state
                    .strikes
                    .iter()
                    .min_by_key(|(_, s)| s.until)
                    .map(|(k, _)| *k)
            {
                state.strikes.remove(&oldest);
            }
        }
        let entry = state.strikes.entry(key).or_insert(Strikes {
            count: 0,
            last: now,
            until: now,
        });
        if now.saturating_duration_since(entry.last) >= forget_after {
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        // base * 2^(count-1), saturating at `max`.
        let shift = entry.count.saturating_sub(1).min(31);
        let cooldown = self
            .cfg
            .cooldown
            .checked_mul(1u32 << shift)
            .map_or(max, |d| d.min(max));
        entry.last = now;
        // `cooldown` is at most [`MAX_MISBEHAVIOR_COOLDOWN`]; a clock that still cannot
        // represent the deadline keeps the previous one.
        entry.until = now.checked_add(cooldown).unwrap_or(entry.until);
    }

    #[cfg(test)]
    fn tracked_hosts(&self) -> (usize, usize) {
        let state = self.lock();
        (state.active.len(), state.strikes.len())
    }
}

impl HostSlot {
    /// Records that this connection is being closed for misbehavior. New connections from its
    /// host are refused for the cooldown. Connections already open are not touched.
    pub(crate) fn penalize(&self) {
        self.penalize_at(Instant::now());
    }

    fn penalize_at(&self, now: Instant) {
        self.penalty().penalize_at(now);
    }

    /// A handle that can record this connection's strike from elsewhere, and after the
    /// connection is gone.
    pub(crate) fn penalty(&self) -> HostPenalty {
        HostPenalty {
            admission: Arc::clone(&self.admission),
            key: self.key,
            struck: Arc::clone(&self.struck),
        }
    }
}

impl HostPenalty {
    /// Records the connection's strike. Later calls for the same connection, through this or
    /// any other handle, do nothing.
    pub(crate) fn penalize(&self) {
        self.penalize_at(Instant::now());
    }

    fn penalize_at(&self, now: Instant) {
        if let Some(key) = self.key
            && !self.struck.swap(true, Ordering::AcqRel)
        {
            self.admission.strike_at(key, now);
        }
    }
}

impl Drop for HostSlot {
    fn drop(&mut self) {
        let Some(key) = self.key else {
            return;
        };
        let mut state = self.admission.lock();
        if let Some(active) = state.active.get_mut(&key) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                state.active.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> InboundAdmissionConfig {
        InboundAdmissionConfig {
            max_peers_per_host: 2,
            cooldown: Duration::from_secs(10),
            cooldown_max: Duration::from_secs(80),
            limit_loopback: false,
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn host_cap_counts_open_connections_and_frees_on_drop() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let first = a.admit(host).unwrap();
        let _second = a.admit(host).unwrap();
        assert_eq!(a.admit(host).err(), Some(Refusal::HostLimit));
        // Another host is unaffected.
        let _other = a.admit(ip("203.0.113.8")).unwrap();
        drop(first);
        assert!(a.admit(host).is_ok());
    }

    #[test]
    fn zero_cap_means_no_cap() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            max_peers_per_host: 0,
            ..cfg()
        });
        let slots: Vec<_> = (0..100)
            .map(|_| a.admit(ip("203.0.113.7")).unwrap())
            .collect();
        assert_eq!(slots.len(), 100);
    }

    #[test]
    fn ipv6_hosts_share_a_slash_64_and_v4_mapped_is_v4() {
        let a = InboundAdmission::new(cfg());
        let _one = a.admit(ip("2001:db8:1:2::1")).unwrap();
        let _two = a.admit(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")).unwrap();
        assert_eq!(
            a.admit(ip("2001:db8:1:2:aaaa::9")).err(),
            Some(Refusal::HostLimit)
        );
        assert!(a.admit(ip("2001:db8:1:3::1")).is_ok());

        let _m1 = a.admit(ip("::ffff:198.51.100.4")).unwrap();
        let _m2 = a.admit(ip("198.51.100.4")).unwrap();
        assert_eq!(
            a.admit(ip("::ffff:198.51.100.4")).err(),
            Some(Refusal::HostLimit)
        );
    }

    #[test]
    fn loopback_is_exempt_unless_configured() {
        let a = InboundAdmission::new(cfg());
        let slots: Vec<_> = (0..10).map(|_| a.admit(ip("127.0.0.1")).unwrap()).collect();
        slots[0].penalize();
        assert!(a.admit(ip("::1")).is_ok());
        assert!(a.admit(ip("127.0.0.1")).is_ok());
        assert_eq!(a.tracked_hosts(), (0, 0));

        let strict = InboundAdmission::new(InboundAdmissionConfig {
            limit_loopback: true,
            ..cfg()
        });
        let slot = strict.admit(ip("127.0.0.1")).unwrap();
        slot.penalize();
        assert_eq!(
            strict.admit(ip("127.0.0.1")).err(),
            Some(Refusal::CoolingDown)
        );
    }

    #[test]
    fn cooldown_doubles_to_the_maximum_and_lapses_after_a_quiet_period() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        let secs = Duration::from_secs;

        // Strike 1: 10 s.
        a.admit_at(host, t0).unwrap().penalize_at(t0);
        assert_eq!(
            a.admit_at(host, t0 + secs(9)).err(),
            Some(Refusal::CoolingDown)
        );
        // Strike 2 on the first reconnect: 20 s.
        let t1 = t0 + secs(10);
        a.admit_at(host, t1).unwrap().penalize_at(t1);
        assert_eq!(
            a.admit_at(host, t1 + secs(19)).err(),
            Some(Refusal::CoolingDown)
        );
        // Strikes 3, 4, 5: 40 s, 80 s, then capped at 80 s.
        let mut t = t1 + secs(20);
        for expected in [40, 80, 80] {
            a.admit_at(host, t).unwrap().penalize_at(t);
            assert_eq!(
                a.admit_at(host, t + secs(expected - 1)).err(),
                Some(Refusal::CoolingDown)
            );
            t += secs(expected);
            assert!(a.admit_at(host, t).is_ok());
        }
        // A strike once the host has been quiet for twice the maximum starts again at 10 s.
        let later = t + secs(80);
        a.admit_at(host, later).unwrap().penalize_at(later);
        assert_eq!(
            a.admit_at(host, later + secs(9)).err(),
            Some(Refusal::CoolingDown)
        );
        assert!(a.admit_at(host, later + secs(10)).is_ok());
    }

    #[test]
    fn a_cooling_host_is_refused_before_the_cap_is_considered_and_others_are_not() {
        let a = InboundAdmission::new(cfg());
        let (bad, good) = (ip("203.0.113.7"), ip("203.0.113.8"));
        let open = a.admit(bad).unwrap();
        a.admit(bad).unwrap().penalize();
        // The connection that is still open stays; only new ones are refused.
        assert_eq!(a.admit(bad).err(), Some(Refusal::CoolingDown));
        assert!(a.admit(good).is_ok());
        drop(open);
        assert_eq!(a.admit(bad).err(), Some(Refusal::CoolingDown));
    }

    #[test]
    fn zero_cooldown_disables_strikes() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            cooldown: Duration::ZERO,
            ..cfg()
        });
        a.admit(ip("203.0.113.7")).unwrap().penalize();
        assert!(a.admit(ip("203.0.113.7")).is_ok());
    }

    #[test]
    fn a_strike_recorded_after_the_connection_closed_still_cools_the_host() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let slot = a.admit(host).unwrap();
        let penalty = slot.penalty();
        drop(slot);
        assert_eq!(a.tracked_hosts(), (0, 0));
        penalty.penalize();
        assert_eq!(a.admit(host).err(), Some(Refusal::CoolingDown));
    }

    #[test]
    fn a_connection_is_struck_once_however_many_handles_report_it() {
        let a = InboundAdmission::new(cfg());
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        let slot = a.admit_at(host, t0).unwrap();
        let penalty = slot.penalty();
        slot.penalize_at(t0);
        penalty.penalize_at(t0);
        penalty.clone().penalize_at(t0);
        drop(slot);
        // One strike: the base cooldown, not a doubled one.
        let after_base = t0 + Duration::from_secs(10);
        assert!(a.admit_at(host, after_base).is_ok());
    }

    #[test]
    fn extreme_cooldowns_are_clamped_and_do_not_overflow() {
        let a = InboundAdmission::new(InboundAdmissionConfig {
            max_peers_per_host: 0,
            cooldown: Duration::MAX,
            cooldown_max: Duration::MAX,
            limit_loopback: false,
        });
        let host = ip("203.0.113.7");
        let t0 = Instant::now();
        for _ in 0..40 {
            a.admit_at(host, t0).map(|s| s.penalize_at(t0)).ok();
        }
        a.strike_at(HostKey::new(host), t0);
        assert_eq!(a.admit_at(host, t0).err(), Some(Refusal::CoolingDown));
        let lapsed = t0 + MAX_MISBEHAVIOR_COOLDOWN;
        assert!(a.admit_at(host, lapsed).is_ok());
        // Fill the table so the eviction path runs with the same limits.
        for i in 0..(MAX_TRACKED_HOSTS as u32 + 2) {
            let other = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            a.strike_at(HostKey::new(other), t0);
        }
        assert!(a.tracked_hosts().1 <= MAX_TRACKED_HOSTS);
    }

    #[test]
    fn strike_table_is_bounded() {
        let a = InboundAdmission::new(cfg());
        let now = Instant::now();
        for i in 0..(MAX_TRACKED_HOSTS as u32 + 500) {
            let host = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i));
            a.admit_at(host, now).unwrap().penalize_at(now);
        }
        let (active, strikes) = a.tracked_hosts();
        assert_eq!(active, 0);
        assert_eq!(strikes, MAX_TRACKED_HOSTS);
    }
}
