//! Operator policy applied to signed endpoint announcements before a private TCP dial.
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use antelope_primitives::Name;
use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;

use super::envelope::{
    BpEndpoint, BpEndpointAddr, BpEndpointRole, MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT,
};
use super::transport::Mode;
use crate::p2p_server::IpCidr;

#[derive(Clone, Debug, Default)]
pub struct BpOptions {
    pub mode: Mode,
    pub listen: Option<SocketAddr>,
    pub peering: PeeringConfig,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MeshTxPolicy {
    #[default]
    ValidatedOnly,
    BlocksAndVotesOnly,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeeringConfig {
    pub enabled: bool,
    pub sentry_cert_path: Option<PathBuf>,
    pub sentry_peering_key_path: Option<PathBuf>,
    pub advertise_endpoints: Vec<AdvertiseEndpoint>,
    pub allow_private_cidrs: Vec<String>,
    pub deny_cidrs: Vec<String>,
    pub deny_producers: Vec<String>,
    pub bp_mesh_tx_policy: MeshTxPolicy,
    pub churn_cooldown_secs: u64,
    pub migration_verify_timeout_secs: u64,
    pub dns_recheck_interval_secs: u64,
    pub drain_timeout_secs: u64,
    #[serde(alias = "schedule_exit_grace_secs")]
    pub endpoint_refresh_grace_secs: u64,
    pub key_rotation_secs: u64,
    pub envelope_ttl_secs: u64,
    pub max_dynamic_peers: usize,
}

impl Default for PeeringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sentry_cert_path: None,
            sentry_peering_key_path: None,
            advertise_endpoints: Vec::new(),
            allow_private_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            deny_producers: Vec::new(),
            bp_mesh_tx_policy: MeshTxPolicy::ValidatedOnly,
            churn_cooldown_secs: 600,
            migration_verify_timeout_secs: 30,
            dns_recheck_interval_secs: 300,
            drain_timeout_secs: 15,
            endpoint_refresh_grace_secs: 600,
            key_rotation_secs: 86_400,
            envelope_ttl_secs: 86_400,
            max_dynamic_peers: 21,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvertiseEndpoint {
    pub addr: String,
    #[serde(default = "sentry_role")]
    pub role: String,
    #[serde(default)]
    pub priority: u8,
    #[serde(default)]
    pub region_hint: String,
    #[serde(default = "required")]
    pub bp_auth_required: bool,
}
fn sentry_role() -> String {
    "sentry".into()
}
fn required() -> bool {
    true
}

impl BpOptions {
    pub fn validate(&self, public_listen: Option<SocketAddr>) -> Result<()> {
        if let (Some(a), Some(b)) = (self.listen, public_listen) {
            ensure!(
                a.port() == 0
                    || a.port() != b.port()
                    || (a.ip() != b.ip() && !a.ip().is_unspecified() && !b.ip().is_unspecified()),
                "bp_listen and public listen overlap"
            );
        }
        let p = &self.peering;
        let credentials = [&p.sentry_cert_path, &p.sentry_peering_key_path];
        ensure!(
            credentials.iter().all(|x| x.is_some()) || credentials.iter().all(|x| x.is_none()),
            "provide both sentry certificate and key paths"
        );
        if self.mode != Mode::Off || self.listen.is_some() || p.enabled {
            ensure!(
                credentials
                    .iter()
                    .all(|x| x.as_ref().is_some_and(|path| !path.as_os_str().is_empty())),
                "BP authentication requires sentry certificate and key paths"
            );
        }
        ensure!(
            !p.enabled || self.mode != Mode::Off || self.listen.is_some(),
            "enabled BP peering requires BP authentication or a dedicated listener"
        );
        ensure!(
            (1..=64).contains(&p.max_dynamic_peers),
            "max_dynamic_peers must be 1..=64"
        );
        ensure!(
            (1..=86_400).contains(&p.churn_cooldown_secs),
            "invalid churn_cooldown_secs"
        );
        ensure!(
            (1..=300).contains(&p.migration_verify_timeout_secs),
            "invalid migration_verify_timeout_secs"
        );
        ensure!(
            (1..=86_400).contains(&p.dns_recheck_interval_secs),
            "invalid dns_recheck_interval_secs"
        );
        ensure!(
            p.drain_timeout_secs <= 300 && p.endpoint_refresh_grace_secs <= 86_400,
            "invalid BP drain or endpoint refresh grace"
        );
        ensure!(
            (1..=604_800).contains(&p.envelope_ttl_secs)
                && (1..=604_800).contains(&p.key_rotation_secs),
            "invalid BP envelope or peering key lifetime"
        );
        AddressPolicy::new(p)?;
        p.local_endpoints()?;
        Ok(())
    }
}

impl PeeringConfig {
    pub fn blocks_only(&self) -> bool {
        self.bp_mesh_tx_policy == MeshTxPolicy::BlocksAndVotesOnly
    }

    pub(crate) fn local_endpoints(&self) -> Result<Vec<BpEndpoint>> {
        ensure!(
            self.advertise_endpoints.len() <= MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT,
            "too many BP advertise_endpoints"
        );
        let mut endpoints = Vec::new();
        for raw in &self.advertise_endpoints {
            let addr = if let Ok(a) = raw.addr.parse::<SocketAddr>() {
                match a {
                    SocketAddr::V4(a) => BpEndpointAddr::Ipv4 {
                        ip: a.ip().octets(),
                        port: a.port(),
                    },
                    SocketAddr::V6(a) => {
                        ensure!(a.scope_id() == 0, "BP endpoint cannot specify a scope ID");
                        BpEndpointAddr::Ipv6 {
                            ip: a.ip().octets(),
                            port: a.port(),
                        }
                    }
                }
            } else {
                let (host, port) = raw
                    .addr
                    .rsplit_once(':')
                    .context("BP endpoint requires hostname:port")?;
                BpEndpointAddr::DnsName {
                    host: host.to_ascii_lowercase(),
                    port: port.parse()?,
                }
            };
            addr.validate()?;
            ensure!(
                !endpoints.iter().any(|e: &BpEndpoint| e.addr == addr),
                "duplicate BP advertise endpoint"
            );
            let role = match raw.role.as_str() {
                "producer" => BpEndpointRole::Producer,
                "sentry" => BpEndpointRole::Sentry,
                "finalizer" => BpEndpointRole::Finalizer,
                "backup_sentry" => BpEndpointRole::BackupSentry,
                _ => return Err(anyhow!("unknown BP endpoint role")),
            };
            ensure!(
                raw.bp_auth_required,
                "advertised BP endpoints require authentication"
            );
            ensure!(
                raw.region_hint.len() <= 8 && raw.region_hint.bytes().all(|b| b.is_ascii_graphic()),
                "invalid BP endpoint region_hint"
            );
            let mut region_hint = [0; 8];
            region_hint[..raw.region_hint.len()].copy_from_slice(raw.region_hint.as_bytes());
            endpoints.push(BpEndpoint {
                addr,
                role,
                priority: raw.priority,
                region_hint,
                transport_flags: 1 | ((self.blocks_only() as u8) << 2),
            });
        }
        endpoints.sort_by_key(|e| (e.priority, e.role));
        Ok(endpoints)
    }
}

pub(super) struct AddressPolicy {
    allow: Vec<IpCidr>,
    deny: Vec<IpCidr>,
    pub denied_producers: BTreeSet<Name>,
}

impl AddressPolicy {
    pub fn new(p: &PeeringConfig) -> Result<Self> {
        fn cidrs(items: &[String]) -> Result<Vec<IpCidr>> {
            ensure!(items.len() <= 256, "too many BP CIDRs");
            items
                .iter()
                .map(|s| s.parse().map_err(anyhow::Error::msg))
                .collect()
        }
        ensure!(p.deny_producers.len() <= 256, "too many denied BP names");
        let names = p
            .deny_producers
            .iter()
            .map(|n| n.parse())
            .collect::<Result<BTreeSet<Name>, _>>()?;
        ensure!(!names.contains(&Name::EMPTY), "empty denied producer name");
        Ok(Self {
            allow: cidrs(&p.allow_private_cidrs)?,
            deny: cidrs(&p.deny_cidrs)?,
            denied_producers: names,
        })
    }

    fn permits(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) || ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        let private = match ip {
            IpAddr::V4(a) => {
                let [x, y, z, _] = a.octets();
                // No endpoint under 0/8, multicast, reserved or int'l benchmarking/documentation networks.
                if x == 0
                    || x >= 224
                    || a.is_documentation()
                    || (x == 198 && (18..=19).contains(&y))
                    || (x == 192 && ((y == 0 && z == 0) || (y == 88 && z == 99)))
                {
                    return false;
                }
                a.is_private()
                    || a.is_loopback()
                    || a.is_link_local()
                    || (x == 100 && (64..=127).contains(&y))
            }
            IpAddr::V6(a) => {
                let [x, y, ..] = a.segments();
                // Accept native global unicast, or explicitly allowed local unicast.
                // Reject mapped/translated, transition mechanisms, documentation and special assignments.
                let local = a.is_loopback() || x & 0xfe00 == 0xfc00 || x & 0xffc0 == 0xfe80;
                let global = x & 0xe000 == 0x2000
                    && x != 0x2002
                    && !(x == 0x2001 && (y < 0x200 || y == 0xdb8))
                    && !(x == 0x3fff && y < 0x1000);
                if !local && !global {
                    return false;
                }
                local
            }
        };
        !private || self.allow.iter().any(|c| c.contains(ip))
    }

    fn checked(&self, addrs: impl Iterator<Item = SocketAddr>) -> Result<Vec<SocketAddr>> {
        let mut unique = Vec::new();
        for (idx, addr) in addrs.enumerate() {
            ensure!(
                idx < 16 && addr.port() != 0 && self.permits(addr.ip()),
                "disallowed BP endpoint DNS answer or address"
            );
            if !unique.contains(&addr) {
                unique.push(addr);
            }
        }
        ensure!(!unique.is_empty(), "empty BP endpoint DNS answer");
        Ok(unique)
    }

    pub async fn resolve(&self, addr: &BpEndpointAddr) -> Result<Vec<SocketAddr>> {
        addr.validate()?;
        match addr {
            BpEndpointAddr::Ipv4 { ip, port } => {
                self.checked(std::iter::once(SocketAddr::new((*ip).into(), *port)))
            }
            BpEndpointAddr::Ipv6 { ip, port } => {
                self.checked(std::iter::once(SocketAddr::new((*ip).into(), *port)))
            }
            BpEndpointAddr::DnsName { host, port } => {
                // An absolute DNS lookup prevents expansion against the node host's search domains.
                let fqdn = format!("{host}.");
                let results = tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::lookup_host((fqdn.as_str(), *port)),
                )
                .await??;
                self.checked(results)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_inert_and_private_exception_never_overrides_deny() {
        let o = BpOptions::default();
        assert!(o.validate(None).is_ok() && !o.peering.enabled && o.mode == Mode::Off);
        let p = AddressPolicy::new(&PeeringConfig {
            allow_private_cidrs: vec!["fd00::/8".into(), "127.20.0.0/16".into()],
            deny_cidrs: vec!["fd00:1::/32".into()],
            ..Default::default()
        })
        .unwrap();
        for ip in [
            "fd00:1::1",
            "127.0.0.1",
            "169.254.1.1",
            "::ffff:127.20.0.1",
            "::1",
            "2002:101:101::1",
            "64:ff9b::1",
            "224.0.0.1",
        ] {
            assert!(!p.permits(ip.parse().unwrap()), "{ip}");
        }
        assert!(p.permits("fd00:2::1".parse().unwrap()));
        assert!(p.permits("127.20.0.1".parse().unwrap()));
        assert!(p.permits("2606:4700:4700::1111".parse().unwrap()));
        assert!(
            p.checked(
                [
                    "1.1.1.1:9876".parse().unwrap(),
                    "127.0.0.1:9876".parse().unwrap()
                ]
                .into_iter()
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_configuration_and_endpoint_flags() {
        let p: PeeringConfig = toml::from_str("bp_mesh_tx_policy = 'blocks_and_votes_only'\n[[advertise_endpoints]]\naddr='Bp.Example:9876'\nregion_hint='br-sp'").unwrap();
        let endpoints = p.local_endpoints().unwrap();
        assert_eq!(endpoints[0].transport_flags, 5);
        assert_eq!(
            endpoints[0].addr,
            BpEndpointAddr::DnsName {
                host: "bp.example".into(),
                port: 9876
            }
        );
        assert!(toml::from_str::<PeeringConfig>("bogus = true").is_err());
        let mut o = BpOptions::default();
        o.peering.enabled = true;
        assert!(o.validate(None).is_err());
    }
}
