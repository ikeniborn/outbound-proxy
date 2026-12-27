use ipnet::Ipv4Net;
use std::net::{Ipv4Addr, SocketAddrV4};

// IANA IPv4 Special-Purpose Address Registry (2026-12-08), plus multicast.
// Deny complete blocks, including nested anycast assignments and limited broadcast.
const SPECIAL: &[Ipv4Net] = &[
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 31, 196, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 52, 193, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 88, 99, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 175, 48, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 51, 100, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(203, 0, 113, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

#[derive(Clone)]
pub struct Policy {
    pub dns: Ipv4Addr,
    /// Host, connected, bridge and tunnel networks, including the public endpoint.
    pub excluded: Vec<Ipv4Net>,
}

impl Policy {
    /// Both services require the same concrete endpoint and canonical deployment exclusions.
    pub fn deployment(endpoint: SocketAddrV4, excluded: &str) -> Option<Self> {
        let ip = *endpoint.ip();
        if endpoint.port() == 0 || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return None;
        }
        let excluded = excluded
            .split(',')
            .map(|raw| {
                raw.parse::<Ipv4Net>()
                    .ok()
                    .filter(|net| net.prefix_len() != 0 && net.addr() == net.network())
            })
            .collect::<Option<Vec<_>>>()?;
        excluded.contains(&ip.into()).then_some(Self {
            dns: Ipv4Addr::new(10, 83, 0, 1),
            excluded,
        })
    }

    /// Classify addresses independently of local deployment exclusions.
    pub fn is_public(ip: Ipv4Addr) -> bool {
        !SPECIAL.iter().any(|net| net.contains(&ip))
    }

    pub(crate) fn public_subnet(net: Ipv4Net) -> bool {
        !SPECIAL
            .iter()
            .any(|reserved| reserved.contains(&net) || net.contains(reserved))
    }

    /// Allow a numeric CONNECT target. Virtual DNS is handled separately by the gateway.
    pub fn allows_tcp(&self, dst: SocketAddrV4) -> bool {
        !matches!(dst.port(), 0 | 53)
            && *dst.ip() != self.dns
            && Self::is_public(*dst.ip())
            && !self.excluded.iter().any(|net| net.contains(dst.ip()))
    }
}
