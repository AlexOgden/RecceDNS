#[cfg(any(windows, test))]
use std::net::IpAddr;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::{dns::DEFAULT_DNS_PORT, network::check::dedup_resolvers};

/// Built-in public IPv4 resolvers used as fallback when `-d` is omitted
/// and system resolvers are unavailable or fail health checks.
const DEFAULT_PUBLIC_RESOLVERS: [SocketAddr; 6] = [
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(1, 1, 1, 1),
        DEFAULT_DNS_PORT,
    )),
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(1, 0, 0, 1),
        DEFAULT_DNS_PORT,
    )),
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(8, 8, 8, 8),
        DEFAULT_DNS_PORT,
    )),
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(8, 8, 4, 4),
        DEFAULT_DNS_PORT,
    )),
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(9, 9, 9, 9),
        DEFAULT_DNS_PORT,
    )),
    SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(149, 112, 112, 112),
        DEFAULT_DNS_PORT,
    )),
];

/// Origin of automatically discovered default DNS resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverSource {
    System,
    PublicFallback,
}

/// Result of automatic default DNS resolver discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredResolvers {
    pub source: ResolverSource,
    pub resolvers: Vec<SocketAddr>,
}

/// Returns the built-in public IPv4 DNS resolvers on port 53.
#[must_use]
pub const fn default_public_resolvers() -> &'static [SocketAddr] {
    &DEFAULT_PUBLIC_RESOLVERS
}

/// Parses IPv4 `nameserver` entries from `resolv.conf`-formatted text.
///
/// Follows `resolv.conf(5)` semantics:
/// - Strips `#` and `;` comments.
/// - Extracts IPv4 addresses from `nameserver <addr>` directives (skipping IPv6 and invalid entries).
/// - Normalizes `0.0.0.0` to `127.0.0.1`.
/// - Preserves order and removes duplicates.
#[cfg(any(unix, test))]
#[must_use]
fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut resolvers = Vec::new();

    for line in contents.lines() {
        let uncommented = strip_resolv_comment(line);
        let mut parts = uncommented.split_ascii_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        if !directive.eq_ignore_ascii_case("nameserver") {
            continue;
        }
        let Some(addr_str) = parts.next() else {
            continue;
        };
        if let Ok(ip) = addr_str.parse::<Ipv4Addr>() {
            let normalized = if ip.is_unspecified() {
                Ipv4Addr::LOCALHOST
            } else {
                ip
            };
            resolvers.push(SocketAddr::V4(SocketAddrV4::new(
                normalized,
                DEFAULT_DNS_PORT,
            )));
        }
    }

    let _ = dedup_resolvers(&mut resolvers);
    resolvers
}

#[cfg(any(unix, test))]
fn strip_resolv_comment(line: &str) -> &str {
    let without_hash = line.find('#').map_or(line, |idx| &line[..idx]);
    without_hash
        .find(';')
        .map_or(without_hash, |idx| &without_hash[..idx])
}

/// Pure adapter-selection helper for Windows DNS discovery (testable on all platforms).
///
/// Filters to active (`is_up`) adapters, prioritizes those with a default gateway
/// ahead of gateway-less virtual adapters, extracts non-unspecified IPv4 DNS servers,
/// and deduplicates while preserving priority order.
#[cfg(any(windows, test))]
fn select_adapter_resolvers<'a, I>(adapters: I) -> Vec<SocketAddr>
where
    I: IntoIterator<Item = (bool, bool, &'a [IpAddr])>,
{
    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    for (is_up, has_gateway, dns_servers) in adapters {
        if !is_up {
            continue;
        }
        let target = if has_gateway {
            &mut primary
        } else {
            &mut secondary
        };
        for &ip in dns_servers {
            if let IpAddr::V4(v4) = ip
                && !v4.is_unspecified()
            {
                target.push(SocketAddr::V4(SocketAddrV4::new(v4, DEFAULT_DNS_PORT)));
            }
        }
    }

    primary.extend(secondary);
    let _ = dedup_resolvers(&mut primary);
    primary
}

/// Discovers IPv4 DNS resolvers configured on the local operating system.
///
/// - Unix (Linux/macOS): reads `/etc/resolv.conf`.
/// - Windows: queries active network adapters via `ipconfig::get_adapters()`.
#[must_use]
fn discover_system_resolvers() -> Vec<SocketAddr> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/etc/resolv.conf")
            .map_or_default(|contents| parse_resolv_conf(&contents))
    }

    #[cfg(windows)]
    {
        let Ok(adapters) = ipconfig::get_adapters() else {
            return Vec::new();
        };

        select_adapter_resolvers(adapters.iter().map(|adapter| {
            let is_up = adapter.oper_status() == ipconfig::OperStatus::IfOperStatusUp;
            let has_gateway = !adapter.gateways().is_empty();
            (is_up, has_gateway, adapter.dns_servers())
        }))
    }

    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

/// Chooses default resolvers from discovered OS resolvers and fallback setting.
#[must_use]
fn choose_default_resolvers(
    system_resolvers: Vec<SocketAddr>,
    no_public_fallback: bool,
) -> Option<DiscoveredResolvers> {
    if !system_resolvers.is_empty() {
        return Some(DiscoveredResolvers {
            source: ResolverSource::System,
            resolvers: system_resolvers,
        });
    }

    if no_public_fallback {
        None
    } else {
        Some(DiscoveredResolvers {
            source: ResolverSource::PublicFallback,
            resolvers: default_public_resolvers().to_vec(),
        })
    }
}

/// Loads default DNS resolvers when `-d` is omitted.
///
/// Uses OS-configured IPv4 resolvers when available; otherwise falls back to
/// built-in public resolvers unless `no_public_fallback` is `true`.
#[must_use]
pub fn load_default_resolvers(no_public_fallback: bool) -> Option<DiscoveredResolvers> {
    choose_default_resolvers(discover_system_resolvers(), no_public_fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v4_addr(ip: [u8; 4]) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            DEFAULT_DNS_PORT,
        ))
    }

    #[test]
    fn test_parse_resolv_conf_basic_and_comments() {
        let conf = "\
# Generated by NetworkManager
; semicolon comment
search corp.local
nameserver 192.168.1.1 # router
nameserver 10.0.0.53 ; internal dns
nameserver 192.168.1.1
options edns0 trust-ad
";
        let resolvers = parse_resolv_conf(conf);
        assert_eq!(
            resolvers,
            vec![v4_addr([192, 168, 1, 1]), v4_addr([10, 0, 0, 53])]
        );
    }

    #[test]
    fn test_parse_resolv_conf_skips_ipv6_and_invalid_and_normalizes_unspecified() {
        let conf = "\
nameserver 2001:4860:4860::8888
nameserver fe80::1%eth0
nameserver not-an-ip
nameserver
nameserver 0.0.0.0
nameserver 127.0.0.53
";
        let resolvers = parse_resolv_conf(conf);
        assert_eq!(
            resolvers,
            vec![v4_addr([127, 0, 0, 1]), v4_addr([127, 0, 0, 53])]
        );
    }

    #[test]
    fn test_parse_resolv_conf_empty() {
        assert_eq!(parse_resolv_conf(""), Vec::<SocketAddr>::new());
        assert_eq!(
            parse_resolv_conf("# only comments\n; nothing here\n"),
            Vec::<SocketAddr>::new()
        );
    }

    #[test]
    fn test_default_public_resolvers_valid_and_unique() {
        let mut resolvers = default_public_resolvers().to_vec();
        assert_eq!(resolvers.len(), 6);
        assert!(
            resolvers
                .iter()
                .all(|addr| addr.is_ipv4() && addr.port() == DEFAULT_DNS_PORT)
        );
        assert_eq!(dedup_resolvers(&mut resolvers), 0);
    }

    #[test]
    fn test_select_adapter_resolvers_prioritizes_gateway_and_filters_down_and_ipv6() {
        let virtual_dns = [IpAddr::V4(Ipv4Addr::new(172, 25, 0, 1))];
        let down_dns = [IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))];
        let primary_dns = [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 25, 0, 1)),
        ];

        let resolvers = select_adapter_resolvers([
            (true, false, virtual_dns.as_slice()),
            (false, true, down_dns.as_slice()),
            (true, true, primary_dns.as_slice()),
        ]);

        assert_eq!(
            resolvers,
            vec![v4_addr([192, 168, 1, 1]), v4_addr([172, 25, 0, 1])]
        );
    }

    #[test]
    fn test_choose_default_resolvers_prefers_system_and_respects_no_public_fallback() {
        let sys = vec![v4_addr([10, 0, 0, 1])];
        let chosen = choose_default_resolvers(sys.clone(), true).unwrap();
        assert_eq!(chosen.source, ResolverSource::System);
        assert_eq!(chosen.resolvers, sys);

        let fallback = choose_default_resolvers(Vec::new(), false).unwrap();
        assert_eq!(fallback.source, ResolverSource::PublicFallback);
        assert_eq!(fallback.resolvers, default_public_resolvers());

        assert!(choose_default_resolvers(Vec::new(), true).is_none());
    }
}
