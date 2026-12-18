use anyhow::{Context, Result, anyhow, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
};

use crate::dns::DEFAULT_DNS_PORT;
use crate::network::check;

const MAX_LABEL_LENGTH: usize = 63;
const MAX_DOMAIN_LENGTH: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverSourceArg {
    File(PathBuf),
    Inline(Vec<SocketAddr>),
}

pub fn is_valid_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_LABEL_LENGTH {
        return false;
    }

    let is_edge = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let is_mid = |b: u8| is_edge(b) || b == b'-';

    is_edge(bytes[0])
        && is_edge(bytes[bytes.len() - 1])
        && (bytes.len() <= 2 || bytes[1..bytes.len() - 1].iter().copied().all(is_mid))
}

fn is_valid_tld(tld: &str) -> bool {
    if !(2..=MAX_LABEL_LENGTH).contains(&tld.len()) {
        return false;
    }
    if tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    tld.len() > 4 && tld.as_bytes()[..4].eq_ignore_ascii_case(b"xn--") && is_valid_domain_label(tld)
}

#[must_use]
pub fn is_valid_domain(input: &str) -> bool {
    let domain = input.strip_suffix('.').unwrap_or(input);
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LENGTH {
        return false;
    }

    let Some((prefix, tld)) = domain.rsplit_once('.') else {
        return false;
    };

    if !is_valid_tld(tld) {
        return false;
    }

    prefix.split('.').all(is_valid_domain_label)
}

pub fn validate_target(input: &str) -> Result<String> {
    let input = input.trim();

    // Check for valid domain name
    if is_valid_domain(input) {
        // Normalize to lowercase for DNS case-insensitivity
        return Ok(input.to_lowercase());
    }

    // Check for valid IP address (IPv4 or IPv6)
    if input.parse::<IpAddr>().is_ok() {
        return Ok(input.to_string());
    }

    // Check for CIDR notation (IPv4 or IPv6)
    if let Some((ip_part, mask_part)) = input.split_once('/') {
        let ip_part = ip_part.trim();
        let mask_part = mask_part.trim();

        if ip_part.is_empty() || mask_part.is_empty() {
            return Err(anyhow!("Invalid CIDR notation: {input}"));
        }

        if let Ok(ip) = ip_part.parse::<IpAddr>()
            && let Ok(mask) = mask_part.parse::<u8>()
        {
            match ip {
                IpAddr::V4(_) if mask <= 32 => return Ok(input.to_string()),
                IpAddr::V6(_) if mask <= 128 => return Ok(input.to_string()),
                _ => {}
            }
        }
    }

    // Check for IP address range
    if let Some((start_ip, end_ip)) = input.split_once('-') {
        let start_ip = start_ip.trim();
        let end_ip = end_ip.trim();

        if start_ip.is_empty() || end_ip.is_empty() {
            return Err(anyhow!("Invalid IP range format: {input}"));
        }

        let start_parse = start_ip.parse::<IpAddr>();
        let end_parse = end_ip.parse::<IpAddr>();

        match (start_parse, end_parse) {
            (Ok(IpAddr::V4(s)), Ok(IpAddr::V4(e))) if s <= e => return Ok(input.to_string()),
            (Ok(IpAddr::V6(s)), Ok(IpAddr::V6(e))) if s <= e => return Ok(input.to_string()),
            (Ok(IpAddr::V4(_)), Ok(IpAddr::V4(_))) | (Ok(IpAddr::V6(_)), Ok(IpAddr::V6(_))) => {
                return Err(anyhow!("Invalid IP range (start must be <= end): {input}"));
            }
            (Ok(_), Ok(_)) => {
                return Err(anyhow!(
                    "IP range must consist of the same IP version: {input}"
                ));
            }
            _ => return Err(anyhow!("Invalid IP range: {input}")),
        }
    }

    // Check for CSV list of IP addresses (single-pass with early exit on invalid IP)
    if input.contains(',') {
        let result: Result<Vec<_>, _> = input
            .split(',')
            .map(|ip| {
                let trimmed = ip.trim();
                trimmed.parse::<IpAddr>().map(|_| trimmed)
            })
            .collect();

        if let Ok(ips) = result {
            return Ok(ips.join(","));
        }
    }

    Err(anyhow!("Invalid input: {input}"))
}

pub fn validate_dns_resolvers(servers: &str) -> Result<ResolverSourceArg> {
    let servers = servers.trim();
    let path = Path::new(servers);
    if path.is_file() {
        return Ok(ResolverSourceArg::File(path.to_path_buf()));
    }
    if path.is_dir() {
        return Err(anyhow!(
            "DNS resolvers path is a directory, expected a file: '{servers}'"
        ));
    }

    let before_comment = check::strip_comment(servers).trim();
    let looks_like_file = !before_comment.contains(',')
        && (before_comment.contains('/')
            || before_comment.contains('\\')
            || Path::new(before_comment).extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("txt")
                    || ext.eq_ignore_ascii_case("conf")
                    || ext.eq_ignore_ascii_case("list")
            }))
        && !before_comment.contains("//");

    if looks_like_file {
        return Err(anyhow!("DNS resolvers file not found: '{servers}'"));
    }

    let server_list = check::parse_resolver_list(servers);
    if server_list.is_empty() {
        return Err(anyhow!("No DNS resolvers provided."));
    }

    let mut parsed = Vec::with_capacity(server_list.len());
    let mut invalid = Vec::new();
    for server in server_list {
        match parse_ipv4_with_port(&server) {
            Ok(addr) => parsed.push(addr),
            Err(_) => invalid.push(server),
        }
    }

    ensure!(
        invalid.is_empty(),
        "DNS Resolver(s) invalid. Comma-separated IPv4 only. Invalid: {}",
        invalid.join(", ")
    );

    Ok(ResolverSourceArg::Inline(parsed))
}

/// Parses an IPv4 address with an optional port.
///
/// Accepted formats:
/// - `192.168.1.1` - IP only (defaults to port 53)
/// - `192.168.1.1:5353` - IP with custom port
pub fn parse_ipv4_with_port(input: &str) -> Result<SocketAddr> {
    let input = input.trim();

    if let Some((ip_part, port_part)) = input.rsplit_once(':') {
        let ip = ip_part
            .parse::<Ipv4Addr>()
            .with_context(|| format!("Invalid IPv4 address: {ip_part}"))?;
        let port = port_part
            .parse::<u16>()
            .with_context(|| format!("Invalid port number: {port_part}"))?;
        ensure!(port != 0, "Invalid port number: 0");
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else {
        let ip = input
            .parse::<Ipv4Addr>()
            .with_context(|| format!("Invalid IPv4 address: {input}"))?;
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, DEFAULT_DNS_PORT)))
    }
}

/// Validates an IPv4 address with an optional port, returning the original string.
#[cfg(test)]
pub fn validate_ipv4(input: &str) -> Result<String> {
    parse_ipv4_with_port(input)?;
    Ok(input.trim().to_string())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::network::check::dedup_resolvers;

    #[test]
    fn valid_ipv4() {
        let valid_ips = [
            "192.168.0.1",
            "127.0.0.1",
            "172.0.1.1",
            "111.111.111.111",
            "0.0.0.0",
        ];
        for ip in valid_ips {
            assert_eq!(validate_ipv4(ip).unwrap(), ip);
        }
    }

    #[test]
    fn valid_ipv4_with_port() {
        #[allow(clippy::ip_constant)]
        let valid_ips_with_port = [
            ("192.168.0.1:53", Ipv4Addr::new(192, 168, 0, 1), 53),
            ("127.0.0.1:5353", Ipv4Addr::LOCALHOST, 5353),
            ("8.8.8.8:853", Ipv4Addr::new(8, 8, 8, 8), 853),
            ("1.1.1.1:1", Ipv4Addr::new(1, 1, 1, 1), 1),
            ("0.0.0.0:65535", Ipv4Addr::UNSPECIFIED, 65535),
        ];
        for (input, expected_ip, expected_port) in valid_ips_with_port {
            let result = validate_ipv4(input);
            assert!(result.is_ok(), "Expected valid: {input}");
            assert_eq!(result.unwrap(), input);

            let parsed = parse_ipv4_with_port(input).unwrap();
            assert_eq!(
                parsed,
                SocketAddr::V4(SocketAddrV4::new(expected_ip, expected_port))
            );
        }
    }

    #[test]
    fn ipv4_without_port_defaults_to_53() {
        let parsed = parse_ipv4_with_port("8.8.8.8").unwrap();
        assert_eq!(
            parsed,
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(8, 8, 8, 8),
                DEFAULT_DNS_PORT
            ))
        );
    }

    #[test]
    fn invalid_ipv4() {
        assert!(validate_ipv4("256.0.0.1").is_err());
        assert!(validate_ipv4("127.0.0.1234").is_err());
    }

    #[test]
    fn invalid_ipv4_with_port() {
        // Invalid port (out of range)
        assert!(validate_ipv4("192.168.1.1:65536").is_err());
        // Invalid port (negative - parsed as invalid)
        assert!(validate_ipv4("192.168.1.1:-1").is_err());
        // Invalid port (not a number)
        assert!(validate_ipv4("192.168.1.1:abc").is_err());
        // Invalid IP with valid port
        assert!(validate_ipv4("256.0.0.1:53").is_err());
        // Empty port
        assert!(validate_ipv4("192.168.1.1:").is_err());
    }

    #[test]
    fn empty_ip() {
        assert!(validate_ipv4("").is_err());
    }

    #[test]
    fn ipv4_with_invalid_characters() {
        assert!(validate_ipv4("192.0.2.abc").is_err());
    }

    fn inline_addrs(addrs: &[&str]) -> ResolverSourceArg {
        ResolverSourceArg::Inline(
            addrs
                .iter()
                .map(|s| parse_ipv4_with_port(s).unwrap())
                .collect(),
        )
    }

    #[test]
    fn valid_dns_resolver_list() {
        assert_eq!(
            validate_dns_resolvers("192.0.2.1,8.8.8.8").unwrap(),
            inline_addrs(&["192.0.2.1", "8.8.8.8"])
        );
    }

    #[test]
    fn valid_dns_resolver_list_with_ports() {
        assert_eq!(
            validate_dns_resolvers("192.0.2.1:5353,8.8.8.8:853").unwrap(),
            inline_addrs(&["192.0.2.1:5353", "8.8.8.8:853"])
        );
        // Mixed: some with ports, some without
        assert_eq!(
            validate_dns_resolvers("192.0.2.1,8.8.8.8:853").unwrap(),
            inline_addrs(&["192.0.2.1", "8.8.8.8:853"])
        );
    }

    #[test]
    fn invalid_dns_resolver_list() {
        // Test with invalid IP address
        assert!(validate_dns_resolvers("192.0.2.1,256.0.0.1").is_err());

        // Test with non-IPv4 address
        assert!(validate_dns_resolvers("192.0.2.1,example.com").is_err());

        // Test with invalid format
        assert!(validate_dns_resolvers("192.0.2.1,8.8.8.8,invalid").is_err());

        // Test with invalid port
        assert!(validate_dns_resolvers("192.0.2.1:65536").is_err());
    }

    #[test]
    fn empty_dns_resolver_list() {
        assert!(validate_dns_resolvers("").is_err());
    }

    #[test]
    fn valid_domain_names() {
        let valid_domains = [
            "example.com",
            "sub.example.com",
            "example.co.uk",
            "a.bb.com",
            "a-b.com",
            "example.com.",          // trailing dot (FQDN)
            "_dmarc.example.com",    // underscore prefix (DMARC)
            "_srv.example.com",      // underscore prefix (SRV)
            "test_host.example.com", // underscore in subdomain
            "a1.example.com",        // alphanumeric
            "1a.example.com",        // starts with number
            "very-long-subdomain-name.example.com",
            "a.b.c.d.example.com", // deep nesting
        ];
        for domain in valid_domains {
            assert!(validate_target(domain).is_ok(), "Expected valid: {domain}");
        }
    }

    #[test]
    fn invalid_domain_names() {
        let invalid_domains = [
            "-example.com", // starts with hyphen
            "example-.com", // label ends with hyphen
            "example..com", // double dot
            ".example.com", // starts with dot
            "example",      // no TLD
            "",             // empty
            "a]b.com",      // invalid character
            "exam ple.com", // space in domain
        ];
        for domain in invalid_domains {
            assert!(
                validate_target(domain).is_err(),
                "Expected invalid: {domain}"
            );
        }
    }

    #[test]
    fn domain_with_whitespace() {
        // Should trim, validate, and lowercase
        assert_eq!(validate_target("  example.com  ").unwrap(), "example.com");
        assert_eq!(validate_target("\texample.com\n").unwrap(), "example.com");
    }

    #[test]
    fn domain_normalized_to_lowercase() {
        assert_eq!(validate_target("EXAMPLE.COM").unwrap(), "example.com");
        assert_eq!(validate_target("Example.Com").unwrap(), "example.com");
        assert_eq!(
            validate_target("SUB.EXAMPLE.COM").unwrap(),
            "sub.example.com"
        );
    }

    #[test]
    fn domain_label_length_validation() {
        // Label at exactly 63 chars should be valid
        let label_63 = "a".repeat(63);
        let domain_63 = format!("{label_63}.com");
        assert!(validate_target(&domain_63).is_ok());

        // Label at 64 chars should be invalid
        let label_64 = "a".repeat(64);
        let domain_64 = format!("{label_64}.com");
        assert!(validate_target(&domain_64).is_err());
    }

    #[test]
    fn csv_ip_list_normalized() {
        // Should trim whitespace from individual IPs
        assert_eq!(
            validate_target("1.1.1.1 , 8.8.8.8 , 9.9.9.9").unwrap(),
            "1.1.1.1,8.8.8.8,9.9.9.9"
        );
    }

    #[test]
    fn valid_cidr_notations() {
        let valid_cidrs = [
            "192.168.0.0/24",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "2001:db8::/32",
            "fe80::/10",
        ];
        for cidr in valid_cidrs {
            assert_eq!(validate_target(cidr).unwrap(), cidr);
        }
    }

    #[test]
    fn invalid_cidr_notations() {
        let invalid_cidrs = [
            "192.168.0.0/33",
            "10.0.0.0/-1",
            "172.16.0.0/abc",
            "2001:db8::/129",
            "fe80::/130",
        ];
        for cidr in invalid_cidrs {
            assert!(validate_target(cidr).is_err());
        }
    }

    #[test]
    fn valid_ip_ranges() {
        let valid_ranges = [
            "192.168.0.1-192.168.0.255",
            "10.0.0.1-10.0.0.255",
            "1.1.1.1-1.1.1.1", // same IP (edge case)
            "::1-::ffff",      // IPv6 range
            "2001:db8::1-2001:db8::ff",
        ];
        for range in valid_ranges {
            assert!(validate_target(range).is_ok(), "Expected valid: {range}");
        }
    }

    #[test]
    fn invalid_ip_ranges() {
        let invalid_ranges = [
            "192.168.0.1-192.168.0.256", // invalid IP
            "192.168.0.1-",              // missing end
            "-192.168.0.255",            // missing start
            "a-b",                       // not IPs
            "192.168.v.2-192.168.7.2",   // invalid octet
        ];
        for range in invalid_ranges {
            assert!(validate_target(range).is_err(), "Expected invalid: {range}");
        }
    }

    #[test]
    fn ip_range_mixed_versions() {
        // IPv4 start with IPv6 end
        let result = validate_target("192.168.0.1-::1");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("same IP version"));

        // IPv6 start with IPv4 end
        let result = validate_target("::1-192.168.0.1");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("same IP version"));
    }

    #[test]
    fn ip_range_start_greater_than_end() {
        // IPv4: start > end
        let result = validate_target("192.168.1.100-192.168.1.1");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("start must be <= end")
        );

        // IPv6: start > end
        let result = validate_target("::ffff-::1");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("start must be <= end")
        );
    }

    #[test]
    fn valid_ipv4_addresses() {
        let valid = ["192.168.1.1", "0.0.0.0", "255.255.255.255", "8.8.8.8"];
        for ip in valid {
            assert!(validate_target(ip).is_ok(), "Expected valid: {ip}");
        }
    }

    #[test]
    fn valid_ipv6_addresses() {
        let valid = [
            "::1",
            "2001:db8::1",
            "fe80::1",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        ];
        for ip in valid {
            assert!(validate_target(ip).is_ok(), "Expected valid: {ip}");
        }
    }

    #[test]
    fn valid_csv_ip_list() {
        assert!(validate_target("1.1.1.1,8.8.8.8,9.9.9.9").is_ok());
        assert!(validate_target("::1,::2").is_ok());
    }

    #[test]
    fn invalid_csv_ip_list() {
        // Mixed valid/invalid
        assert!(validate_target("1.1.1.1,invalid,8.8.8.8").is_err());
        // All invalid
        assert!(validate_target("foo,bar,baz").is_err());
    }

    #[test]
    fn dns_resolver_with_whitespace() {
        // Should handle whitespace around IPs
        assert_eq!(
            validate_dns_resolvers("8.8.8.8 , 1.1.1.1").unwrap(),
            inline_addrs(&["8.8.8.8", "1.1.1.1"])
        );
        // With ports
        assert_eq!(
            validate_dns_resolvers("8.8.8.8:53 , 1.1.1.1:5353").unwrap(),
            inline_addrs(&["8.8.8.8:53", "1.1.1.1:5353"])
        );
    }

    #[test]
    fn dns_resolver_single() {
        assert_eq!(
            validate_dns_resolvers("8.8.8.8").unwrap(),
            inline_addrs(&["8.8.8.8"])
        );
    }

    #[test]
    fn dns_resolver_single_with_port() {
        assert_eq!(
            validate_dns_resolvers("8.8.8.8:5353").unwrap(),
            inline_addrs(&["8.8.8.8:5353"])
        );
    }

    #[test]
    fn dns_resolver_rejects_ipv6() {
        // Currently only IPv4 is supported
        assert!(validate_dns_resolvers("2001:4860:4860::8888").is_err());
    }

    #[test]
    fn dedup_resolvers_keeps_first_occurrence_order() {
        let mut resolvers: Vec<SocketAddr> =
            ["1.1.1.1", "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.8.8"]
                .iter()
                .map(|s| parse_ipv4_with_port(s).unwrap())
                .collect();
        assert_eq!(dedup_resolvers(&mut resolvers), 2);
        let expected: Vec<SocketAddr> = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
            .iter()
            .map(|s| parse_ipv4_with_port(s).unwrap())
            .collect();
        assert_eq!(resolvers, expected);
    }

    #[test]
    fn dedup_resolvers_treats_default_port_as_equal() {
        let mut resolvers: Vec<SocketAddr> = ["8.8.8.8", "8.8.8.8:53", "8.8.8.8:5353"]
            .iter()
            .map(|s| parse_ipv4_with_port(s).unwrap())
            .collect();
        assert_eq!(dedup_resolvers(&mut resolvers), 1);
        assert_eq!(resolvers.len(), 2);
    }

    #[test]
    fn dedup_resolvers_empty() {
        let mut resolvers: Vec<SocketAddr> = Vec::new();
        assert_eq!(dedup_resolvers(&mut resolvers), 0);
    }

    #[test]
    fn test_validate_dns_resolvers_with_comments() {
        let res = validate_dns_resolvers("8.8.8.8 # google\n1.1.1.1 // cloudflare").unwrap();
        assert_eq!(res, inline_addrs(&["8.8.8.8", "1.1.1.1"]));

        let with_slash_comment = validate_dns_resolvers("1.1.1.1 # primary/backup").unwrap();
        assert_eq!(with_slash_comment, inline_addrs(&["1.1.1.1"]));
    }

    #[test]
    fn test_valid_punycode_tld_and_reject_zero_port() {
        assert_eq!(
            validate_target("example.xn--p1ai").unwrap(),
            "example.xn--p1ai"
        );
        assert!(parse_ipv4_with_port("1.1.1.1:0").is_err());
        assert!(validate_ipv4("1.1.1.1:0").is_err());
    }

    #[test]
    fn test_validate_dns_resolvers_rejects_directory() {
        let res = validate_dns_resolvers("src");
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("is a directory"));
    }

    #[test]
    fn test_non_ascii_tld_byte_boundary_does_not_panic() {
        for bad in ["example.日本語", "example.a🚀", "example.ümlaut"] {
            assert!(!is_valid_domain(bad), "Should reject {bad}");
            assert!(validate_target(bad).is_err(), "Should reject {bad}");
        }
    }
}
