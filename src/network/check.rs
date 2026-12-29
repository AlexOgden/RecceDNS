use std::{
    collections::HashSet,
    fmt::Write as _,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use rand::RngExt;
use rand::distr::Alphanumeric;
use tokio::task::JoinSet;

use crate::{
    dns::{DEFAULT_DNS_PORT, async_resolver::AsyncResolver, protocol::QueryType},
    io::{
        cli::PROGRESS_TICK_CHARS,
        validation::{ResolverSourceArg, parse_ipv4_with_port},
    },
    log_error, log_info, log_success, log_warn,
    network::{
        system_dns::{self, ResolverSource},
        types::TransportProtocol,
    },
};

const ROOT_SERVER: &str = "root-servers.net";

/// Max resolvers probed at once (each probe sends 2 queries).
/// Bounds open sockets/TCP connections and in-flight query IDs.
const MAX_CONCURRENT_CHECKS: usize = 256;

/// Outcome of probing a single DNS resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckOutcome {
    Ok,
    Hijacking,
    NoResponse,
}

/// Statistics collected during DNS resolver health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ResolverCheckStats {
    total: usize,
    working: usize,
    failed: usize,
    hijacked: usize,
    no_response: usize,
    duration: Duration,
}

impl ResolverCheckStats {
    #[must_use]
    const fn new(total: usize) -> Self {
        Self {
            total,
            working: 0,
            failed: 0,
            hijacked: 0,
            no_response: 0,
            duration: Duration::ZERO,
        }
    }

    #[cfg(test)]
    #[must_use]
    const fn total(&self) -> usize {
        self.total
    }

    #[must_use]
    const fn working(&self) -> usize {
        self.working
    }

    #[must_use]
    const fn failed(&self) -> usize {
        self.failed
    }

    #[cfg(test)]
    #[must_use]
    const fn hijacked(&self) -> usize {
        self.hijacked
    }

    #[cfg(test)]
    #[must_use]
    const fn no_response(&self) -> usize {
        self.no_response
    }

    #[cfg(test)]
    #[must_use]
    const fn duration(&self) -> Duration {
        self.duration
    }

    #[must_use]
    const fn all_operational(&self) -> bool {
        self.failed == 0 && self.working == self.total
    }

    const fn record(&mut self, outcome: CheckOutcome) {
        match outcome {
            CheckOutcome::Ok => self.working += 1,
            CheckOutcome::Hijacking => {
                self.failed += 1;
                self.hijacked += 1;
            }
            CheckOutcome::NoResponse => {
                self.failed += 1;
                self.no_response += 1;
            }
        }
    }

    /// Calculates operational resolver percentage.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // Total resolver count fits comfortably within 53-bit mantissa.
    fn success_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.working as f64 / self.total as f64) * 100.0
        }
    }

    /// Formats a concise colored breakdown of failure reasons.
    #[must_use]
    fn format_failure_details(&self) -> String {
        match (self.no_response, self.hijacked) {
            (nr, hj) if nr > 0 && hj > 0 => format!(
                "{} no response, {} NXDOMAIN hijacking",
                nr.to_string().yellow().bold(),
                hj.to_string().yellow().bold()
            ),
            (nr, 0) if nr > 0 => format!("{} no response", nr.to_string().yellow().bold()),
            (0, hj) if hj > 0 => format!("{} NXDOMAIN hijacking", hj.to_string().yellow().bold()),
            _ => "unknown error".to_string(),
        }
    }

    /// Prints a concise, colored summary of resolver check results.
    fn print_summary(&self) {
        if self.total == 0 {
            return;
        }

        if self.all_operational() {
            if self.total == 1 {
                log_success!(format!(
                    "DNS Resolver: {} in {:.2?}",
                    "operational".green().bold(),
                    self.duration
                ));
            } else {
                log_success!(format!(
                    "DNS Resolvers: all {} operational in {:.2?}",
                    self.working.to_string().green().bold(),
                    self.duration
                ));
            }
        } else if self.working > 0 {
            log_info!(format!(
                "DNS Resolvers: {}/{} operational ({:.1}%) in {:.2?}",
                self.working.to_string().green().bold(),
                self.total.to_string().bold(),
                self.success_rate(),
                self.duration
            ));
            let failure_details = self.format_failure_details();
            let resolver_word = if self.failed == 1 {
                "resolver"
            } else {
                "resolvers"
            };
            log_warn!(format!(
                "Removed {} non-working {resolver_word}: {failure_details}",
                self.failed.to_string().red().bold()
            ));
        } else {
            log_warn!(format!(
                "DNS Resolvers: {}/{} operational in {:.2?}",
                "0".red().bold(),
                self.total.to_string().bold(),
                self.duration
            ));
            let failure_details = self.format_failure_details();
            log_error!(format!("All resolvers failed: {failure_details}"));
        }
    }
}

/// Strips comments (`#` or `//`) from a string slice without heap allocations.
#[must_use]
pub fn strip_comment(s: &str) -> &str {
    let without_hash = s.find('#').map_or(s, |idx| &s[..idx]);
    without_hash
        .find("//")
        .map_or(without_hash, |idx| &without_hash[..idx])
}

fn iter_resolver_entries(input: &str) -> impl Iterator<Item = &str> {
    input
        .lines()
        .map(strip_comment)
        .flat_map(|line| line.split(',').map(str::trim).filter(|s| !s.is_empty()))
}

/// Parses a comma-separated list of resolver strings into trimmed, non-empty elements,
/// ignoring comments starting with `#` or `//` (both full-line and inline).
#[must_use]
pub fn parse_resolver_list(input: &str) -> Vec<String> {
    iter_resolver_entries(input).map(str::to_string).collect()
}

/// Parses resolver entries directly into `SocketAddr`s without intermediate `String` allocations.
/// Handles multi-line input, comma-separated entries, comments (`#` or `//`), and whitespace.
fn parse_resolvers_str(input: &str) -> Result<Vec<SocketAddr>> {
    iter_resolver_entries(input)
        .map(parse_ipv4_with_port)
        .collect()
}

/// Loads resolver entries from a file and parses them directly into `SocketAddr`s.
fn load_resolvers_from_file(path: &Path) -> Result<Vec<SocketAddr>> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        anyhow!(
            "Failed to read DNS resolvers file '{}': {e}",
            path.display()
        )
    })?;
    parse_resolvers_str(&content)
}

/// Removes duplicate resolvers in place, keeping the first occurrence of each.
/// Comparison is on the parsed socket address, so `8.8.8.8` and `8.8.8.8:53` are duplicates.
/// Returns the number of duplicates removed.
pub fn dedup_resolvers(resolvers: &mut Vec<SocketAddr>) -> usize {
    let original_len = resolvers.len();
    let mut seen = HashSet::with_capacity(original_len);
    resolvers.retain(|addr| seen.insert(*addr));
    original_len - resolvers.len()
}

/// Loads and parses DNS resolvers from a comma-separated string
/// and deduplicates the list in-place.
#[cfg(test)]
fn load_resolvers(input: &str) -> Result<Vec<SocketAddr>> {
    let mut resolvers = parse_resolvers_str(input.trim())?;
    let _ = dedup_resolvers(&mut resolvers);
    Ok(resolvers)
}

fn generate_random_domain() -> String {
    let random_string: String = rand::rng()
        .sample_iter(&Alphanumeric)
        .take(10)
        .map(char::from)
        .collect();
    format!("{random_string}.example.com")
}

async fn check_nxdomain_hijacking(
    resolver_pool: &AsyncResolver,
    server_address: SocketAddr,
    transport_protocol: TransportProtocol,
) -> bool {
    let random_domain = generate_random_domain();
    resolver_pool
        .resolve(
            server_address,
            &random_domain,
            &QueryType::A,
            &transport_protocol,
            true,
        )
        .await
        .is_ok()
}

/// Runs the hijack probe and the liveness probe for a single resolver concurrently.
async fn check_resolver(
    resolver_pool: &AsyncResolver,
    server: SocketAddr,
    transport_protocol: TransportProtocol,
) -> CheckOutcome {
    let root_server_letter = rand::rng().random_range(b'a'..=b'm') as char;
    let domain = format!("{root_server_letter}.{ROOT_SERVER}");

    let (hijacking, normal_query) = tokio::join!(
        check_nxdomain_hijacking(resolver_pool, server, transport_protocol),
        resolver_pool.resolve(server, &domain, &QueryType::A, &transport_protocol, true),
    );

    if hijacking {
        CheckOutcome::Hijacking
    } else if normal_query.is_err() {
        CheckOutcome::NoResponse
    } else {
        CheckOutcome::Ok
    }
}

/// Configures a progress bar styled specifically for DNS resolver checks.
#[allow(clippy::literal_string_with_formatting_args)] // Template placeholders are indicatif syntax, not std::fmt formatting args.
fn create_resolver_progress_bar(total: usize) -> ProgressBar {
    let pb_len = u64::try_from(total).unwrap_or(u64::MAX);
    let pb = ProgressBar::new(pb_len);
    let style = ProgressStyle::default_bar()
        .template("[{spinner:.cyan}] [{pos}/{len}] {wide_msg} [{bar:30.cyan/blue}] ETA {eta:.bold}")
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("##-")
        .tick_chars(PROGRESS_TICK_CHARS);
    pb.set_style(style);
    pb.set_message("Checking DNS resolvers...".to_string());
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

/// Checks all resolvers concurrently, displaying an active progress bar when not quiet,
/// and returns the operational resolvers along with the check statistics.
async fn check_dns_resolvers_with_stats(
    dns_resolvers: &[SocketAddr],
    transport_protocol: TransportProtocol,
    quiet: bool,
) -> Result<(Vec<SocketAddr>, ResolverCheckStats)> {
    if dns_resolvers.is_empty() {
        return Ok((Vec::new(), ResolverCheckStats::default()));
    }

    let resolver_pool = AsyncResolver::new(None)
        .await
        .map_err(|e| anyhow!("Failed to create DNS resolver for health check: {e}"))?;

    let total = dns_resolvers.len();
    let pb = (!quiet).then(|| create_resolver_progress_bar(total));

    let start_time = Instant::now();
    let mut tasks = JoinSet::new();
    let mut iter = dns_resolvers.iter().copied().enumerate();

    let initial_batch = MAX_CONCURRENT_CHECKS.min(total);
    for _ in 0..initial_batch {
        if let Some((index, server)) = iter.next() {
            let pool = resolver_pool.clone();
            tasks.spawn(async move {
                let outcome = check_resolver(&pool, server, transport_protocol).await;
                (index, server, outcome)
            });
        }
    }

    let mut outcomes: Vec<Option<CheckOutcome>> = vec![None; total];
    let mut stats = ResolverCheckStats::new(total);

    while let Some(joined) = tasks.join_next().await {
        let outcome = match joined {
            Ok((index, _server, outcome)) => {
                outcomes[index] = Some(outcome);
                outcome
            }
            Err(join_err) if join_err.is_panic() => {
                resolver_pool.shutdown();
                if let Some(pb) = pb {
                    pb.finish_and_clear();
                }
                return Err(anyhow!(
                    "DNS resolver health-check task panicked: {join_err}"
                ));
            }
            Err(_) => CheckOutcome::NoResponse,
        };

        stats.record(outcome);

        if let Some(pb) = &pb {
            let label = if total == 1 { "resolver" } else { "resolvers" };
            pb.set_message(format!(
                "Checking {label} ({} operational, {} failed)",
                stats.working().to_string().green(),
                stats.failed().to_string().red()
            ));
            pb.inc(1);
        }

        if let Some((index, server)) = iter.next() {
            let pool = resolver_pool.clone();
            tasks.spawn(async move {
                let outcome = check_resolver(&pool, server, transport_protocol).await;
                (index, server, outcome)
            });
        }
    }

    resolver_pool.shutdown();
    stats.duration = start_time.elapsed();
    if let Some(pb) = pb {
        pb.finish_and_clear();
    }

    let working_resolvers = dns_resolvers
        .iter()
        .zip(outcomes)
        .filter_map(|(&server, outcome)| {
            matches!(outcome, Some(CheckOutcome::Ok)).then_some(server)
        })
        .collect();

    Ok((working_resolvers, stats))
}

/// Checks all resolvers concurrently with a progress bar, reports stats to stdout when not quiet,
/// and returns the working resolvers in their original order.
async fn check_dns_resolvers(
    dns_resolvers: &[SocketAddr],
    transport_protocol: TransportProtocol,
    quiet: bool,
) -> Result<Vec<SocketAddr>> {
    let (working, stats) =
        check_dns_resolvers_with_stats(dns_resolvers, transport_protocol, quiet).await?;
    if !quiet {
        stats.print_summary();
        println!();
    }
    Ok(working)
}

/// Filters working resolvers, skipping the health check if `no_dns_check` is true.
async fn filter_working_resolvers(
    no_dns_check: bool,
    transport_protocol: TransportProtocol,
    dns_resolvers: &[SocketAddr],
    quiet: bool,
) -> Result<Vec<SocketAddr>> {
    if no_dns_check || dns_resolvers.is_empty() {
        return Ok(dns_resolvers.to_vec());
    }

    check_dns_resolvers(dns_resolvers, transport_protocol, quiet).await
}

/// Options controlling DNS resolver discovery, health checks, and fallback behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolverInitOptions {
    pub no_dns_check: bool,
    pub no_public_fallback: bool,
    pub quiet: bool,
}

fn format_resolver_list(resolvers: &[SocketAddr]) -> String {
    let mut out = String::with_capacity(resolvers.len().saturating_mul(17));
    for (idx, addr) in resolvers.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        if addr.port() == DEFAULT_DNS_PORT {
            let _ = write!(out, "{}", addr.ip());
        } else {
            let _ = write!(out, "{addr}");
        }
    }
    out
}

/// Full initialization pipeline for DNS resolvers:
/// - When `dns_resolvers_arg` is `Some`, loads from file or inline list,
///   deduplicates, checks resolvers concurrently (unless `no_dns_check`),
///   and never falls back to public resolvers.
/// - When `dns_resolvers_arg` is `None`, auto-discovers OS IPv4 resolvers and falls back
///   to built-in public resolvers if none are found or none are operational (unless
///   `no_public_fallback` is set).
pub async fn initialize_resolvers(
    dns_resolvers_arg: Option<&ResolverSourceArg>,
    transport_protocol: TransportProtocol,
    options: ResolverInitOptions,
) -> Result<Vec<SocketAddr>> {
    if let Some(arg) = dns_resolvers_arg {
        let mut resolvers = match arg {
            ResolverSourceArg::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || load_resolvers_from_file(&path))
                    .await
                    .map_err(|e| anyhow!("Resolver loading task failed: {e}"))??
            }
            ResolverSourceArg::Inline(addrs) => addrs.clone(),
        };

        let duplicates = dedup_resolvers(&mut resolvers);
        if duplicates > 0 && !options.quiet {
            log_info!(format!(
                "Removed {duplicates} duplicate DNS resolver(s), {} remaining",
                resolvers.len()
            ));
        }

        ensure!(
            !resolvers.is_empty(),
            "No DNS resolvers provided! At least one resolver must be specified."
        );

        let working_resolvers = filter_working_resolvers(
            options.no_dns_check,
            transport_protocol,
            &resolvers,
            options.quiet,
        )
        .await?;

        ensure!(
            !working_resolvers.is_empty(),
            "No working DNS resolvers found! At least one resolver must be operational."
        );

        return Ok(working_resolvers);
    }

    let no_public_fallback = options.no_public_fallback;
    let discovered =
        tokio::task::spawn_blocking(move || system_dns::load_default_resolvers(no_public_fallback))
            .await
            .map_err(|e| anyhow!("System DNS discovery task failed: {e}"))?
            .ok_or_else(|| {
                anyhow!(
                    "No system IPv4 DNS resolvers found and public fallback is disabled. Provide resolvers via -d/--dns-resolvers."
                )
            })?;

    if !options.quiet {
        let formatted = format_resolver_list(&discovered.resolvers);
        match discovered.source {
            ResolverSource::System => {
                log_info!(format!(
                    "Using {} system DNS resolver(s): {formatted}",
                    discovered.resolvers.len()
                ));
            }
            ResolverSource::PublicFallback => {
                log_info!(format!(
                    "No system IPv4 DNS resolvers found; using {} built-in public resolver(s): {formatted}",
                    discovered.resolvers.len()
                ));
            }
        }
    }

    let mut working_resolvers = filter_working_resolvers(
        options.no_dns_check,
        transport_protocol,
        &discovered.resolvers,
        options.quiet,
    )
    .await?;

    if working_resolvers.is_empty()
        && discovered.source == ResolverSource::System
        && !options.no_dns_check
    {
        ensure!(
            !options.no_public_fallback,
            "No working system DNS resolvers found and public fallback is disabled."
        );

        let fallback = system_dns::default_public_resolvers();
        if !options.quiet {
            log_warn!(format!(
                "System DNS resolvers unavailable; falling back to {} built-in public resolver(s): {}",
                fallback.len(),
                format_resolver_list(fallback)
            ));
        }

        working_resolvers =
            filter_working_resolvers(false, transport_protocol, fallback, options.quiet).await?;
    }

    ensure!(
        !working_resolvers.is_empty(),
        "No working DNS resolvers found! At least one resolver must be operational."
    );

    Ok(working_resolvers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn make_addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        ))
    }

    #[test]
    fn test_parse_resolver_list_basic() {
        let list = parse_resolver_list("1.1.1.1, 8.8.8.8 , 9.9.9.9");
        assert_eq!(list, vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
    }

    #[test]
    fn test_parse_resolver_list_empty_and_spaces() {
        let list = parse_resolver_list(" , 1.1.1.1, , , 8.8.8.8, ");
        assert_eq!(list, vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn test_parse_resolver_list_ignores_comments() {
        let list = parse_resolver_list("# comment, ignored\n1.1.1.1\n// other, ignored\n8.8.8.8");
        assert_eq!(list, vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn test_parse_resolvers_str_with_comments_and_ports() {
        let input = "
            # Primary resolvers
            1.1.1.1:53, 8.8.8.8:853
            // Secondary
            9.9.9.9
            # Trailing comment
        ";
        let parsed = parse_resolvers_str(input).unwrap();
        assert_eq!(
            parsed,
            vec![
                make_addr([1, 1, 1, 1], 53),
                make_addr([8, 8, 8, 8], 853),
                make_addr([9, 9, 9, 9], 53),
            ]
        );
    }

    #[test]
    fn test_load_resolvers_from_file_with_comments() {
        let tmp = std::env::temp_dir().join(format!("reccedns_test_{}.txt", rand::random::<u32>()));
        std::fs::write(&tmp, "# Test resolvers\n1.1.1.1\n\n8.8.8.8:5353\n// done\n").unwrap();
        let loaded = load_resolvers_from_file(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            loaded,
            vec![make_addr([1, 1, 1, 1], 53), make_addr([8, 8, 8, 8], 5353),]
        );
    }

    #[test]
    fn test_dedup_resolvers() {
        let mut resolvers = vec![
            make_addr([1, 1, 1, 1], 53),
            make_addr([8, 8, 8, 8], 53),
            make_addr([1, 1, 1, 1], 53),
            make_addr([9, 9, 9, 9], 53),
            make_addr([8, 8, 8, 8], 53),
        ];
        let removed = dedup_resolvers(&mut resolvers);
        assert_eq!(removed, 2);
        assert_eq!(
            resolvers,
            vec![
                make_addr([1, 1, 1, 1], 53),
                make_addr([8, 8, 8, 8], 53),
                make_addr([9, 9, 9, 9], 53),
            ]
        );
    }

    #[test]
    fn test_stats_all_ok() {
        let mut stats = ResolverCheckStats::new(3);
        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);

        assert_eq!(stats.working, 3);
        assert_eq!(stats.failed, 0);
        assert_eq!(stats.hijacked, 0);
        assert_eq!(stats.no_response, 0);
        assert!((stats.success_rate() - 100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_stats_mixed() {
        let mut stats = ResolverCheckStats::new(4);
        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Hijacking);
        stats.record(CheckOutcome::NoResponse);
        stats.record(CheckOutcome::Ok);

        assert_eq!(stats.working, 2);
        assert_eq!(stats.failed, 2);
        assert_eq!(stats.hijacked, 1);
        assert_eq!(stats.no_response, 1);
        assert!((stats.success_rate() - 50.0).abs() < f64::EPSILON);
        assert_eq!(
            stats.format_failure_details(),
            format!(
                "{} no response, {} NXDOMAIN hijacking",
                "1".yellow().bold(),
                "1".yellow().bold()
            )
        );
    }

    #[test]
    fn test_stats_only_no_response() {
        let mut stats = ResolverCheckStats::new(2);
        stats.record(CheckOutcome::NoResponse);
        stats.record(CheckOutcome::NoResponse);

        assert_eq!(stats.working, 0);
        assert_eq!(stats.failed, 2);
        assert_eq!(stats.no_response, 2);
        assert_eq!(stats.hijacked, 0);
        assert!((stats.success_rate() - 0.0).abs() < f64::EPSILON);
        assert_eq!(
            stats.format_failure_details(),
            format!("{} no response", "2".yellow().bold())
        );
    }

    #[test]
    fn test_stats_only_hijacking() {
        let mut stats = ResolverCheckStats::new(1);
        stats.record(CheckOutcome::Hijacking);

        assert_eq!(stats.working, 0);
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.no_response, 0);
        assert_eq!(stats.hijacked, 1);
        assert_eq!(
            stats.format_failure_details(),
            format!("{} NXDOMAIN hijacking", "1".yellow().bold())
        );
    }

    #[test]
    fn test_load_resolvers_from_string() {
        let res = load_resolvers("1.1.1.1:53, 8.8.8.8, 1.1.1.1:53").unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0], make_addr([1, 1, 1, 1], 53));
        assert_eq!(res[1], make_addr([8, 8, 8, 8], 53));
    }

    #[test]
    fn test_stats_print_summary_does_not_panic() {
        let mut stats = ResolverCheckStats::new(3);
        stats.duration = Duration::from_millis(150);
        stats.print_summary(); // total with 0 recorded (failed=0, working=0)

        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);
        stats.print_summary(); // all ok

        let mut single = ResolverCheckStats::new(1);
        single.duration = Duration::from_millis(20);
        single.record(CheckOutcome::Ok);
        single.print_summary(); // single ok

        let mut mixed = ResolverCheckStats::new(2);
        mixed.duration = Duration::from_millis(200);
        mixed.record(CheckOutcome::Ok);
        mixed.record(CheckOutcome::NoResponse);
        mixed.print_summary(); // mixed

        let mut all_failed = ResolverCheckStats::new(1);
        all_failed.duration = Duration::from_millis(50);
        all_failed.record(CheckOutcome::Hijacking);
        all_failed.print_summary(); // all failed

        let empty = ResolverCheckStats::new(0);
        empty.print_summary(); // empty
    }

    #[test]
    fn test_format_failure_details_unknown_when_zero() {
        let stats = ResolverCheckStats::new(0);
        assert_eq!(stats.format_failure_details(), "unknown error");
    }

    #[test]
    fn test_strip_comment() {
        assert_eq!(strip_comment("1.1.1.1 # Cloudflare"), "1.1.1.1 ");
        assert_eq!(strip_comment("8.8.8.8 // Google"), "8.8.8.8 ");
        assert_eq!(strip_comment("9.9.9.9"), "9.9.9.9");
        assert_eq!(strip_comment("# whole comment"), "");
        assert_eq!(strip_comment("// whole comment"), "");
    }

    #[test]
    fn test_parse_resolver_list_inline_comments() {
        let input = "1.1.1.1 # Cloudflare\n8.8.8.8 // Google\n9.9.9.9";
        let parsed = parse_resolver_list(input);
        assert_eq!(parsed, vec!["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
    }

    #[test]
    fn test_parse_resolvers_str_ignores_commas_in_comments() {
        let input =
            "# Resolvers: Cloudflare, Google\n1.1.1.1 # fast, public\n8.8.8.8:5353 // alt, port\n";
        let parsed = parse_resolvers_str(input).unwrap();
        assert_eq!(
            parsed,
            vec![make_addr([1, 1, 1, 1], 53), make_addr([8, 8, 8, 8], 5353)]
        );
    }

    #[test]
    fn test_parse_resolvers_str_inline_comments() {
        let input = "
            1.1.1.1:53 # primary
            8.8.8.8:853 // secondary
        ";
        let parsed = parse_resolvers_str(input).unwrap();
        assert_eq!(
            parsed,
            vec![make_addr([1, 1, 1, 1], 53), make_addr([8, 8, 8, 8], 853),]
        );
    }

    #[tokio::test]
    async fn test_initialize_resolvers_no_dns_check_from_file() {
        let tmp = std::env::temp_dir().join(format!(
            "reccedns_init_resolvers_{}.txt",
            rand::random::<u32>()
        ));
        std::fs::write(&tmp, "1.1.1.1\n8.8.8.8:5353\n1.1.1.1:53\n").unwrap();

        let source = ResolverSourceArg::File(tmp.clone());
        let loaded = initialize_resolvers(
            Some(&source),
            TransportProtocol::UDP,
            ResolverInitOptions {
                no_dns_check: true,
                no_public_fallback: false,
                quiet: true,
            },
        )
        .await
        .unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(
            loaded,
            vec![make_addr([1, 1, 1, 1], 53), make_addr([8, 8, 8, 8], 5353)]
        );
    }

    #[tokio::test]
    async fn test_initialize_resolvers_auto_discovery_no_dns_check() {
        let loaded = initialize_resolvers(
            None,
            TransportProtocol::UDP,
            ResolverInitOptions {
                no_dns_check: true,
                no_public_fallback: false,
                quiet: true,
            },
        )
        .await
        .unwrap();

        assert_ne!(loaded.len(), 0);
        assert!(loaded.iter().all(SocketAddr::is_ipv4));
    }

    #[test]
    fn test_stats_unrecorded_nonzero_total_not_all_operational() {
        let mut stats = ResolverCheckStats::new(3);
        assert!(!stats.all_operational());
        assert_eq!(stats.total(), 3);
        assert_eq!(stats.hijacked(), 0);
        assert_eq!(stats.no_response(), 0);
        assert_eq!(stats.duration(), Duration::ZERO);

        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);
        stats.record(CheckOutcome::Ok);
        assert!(stats.all_operational());

        let mut partial = ResolverCheckStats::new(2);
        partial.record(CheckOutcome::Ok);
        partial.record(CheckOutcome::NoResponse);
        assert!(!partial.all_operational());
    }

    #[test]
    fn test_format_resolver_list_hides_default_port() {
        let list = [make_addr([1, 1, 1, 1], 53), make_addr([8, 8, 8, 8], 5353)];
        assert_eq!(format_resolver_list(&list), "1.1.1.1, 8.8.8.8:5353");
    }
}
