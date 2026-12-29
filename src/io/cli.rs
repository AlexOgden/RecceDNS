use std::{path::PathBuf, time::Duration};

use clap::{Parser, ValueEnum};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};

use super::validation::{self, ResolverSourceArg, validate_dns_resolvers};
use crate::{dns::protocol::QueryType, network::types::TransportProtocol, timing::delay::Delay};

pub const PROGRESS_TICK_CHARS: &str = "/|\\- ";
pub const MAX_THREADS: usize = 1024;

/// Operation modes for the program
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationMode {
    #[value(name = "b")]
    BasicEnumeration,
    #[value(name = "s")]
    SubdomainEnumeration,
    #[value(name = "r")]
    ReverseIp,
    #[value(name = "c")]
    CertSearch,
    #[value(name = "t")]
    TldExpansion,
}

/// Command-line arguments for the program
#[derive(Parser, Debug)]
#[allow(clippy::struct_excessive_bools)]
#[command(
    name = "RecceDNS",
    author = "Alex Ogden",
    version = env!("CARGO_PKG_VERSION"),
    about = "A DNS reconnaissance tool for enumerating subdomains and DNS records",
)]
pub struct CommandArgs {
    /// The operation mode to run, bruteforce subdomains or enumerate records
    #[arg(short = 'm', long = "mode", required = true, env = "RECCEDNS_MODE")]
    pub operation_mode: OperationMode,

    /// The target base domain name or IP address (single, CIDR, or range)
    #[arg(short, long, required = true, value_parser = validation::validate_target, env = "RECCEDNS_TARGET")]
    pub target: String,

    /// IPv4 address(es) of DNS resolver(s) (comma-separated) or path to a resolver file.
    /// When omitted, auto-detects OS IPv4 resolvers with built-in public fallback.
    #[arg(short, long, value_parser = validate_dns_resolvers, required = false, env = "RECCEDNS_DNS_RESOLVERS")]
    pub dns_resolvers: Option<ResolverSourceArg>,

    /// Transport protocol to use for DNS queries
    #[arg(short = 'p', long = "protocol", value_enum, default_value_t = TransportProtocol::UDP, required = false, ignore_case = true, env = "RECCEDNS_PROTOCOL")]
    pub transport_protocol: TransportProtocol,

    /// Path to subdomain wordlist
    #[arg(short, long, required = false, env = "RECCEDNS_WORDLIST")]
    pub wordlist: Option<PathBuf>,

    /// Path to a mutation rules file (e.g. hashcat-style simple rules)
    #[arg(long, required = false, env = "RECCEDNS_MUTATE_RULES")]
    pub mutate_rules: Option<PathBuf>,

    /// Path to a mutation wordlist for placeholders
    #[arg(long, required = false, env = "RECCEDNS_MUTATE_WORDS")]
    pub mutate_words: Option<PathBuf>,

    /// Enable mutation engine with default rules and words
    #[arg(short = 'M', long, default_value_t = false, env = "RECCEDNS_MUTATE")]
    pub mutate: bool,

    /// Print extra information
    #[arg(short, long, default_value_t = false, env = "RECCEDNS_VERBOSE")]
    pub verbose: bool,

    /// Query type(s) to use for DNS queries
    #[arg(
        short,
        long,
        value_enum,
        value_delimiter = ',',
        default_values_t = vec![QueryType::ANY],
        ignore_case = true,
        env = "RECCEDNS_QUERY_TYPES"
    )]
    pub query_types: Vec<QueryType>,

    /// Per-resolver query delay in milliseconds (subdomain, reverse IP, and TLD modes).
    /// Fixed: '1000', Range: '500-1000', Adaptive: 'A:500-1000', or default adaptive delay: 'A'
    #[arg(short = 'D', long, required = false, value_parser = parse_delay, env = "RECCEDNS_DELAY")]
    pub delay: Option<Delay>,

    /// Number of threads for subdomain, reverse IP, and TLD modes (1-1024).
    /// Defaults to logical CPUs minus one (capped at 6 in TLD mode)
    #[arg(short = 'T', long, required = false, env = "RECCEDNS_THREADS")]
    pub threads: Option<usize>,

    /// Use random tournament selection for resolvers instead of sequential (both prioritize low latency)
    #[arg(
        short = 'r',
        long,
        required = false,
        default_value_t = false,
        env = "RECCEDNS_USE_RANDOM"
    )]
    pub use_random: bool,

    /// Path of output file to write JSON results to. Extension is optional.
    #[arg(long, required = false, env = "RECCEDNS_JSON_OUTPUT")]
    pub json: Option<PathBuf>,

    /// Don't print results to the console, only write to the output file
    #[arg(short = 'Q', long, required = false, env = "RECCEDNS_QUIET")]
    pub quiet: bool,

    /// Don't show the welcome ASCII art
    #[arg(long, env = "RECCEDNS_NO_WELCOME")]
    pub no_welcome: bool,

    /// Don't check if the DNS servers are working
    #[arg(long, env = "RECCEDNS_NO_DNS_CHECK")]
    pub no_dns_check: bool,

    /// Don't fall back to built-in public DNS resolvers when system resolvers are unavailable
    #[arg(long, env = "RECCEDNS_NO_PUBLIC_FALLBACK")]
    pub no_public_fallback: bool,

    /// Don't request recursion in DNS queries
    #[arg(long, env = "RECCEDNS_NO_RECURSION")]
    pub no_recursion: bool,

    /// Don't retry failed queries (disables in-query failovers and end-of-run retries)
    #[arg(long, env = "RECCEDNS_NO_RETRY")]
    pub no_retry: bool,

    /// Don't print the DNS records in subdomain, reverse IP, or TLD modes
    #[arg(long, env = "RECCEDNS_NO_PRINT_RECORDS")]
    pub no_print_records: bool,

    /// Suppress failed query error messages across all modes (including retries)
    #[arg(long, env = "RECCEDNS_NO_PRINT_ERRORS")]
    pub no_print_errors: bool,

    /// Don't calculate or print end-of-run query statistics
    #[arg(long, env = "RECCEDNS_NO_QUERY_STATS")]
    pub no_query_stats: bool,

    /// Print which resolver was used for each query
    #[arg(long, env = "RECCEDNS_SHOW_RESOLVER")]
    pub show_resolver: bool,
}

impl CommandArgs {
    pub fn validate(&self) -> Result<(), String> {
        if self.operation_mode == OperationMode::SubdomainEnumeration && self.wordlist.is_none() {
            return Err("The argument '--wordlist <WORDLIST>' is required when the operation mode is 'subdomain'".to_string());
        }

        if self.quiet && self.json.is_none() {
            return Err("The argument '--quiet' requires '--json <OUTPUT_FILE>'".to_string());
        }

        if let Some(threads) = self.threads
            && !(1..=MAX_THREADS).contains(&threads)
        {
            return Err(format!(
                "The argument '--threads <N>' must be between 1 and {MAX_THREADS}"
            ));
        }

        match self.operation_mode {
            OperationMode::ReverseIp => {
                if validation::is_valid_domain(&self.target) {
                    return Err(
                        "Reverse IP mode requires an IP address, CIDR, IP range, or comma-separated IP list"
                            .to_string(),
                    );
                }
            }
            OperationMode::BasicEnumeration
            | OperationMode::SubdomainEnumeration
            | OperationMode::CertSearch
            | OperationMode::TldExpansion => {
                if !validation::is_valid_domain(&self.target) {
                    return Err(
                        "This operation mode requires a valid domain name as '--target'"
                            .to_string(),
                    );
                }
            }
        }

        if let Some(json_path) = &self.json {
            let empty_or_trailing_sep = json_path.as_os_str().is_empty()
                || json_path.to_str().is_some_and(|s| {
                    let trimmed = s.trim();
                    trimmed.is_empty() || trimmed.ends_with('/') || trimmed.ends_with('\\')
                });
            if empty_or_trailing_sep || json_path.is_dir() {
                return Err(
                    "The argument '--json <OUTPUT_FILE>' must be a valid file path".to_string(),
                );
            }
        }

        Ok(())
    }
}

/// Parses delay from a string
fn parse_delay(s: &str) -> Result<Delay, String> {
    s.parse()
}

/// Retrieves and validates the parsed command-line arguments
pub fn get_parsed_args() -> CommandArgs {
    let args = CommandArgs::parse();
    if let Err(e) = args.validate() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
    args
}

/// Prints the ASCII art banner
pub fn print_ascii_art() {
    let title_art = r"
    ____                      ____  _   _______
   / __ \___  _____________  / __ \/ | / / ___/
  / /_/ / _ \/ ___/ ___/ _ \/ / / /  |/ /\__ \ 
 / _, _/  __/ /__/ /__/  __/ /_/ / /|  /___/ / 
/_/ |_|\___/\___/\___/\___/_____/_/ |_//____/                                               
";
    println!("{}", title_art.cyan());
    println!(
        "Version: {} | github.com/AlexOgden/RecceDNS\n",
        env!("CARGO_PKG_VERSION")
    );
}

/// Sets up the progress bar with the given total
#[allow(clippy::literal_string_with_formatting_args)]
pub fn setup_progress_bar(total: u64) -> ProgressBar {
    let pb = ProgressBar::new(total);
    let style = ProgressStyle::default_bar()
        .template("[{spinner:.cyan}] {prefix:.bold} {wide_msg:.white} [{bar:50.cyan/blue}] ETA {eta:.bold}")
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("##-")
        .tick_chars(PROGRESS_TICK_CHARS);
    pb.set_style(style);
    pb.set_prefix(format!("[{}/{}]", 0, total));
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

// Sets up a basic spinner progress bar
pub fn setup_basic_spinner() -> ProgressBar {
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::default_spinner()
            .template("[{spinner:.cyan}] {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_spinner())
            .tick_chars(PROGRESS_TICK_CHARS),
    );
    spinner.enable_steady_tick(Duration::from_millis(100));
    spinner
}

pub fn update_progress_bar_batch(
    pb: &ProgressBar,
    current: u64,
    total: u64,
    inc_count: u64,
    failed_count: Option<usize>,
    delay: Option<&Delay>,
) {
    if let Some(d) = delay {
        let delay_str = format!("{}ms", d.get_delay());
        pb.set_message(format!("[Delay: {delay_str}]"));
    } else {
        // Clear message if no delay is provided
        pb.set_message("");
    }

    // Set prefix with failed count
    let failed_count = failed_count.unwrap_or(0);
    let failed_str = if failed_count > 0 {
        format!("[{}]", failed_count.to_string().red())
    } else {
        String::new()
    };
    pb.set_prefix(format!("[{current}/{total}] {failed_str}"));
    if inc_count > 0 {
        pb.inc(inc_count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cert_search_allows_omitting_dns_resolvers() {
        let args =
            CommandArgs::try_parse_from(["reccedns", "-m", "c", "-t", "example.com"]).unwrap();
        assert!(args.dns_resolvers.is_none());
        assert!(args.validate().is_ok());
    }

    #[test]
    fn test_all_modes_allow_omitting_dns_resolvers() {
        for (mode, target) in [
            ("b", "example.com"),
            ("s", "example.com"),
            ("r", "1.1.1.1"),
            ("t", "example.com"),
            ("c", "example.com"),
        ] {
            let mut raw_flags = vec!["reccedns", "-m", mode, "-t", target];
            if mode == "s" {
                raw_flags.extend(["-w", "wordlist.txt"]);
            }
            let args = CommandArgs::try_parse_from(raw_flags).unwrap();
            assert!(args.dns_resolvers.is_none());
            assert!(
                args.validate().is_ok(),
                "Mode '{mode}' should allow omitting -d/--dns-resolvers"
            );
        }
    }

    #[test]
    fn test_no_public_fallback_flag() {
        let args = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "b",
            "-t",
            "example.com",
            "--no-public-fallback",
        ])
        .unwrap();
        assert!(args.no_public_fallback);
        assert!(args.validate().is_ok());
    }

    #[test]
    fn test_quiet_requires_json_and_subdomain_requires_wordlist() {
        let no_wordlist = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "s",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
        ])
        .unwrap();
        assert!(no_wordlist.validate().is_err());

        let quiet_without_json =
            CommandArgs::try_parse_from(["reccedns", "-m", "c", "-t", "example.com", "--quiet"])
                .unwrap();
        assert!(quiet_without_json.validate().is_err());
    }

    #[test]
    fn test_validate_threads_target_mode_and_json_path() {
        let zero_threads =
            CommandArgs::try_parse_from(["reccedns", "-m", "c", "-t", "example.com", "-T", "0"])
                .unwrap();
        assert!(zero_threads.validate().is_err());

        let huge_threads =
            CommandArgs::try_parse_from(["reccedns", "-m", "c", "-t", "example.com", "-T", "5000"])
                .unwrap();
        assert!(huge_threads.validate().is_err());

        let ip_for_subdomain = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "s",
            "-t",
            "1.1.1.1",
            "-d",
            "1.1.1.1",
            "-w",
            "words.txt",
        ])
        .unwrap();
        assert!(ip_for_subdomain.validate().is_err());

        let domain_for_reverse = CommandArgs::try_parse_from([
            "reccedns",
            "-m",
            "r",
            "-t",
            "example.com",
            "-d",
            "1.1.1.1",
        ])
        .unwrap();
        assert!(domain_for_reverse.validate().is_err());

        assert!(
            CommandArgs::try_parse_from(["reccedns", "-m", "c", "-t", "example.com", "--json", ""])
                .is_err()
        );

        for invalid_json in ["   ", "out/", "src"] {
            let bad_json = CommandArgs::try_parse_from([
                "reccedns",
                "-m",
                "c",
                "-t",
                "example.com",
                "--json",
                invalid_json,
            ])
            .unwrap();
            assert!(
                bad_json.validate().is_err(),
                "Expected invalid json path '{invalid_json}' to fail validate()"
            );
        }
    }
}
