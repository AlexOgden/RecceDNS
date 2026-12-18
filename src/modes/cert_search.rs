use std::{collections::HashSet, num::NonZeroU64, time::Duration};

use anyhow::Result;
use colored::Colorize;
use serde::Deserialize;
use thiserror::Error;

use crate::{
    io::{
        cli::{self, CommandArgs},
        json::RecceOutput,
        logger,
        validation::is_valid_domain_label,
    },
    log_error, log_success,
    network::http::{self, HttpError},
};

const CRTSH_URL: &str = "https://crt.sh/json?q=";
const MAX_FQDN_LEN: usize = 253;

#[derive(Debug, Deserialize)]
struct CrtEntry {
    common_name: Option<String>,
    name_value: Option<String>,
}

#[derive(Error, Debug)]
pub enum SearchError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] HttpError),

    #[error("failed to parse JSON response: {0}")]
    JsonParse(#[from] serde_json::Error),

    #[error("JSON parse task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
}

impl SearchError {
    const fn is_retryable(&self) -> bool {
        match self {
            Self::Http(err) => err.is_retryable(),
            Self::JsonParse(_) | Self::TaskJoin(_) => false,
        }
    }
}

pub async fn search_certificates(cmd_args: &CommandArgs) -> Result<()> {
    let target_clean = cmd_args
        .target
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if !cmd_args.quiet {
        let clean_target = logger::sanitize_terminal(&target_clean);
        println!(
            "Searching subdomain certificates for target domain: {}\n",
            clean_target.as_ref().bold().bright_blue()
        );
    }

    let mut results_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(target_clean.clone()));
    let max_attempts = if cmd_args.no_retry {
        NonZeroU64::MIN
    } else {
        const { NonZeroU64::new(3).expect("3 is non-zero") }
    };

    let entries = fetch_entries_with_retries(cmd_args, &target_clean, max_attempts).await?;
    let target_for_extract = target_clean.clone();
    let subdomains: Vec<String> = tokio::task::spawn_blocking(move || {
        let mut names: Vec<String> = get_subdomains(&entries, &target_for_extract)
            .into_iter()
            .collect();
        names.sort_unstable();
        names
    })
    .await
    .map_err(|e| anyhow::anyhow!("Subdomain extraction task failed: {e}"))?;

    if !cmd_args.quiet {
        let clean_target = logger::sanitize_terminal(&target_clean);
        for subdomain in &subdomains {
            let clean_sub = logger::sanitize_terminal(subdomain);
            log_success!(format!(
                "{}.{}",
                clean_sub.as_ref().cyan().bold(),
                clean_target.as_ref().blue().italic()
            ));
        }
        log_success!(
            format!(
                "Found {} subdomains for target domain: {}",
                subdomains.len(),
                clean_target
            ),
            true
        );
    }

    if let Some(output) = &mut results_output {
        for subdomain in &subdomains {
            output.add_result(format!("{subdomain}.{target_clean}"), vec![]);
        }
    }

    if let (Some(output), Some(json_path)) = (results_output, &cmd_args.json) {
        output
            .write_to_file_async(json_path, cmd_args.quiet)
            .await?;
    }

    Ok(())
}

async fn fetch_entries_with_retries(
    cmd_args: &CommandArgs,
    target_clean: &str,
    max_attempts: NonZeroU64,
) -> Result<Vec<CrtEntry>> {
    let max_attempts = max_attempts.get();
    let mut attempt = 1u64;
    loop {
        let spinner = (!cmd_args.quiet).then(|| {
            let sp = cli::setup_basic_spinner();
            sp.set_message("Searching...");
            sp
        });

        match get_results_entries(target_clean).await {
            Ok(entries) => {
                if let Some(sp) = spinner {
                    sp.finish_and_clear();
                }
                return Ok(entries);
            }
            Err(error) => {
                if let Some(sp) = spinner {
                    sp.finish_and_clear();
                }
                let retryable = attempt < max_attempts && error.is_retryable();
                if retryable {
                    if !cmd_args.quiet && !cmd_args.no_print_errors {
                        let err_text = error.to_string();
                        log_error!(format!(
                            "Attempt {attempt}/{max_attempts} failed: {}. Retrying...",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    tokio::time::sleep(Duration::from_secs(attempt + 1)).await;
                    attempt += 1;
                } else {
                    if !cmd_args.quiet && !cmd_args.no_print_errors {
                        let err_text = error.to_string();
                        log_error!(format!(
                            "Attempt {attempt}/{max_attempts} failed: {}.",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    return Err(error.into());
                }
            }
        }
    }
}

async fn get_results_entries(target_domain: &str) -> Result<Vec<CrtEntry>, SearchError> {
    let url = format!("{CRTSH_URL}{}", http::encode_query_component(target_domain));
    let body_bytes = http::get_bytes(&url).await?;

    tokio::task::spawn_blocking(move || serde_json::from_slice(&body_bytes))
        .await?
        .map_err(SearchError::JsonParse)
}

fn extract_subdomain_prefix<'a>(raw_name: &'a str, suffix: &str) -> Option<&'a str> {
    let trimmed = raw_name.trim().trim_end_matches('.');
    let stripped = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if stripped.len() <= suffix.len() {
        return None;
    }

    let split_idx = stripped.len() - suffix.len();
    let (prefix, tail) = stripped.split_at(split_idx);
    if !tail.eq_ignore_ascii_case(suffix) {
        return None;
    }

    if prefix.is_empty()
        || prefix.len().saturating_add(suffix.len()) > MAX_FQDN_LEN
        || !prefix.split('.').all(is_valid_domain_label)
    {
        return None;
    }

    Some(prefix)
}

fn get_subdomains(entries: &[CrtEntry], target_domain: &str) -> HashSet<String> {
    let target_clean = target_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{target_clean}");
    let mut names = HashSet::new();
    let mut scratch = String::with_capacity(64);

    for entry in entries {
        let common_name = entry.common_name.as_deref();
        let name_value_lines = entry.name_value.as_deref().into_iter().flat_map(str::lines);

        for candidate in common_name.into_iter().chain(name_value_lines) {
            if let Some(prefix) = extract_subdomain_prefix(candidate, &suffix) {
                scratch.clear();
                scratch.push_str(prefix);
                scratch.make_ascii_lowercase();
                if !names.contains(scratch.as_str()) {
                    names.insert(scratch.clone());
                }
            }
        }
    }

    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_subdomains_with_valid_json() {
        let sample = br#"[
            {"common_name": "sub1.example.com"},
            {"common_name": "sub2.example.com"},
            {"common_name": "example.com"}
        ]"#;
        let entries: Vec<CrtEntry> = serde_json::from_slice(sample).unwrap();
        let subdomains = get_subdomains(&entries, "example.com.");

        let expected: HashSet<String> = ["sub1", "sub2"].into_iter().map(str::to_string).collect();
        assert_eq!(subdomains, expected);
    }

    #[test]
    fn test_get_subdomains_handles_nested_wildcards_sans_and_rejects_invalid_labels() {
        let sample = br#"[
            {
                "common_name": "*.dev.EXAMPLE.COM.",
                "name_value": "a.b.example.com\n*.example.com\nbadexample.com\napi.other.org\n  WWW.example.com  "
            },
            {
                "name_value": "api.staging.example.com\n.broken.example.com\na..b.example.com\nadmin@mail.example.com\nfoo bar.example.com"
            }
        ]"#;
        let entries: Vec<CrtEntry> = serde_json::from_slice(sample).unwrap();

        let subdomains = get_subdomains(&entries, "example.com");
        let expected: HashSet<String> = ["dev", "a.b", "www", "api.staging"]
            .into_iter()
            .map(str::to_string)
            .collect();

        assert_eq!(subdomains, expected);
    }

    #[test]
    fn test_get_subdomains_with_invalid_and_empty_json() {
        assert!(serde_json::from_slice::<Vec<CrtEntry>>(br#""invalid""#).is_err());

        let entries: Vec<CrtEntry> = serde_json::from_slice(b"[]").unwrap();
        assert!(get_subdomains(&entries, "example.com").is_empty());
    }

    #[test]
    fn test_search_error_retryability_and_source_chain() {
        use hyper::StatusCode;
        use std::error::Error as _;

        let not_found = SearchError::Http(HttpError::Status(StatusCode::NOT_FOUND));
        assert!(!not_found.is_retryable());
        assert!(not_found.source().is_some());

        let too_large = SearchError::Http(HttpError::BodyTooLarge { limit: 50 });
        assert!(!too_large.is_retryable());

        let json_err =
            SearchError::JsonParse(serde_json::from_slice::<Vec<CrtEntry>>(b"{").unwrap_err());
        assert!(!json_err.is_retryable());
        assert!(json_err.source().is_some());

        let rate_limited = SearchError::Http(HttpError::Status(StatusCode::TOO_MANY_REQUESTS));
        assert!(rate_limited.is_retryable());

        let unavailable = SearchError::Http(HttpError::Status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(unavailable.is_retryable());

        let timed_out = SearchError::Http(HttpError::Timeout(Duration::from_secs(5)));
        assert!(timed_out.is_retryable());
    }
}
