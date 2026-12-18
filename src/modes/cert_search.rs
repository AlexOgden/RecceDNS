use std::{collections::HashSet, time::Duration};

use anyhow::Result;
use colored::Colorize;
use hyper::StatusCode;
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

#[derive(Deserialize)]
struct CrtEntry {
    common_name: Option<String>,
    name_value: Option<String>,
}

#[derive(Error, Debug)]
pub enum SearchError {
    #[error("HTTP request failed: {0}")]
    HttpRequestError(String),

    #[error("Received non-success status code: {0}")]
    NonSuccessStatus(StatusCode),

    #[error("Failed to parse JSON response: {0}")]
    JsonParseError(#[from] serde_json::Error),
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
    let max_retries = if cmd_args.no_retry { 1 } else { 3 };

    let entries = fetch_entries_with_retries(cmd_args, &target_clean, max_retries).await?;
    let mut subdomains: Vec<String> = get_subdomains(&entries, &target_clean)
        .into_iter()
        .collect();
    subdomains.sort_unstable();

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
    max_retries: u64,
) -> Result<Vec<CrtEntry>> {
    for attempt in 1..=max_retries {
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
                let retryable = attempt < max_retries
                    && matches!(
                        error,
                        SearchError::NonSuccessStatus(_) | SearchError::HttpRequestError(_)
                    );
                if retryable {
                    if !cmd_args.quiet && !cmd_args.no_print_errors {
                        let err_text = error.to_string();
                        log_error!(format!(
                            "Attempt {attempt}/{max_retries} failed: {}. Retrying...",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    tokio::time::sleep(Duration::from_secs(attempt + 1)).await;
                } else {
                    if !cmd_args.quiet && !cmd_args.no_print_errors {
                        let err_text = error.to_string();
                        log_error!(format!(
                            "Attempt {attempt}/{max_retries} failed: {}.",
                            logger::sanitize_terminal(&err_text)
                        ));
                    }
                    return Err(error.into());
                }
            }
        }
    }

    Ok(Vec::new())
}

async fn get_results_entries(target_domain: &str) -> Result<Vec<CrtEntry>, SearchError> {
    let url = format!("{CRTSH_URL}{}", http::encode_query_component(target_domain));
    let body_bytes = http::get_bytes(&url).await.map_err(|err| match err {
        HttpError::Status(status) => SearchError::NonSuccessStatus(status),
        other => SearchError::HttpRequestError(other.to_string()),
    })?;

    serde_json::from_slice(&body_bytes).map_err(SearchError::JsonParseError)
}

fn extract_subdomain_prefix(raw_name: &str, target_clean: &str, suffix: &str) -> Option<String> {
    let normalized = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let stripped = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if stripped == target_clean {
        return None;
    }

    let prefix = stripped.strip_suffix(suffix)?;
    if prefix.is_empty()
        || prefix.len().saturating_add(suffix.len()) > MAX_FQDN_LEN
        || !prefix.split('.').all(is_valid_domain_label)
    {
        return None;
    }

    Some(prefix.to_string())
}

fn get_subdomains(entries: &[CrtEntry], target_domain: &str) -> HashSet<String> {
    let target_clean = target_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{target_clean}");
    let mut names = HashSet::new();

    for entry in entries {
        let common_name = entry.common_name.as_deref();
        let name_value_lines = entry.name_value.as_deref().into_iter().flat_map(str::lines);

        for candidate in common_name.into_iter().chain(name_value_lines) {
            if let Some(prefix) = extract_subdomain_prefix(candidate, &target_clean, &suffix) {
                names.insert(prefix);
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
}
