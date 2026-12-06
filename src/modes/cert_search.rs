use std::{collections::HashSet, time::Duration};

use anyhow::Result;
use colored::Colorize;
use hyper::StatusCode;
use serde_json::Value;
use thiserror::Error;

use crate::{
    io::{
        cli::{self, CommandArgs},
        json::RecceOutput,
        logger,
    },
    log_error, log_success,
    network::http::{self, HttpError},
};

const CRTSH_URL: &str = "https://crt.sh/json?q=";

#[derive(Error, Debug)]
pub enum SearchError {
    #[error("HTTP request failed: {0}")]
    HttpRequestError(String),

    #[error("Received non-success status code: {0}")]
    NonSuccessStatus(StatusCode),

    #[error("Failed to parse JSON response: {0}")]
    JsonParseError(#[from] serde_json::Error),

    #[error("Received empty JSON data")]
    EmptyJsonData,
}

pub async fn search_certificates(cmd_args: &CommandArgs) -> Result<()> {
    if !cmd_args.quiet {
        let clean_target = logger::sanitize_terminal(&cmd_args.target);
        println!(
            "Searching subdomain certificates for target domain: {}\n",
            clean_target.as_ref().bold().bright_blue()
        );
    }

    let mut results_output = cmd_args
        .json
        .as_ref()
        .map(|_| RecceOutput::new(cmd_args.target.clone()));
    let target_domain = cmd_args.target.as_str();
    let max_retries = if cmd_args.no_retry { 1 } else { 3 };

    for attempt in 1..=max_retries {
        let spinner = (!cmd_args.quiet).then(|| {
            let sp = cli::setup_basic_spinner();
            sp.set_message("Searching...");
            sp
        });

        match get_results_json(target_domain).await {
            Ok(data) => {
                if let Some(sp) = &spinner {
                    sp.set_message("Processing...");
                }
                let mut subdomains: Vec<String> =
                    get_subdomains(&data, target_domain)?.into_iter().collect();
                subdomains.sort_unstable();
                if let Some(sp) = spinner {
                    sp.finish_and_clear();
                }

                if !cmd_args.quiet {
                    let clean_target = logger::sanitize_terminal(target_domain);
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
                        output.add_result(format!("{subdomain}.{target_domain}"), vec![]);
                    }
                }

                if let (Some(output), Some(json_path)) = (results_output, &cmd_args.json) {
                    output
                        .write_to_file_async(json_path, cmd_args.quiet)
                        .await?;
                }
                break;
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
                    if !cmd_args.quiet {
                        log_error!(format!(
                            "Attempt {attempt}/{max_retries} failed: {error}. Retrying..."
                        ));
                    }
                    tokio::time::sleep(Duration::from_secs(attempt + 1)).await;
                } else {
                    if !cmd_args.quiet {
                        log_error!(format!("Attempt {attempt}/{max_retries} failed: {error}."));
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn get_results_json(target_domain: &str) -> Result<Value, SearchError> {
    let url = format!("{CRTSH_URL}{}", http::encode_query_component(target_domain));
    let body_bytes = http::get_bytes(&url).await.map_err(|err| match err {
        HttpError::Status(status) => SearchError::NonSuccessStatus(status),
        other => SearchError::HttpRequestError(other.to_string()),
    })?;

    let json: Value = serde_json::from_slice(&body_bytes).map_err(SearchError::JsonParseError)?;

    if json.as_array().is_none_or(Vec::is_empty) {
        return Err(SearchError::EmptyJsonData);
    }

    Ok(json)
}

fn extract_subdomain_prefix(raw_name: &str, target_clean: &str, suffix: &str) -> Option<String> {
    let normalized = raw_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let stripped = normalized.strip_prefix("*.").unwrap_or(&normalized);
    if stripped == target_clean {
        return None;
    }

    let prefix = stripped.strip_suffix(suffix)?;
    if prefix.is_empty() || prefix.starts_with('.') || prefix.ends_with('.') || prefix.contains('*')
    {
        return None;
    }

    Some(prefix.to_string())
}

fn get_subdomains(json: &Value, target_domain: &str) -> Result<HashSet<String>> {
    let entries = json
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Expected a JSON array"))?;

    let target_clean = target_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{target_clean}");
    let mut names = HashSet::new();

    for entry in entries {
        let common_name = entry.get("common_name").and_then(Value::as_str);
        let name_value_lines = entry
            .get("name_value")
            .and_then(Value::as_str)
            .into_iter()
            .flat_map(str::lines);

        for candidate in common_name.into_iter().chain(name_value_lines) {
            if let Some(prefix) = extract_subdomain_prefix(candidate, &target_clean, &suffix) {
                names.insert(prefix);
            }
        }
    }

    Ok(names)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn test_get_subdomains_with_valid_json() {
        let sample_json = json!([
            {"common_name": "sub1.example.com"},
            {"common_name": "sub2.example.com"},
            {"common_name": "example.com"}
        ]);

        let target_domain = "example.com";
        let subdomains = get_subdomains(&sample_json, target_domain).unwrap();

        let expected: HashSet<String> = ["sub1", "sub2"].into_iter().map(str::to_string).collect();
        assert_eq!(subdomains, expected);
    }

    #[test]
    fn test_get_subdomains_handles_nested_wildcards_sans_and_unrelated() {
        let sample_json = json!([
            {
                "common_name": "*.dev.EXAMPLE.COM.",
                "name_value": "a.b.example.com\n*.example.com\nbadexample.com\napi.other.org\n  WWW.example.com  "
            },
            {
                "name_value": "api.staging.example.com\n.broken.example.com"
            }
        ]);

        let subdomains = get_subdomains(&sample_json, "example.com").unwrap();
        let expected: HashSet<String> = ["dev", "a.b", "www", "api.staging"]
            .into_iter()
            .map(str::to_string)
            .collect();

        assert_eq!(subdomains, expected);
    }

    #[test]
    fn test_get_subdomains_with_invalid_json() {
        let invalid_json = Value::String("invalid".to_string());
        let result = get_subdomains(&invalid_json, "example.com");
        assert!(result.is_err());
    }

    #[test]
    fn test_get_subdomains_with_empty_json() {
        let sample_json = json!([]);
        let result = get_subdomains(&sample_json, "example.com");

        assert!(result.unwrap().is_empty());
    }
}
