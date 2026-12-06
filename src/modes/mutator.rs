use std::{
    collections::HashSet,
    fs::File,
    io::{self, BufRead},
};

use anyhow::Result;

const MAX_MUTATIONS_PER_BASE: usize = 4096;

#[derive(Debug, Clone)]
pub struct MutationEngine {
    rules: Vec<String>,
    words: Vec<String>,
}

fn load_lines(path: &str) -> Result<Vec<String>> {
    let file = File::open(path)?;
    let mut lines = Vec::new();
    for line in io::BufReader::new(file).lines() {
        let line = line?;
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            lines.push(trimmed.to_string());
        }
    }
    Ok(lines)
}

fn is_valid_mutated_subdomain(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate.len() <= 253
        && candidate
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
}

impl MutationEngine {
    pub fn new(rules_path: Option<&String>, words_path: Option<&String>) -> Result<Self> {
        let rules = if let Some(path) = rules_path {
            load_lines(path)?
        } else {
            vec![
                "[sub]-[word]".to_string(),
                "[word]-[sub]".to_string(),
                "[sub][word]".to_string(),
                "[word][sub]".to_string(),
            ]
        };

        let words = if let Some(path) = words_path {
            load_lines(path)?
        } else {
            vec![
                "dev".to_string(),
                "staging".to_string(),
                "prod".to_string(),
                "test".to_string(),
                "api".to_string(),
                "v1".to_string(),
                "v2".to_string(),
            ]
        };

        Ok(Self { rules, words })
    }

    /// Mutates a base subdomain, returning unique valid permutations.
    #[must_use]
    pub fn mutate(&self, base: &str) -> Vec<String> {
        let capacity = self
            .rules
            .iter()
            .fold(0usize, |acc, rule| {
                let inc = if rule.contains("[word]") {
                    self.words.len()
                } else {
                    1
                };
                acc.saturating_add(inc)
            })
            .min(MAX_MUTATIONS_PER_BASE);
        let mut results = Vec::with_capacity(capacity);
        let mut seen = HashSet::with_capacity(capacity);

        for rule in &self.rules {
            if results.len() >= MAX_MUTATIONS_PER_BASE {
                break;
            }
            let sub_applied = rule.replace("[sub]", base);
            if rule.contains("[word]") {
                for word in &self.words {
                    if results.len() >= MAX_MUTATIONS_PER_BASE {
                        break;
                    }
                    let mutated = sub_applied.replace("[word]", word);
                    if is_valid_mutated_subdomain(&mutated) && seen.insert(mutated.clone()) {
                        results.push(mutated);
                    }
                }
            } else if is_valid_mutated_subdomain(&sub_applied) && seen.insert(sub_applied.clone()) {
                results.push(sub_applied);
            }
        }

        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempFileCleanup(std::path::PathBuf);
    impl Drop for TempFileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn test_default_mutations_and_deduplication() {
        let engine = MutationEngine::new(None, None).unwrap();
        // `"api"` appears in default words, so `[sub]-[word]`/`[word]-[sub]` and `[sub][word]`/`[word][sub]`
        // deduplicate `"api-api"` and `"apiapi"`, yielding 26 unique entries instead of 28.
        let api_out = engine.mutate("api");
        assert!(api_out.iter().any(|i| i == "api-dev"));
        assert!(api_out.iter().any(|i| i == "dev-api"));
        assert!(api_out.iter().any(|i| i == "apidev"));
        assert!(api_out.iter().any(|i| i == "devapi"));
        assert_eq!(api_out.len(), 26);

        assert_eq!(engine.mutate("edge").len(), 28);
    }

    #[test]
    fn test_rule_without_word_placeholder_runs_once_and_filters_long_labels() {
        let engine = MutationEngine {
            rules: vec![
                "internal-[sub]".to_string(),
                "[sub]-[word]".to_string(),
                "-[sub]".to_string(),
            ],
            words: vec!["ok".to_string(), "x".repeat(65)],
        };

        // `..api` via invalid empty label or >63-byte label must be dropped
        let out = engine.mutate("api");
        assert!(out.iter().any(|i| i == "internal-api"));
        assert!(out.iter().any(|i| i == "api-ok"));
        assert!(out.iter().all(|s| s.len() <= 63));
        assert_eq!(out.len(), 3); // internal-api, api-ok, -api

        let long_base = "a".repeat(60);
        let filtered = engine.mutate(&long_base);
        // `internal-<60>` is 69 chars (> 63) so only `<60>-ok` (63) and `-<60>` (61) remain.
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn test_load_lines_strips_comments_and_blanks() {
        let path =
            std::env::temp_dir().join(format!("reccedns_mutator_{}.txt", rand::random::<u32>()));
        let _cleanup = TempFileCleanup(path.clone());
        std::fs::write(&path, "# header\n\n  [sub]-edge  \n# trailing\ndev\n").unwrap();

        let loaded = load_lines(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded, vec!["[sub]-edge", "dev"]);
    }
}
