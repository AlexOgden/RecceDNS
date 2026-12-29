use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{dns::protocol::ResourceRecord, log_info};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecceOutput {
    pub target: String,
    pub results: Vec<RecceResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecceResult {
    pub domain: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<ResourceRecord>,
}

fn resolve_json_path(path: &Path) -> PathBuf {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        path.to_path_buf()
    } else {
        let mut os = path.as_os_str().to_os_string();
        os.push(".json");
        PathBuf::from(os)
    }
}

fn write_json<T: Serialize>(data: &T, output_file: &Path, quiet: bool) -> Result<PathBuf> {
    let resolved = resolve_json_path(output_file);
    let bytes = serde_json::to_vec_pretty(data)?;

    let parent = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".reccedns_{}_{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&bytes)?;
        file.flush()?;
        std::fs::rename(&tmp_path, &resolved)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }

    if !quiet {
        log_info!(format!("JSON output written to: {}", resolved.display()));
    }

    Ok(resolved)
}

impl RecceOutput {
    #[must_use]
    pub const fn new(target: String) -> Self {
        Self {
            target,
            results: Vec::new(),
        }
    }

    pub fn add_result(&mut self, domain: String, records: Vec<ResourceRecord>) {
        self.results.push(RecceResult { domain, records });
    }

    pub async fn write_to_file_async(
        self,
        output_file: impl AsRef<Path>,
        quiet: bool,
    ) -> Result<()> {
        let path = output_file.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || write_json(&self, &path, quiet))
            .await
            .context("JSON write task failed")??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn test_write_to_file_appends_json_extension() {
        let base_path =
            std::env::temp_dir().join(format!("reccedns_json_sync_{}", rand::random::<u32>()));
        let expected_path = base_path.with_extension("json");
        let _cleanup = FileCleanup(expected_path.clone());

        let mut output = RecceOutput::new("example.com".to_string());
        output.add_result("www.example.com".to_string(), vec![]);
        let written = write_json(&output, &base_path, false).unwrap();
        assert_eq!(written, expected_path);

        let contents = std::fs::read_to_string(&expected_path).unwrap();
        assert!(contents.contains("\"target\": \"example.com\""));
        assert!(contents.contains("\"domain\": \"www.example.com\""));
    }

    #[test]
    fn test_resolve_json_path_preserves_dots_in_stem() {
        let dotted = Path::new("scan.v1");
        assert_eq!(resolve_json_path(dotted), PathBuf::from("scan.v1.json"));

        let already = Path::new("scan.v1.JSON");
        assert_eq!(resolve_json_path(already), PathBuf::from("scan.v1.JSON"));
    }

    #[tokio::test]
    async fn test_write_to_file_async_preserves_json_extension() {
        let path = std::env::temp_dir().join(format!(
            "reccedns_json_async_{}.JSON",
            rand::random::<u32>()
        ));
        let _cleanup = FileCleanup(path.clone());

        let mut output = RecceOutput::new("example.org".to_string());
        output.add_result("api.example.org".to_string(), vec![]);
        output.write_to_file_async(&path, true).await.unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("\"target\": \"example.org\""));
        assert!(contents.contains("\"domain\": \"api.example.org\""));
    }

    #[tokio::test]
    async fn test_write_to_file_async_overwrites_atomically() {
        let path = std::env::temp_dir().join(format!(
            "reccedns_json_overwrite_{}.json",
            rand::random::<u32>()
        ));
        let _cleanup = FileCleanup(path.clone());

        std::fs::write(&path, "stale content").unwrap();

        let mut output = RecceOutput::new("updated.example".to_string());
        output.add_result("new.updated.example".to_string(), vec![]);
        output.write_to_file_async(&path, true).await.unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(!contents.contains("stale content"));
        assert!(contents.contains("\"target\": \"updated.example\""));
    }
}
