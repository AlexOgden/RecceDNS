use anyhow::Result;
use serde::Serialize;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::dns::protocol::ResourceRecord;
use crate::log_info;

pub trait Output {
    fn write_to_file(&self, output_file: &str) -> Result<()>;
}

#[derive(Serialize)]
pub struct RecceOutput {
    pub target: String,
    pub results: Vec<RecceResult>,
}

#[derive(Serialize)]
pub struct RecceResult {
    pub domain: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<ResourceRecord>,
}

impl Output for RecceOutput {
    fn write_to_file(&self, output_file: &str) -> Result<()> {
        write_json(&self, output_file)
    }
}

fn write_json<T: Serialize>(data: &T, output_file: &str) -> Result<()> {
    let output_file = if Path::new(output_file)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        output_file.to_string()
    } else {
        format!("{output_file}.json")
    };

    let file = File::create(&output_file)?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, data)?;
    writer.flush()?;

    log_info!(format!("JSON output written to: {}", output_file));

    Ok(())
}

impl RecceOutput {
    pub const fn new(target: String) -> Self {
        Self {
            target,
            results: Vec::new(),
        }
    }

    pub fn add_result(&mut self, domain: String, records: Vec<ResourceRecord>) {
        self.results.push(RecceResult { domain, records });
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired into async mode writers in Wave 4 and Wave 5"
        )
    )]
    pub async fn write_to_file_async(self, output_file: &str) -> Result<()> {
        let path = output_file.to_owned();
        tokio::task::spawn_blocking(move || self.write_to_file(&path))
            .await
            .map_err(|e| anyhow::anyhow!("JSON write task failed: {e}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FileCleanup(std::path::PathBuf);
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
        output.write_to_file(base_path.to_str().unwrap()).unwrap();

        let contents = std::fs::read_to_string(&expected_path).unwrap();
        assert!(contents.contains("\"target\": \"example.com\""));
        assert!(contents.contains("\"domain\": \"www.example.com\""));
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
        output
            .write_to_file_async(path.to_str().unwrap())
            .await
            .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("\"target\": \"example.org\""));
        assert!(contents.contains("\"domain\": \"api.example.org\""));
    }
}
