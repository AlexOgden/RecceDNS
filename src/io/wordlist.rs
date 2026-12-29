use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::iter::FusedIterator;
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_FQDN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

#[derive(Error, Debug)]
pub enum Error {
    #[error("wordlist file not found: {}", .0.display())]
    FileNotFound(PathBuf),

    #[error("path is not a regular file: {}", .0.display())]
    NotRegularFile(PathBuf),

    #[error("error reading file '{}': {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

#[derive(Debug)]
pub struct WordlistStream {
    reader: BufReader<File>,
    file_path: PathBuf,
    buf: String,
    done: bool,
}

fn is_valid_wordlist_entry(entry: &str) -> bool {
    !entry.is_empty()
        && entry.len() <= MAX_FQDN_LEN
        && entry
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= MAX_LABEL_LEN)
}

impl Iterator for WordlistStream {
    type Item = Result<String, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        loop {
            self.buf.clear();
            match self.reader.read_line(&mut self.buf) {
                Ok(0) => {
                    self.done = true;
                    return None;
                }
                Ok(_) => {
                    let sanitized = self.buf.trim_start_matches('\u{FEFF}').trim();
                    if is_valid_wordlist_entry(sanitized) {
                        return Some(Ok(sanitized.to_string()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(Error::Read {
                        path: self.file_path.clone(),
                        source: e,
                    }));
                }
            }
        }
    }
}

impl FusedIterator for WordlistStream {}

fn open_regular_file(file_path_ref: &Path) -> Result<File, Error> {
    let pre_meta = std::fs::metadata(file_path_ref).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::FileNotFound(file_path_ref.to_path_buf()),
        _ => Error::Read {
            path: file_path_ref.to_path_buf(),
            source: e,
        },
    })?;
    if !pre_meta.is_file() {
        return Err(Error::NotRegularFile(file_path_ref.to_path_buf()));
    }

    let file = File::open(file_path_ref).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::FileNotFound(file_path_ref.to_path_buf()),
        _ => Error::Read {
            path: file_path_ref.to_path_buf(),
            source: e,
        },
    })?;
    let meta = file.metadata().map_err(|e| Error::Read {
        path: file_path_ref.to_path_buf(),
        source: e,
    })?;
    if !meta.is_file() {
        return Err(Error::NotRegularFile(file_path_ref.to_path_buf()));
    }
    Ok(file)
}

/// Open a wordlist for streaming without loading the entire file into memory.
pub fn stream_subdomain_list<P: AsRef<Path>>(file_path: P) -> Result<WordlistStream, Error> {
    let file_path_ref = file_path.as_ref();
    let file = open_regular_file(file_path_ref)?;

    let reader = BufReader::with_capacity(64 * 1024, file);
    Ok(WordlistStream {
        reader,
        file_path: file_path_ref.to_path_buf(),
        buf: String::with_capacity(128),
        done: false,
    })
}

/// Read all subdomains from a wordlist into a Vec, sanitizing whitespace and CRLF line endings.
#[cfg(test)]
pub fn read_subdomain_list<P: AsRef<Path>>(file_path: P) -> Result<Vec<String>, Error> {
    stream_subdomain_list(file_path)?.collect()
}

/// Read raw lines from a regular file without domain-label filtering.
pub fn read_raw_lines<P: AsRef<Path>>(file_path: P) -> Result<Vec<String>, Error> {
    let file_path_ref = file_path.as_ref();
    let file = open_regular_file(file_path_ref)?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    reader
        .lines()
        .map(|res| {
            res.map_err(|e| Error::Read {
                path: file_path_ref.to_path_buf(),
                source: e,
            })
        })
        .collect()
}

/// Fast line counter using an 8KB buffer without allocating strings.
pub fn count_lines<P: AsRef<Path>>(file_path: P) -> Result<u64, Error> {
    let file_path_ref = file_path.as_ref();
    let mut file = open_regular_file(file_path_ref)?;

    let mut buf = [0u8; 8 * 1024];
    let mut count = 0u64;
    let mut last_byte = b'\n';
    let mut has_bytes = false;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(Error::Read {
                    path: file_path_ref.to_path_buf(),
                    source: e,
                });
            }
        };
        has_bytes = true;
        for &b in &buf[..n] {
            if b == b'\n' {
                count += 1;
            }
        }
        last_byte = buf[n - 1];
    }
    if has_bytes && last_byte != b'\n' {
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_sanitizes_crlf_and_whitespace() {
        let dir = std::env::temp_dir();
        let test_file = dir.join("test_reccedns_wordlist_crlf.txt");
        {
            let mut f = File::create(&test_file).unwrap();
            f.write_all(b"\xEF\xBB\xBFadmin\r\napi\r\n\r\n  portal  \r\n")
                .unwrap();
            // A single label > 63 chars that should be filtered out
            f.write_all(b"a".repeat(64).as_slice()).unwrap();
            f.write_all(b"\r\nwww\n").unwrap();
        }

        let words = read_subdomain_list(&test_file).unwrap();
        assert_eq!(words, vec!["admin", "api", "portal", "www"]);

        let count = count_lines(&test_file).unwrap();
        assert!(count >= 4);

        let _ = std::fs::remove_file(test_file);
    }

    #[test]
    fn test_count_lines_single_line_no_newline() {
        let dir = std::env::temp_dir();
        let test_file = dir.join(format!(
            "test_reccedns_count_lines_single_{}.txt",
            rand::random::<u64>()
        ));
        {
            let mut f = File::create(&test_file).unwrap();
            f.write_all(b"admin").unwrap();
        }

        let count = count_lines(&test_file).unwrap();
        let _ = std::fs::remove_file(&test_file);
        assert_eq!(count, 1);
    }

    #[test]
    fn test_count_lines_empty_file() {
        let dir = std::env::temp_dir();
        let test_file = dir.join(format!(
            "test_reccedns_count_lines_empty_{}.txt",
            rand::random::<u64>()
        ));
        {
            let _f = File::create(&test_file).unwrap();
        }

        let count = count_lines(&test_file).unwrap();
        let _ = std::fs::remove_file(&test_file);
        assert_eq!(count, 0);
    }

    #[test]
    fn test_rejects_directory_and_preserves_multilabel_entry() {
        use std::error::Error as _;

        assert!(matches!(
            stream_subdomain_list(std::env::temp_dir()),
            Err(Error::NotRegularFile(_))
        ));
        assert!(matches!(
            count_lines(std::env::temp_dir()),
            Err(Error::NotRegularFile(_))
        ));

        let invalid_utf8 = std::env::temp_dir().join(format!(
            "test_reccedns_bad_utf8_{}.txt",
            rand::random::<u64>()
        ));
        std::fs::write(&invalid_utf8, [0xFF, 0xFE, b'\n']).unwrap();
        let read_err = read_raw_lines(&invalid_utf8).unwrap_err();
        let _ = std::fs::remove_file(&invalid_utf8);
        assert!(matches!(read_err, Error::Read { .. }));
        assert!(read_err.source().is_some());

        let path = std::env::temp_dir().join(format!(
            "test_reccedns_multilabel_{}.txt",
            rand::random::<u64>()
        ));
        let multi = format!("{}.{}", "a".repeat(40), "b".repeat(40));
        assert!(multi.len() > 63);
        std::fs::write(&path, format!("{multi}\n")).unwrap();

        let loaded = read_subdomain_list(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded, vec![multi]);
    }
}
