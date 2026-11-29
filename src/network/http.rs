#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired into CertSearch in Wave 4 and TldExpander in Wave 5"
    )
)]

use std::{fmt::Write as _, sync::LazyLock, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Method, Request, StatusCode, Uri, header::USER_AGENT};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use thiserror::Error;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_BODY_BYTES: usize = 50 * 1024 * 1024;

static HTTPS_CLIENT: LazyLock<Client<HttpsConnector<HttpConnector>, Empty<Bytes>>> =
    LazyLock::new(|| {
        let mut http = HttpConnector::new();
        // Required so wrap_connector accepts https:// URIs instead of rejecting non-HTTP schemes.
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));

        let https = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_only()
            .enable_http1()
            .wrap_connector(http);

        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(https)
    });

#[derive(Error, Debug)]
pub enum HttpError {
    #[error("Invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("HTTPS request timed out after {0:.1?}")]
    Timeout(Duration),

    #[error("HTTPS transport error: {0}")]
    Transport(String),

    #[error("HTTP status error: {0}")]
    Status(StatusCode),

    #[error("Failed to read HTTP response body: {0}")]
    Body(String),
}

pub async fn get_bytes(url: &str) -> Result<Bytes, HttpError> {
    get_bytes_with_limit(url, DEFAULT_MAX_BODY_BYTES).await
}

pub async fn get_bytes_with_limit(url: &str, max_body_bytes: usize) -> Result<Bytes, HttpError> {
    let uri: Uri = url.parse().map_err(|e| HttpError::InvalidUrl {
        url: url.to_string(),
        reason: format!("{e}"),
    })?;

    if uri.scheme_str() != Some("https") {
        return Err(HttpError::InvalidUrl {
            url: url.to_string(),
            reason: "only https:// URLs are permitted".to_string(),
        });
    }

    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(USER_AGENT, concat!("reccedns/", env!("CARGO_PKG_VERSION")))
        .body(Empty::<Bytes>::new())
        .map_err(|e| HttpError::Transport(e.to_string()))?;

    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let response = HTTPS_CLIENT
            .request(request)
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;

        let status = response.status();
        if !status.is_success() {
            return Err(HttpError::Status(status));
        }

        Limited::new(response.into_body(), max_body_bytes)
            .collect()
            .await
            .map_err(|e| HttpError::Body(e.to_string()))
            .map(http_body_util::Collected::to_bytes)
    })
    .await
    .map_err(|_| HttpError::Timeout(REQUEST_TIMEOUT))?
}

#[must_use]
pub fn encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());

    for &byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(
                encoded,
                "%{}{}",
                char::from(HEX[usize::from(byte >> 4)]),
                char::from(HEX[usize::from(byte & 0x0F)])
            );
        }
    }

    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_query_component_unreserved() {
        assert_eq!(
            encode_query_component("sub-1.example_test~2"),
            "sub-1.example_test~2"
        );
    }

    #[test]
    fn test_encode_query_component_escapes_special_chars() {
        assert_eq!(
            encode_query_component("a&b=c#d?e f%g+ü"),
            "a%26b%3Dc%23d%3Fe%20f%25g%2B%C3%BC"
        );
    }

    #[tokio::test]
    async fn test_get_bytes_rejects_plaintext_http_and_invalid_uri() {
        let _ = LazyLock::force(&HTTPS_CLIENT);

        let plaintext = get_bytes("http://example.com").await;
        assert!(matches!(plaintext, Err(HttpError::InvalidUrl { .. })));

        let invalid = get_bytes("not a url").await;
        assert!(matches!(invalid, Err(HttpError::InvalidUrl { .. })));
    }
}
