use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, LengthLimitError, Limited};
use hyper::{
    Method, Request, StatusCode, Uri,
    header::{CONTENT_LENGTH, USER_AGENT},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{self, Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};
use thiserror::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_POOL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IDLE_PER_HOST: usize = 4;
const DEFAULT_MAX_BODY_BYTES: usize = 50 * 1024 * 1024;

fn build_https_client() -> Result<Client<HttpsConnector<HttpConnector>, Empty<Bytes>>, HttpError> {
    let mut http = HttpConnector::new();
    // Required so wrap_connector accepts https:// URIs instead of rejecting non-HTTP schemes.
    http.enforce_http(false);
    http.set_connect_timeout(Some(CONNECT_TIMEOUT));

    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
        .map_err(HttpError::TlsConfig)?
        .https_only()
        .enable_http1()
        .wrap_connector(http);

    Ok(Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(IDLE_POOL_TIMEOUT)
        .pool_max_idle_per_host(MAX_IDLE_PER_HOST)
        .build(https))
}

#[derive(Error, Debug)]
pub enum HttpError {
    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("failed to configure TLS: {0}")]
    TlsConfig(#[source] rustls::Error),

    #[error("failed to build HTTP request: {0}")]
    BuildRequest(#[source] hyper::http::Error),

    #[error("HTTPS request timed out after {0:.1?}")]
    Timeout(Duration),

    #[error("HTTPS transport error: {0}")]
    Transport(#[source] legacy::Error),

    #[error("HTTP status error: {0}")]
    Status(StatusCode),

    #[error("HTTP response body exceeded limit of {limit} bytes")]
    BodyTooLarge { limit: usize },

    #[error("failed to read HTTP response body: {0}")]
    Body(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl HttpError {
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout(_) | Self::Transport(_) | Self::Body(_) => true,
            Self::Status(status) => {
                matches!(status.as_u16(), 408 | 429 | 500..=599)
            }
            Self::InvalidUrl { .. }
            | Self::TlsConfig(_)
            | Self::BuildRequest(_)
            | Self::BodyTooLarge { .. } => false,
        }
    }
}

pub async fn get_bytes(url: &str) -> Result<Bytes, HttpError> {
    get_bytes_with_limit(url, DEFAULT_MAX_BODY_BYTES).await
}

async fn get_bytes_with_limit(url: &str, max_body_bytes: usize) -> Result<Bytes, HttpError> {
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
    if uri.authority().is_none() {
        return Err(HttpError::InvalidUrl {
            url: url.to_string(),
            reason: "URL must include a host".to_string(),
        });
    }

    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(USER_AGENT, concat!("reccedns/", env!("CARGO_PKG_VERSION")))
        .body(Empty::<Bytes>::new())
        .map_err(HttpError::BuildRequest)?;

    let client = build_https_client()?;

    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let response = client
            .request(request)
            .await
            .map_err(HttpError::Transport)?;

        let status = response.status();
        if !status.is_success() {
            return Err(HttpError::Status(status));
        }

        if let Some(len_header) = response.headers().get(CONTENT_LENGTH)
            && let Ok(len_str) = len_header.to_str()
            && let Ok(content_len) = len_str.trim().parse::<usize>()
            && content_len > max_body_bytes
        {
            return Err(HttpError::BodyTooLarge {
                limit: max_body_bytes,
            });
        }

        Limited::new(response.into_body(), max_body_bytes)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<LengthLimitError>() {
                    HttpError::BodyTooLarge {
                        limit: max_body_bytes,
                    }
                } else {
                    HttpError::Body(e)
                }
            })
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
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0F)]));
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
        let plaintext = get_bytes("http://example.com").await;
        assert!(matches!(plaintext, Err(HttpError::InvalidUrl { .. })));

        let invalid = get_bytes("not a url").await;
        assert!(matches!(invalid, Err(HttpError::InvalidUrl { .. })));

        let no_host = get_bytes("https:///path").await;
        assert!(matches!(no_host, Err(HttpError::InvalidUrl { .. })));
    }

    #[test]
    fn test_http_error_retryability() {
        assert!(
            !HttpError::InvalidUrl {
                url: "http://x".to_string(),
                reason: "bad".to_string(),
            }
            .is_retryable()
        );
        assert!(!HttpError::BodyTooLarge { limit: 1024 }.is_retryable());
        assert!(!HttpError::Status(StatusCode::BAD_REQUEST).is_retryable());
        assert!(!HttpError::Status(StatusCode::FORBIDDEN).is_retryable());
        assert!(!HttpError::Status(StatusCode::NOT_FOUND).is_retryable());

        assert!(HttpError::Status(StatusCode::REQUEST_TIMEOUT).is_retryable());
        assert!(HttpError::Status(StatusCode::TOO_MANY_REQUESTS).is_retryable());
        assert!(HttpError::Status(StatusCode::INTERNAL_SERVER_ERROR).is_retryable());
        assert!(HttpError::Status(StatusCode::BAD_GATEWAY).is_retryable());
        assert!(HttpError::Status(StatusCode::SERVICE_UNAVAILABLE).is_retryable());
        assert!(HttpError::Timeout(Duration::from_secs(1)).is_retryable());
    }
}
