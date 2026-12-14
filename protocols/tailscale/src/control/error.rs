//! Error types for ts2021 control-plane operations.

use std::fmt;
use std::io;

use crate::http1::Http1Error;
use crate::noise::NoiseError;

/// Errors returned by ts2021 control-plane operations.
#[derive(Debug)]
pub enum ControlError {
    /// Plain HTTP/1.1 key fetch failed.
    Http1(Http1Error),
    /// Underlying Noise transport error.
    Noise(NoiseError),
    /// HTTP/2 protocol or transport failure.
    H2(h2::Error),
    /// HTTP request/header construction failure.
    Http(http::Error),
    /// JSON serialization or deserialization failure.
    Json(serde_json::Error),
    /// Generic I/O failure.
    Io(io::Error),
    /// Control server returned no usable non-zero Noise `publicKey`.
    ServerTooOld,
    /// Control server rate-limited the request (HTTP 429 or 503).
    RateLimited {
        status: u16,
        retry_after: Option<String>,
    },
    /// Control server returned HTTP 404 for a map request (node removed).
    NodeNotFound,
    /// Unexpected non-200 HTTP status code.
    HttpStatus { status: u16, body: String },
    /// Map stream wire frame exceeded [`super::MAX_MAP_WIRE_BYTES`].
    FrameTooLarge { len: usize, limit: usize },
    /// Decompressed map frame exceeded [`super::MAX_MAP_DECOMPRESSED_BYTES`].
    DecompressedTooLarge { limit: usize },
    /// Zstd decompression failure on a map frame.
    Decompress(io::Error),
    /// Map stream ended cleanly or abruptly in the middle of a frame.
    TruncatedFrame,
    /// Non-streaming control response exceeded its configured body limit.
    ResponseBodyTooLarge,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http1(err) => write!(f, "control HTTP/1.1 error: {err}"),
            Self::Noise(err) => write!(f, "control Noise error: {err}"),
            Self::H2(err) => write!(f, "control HTTP/2 error: {err}"),
            Self::Http(err) => write!(f, "control HTTP builder error: {err}"),
            Self::Json(err) => write!(f, "control JSON error: {err}"),
            Self::Io(err) => write!(f, "control I/O error: {err}"),
            Self::ServerTooOld => f.write_str("control server too old (missing or zero publicKey)"),
            Self::RateLimited {
                status,
                retry_after: Some(after),
            } => write!(
                f,
                "control rate-limited (HTTP {status}, Retry-After: {after})"
            ),
            Self::RateLimited {
                status,
                retry_after: None,
            } => write!(f, "control rate-limited (HTTP {status})"),
            Self::NodeNotFound => f.write_str("control returned HTTP 404 (node not found)"),
            Self::HttpStatus { status, body } if body.is_empty() => {
                write!(f, "control returned unexpected HTTP {status}")
            }
            Self::HttpStatus { status, body } => {
                write!(f, "control returned unexpected HTTP {status}: {body}")
            }
            Self::FrameTooLarge { len, limit } => {
                write!(f, "map frame length {len} exceeds limit {limit}")
            }
            Self::DecompressedTooLarge { limit } => {
                write!(f, "decompressed map frame exceeds limit {limit}")
            }
            Self::Decompress(err) => write!(f, "zstd map frame decompression failed: {err}"),
            Self::TruncatedFrame => f.write_str("map response stream ended mid-frame"),
            Self::ResponseBodyTooLarge => f.write_str("control response body exceeded limit"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http1(err) => Some(err),
            Self::Noise(err) => Some(err),
            Self::H2(err) => Some(err),
            Self::Http(err) => Some(err),
            Self::Json(err) => Some(err),
            Self::Io(err) | Self::Decompress(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Http1Error> for ControlError {
    fn from(err: Http1Error) -> Self {
        Self::Http1(err)
    }
}

impl From<NoiseError> for ControlError {
    fn from(err: NoiseError) -> Self {
        Self::Noise(err)
    }
}

impl From<h2::Error> for ControlError {
    fn from(err: h2::Error) -> Self {
        Self::H2(err)
    }
}

impl From<http::Error> for ControlError {
    fn from(err: http::Error) -> Self {
        Self::Http(err)
    }
}

impl From<serde_json::Error> for ControlError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<io::Error> for ControlError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
