//! Tests for the unified response envelope (`ApiResponse`, `RawResponse`).
//!
//! Migrated from the inline `#[cfg(test)] mod tests` in
//! `crates/api/src/response.rs`.

use serde_json::json;
use zero_api::{ApiResponse, RawResponse};

// The request `id` is an opaque correlation token: the server must echo
// back whatever the client sent (string, number, or null) verbatim, with
// no numeric coercion or truncation. These guard the `Option<Value>` type
// against ever being re-tightened to a numeric type.

#[test]
fn string_id_is_echoed_verbatim() {
    let resp = ApiResponse::<()>::error_msg("code", "msg").with_id(Some(json!("znet-sink-1")));
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(v["id"], json!("znet-sink-1"));
    assert!(v["id"].is_string());
}

#[test]
fn numeric_id_is_echoed_verbatim() {
    let resp = ApiResponse::<()>::error_msg("code", "msg").with_id(Some(json!(42)));
    let v = serde_json::to_value(&resp).unwrap();
    assert_eq!(v["id"], json!(42));
    assert!(v["id"].is_number());
}

#[test]
fn null_and_absent_id_round_trip() {
    let explicit = ApiResponse::<()>::error_msg("code", "msg").with_id(Some(json!(null)));
    let v = serde_json::to_value(&explicit).unwrap();
    assert_eq!(v["id"], json!(null));

    let absent = ApiResponse::<()>::error_msg("code", "msg"); // id left None
    let v = serde_json::to_value(&absent).unwrap();
    assert!(v.get("id").is_none(), "absent id must be skipped, not null");
}

#[test]
fn raw_response_deserializes_string_id() {
    // A response echoing a client's string id must parse on the client side.
    let wire = r#"{"api_id":"zero","id":"znet-sink-1","ok":true,"result":"x"}"#;
    let r: RawResponse = serde_json::from_str(wire).unwrap();
    assert_eq!(r.id, Some(json!("znet-sink-1")));
    assert_eq!(r.version, None);
    assert!(r.ok);
}

#[test]
fn api_response_exposes_kernel_version_and_raw_response_preserves_wire_version() {
    let ok = serde_json::to_value(ApiResponse::ok("pong")).unwrap();
    assert_eq!(ok["version"], json!(zero_api::KERNEL_VERSION));
    assert!(!zero_api::KERNEL_VERSION.is_empty());

    let ok_id = serde_json::to_value(ApiResponse::ok_with_id(Some(json!(1)), "pong")).unwrap();
    assert_eq!(ok_id["version"], json!(zero_api::KERNEL_VERSION));

    let err_msg =
        serde_json::to_value(ApiResponse::<()>::error_msg("not_found", "missing")).unwrap();
    assert_eq!(err_msg["version"], json!(zero_api::KERNEL_VERSION));

    let api_err = zero_api::ApiError::new(zero_api::ApiErrorCode::NotFound, "missing");
    let from_err = serde_json::to_value(ApiResponse::<()>::from_api_error(&api_err)).unwrap();
    assert_eq!(from_err["version"], json!(zero_api::KERNEL_VERSION));

    // Remote wire version must be parsed verbatim, never inferred from client build.
    let remote_wire =
        r#"{"api_id":"zero.api.v1","version":"9.9.9-remote","id":1,"ok":true,"result":"pong"}"#;
    let parsed: RawResponse = serde_json::from_str(remote_wire).unwrap();
    assert_eq!(parsed.version.as_deref(), Some("9.9.9-remote"));
}
