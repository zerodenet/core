use http::validation::{
    is_valid_header_name, is_valid_header_value, validate_basic_credentials, validate_headers,
};

#[test]
fn validates_custom_headers_per_rfc9110() {
    let valid = vec![
        ("User-Agent".to_string(), "zero/1.0".to_string()),
        (
            "X-Custom_Token.1".to_string(),
            "value with spaces\tand tabs".to_string(),
        ),
        ("Proxy-Connection".to_string(), "Keep-Alive".to_string()),
    ];
    assert_eq!(validate_headers(&valid), Ok(()));
    assert!(is_valid_header_name("X-Api-Key"));
    assert!(is_valid_header_value("plain value"));

    // Invalid names (empty, whitespace, separator/non-tchar)
    for bad_name in [
        "",
        "Bad Name",
        "Bad:Name",
        "Bad\rName",
        "Bad(Name)",
        "Bad/Name",
    ] {
        assert!(!is_valid_header_name(bad_name));
        assert!(validate_headers(&[(bad_name.to_string(), "ok".to_string())]).is_err());
    }

    // Invalid values (CR, LF, NUL)
    for bad_val in ["a\rb", "a\nb", "a\r\nb", "a\0b"] {
        assert!(!is_valid_header_value(bad_val));
        assert!(validate_headers(&[("X-Ok".to_string(), bad_val.to_string())]).is_err());
    }

    // Reserved/conflicting headers
    assert!(validate_headers(&[("Host".to_string(), "evil.example".to_string())]).is_err());
    assert!(validate_headers(&[("host".to_string(), "evil.example".to_string())]).is_err());
    assert!(validate_headers(&[(
        "Proxy-Authorization".to_string(),
        "Basic Zm9vOmJhcg==".to_string()
    )])
    .is_err());
    assert!(validate_headers(&[(
        "proxy-authorization".to_string(),
        "Basic Zm9vOmJhcg==".to_string()
    )])
    .is_err());
}

#[test]
fn validates_basic_credentials() {
    assert_eq!(validate_basic_credentials(None, None), Ok(()));
    assert_eq!(
        validate_basic_credentials(Some("alice"), Some("secret")),
        Ok(())
    );
    assert_eq!(validate_basic_credentials(Some("token"), Some("")), Ok(()));
    assert_eq!(validate_basic_credentials(Some(""), Some("secret")), Ok(()));
    assert_eq!(
        validate_basic_credentials(Some("alice"), Some("p:w:d")),
        Ok(())
    );

    assert!(validate_basic_credentials(Some(""), Some("")).is_err());
    assert!(validate_basic_credentials(Some("alice"), None).is_err());
    assert!(validate_basic_credentials(None, Some("secret")).is_err());
    assert!(validate_basic_credentials(Some("a:b"), Some("secret")).is_err());
    assert!(validate_basic_credentials(Some("a\rb"), Some("secret")).is_err());
    assert!(validate_basic_credentials(Some("a\nb"), Some("secret")).is_err());
    assert!(validate_basic_credentials(Some("a\0b"), Some("secret")).is_err());
    assert!(validate_basic_credentials(Some("alice"), Some("s\rec")).is_err());
    assert!(validate_basic_credentials(Some("alice"), Some("s\nec")).is_err());
    assert!(validate_basic_credentials(Some("alice"), Some("s\0ec")).is_err());
}
