use super::*;

#[tokio::test]
async fn file_extensions_take_precedence_over_sniffing_in_both_cases() {
    let root = std::env::temp_dir().join(format!("zero-mime-{}", rand::random::<u64>()));
    std::fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    for (extension, mime) in [
        ("JPG", "image/jpeg"),
        ("jpg", "image/jpeg"),
        ("CSV", "text/csv; charset=utf-8"),
        ("csv", "text/csv; charset=utf-8"),
        ("avif", "image/avif"),
        ("ZIP", "application/zip"),
        ("gz", "application/gzip"),
        ("ico", "image/vnd.microsoft.icon"),
        ("svg", "image/svg+xml"),
        ("not-a-registered-extension", "image/gif"),
    ] {
        // Windows intentionally honors HKCR overrides (for example, Office
        // may register CSV as application/vnd.ms-excel). Query that host fact
        // independently of the HTTP serving/sniffing path under test.
        #[cfg(windows)]
        let mime = windows_extension_type(extension).unwrap_or_else(|| mime.to_owned());
        // Unix MIME tables may override built-ins too (macOS commonly maps
        // .ico to image/x-icon). Read that host fact independently of serving.
        #[cfg(unix)]
        let mime = unix_extension_type(extension).unwrap_or_else(|| mime.to_owned());
        let file = format!("file.{extension}");
        std::fs::write(root.join(&file), b"GIF89a").unwrap();
        let mut exchange = Exchange::default();
        Appearance::File(root.clone())
            .serve(
                http::Request::builder()
                    .uri(format!("/{file}"))
                    .body(())
                    .unwrap(),
                &mut exchange,
            )
            .await
            .unwrap();
        assert_eq!(
            exchange.response.unwrap().headers()["content-type"],
            mime,
            "{extension}"
        );
        assert_eq!(exchange.body, b"GIF89a");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
fn unix_extension_type(extension: &str) -> Option<String> {
    // The first available globs database only adds extensions absent from the
    // built-ins; all registered extensions in this fixture already exist.
    if ["/usr/local/share/mime/globs2", "/usr/share/mime/globs2"]
        .iter()
        .any(|path| std::fs::File::open(path).is_ok())
    {
        return None;
    }
    let (mut exact, mut folded) = (None, None);
    for path in [
        "/etc/mime.types",
        "/etc/apache2/mime.types",
        "/etc/apache/mime.types",
        "/etc/httpd/conf/mime.types",
    ] {
        let Ok(table) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in table.lines() {
            let mut fields = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let Some(value) = fields.next() else { continue };
            let Ok(parsed) = value.parse::<::mime::Mime>() else {
                continue;
            };
            let value =
                if parsed.type_() == ::mime::TEXT && parsed.get_param(::mime::CHARSET).is_none() {
                    format!("{parsed}; charset=utf-8")
                } else {
                    value.to_owned()
                };
            for name in fields {
                if name == extension {
                    exact = Some(value.clone());
                }
                if name.eq_ignore_ascii_case(extension) {
                    folded = Some(value.clone());
                }
            }
        }
    }
    exact.or(folded)
}

#[cfg(windows)]
fn windows_extension_type(extension: &str) -> Option<String> {
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CLASSES_ROOT);
    let key = root.open_subkey(format!(".{extension}")).ok()?;
    let value = key.get_value::<String, _>("Content Type").ok()?;
    let parsed = value.parse::<::mime::Mime>().ok()?;
    Some(
        if parsed.type_() == ::mime::TEXT && parsed.get_param(::mime::CHARSET).is_none() {
            format!("{parsed}; charset=utf-8")
        } else {
            value
        },
    )
}

#[tokio::test]
async fn inferred_response_types_match_pinned_go_for_signatures_and_boundaries() {
    for vector in include_str!("../../fixtures/http-sniff-go1.26.1.tsv").lines() {
        let (input, mime) = vector.split_once('\t').unwrap();
        let body: Vec<_> = input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let site = Appearance::String {
            body: Bytes::from(body),
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut exchange = Exchange::default();
        site.serve(http::Request::default(), &mut exchange)
            .await
            .unwrap();
        assert_eq!(
            exchange.response.unwrap().headers()["content-type"],
            mime,
            "input={input}"
        );
    }
}
