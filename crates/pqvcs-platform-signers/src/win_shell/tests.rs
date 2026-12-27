use std::io::ErrorKind;

use super::open_https_url;

#[test]
fn open_https_url_rejects_non_https_schemes() {
    for bad in [
        "",
        "http://example.com/auth",
        "file:///C:/Windows/System32/calc.exe",
        "javascript:alert(1)",
        "HTTPS://example.com/auth",
        " https://example.com/auth",
    ] {
        let err = open_https_url(bad).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "input: {bad:?}");
    }
}

#[test]
fn open_https_url_rejects_nul_bytes() {
    let err = open_https_url("https://example.com/auth\0calc.exe").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[cfg(not(windows))]
#[test]
fn open_https_url_returns_unsupported_on_non_windows_for_valid_https_url() {
    let err = open_https_url("https://idp.example.com/authorize?a=1&b=2").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported);
}
