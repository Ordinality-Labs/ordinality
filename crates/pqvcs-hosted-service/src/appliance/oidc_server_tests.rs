use super::admin_api::HttpResponse;
use super::http_keepalive::should_keep_alive;
use super::oidc_server::{parse_content_length, write_http_response, RequestFramingError};

#[test]
fn parse_content_length_rejects_standalone_transfer_encoding() {
    let head = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                Host: 127.0.0.1\r\n\
                Transfer-Encoding: chunked";
    assert_eq!(
        parse_content_length(head),
        Err(RequestFramingError::UnsupportedTransferEncoding)
    );
}

#[test]
fn parse_content_length_rejects_conflicting_transfer_encoding_and_content_length() {
    let te_first = "GET /healthz HTTP/1.1\r\n\
                    Host: 127.0.0.1\r\n\
                    Transfer-Encoding: chunked\r\n\
                    Content-Length: 5";
    assert_eq!(
        parse_content_length(te_first),
        Err(RequestFramingError::ConflictingTransferEncoding)
    );

    let cl_first = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                    Host: 127.0.0.1\r\n\
                    Content-Length: 5\r\n\
                    Transfer-Encoding: chunked";
    assert_eq!(
        parse_content_length(cl_first),
        Err(RequestFramingError::ConflictingTransferEncoding)
    );
}

#[test]
fn parse_content_length_rejects_mixed_case_whitespace_multiple_and_non_chunked_transfer_encoding() {
    for head in [
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\ntransfer-encoding: chunked",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n  TrAnSfEr-EnCoDiNg  : gzip",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: identity",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: ",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
    ] {
        assert_eq!(
            parse_content_length(head),
            Err(RequestFramingError::UnsupportedTransferEncoding),
            "expected UnsupportedTransferEncoding for: {head}"
        );
    }

    let mixed_conflict = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                          Host: 127.0.0.1\r\n\
                          content-length: 12\r\n\
                          TRANSFER-ENCODING: gzip";
    assert_eq!(
        parse_content_length(mixed_conflict),
        Err(RequestFramingError::ConflictingTransferEncoding)
    );
}

#[test]
fn parse_content_length_preserves_valid_and_invalid_content_length_behavior() {
    assert_eq!(
        parse_content_length("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1"),
        Ok(0)
    );
    assert_eq!(
        parse_content_length(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 18"
        ),
        Ok(18)
    );
    assert_eq!(
        parse_content_length(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 4"
        ),
        Ok(4)
    );
    assert_eq!(
        parse_content_length(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 4"
        ),
        Err(RequestFramingError::InvalidContentLength)
    );
    assert_eq!(
        parse_content_length(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc"
        ),
        Err(RequestFramingError::InvalidContentLength)
    );
    assert_eq!(
        parse_content_length(
            "POST /v1/oidc/exchange HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999999999999999999999999999"
        ),
        Err(RequestFramingError::ContentLengthTooLarge)
    );
}

#[test]
fn write_http_response_rejects_crlf_and_nul_in_header_values() {
    for bad_location in [
        "https://idp.example.test/sso\r\nX-Injected-Header: canary",
        "https://idp.example.test/sso\nX-Injected-Header: canary",
        "https://idp.example.test/sso\rX-Injected-Header: canary",
        "https://idp.example.test/sso\0canary",
    ] {
        let resp = HttpResponse::redirect(
            bad_location.to_owned(),
            vec![("X-SAML-Request-ID".to_owned(), "_ord1234".to_owned())],
        );
        let mut out = Vec::new();
        let err = write_http_response(&mut out, &resp, true)
            .expect_err("write_http_response must reject control bytes in header value");
        assert!(err.contains("Location"), "unexpected error: {err}");
        let wire = String::from_utf8(out).expect("utf8 500 fallback");
        assert!(
            wire.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "expected static 500 response, got: {wire}"
        );
        assert!(
            wire.contains("Connection: close\r\n\r\n"),
            "500 fallback on header validation failure must force Connection: close: {wire}"
        );
        assert!(
            !wire.contains("X-Injected-Header")
                && !wire.contains("Location:")
                && !wire.contains("X-SAML-Request-ID"),
            "500 fallback must not emit extra_headers or injected header: {wire}"
        );
    }
}

#[test]
fn write_http_response_rejects_invalid_rfc9110_header_names() {
    for bad_name in [
        "",
        "Bad Header",
        "Bad:Header",
        "X-Test\r\nInjected",
        "X-Test\n",
        "X-Test\r",
        "X-Test\0",
        "X-Test\t",
    ] {
        let resp = HttpResponse::redirect(
            "https://idp.example.test/sso".to_owned(),
            vec![(bad_name.to_owned(), "ok".to_owned())],
        );
        let mut out = Vec::new();
        assert!(
            write_http_response(&mut out, &resp, true).is_err(),
            "write_http_response must reject invalid header name `{bad_name:?}`"
        );
        let wire = String::from_utf8(out).expect("utf8 500 fallback");
        assert!(
            wire.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "expected static 500 response, got: {wire}"
        );
        assert!(
            wire.contains("Connection: close\r\n\r\n"),
            "500 fallback must force Connection: close: {wire}"
        );
        assert!(
            !wire.contains("Location:"),
            "500 fallback must not emit extra_headers: {wire}"
        );
    }
}

#[test]
fn write_http_response_allows_valid_redirect_headers() {
    let resp = HttpResponse::redirect(
        "https://idp.example.test/sso?tenant=acme&SAMLRequest=abc".to_owned(),
        vec![("X-SAML-Request-ID".to_owned(), "_ord1234".to_owned())],
    );
    let mut out = Vec::new();
    write_http_response(&mut out, &resp, false).expect("valid redirect response");
    let wire = String::from_utf8(out).expect("utf8 response");
    assert!(wire.starts_with("HTTP/1.1 302 Found\r\n"));
    assert!(wire.contains("Location: https://idp.example.test/sso?tenant=acme&SAMLRequest=abc\r\n"));
    assert!(wire.contains("X-SAML-Request-ID: _ord1234\r\n"));
    assert!(wire.contains("Connection: close\r\n\r\n"));

    let mut out_ka = Vec::new();
    write_http_response(&mut out_ka, &resp, true).expect("valid keep-alive redirect response");
    let wire_ka = String::from_utf8(out_ka).expect("utf8 response");
    assert!(wire_ka.contains("Connection: keep-alive\r\n\r\n"));
}

#[test]
fn should_keep_alive_honors_http_version_and_connection_tokens() {
    assert!(should_keep_alive(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1"
    ));
    assert!(should_keep_alive(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive"
    ));
    assert!(!should_keep_alive(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close"
    ));
    assert!(!should_keep_alive(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive, CLOSE"
    ));
    assert!(!should_keep_alive(
        "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1"
    ));
    assert!(should_keep_alive(
        "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: Keep-Alive"
    ));
    assert!(!should_keep_alive(
        "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nConnection: close"
    ));
}
