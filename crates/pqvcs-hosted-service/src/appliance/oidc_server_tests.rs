use super::oidc_server::{parse_content_length, RequestFramingError};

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
