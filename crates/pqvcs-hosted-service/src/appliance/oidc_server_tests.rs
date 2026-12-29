use super::oidc_server::{parse_content_length, RequestFramingError};

#[test]
fn rejects_standalone_transfer_encoding_chunked() {
    let head = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                Host: 127.0.0.1\r\n\
                Transfer-Encoding: chunked";
    assert_eq!(
        parse_content_length(head),
        Err(RequestFramingError::UnsupportedTransferEncoding)
    );
}

#[test]
fn rejects_transfer_encoding_with_content_length_in_either_order() {
    let te_first = "GET /healthz HTTP/1.1\r\n\
                    Host: 127.0.0.1\r\n\
                    Transfer-Encoding: chunked\r\n\
                    Content-Length: 5";
    assert_eq!(
        parse_content_length(te_first),
        Err(RequestFramingError::TransferEncodingWithContentLength)
    );

    let cl_first = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                    Host: 127.0.0.1\r\n\
                    Content-Length: 18\r\n\
                    Transfer-Encoding: chunked";
    assert_eq!(
        parse_content_length(cl_first),
        Err(RequestFramingError::TransferEncodingWithContentLength)
    );
}

#[test]
fn rejects_mixed_case_whitespace_multiple_and_non_chunked_transfer_encoding() {
    let mixed_case = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                      Host: 127.0.0.1\r\n\
                      tRaNsFeR-eNcOdInG: chunked";
    assert_eq!(
        parse_content_length(mixed_case),
        Err(RequestFramingError::UnsupportedTransferEncoding)
    );

    let padded_name = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                       Host: 127.0.0.1\r\n\
                         Transfer-Encoding  : gzip\r\n\
                       Content-Length: 4";
    assert_eq!(
        parse_content_length(padded_name),
        Err(RequestFramingError::TransferEncodingWithContentLength)
    );

    let multiple_non_chunked = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                                Host: 127.0.0.1\r\n\
                                transfer-encoding: identity\r\n\
                                TRANSFER-ENCODING: gzip";
    assert_eq!(
        parse_content_length(multiple_non_chunked),
        Err(RequestFramingError::UnsupportedTransferEncoding)
    );

    let empty_value = "GET /healthz HTTP/1.1\r\n\
                       Host: 127.0.0.1\r\n\
                       Transfer-Encoding:";
    assert_eq!(
        parse_content_length(empty_value),
        Err(RequestFramingError::UnsupportedTransferEncoding)
    );
}

#[test]
fn preserves_valid_and_invalid_content_length_behavior() {
    let no_cl = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1";
    assert_eq!(parse_content_length(no_cl), Ok(0));

    let valid_cl = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                    Host: 127.0.0.1\r\n\
                    Content-Length: 18";
    assert_eq!(parse_content_length(valid_cl), Ok(18));

    let duplicate_equal_cl = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                              Host: 127.0.0.1\r\n\
                              content-length: 18\r\n\
                              Content-Length: 18";
    assert_eq!(parse_content_length(duplicate_equal_cl), Ok(18));

    let conflicting_cl = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                          Host: 127.0.0.1\r\n\
                          Content-Length: 2\r\n\
                          Content-Length: 4";
    assert_eq!(
        parse_content_length(conflicting_cl),
        Err(RequestFramingError::InvalidContentLength)
    );

    let non_numeric_cl = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                          Host: 127.0.0.1\r\n\
                          Content-Length: abc";
    assert_eq!(
        parse_content_length(non_numeric_cl),
        Err(RequestFramingError::InvalidContentLength)
    );

    let huge_cl = "POST /v1/oidc/exchange HTTP/1.1\r\n\
                   Host: 127.0.0.1\r\n\
                   Content-Length: 999999999999999999999999999999";
    assert_eq!(
        parse_content_length(huge_cl),
        Err(RequestFramingError::ContentLengthTooLarge)
    );
}
