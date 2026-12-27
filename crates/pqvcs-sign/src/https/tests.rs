#[cfg(feature = "https-transport")]
use std::sync::atomic::Ordering;
#[cfg(feature = "https-transport")]
use std::sync::Arc;

use super::HttpsUrl;
#[cfg(feature = "https-transport")]
use super::{build_tls_config, parse_http_response, read_http_response, LOAD_ROOT_STORE_CALLS};
#[cfg(not(feature = "https-transport"))]
use super::{https_get_utf8, https_post_json_utf8};

#[test]
fn https_url_enforces_https_scheme_and_rejects_http() {
    assert!(HttpsUrl::parse("http://example.com/.well-known/openid-configuration").is_err());
    assert!(HttpsUrl::parse("https://user:pass@example.com/jwks").is_err());
    let parsed =
        HttpsUrl::parse("https://127.0.0.1:8443/.well-known/openid-configuration").unwrap();
    assert_eq!(parsed.host, "127.0.0.1");
    assert_eq!(parsed.port, 8443);
    assert_eq!(parsed.path_and_query, "/.well-known/openid-configuration");
    assert_eq!(parsed.host_header, "127.0.0.1:8443");
}

#[test]
fn https_url_rejects_shell_metacharacters_fragments_and_bad_percent_escapes() {
    for bad in [
        "https://example.com/auth\"&calc.exe",
        "https://example.com/auth|calc",
        "https://example.com/auth^&calc",
        "https://example.com/auth<script>",
        "https://example.com/auth>out.txt",
        "https://example.com/auth\\evil",
        "https://example.com/auth`id`",
        "https://example.com/auth{a}",
        "https://example.com/auth#fragment",
        "https://example.com/auth with space",
        "https://example.com/auth\twith\ttab",
        "https://example.com/auth\r\nX-Injected: 1",
        "https://example.com/auth?a=%",
        "https://example.com/auth?a=%2",
        "https://example.com/auth?a=%ZZ",
        "https://example.com/auth?a=%2G",
        "https://exam\"ple.com/auth",
        "https://[::1\"bad]/auth",
    ] {
        assert!(
            HttpsUrl::parse(bad).is_err(),
            "expected HttpsUrl::parse to reject {bad:?}"
        );
    }
}

#[test]
fn https_url_accepts_standard_oauth2_query_strings_and_percent_escapes() {
    let url = "https://idp.example.com/oauth2/authorize?response_type=code&client_id=pqvcs-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcallback&scope=openid%20email&state=abc_123-XYZ~.&code_challenge_method=S256";
    let parsed = HttpsUrl::parse(url).unwrap();
    assert_eq!(parsed.host, "idp.example.com");
    assert_eq!(parsed.port, 443);
    assert!(parsed.path_and_query.starts_with("/oauth2/authorize?"));
    assert!(parsed.path_and_query.contains("&scope=openid%20email"));

    let ipv6 = HttpsUrl::parse("https://[::1]:8443/authorize?a=1&b=%2F").unwrap();
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.port, 8443);
    assert_eq!(ipv6.path_and_query, "/authorize?a=1&b=%2F");
}

#[cfg(feature = "https-transport")]
#[test]
fn parse_chunked_http_response_enforces_size_limit() {
    let raw =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let body = parse_http_response(raw, 64).unwrap();
    assert_eq!(body, b"hello world");
    assert!(parse_http_response(raw, 8).is_err());
}

#[cfg(feature = "https-transport")]
#[test]
fn read_http_response_tracks_keep_alive_and_connection_close() {
    let keep_alive_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
    let (body, reusable) =
        read_http_response(&mut std::io::Cursor::new(keep_alive_resp), 64, "test").unwrap();
    assert_eq!(body, b"hello");
    assert!(reusable);

    let close_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld";
    let (body, reusable) =
        read_http_response(&mut std::io::Cursor::new(close_resp), 64, "test").unwrap();
    assert_eq!(body, b"world");
    assert!(!reusable);

    let chunked_keep = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    let (body, reusable) =
        read_http_response(&mut std::io::Cursor::new(chunked_keep), 64, "test").unwrap();
    assert_eq!(body, b"ok");
    assert!(reusable);

    let close_delimited = b"HTTP/1.1 200 OK\r\n\r\neof-body";
    let (body, reusable) =
        read_http_response(&mut std::io::Cursor::new(close_delimited), 64, "test").unwrap();
    assert_eq!(body, b"eof-body");
    assert!(!reusable);
}

#[cfg(feature = "https-transport")]
#[test]
fn build_tls_config_caches_per_ca_bundle_and_invalidates_on_change() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
    use rcgen::{
        CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
    };

    struct TestKey {
        kp: EcdsaKeyPair,
        pub_bytes: Vec<u8>,
    }
    impl PublicKeyData for TestKey {
        fn der_bytes(&self) -> &[u8] {
            &self.pub_bytes
        }
        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &PKCS_ECDSA_P256_SHA256
        }
    }
    impl SigningKey for TestKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let rng = SystemRandom::new();
            Ok(self.kp.sign(&rng, msg).unwrap().as_ref().to_vec())
        }
    }

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref().to_vec();
    let cert_key = TestKey { kp, pub_bytes };
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&cert_key).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        crate::base64::encode_standard(cert.der().as_ref())
    );

    let dir = std::env::temp_dir().join(format!("pqvcs-https-ca-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, &pem).unwrap();

    let before = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
    let (key1, cfg1) = build_tls_config(Some(&ca_path)).unwrap();
    let after_first = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
    assert_eq!(after_first, before + 1);

    let (key2, cfg2) = build_tls_config(Some(&ca_path)).unwrap();
    let after_second = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
    assert_eq!(after_second, after_first);
    assert_eq!(key1, key2);
    assert!(Arc::ptr_eq(&cfg1, &cfg2));

    // Modify the CA bundle file (appending a newline changes file length) -> cache must invalidate.
    std::fs::write(&ca_path, format!("{pem}\n")).unwrap();
    let (key3, cfg3) = build_tls_config(Some(&ca_path)).unwrap();
    let after_update = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
    assert_eq!(after_update, after_second + 1);
    assert_ne!(key1, key3);
    assert!(!Arc::ptr_eq(&cfg1, &cfg3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "https-transport"))]
#[test]
fn disabled_https_transport_fails_closed_with_feature_guidance() {
    let get_err = https_get_utf8("https://example.com/jwks", 1024, None, None).unwrap_err();
    assert!(get_err.contains("--features https-transport"), "{get_err}");
    assert!(get_err.contains("--oidc-jwks"), "{get_err}");
    assert!(get_err.contains("--offline"), "{get_err}");

    let post_err =
        https_post_json_utf8("https://example.com/v1/entries", "{}", 1024, None, None).unwrap_err();
    assert!(
        post_err.contains("--features https-transport"),
        "{post_err}"
    );
}
