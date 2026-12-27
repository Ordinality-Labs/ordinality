use pqvcs_server_error::error::{DomainError, RefusalReason};

// Feature: m4-server-core, AT-C11/AT-C14: neutral locator reservation fixtures.
use pqvcs_server_ops_core::locator::{
    parse_canonical, parse_locator, resolve_new_home, ChangeId, DigestAlgorithm, LineRange,
    LocatorError, LocatorErrorKind, Target,
};

fn dom() -> String {
    "01".repeat(16)
}
fn repo() -> String {
    "02".repeat(16)
}
fn rev(alg: &str, width: usize) -> String {
    format!(
        "/_id/v1/{}/{}/r/{}:{}/p/src/main.rs#L1-L2",
        dom(),
        repo(),
        alg,
        "ab".repeat(width)
    )
}
fn change() -> String {
    format!(
        "/_id/v1/{}/{}/c/zzzyzxzwzvzuztzszrzqzpzoznzmzlzk",
        dom(),
        repo()
    )
}
fn err(input: &str) -> LocatorError {
    match parse_locator(input) {
        Ok(loc) => panic!("expected refusal for {input}, got {loc:?}"),
        Err(e) => e,
    }
}
fn assert_err(input: &str, kind: LocatorErrorKind, offset: usize) {
    let first = err(input);
    assert_eq!((first.kind, first.offset), (kind, offset), "{input}");
    // Refusal is pure: the same input refuses the same way again.
    assert_eq!(err(input), first);
}

#[test]
fn sha384_fixture_offsets_and_roundtrip() {
    let text = rev("sha384", 48);
    assert_eq!(text.find("/_id/v1/"), Some(0));
    assert_eq!(&text[8..40], dom());
    assert_eq!(&text[41..73], repo());
    assert_eq!(&text[74..76], "r/");
    assert_eq!(&text[76..83], "sha384:");
    assert_eq!(&text[83..85], "ab");
    assert_eq!(&text[179..182], "/p/");
    let loc = parse_canonical(&text).unwrap();
    assert_eq!(loc.home.to_array(), [1u8; 16]);
    assert_eq!(loc.repository.0, [2u8; 16]);
    match &loc.target {
        Target::Revision(r) => {
            assert_eq!(r.algorithm, DigestAlgorithm::Sha384);
            assert_eq!(r.digest, vec![0xab; 48]);
            let file = r.file.as_ref().unwrap();
            assert_eq!(file.path, "src/main.rs");
            assert_eq!(file.lines, Some(LineRange { start: 1, end: 2 }));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(loc.to_string(), text);
}

#[test]
fn sha512_fixture_offsets_and_roundtrip() {
    let text = rev("sha512", 64);
    assert_eq!(&text[76..83], "sha512:");
    assert_eq!(&text[211..214], "/p/");
    let loc = parse_canonical(&text).unwrap();
    assert_eq!(loc.to_string(), text);
}

#[test]
fn change_fixture_decodes_reverse_hex() {
    let text = change();
    let loc = parse_canonical(&text).unwrap();
    let expected: [u8; 16] = core::array::from_fn(|i| i as u8);
    assert_eq!(loc.target, Target::Change(ChangeId(expected)));
    assert_eq!(loc.to_string(), text);
}

#[test]
fn bare_revision_and_path_without_lines() {
    let bare = format!("/_id/v1/{}/{}/r/sha384:{}", dom(), repo(), "ab".repeat(48));
    assert_eq!(parse_canonical(&bare).unwrap().to_string(), bare);
    let no_lines = format!("{bare}/p/a/b-c_d.txt");
    assert_eq!(parse_canonical(&no_lines).unwrap().to_string(), no_lines);
    let max = format!("{bare}/p/x#L4294967295-L4294967295");
    assert!(parse_canonical(&max).is_ok());
}

#[test]
fn branded_scheme_and_host_injection_refused() {
    let good = rev("sha384", 48);
    assert_err(
        &format!("https://ord.example{good}"),
        LocatorErrorKind::BrandedScheme,
        0,
    );
    assert_err(&format!("ord:{good}"), LocatorErrorKind::BrandedScheme, 0);
    let legacy_scheme = concat!("s", "or");
    assert_err(
        &format!("{legacy_scheme}:{good}"),
        LocatorErrorKind::BrandedScheme,
        0,
    );
    assert_err(&format!("//host{good}"), LocatorErrorKind::BrandedScheme, 0);
    assert_err(
        &format!("/_id/v1/user@host/{}/c/x", repo()),
        LocatorErrorKind::BadHexDigit,
        8,
    );
    assert_err("/ordinality/v1/", LocatorErrorKind::BadPrefix, 1);
}

#[test]
fn uppercase_prefix_or_digest_refused() {
    let good = rev("sha384", 48);
    assert_err(
        &good.replacen("_id", "_ID", 1),
        LocatorErrorKind::BadPrefix,
        2,
    );
    assert_err(
        &good.replacen("/v1/", "/V1/", 1),
        LocatorErrorKind::UnsupportedVersion,
        5,
    );
    let mut upper = good.clone();
    upper.replace_range(83..84, "A");
    assert_err(&upper, LocatorErrorKind::BadHexDigit, 83);
    let mut upper_dom = good.clone();
    upper_dom.replace_range(9..10, "A");
    assert_err(&upper_dom, LocatorErrorKind::BadHexDigit, 9);
    assert_err(
        &good.replacen("sha384", "SHA384", 1),
        LocatorErrorKind::UnknownAlgorithm,
        76,
    );
}

#[test]
fn reserved_namespace_other_versions_refused() {
    let v2 = rev("sha384", 48).replacen("/v1/", "/v2/", 1);
    assert_err(&v2, LocatorErrorKind::UnsupportedVersion, 5);
}

#[test]
fn wrong_algorithm_or_digest_length_refused() {
    let old64 = format!("/_id/v1/{}/{}/r/sha384:{}", dom(), repo(), "ab".repeat(32));
    assert_err(&old64, LocatorErrorKind::DigestLength, 83);
    let sha256 = format!("/_id/v1/{}/{}/r/sha256:{}", dom(), repo(), "ab".repeat(32));
    assert_err(&sha256, LocatorErrorKind::UnknownAlgorithm, 76);
    // A SHA-512 digest labelled SHA-384 is too long, not trailing data.
    let mislabelled = format!("/_id/v1/{}/{}/r/sha384:{}", dom(), repo(), "ab".repeat(64));
    assert_err(&mislabelled, LocatorErrorKind::DigestLength, 83);
    let short512 = format!("/_id/v1/{}/{}/r/sha512:{}", dom(), repo(), "ab".repeat(48));
    assert_err(&short512, LocatorErrorKind::DigestLength, 83);
    let short_dom = format!("/_id/v1/{}/{}/c/k", "01".repeat(15), repo());
    assert_err(&short_dom, LocatorErrorKind::BadFieldLength, 38);
}

#[test]
fn ambiguous_pair_refused() {
    // Domain and repository run together with no separator.
    let joined = format!("/_id/v1/{}{}/c/k", dom(), repo());
    assert_err(&joined, LocatorErrorKind::BadFieldLength, 40);
    let unknown = format!("/_id/v1/{}/{}/x/abc", dom(), repo());
    assert_err(&unknown, LocatorErrorKind::UnknownTarget, 74);
}

#[test]
fn change_letters_and_length() {
    let mut bad = change();
    bad.replace_range(76..77, "a");
    assert_err(&bad, LocatorErrorKind::BadChangeLetter, 76);
    let short = format!("/_id/v1/{}/{}/c/zzzy", dom(), repo());
    assert_err(&short, LocatorErrorKind::BadFieldLength, 80);
    assert_err(
        &format!("{}#L1-L2", change()),
        LocatorErrorKind::FragmentWithoutPath,
        108,
    );
    assert_err(
        &format!("{}z", change()),
        LocatorErrorKind::TrailingBytes,
        108,
    );
}

#[test]
fn path_escapes_refused() {
    let base = format!(
        "/_id/v1/{}/{}/r/sha384:{}/p/",
        dom(),
        repo(),
        "ab".repeat(48)
    );
    let at = base.len();
    assert_eq!(at, 182);
    let cases: &[(&str, LocatorErrorKind, usize)] = &[
        ("../etc", LocatorErrorKind::DotSegment, 0),
        ("src/../x", LocatorErrorKind::DotSegment, 4),
        ("./x", LocatorErrorKind::DotSegment, 0),
        ("x.", LocatorErrorKind::DotSegment, 0),
        ("%2e%2e/x", LocatorErrorKind::BadPathByte, 0),
        ("a%2Fb", LocatorErrorKind::BadPathByte, 1),
        ("a\\b", LocatorErrorKind::BadPathByte, 1),
        ("a\0b", LocatorErrorKind::BadPathByte, 1),
        ("a?q=1", LocatorErrorKind::BadPathByte, 1),
        ("a//b", LocatorErrorKind::EmptySegment, 2),
        ("a/", LocatorErrorKind::EmptySegment, 2),
        ("", LocatorErrorKind::EmptySegment, 0),
        (".git/config", LocatorErrorKind::ReservedAlias, 0),
        ("x/.GIT", LocatorErrorKind::ReservedAlias, 2),
        (".ord", LocatorErrorKind::ReservedAlias, 0),
        ("CON", LocatorErrorKind::ReservedDeviceName, 0),
        ("dir/nul.txt", LocatorErrorKind::ReservedDeviceName, 4),
        ("Com9.rs", LocatorErrorKind::ReservedDeviceName, 0),
        ("lpt1", LocatorErrorKind::ReservedDeviceName, 0),
        ("caf\u{e9}", LocatorErrorKind::BadPathByte, 3),
    ];
    for (path, kind, off) in cases {
        assert_err(&format!("{base}{path}"), *kind, at + off);
    }
    // Names that only resemble reserved ones are fine.
    for ok in ["CONSOLE", "com10", ".github/x", "a.gitx", "nul_", "_.ord_"] {
        assert!(parse_canonical(&format!("{base}{ok}")).is_ok(), "{ok}");
    }
    let long_seg = "a".repeat(256);
    assert_err(
        &format!("{base}{long_seg}"),
        LocatorErrorKind::SegmentTooLong,
        at,
    );
    let long_path = vec!["a".repeat(255); 17].join("/");
    assert_err(
        &format!("{base}{long_path}"),
        LocatorErrorKind::PathTooLong,
        at,
    );
    let cap = vec!["a".repeat(254); 16].join("/");
    let cap = format!("{cap}/{}", "b".repeat(4096 - cap.len() - 1));
    assert_eq!(cap.len(), 4096);
    assert!(parse_canonical(&format!("{base}{cap}")).is_ok());
}

#[test]
fn line_fragment_refusals() {
    let base = format!(
        "/_id/v1/{}/{}/r/sha384:{}/p/f.rs",
        dom(),
        repo(),
        "ab".repeat(48)
    );
    let at = base.len();
    let cases: &[(&str, LocatorErrorKind, usize)] = &[
        ("#L0-L2", LocatorErrorKind::LineZero, 2),
        ("#L1-L0", LocatorErrorKind::LineZero, 5),
        ("#L01-L2", LocatorErrorKind::LineZero, 2),
        (
            "#L4294967296-L4294967296",
            LocatorErrorKind::LineOverflow,
            2,
        ),
        ("#L1-L12345678901", LocatorErrorKind::LineOverflow, 5),
        ("#L3-L2", LocatorErrorKind::LineOrder, 5),
        ("#L1", LocatorErrorKind::BadLineFragment, 3),
        ("#l1-L2", LocatorErrorKind::BadLineFragment, 1),
        ("#L1-2", LocatorErrorKind::BadLineFragment, 4),
        ("#L-L2", LocatorErrorKind::BadLineFragment, 2),
        ("#L1-L2x", LocatorErrorKind::TrailingBytes, 6),
        ("#L1-L2#L3-L4", LocatorErrorKind::TrailingBytes, 6),
    ];
    for (frag, kind, off) in cases {
        assert_err(&format!("{base}{frag}"), *kind, at + off);
    }
}

#[test]
fn new_home_resolution_is_deferred() {
    let loc = parse_canonical(&change()).unwrap();
    let before = loc.clone();
    let none = resolve_new_home(&loc, None).unwrap_err();
    assert_eq!(none.kind, LocatorErrorKind::MissingSignedHandoff);
    let some = resolve_new_home(&loc, Some(b"unsigned")).unwrap_err();
    assert_eq!(some.kind, LocatorErrorKind::ResolverDeferred);
    assert_eq!(loc, before);
    assert_eq!(
        DomainError::from(some),
        DomainError::refused(RefusalReason::CapabilityUnavailable)
    );
    assert_eq!(
        DomainError::from(err("x")),
        DomainError::refused(RefusalReason::MalformedInput)
    );
}
