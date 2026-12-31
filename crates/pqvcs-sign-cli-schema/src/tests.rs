use crate::types::{parse_digest, parse_key_id, parse_repo, parse_secret_name, ArtifactDigestArg};

#[test]
fn parse_key_id_accepts_96_hex_either_case_and_rejects_bad() {
    let lower = "ab".repeat(48);
    let upper = "AB".repeat(48);
    assert_eq!(parse_key_id(&lower).unwrap().0, [0xab; 48]);
    assert_eq!(parse_key_id(&upper).unwrap().0, [0xab; 48]);
    assert!(parse_key_id(&"ab".repeat(47)).is_err());
    assert!(parse_key_id(&"zz".repeat(48)).is_err());
}

#[test]
fn parse_digest_requires_lowercase_hex_and_valid_alg() {
    let sha384 = format!("sha384:{}", "0f".repeat(48));
    assert_eq!(
        parse_digest(&sha384).unwrap(),
        ArtifactDigestArg::Sha384([0x0f; 48])
    );
    let sha512 = format!("sha512:{}", "a5".repeat(64));
    assert_eq!(
        parse_digest(&sha512).unwrap(),
        ArtifactDigestArg::Sha512([0xa5; 64])
    );
    let upper = format!("sha384:{}", "0F".repeat(48));
    assert!(parse_digest(&upper).is_err());
    assert!(parse_digest("sha256:00").is_err());
}

#[test]
fn parse_repo_and_secret_name_validate_inputs() {
    assert_eq!(
        parse_repo("octo-org/octo-repo").unwrap(),
        "octo-org/octo-repo"
    );
    assert!(parse_repo("-bad/repo").is_err());
    assert_eq!(
        parse_secret_name("PQVCS_SIGNING_KEY").unwrap(),
        "PQVCS_SIGNING_KEY"
    );
    assert!(parse_secret_name("GITHUB_TOKEN").is_err());
    assert!(parse_secret_name("1BAD").is_err());
}
