use pqvcs_cli_rehearse::rehearse::git_probe::parse_tag_target;
use pqvcs_kernel::git::ObjectFormat;

#[test]
fn parse_tag_target_extracts_valid_sha1_and_sha256_targets() {
    let sha1_hex = "a".repeat(40);
    let tag_body = format!("object {sha1_hex}\ntype commit\ntag v1\n\nmsg\n");
    let parsed = parse_tag_target(ObjectFormat::Sha1, tag_body.as_bytes()).unwrap();
    assert_eq!(hex::encode(parsed.bytes()), sha1_hex);
    assert!(parse_tag_target(ObjectFormat::Sha256, tag_body.as_bytes()).is_none());

    let sha256_hex = "b".repeat(64);
    let tag_body_256 = format!("object {sha256_hex}\ntype commit\ntag v2\n\nmsg\n");
    let parsed_256 = parse_tag_target(ObjectFormat::Sha256, tag_body_256.as_bytes()).unwrap();
    assert_eq!(hex::encode(parsed_256.bytes()), sha256_hex);

    assert!(parse_tag_target(ObjectFormat::Sha1, b"tree aaaa\n").is_none());
    assert!(parse_tag_target(ObjectFormat::Sha1, b"object not-hex\n").is_none());
}
