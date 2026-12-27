use pqvcs_kernel::crypto::jws::Ed25519SigningKey;
use pqvcs_sign::sshsig::{
    encode_openssh_ed25519_private_key, format_openssh_pubkey_line, parse_allowed_signers,
    parse_openssh_ed25519_private_key, parse_sshsig, sign_sshsig, verify_sshsig,
};

#[test]
fn openssh_key_and_sshsig_round_trip() {
    let key = Ed25519SigningKey::generate().unwrap();
    let pem = encode_openssh_ed25519_private_key(&key, "test@example.com").unwrap();
    let parsed_key = parse_openssh_ed25519_private_key(&pem).unwrap();
    assert_eq!(parsed_key.public_key_bytes(), key.public_key_bytes());

    let sig = sign_sshsig(&parsed_key, "git", b"commit payload\n").unwrap();
    let parsed_sig = parse_sshsig(&sig).unwrap();
    verify_sshsig(&parsed_sig, "git", b"commit payload\n").unwrap();
    assert!(verify_sshsig(&parsed_sig, "git", b"tampered\n").is_err());
    assert!(verify_sshsig(&parsed_sig, "file", b"commit payload\n").is_err());
}

#[test]
fn allowed_signers_parses_with_and_without_namespaces() {
    let key = Ed25519SigningKey::generate().unwrap();
    let pub_line = format_openssh_pubkey_line(&key.public_key_bytes(), "");
    let content = format!(
        "# comment\nalice@example.com namespaces=\"git\" {pub_line}bob@example.com {pub_line}"
    );
    let parsed = parse_allowed_signers(&content);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].principals, vec!["alice@example.com"]);
    assert_eq!(
        parsed[0].namespaces.as_deref(),
        Some(&["git".to_owned()][..])
    );
    assert_eq!(parsed[1].principals, vec!["bob@example.com"]);
    assert_eq!(parsed[1].namespaces, None);
}
