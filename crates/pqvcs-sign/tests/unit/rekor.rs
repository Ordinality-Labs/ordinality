use pqvcs_sign::base64::encode_standard;
use pqvcs_sign::rekor::{
    parse_sigstore_checkpoint, rfc6962_leaf_hash, rfc6962_node_hash, verify_rfc6962_inclusion,
    ParsedCheckpoint,
};

#[test]
fn rfc6962_single_and_two_leaf_inclusion_proofs() {
    let l0 = rfc6962_leaf_hash(b"entry-0");
    assert!(verify_rfc6962_inclusion(&l0, 0, 1, &[], &l0).is_ok());

    let l1 = rfc6962_leaf_hash(b"entry-1");
    let root = rfc6962_node_hash(&l0, &l1);
    assert!(verify_rfc6962_inclusion(&l0, 0, 2, &[l1.to_vec()], &root).is_ok());
    assert!(verify_rfc6962_inclusion(&l1, 1, 2, &[l0.to_vec()], &root).is_ok());
    assert!(verify_rfc6962_inclusion(&l1, 0, 2, &[l0.to_vec()], &root).is_err());
}

#[test]
fn parse_sigstore_checkpoint_note() {
    let root = [0xABu8; 32];
    let root_b64 = encode_standard(&root);
    let sig_b64 = encode_standard(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let note = format!(
        "rekor.sigstore.dev - 12345\n42\n{root_b64}\n\n\u{2014} rekor.sigstore.dev {sig_b64}\n"
    );
    let parsed: ParsedCheckpoint = parse_sigstore_checkpoint(&note).unwrap();
    assert_eq!(parsed.origin, "rekor.sigstore.dev - 12345");
    assert_eq!(parsed.tree_size, 42);
    assert_eq!(parsed.root_hash, root);
    assert_eq!(parsed.signatures.len(), 1);
}
