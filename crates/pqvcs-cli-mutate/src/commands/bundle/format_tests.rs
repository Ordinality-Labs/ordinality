use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::format::{
    decode_container, encode_container, encode_container_version, BundlePayload, BundleVersion,
    BUNDLE_MAGIC_V2,
};
use super::refs::validate_ref_table;

fn sample_v1_payload() -> BundlePayload {
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");
    BundlePayload {
        hash_alg: alg,
        profile: Profile::Default,
        source_repo: [0x11; 16],
        revset: "main..feature".to_owned(),
        bases: vec![],
        tips: vec![id1.clone()],
        revisions: vec![id1.clone()],
        objects: vec![(id1, b"pqvcs/blob/v1\0\0\0\0\x02hi".to_vec())],
        operations: vec![b"op-bytes".to_vec()],
        signers: vec![b"signer-bytes".to_vec()],
        delegations: vec![([0x22; 16], b"del-bytes".to_vec())],
        branches: vec![],
        tags: vec![],
        tag_objects: vec![],
    }
}

fn sample_v2_payload() -> BundlePayload {
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");
    let tag_obj_id = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x03tag");
    let mut payload = sample_v1_payload();
    payload.branches = vec![
        (b"feat-a".to_vec(), id1.clone()),
        (b"feat-b".to_vec(), id1.clone()),
    ];
    payload.tags = vec![
        (b"v1.0.0".to_vec(), id1.clone()),
        (b"v1.0.0-rc1".to_vec(), id1),
    ];
    payload.tag_objects = vec![(b"v1.0.0".to_vec(), tag_obj_id)];
    payload
}

#[test]
fn container_v2_round_trips_deterministically() {
    let payload = sample_v2_payload();
    let p1 = payload.encode().expect("encode 1");
    let p2 = payload.encode().expect("encode 2");
    assert_eq!(p1, p2);

    let container = encode_container(&p1, b"fake-sig").expect("container");
    let decoded = decode_container(&container).expect("decode");
    assert_eq!(decoded.version, BundleVersion::V2);
    assert_eq!(decoded.payload, payload);
    assert_eq!(decoded.payload_bytes, p1);
    assert_eq!(decoded.signature_file_bytes, b"fake-sig");
}

#[test]
fn container_v1_decodes_with_zero_refs() {
    let payload = sample_v1_payload();
    let p1 = payload
        .encode_version(BundleVersion::V1)
        .expect("encode v1");
    let container =
        encode_container_version(BundleVersion::V1, &p1, b"fake-sig").expect("v1 container");
    let decoded = decode_container(&container).expect("decode v1");
    assert_eq!(decoded.version, BundleVersion::V1);
    assert_eq!(decoded.payload, payload);
    assert!(decoded.payload.branches.is_empty());
    assert!(decoded.payload.tags.is_empty());
    assert!(decoded.payload.tag_objects.is_empty());
}

#[test]
fn unknown_version_fails_closed() {
    let err = decode_container(b"ordinality-bundle/v99\0\0\0\0\0").unwrap_err();
    assert!(err.to_string().contains("unsupported or unrecognized"));
}

#[test]
fn hostile_length_prefix_fails_without_allocating() {
    let mut bad = BUNDLE_MAGIC_V2.to_vec();
    bad.extend_from_slice(&u32::MAX.to_be_bytes());
    bad.extend_from_slice(&[0u8; 8]);
    let err = decode_container(&bad).unwrap_err();
    assert!(err.to_string().contains("exceeds remaining bundle input"));
}

#[test]
fn trailing_bytes_rejected() {
    let payload = sample_v2_payload();
    let p = payload.encode().expect("encode");
    let mut container = encode_container(&p, b"sig").expect("container");
    container.push(0xff);
    let err = decode_container(&container).unwrap_err();
    assert!(err.to_string().contains("trailing data"));
}

#[test]
fn unsorted_duplicate_and_invalid_ref_tables_fail_closed() {
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");

    // Unsorted branches
    let mut unsorted = sample_v1_payload();
    unsorted.branches = vec![
        (b"z-branch".to_vec(), id1.clone()),
        (b"a-branch".to_vec(), id1.clone()),
    ];
    let err = unsorted.encode().unwrap_err();
    assert!(err.to_string().contains("strictly sorted and unique"));

    // Duplicate tags
    let mut dup_tags = sample_v1_payload();
    dup_tags.tags = vec![
        (b"v1.0.0".to_vec(), id1.clone()),
        (b"v1.0.0".to_vec(), id1.clone()),
    ];
    let err = dup_tags.encode().unwrap_err();
    assert!(err.to_string().contains("strictly sorted and unique"));

    // Invalid branch name
    let mut bad_branch = sample_v1_payload();
    bad_branch.branches = vec![(b"../escape".to_vec(), id1.clone())];
    let err = bad_branch.encode().unwrap_err();
    assert!(err.to_string().contains("invalid branch name"));

    // Hierarchy collision in branches
    let mut hierarchy = sample_v1_payload();
    hierarchy.branches = vec![
        (b"feat".to_vec(), id1.clone()),
        (b"feat/sub".to_vec(), id1.clone()),
    ];
    let err = hierarchy.encode().unwrap_err();
    assert!(err.to_string().contains("conflicting ref hierarchy"));

    // tag_objects referencing a tag not in tags
    let mut orphan_tag_obj = sample_v1_payload();
    orphan_tag_obj.tag_objects = vec![(b"v9.9.9".to_vec(), id1)];
    let err = orphan_tag_obj.encode().unwrap_err();
    assert!(err.to_string().contains("unknown tag"));
}

#[test]
fn decode_rejects_raw_unsorted_v2_ref_table() {
    // Construct raw v2 payload bytes with unsorted branch names to verify decode_container
    // fails closed even when crafted externally.
    let base = sample_v1_payload();
    let mut raw_payload = base
        .encode_version(BundleVersion::V1)
        .expect("encode v1 base");
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");

    // Append branches list of 2 entries: "z" then "a" (unsorted).
    raw_payload.extend_from_slice(&2u32.to_be_bytes());
    for name in [b"z".as_slice(), b"a".as_slice()] {
        raw_payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(name);
        let alg_name = id1.alg().name().as_bytes();
        raw_payload.extend_from_slice(&(alg_name.len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(alg_name);
        raw_payload.extend_from_slice(&(id1.digest().len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(id1.digest());
    }
    // Empty tags and tag_objects lists.
    raw_payload.extend_from_slice(&0u32.to_be_bytes());
    raw_payload.extend_from_slice(&0u32.to_be_bytes());

    let container = encode_container(&raw_payload, b"sig").expect("container");
    let err = decode_container(&container).unwrap_err();
    assert!(err.to_string().contains("strictly sorted and unique"));
}

#[test]
fn verify_rejects_missing_tag_object_bad_tag_sig_and_mismatched_target() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::crypto::KeyPair;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree};
    use pqvcs_kernel::record::{
        op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
    };
    use pqvcs_kernel::tag::Tag;

    use super::format::{object_id_sort_key, BUNDLE_VERSION_V2};
    use super::verify::verify_bundle_file;

    let alg = HashAlgorithm::Sha384;
    let profile = Profile::Default;
    let kp = KeyPair::generate(profile).expect("keygen");
    let repo_id = [0x55u8; 16];

    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree encode");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);
    let change = Change {
        id: ChangeId::random().expect("change id"),
        parents: vec![],
        predecessors: vec![],
        tree: tree_id.clone(),
        description: b"init".to_vec(),
        time: 1_700_000_000_000,
    };
    let change_raw = change.encode().expect("change encode");
    let change_id = ObjectId::of_encoded(alg, &change_raw);

    let op_rec = LocalOperationRecord {
        repository: repo_id.to_vec(),
        signer: kp.public().key_id(),
        previous: vec![0u8; alg.digest(b"").len()],
        client_time: 1_700_000_000_000,
        operation_type: op_type::SAVE,
        inputs: vec![],
        outputs: vec![change_id.clone(), change_id.clone()],
        delegation: None,
        agent_run: None,
    };
    let signed_op = SignedRecord::sign(&op_rec, &kp, profile).expect("sign op");
    let stored_op = StoredRecord::from_signed(&signed_op)
        .encode()
        .expect("encode op");
    let signer_bytes = PublicKeyFile {
        key: kp.public().clone(),
    }
    .encode()
    .expect("pk file");

    let build_and_verify = |name: &str, payload: BundlePayload| {
        let p_bytes = payload.encode().expect("encode payload");
        let digest = ArtifactDigest::new(alg, &alg.digest(&p_bytes)).expect("digest");
        let claims = Claims::new(1_700_000_000_000).with_name(BUNDLE_VERSION_V2.as_bytes());
        let sig = SignatureFile::sign(&kp, digest, p_bytes.len() as u64, claims)
            .expect("sign bundle")
            .encode()
            .expect("encode sig");
        let container = encode_container(&p_bytes, &sig).expect("container");
        let dir = crate::test_tmp::temp_root()
            .join(format!("bundle-verify-unit-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("test.ordb");
        std::fs::write(&path, container).expect("write");
        let res = verify_bundle_file(&path, None, true);
        let _ = std::fs::remove_dir_all(&dir);
        res
    };

    let base_objects = || {
        let mut objs = vec![
            (tree_id.clone(), tree_raw.clone()),
            (change_id.clone(), change_raw.clone()),
        ];
        objs.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
        objs
    };

    // 1. Missing Tag object referenced by tag_objects
    let missing_tag_id = ObjectId::of_encoded(alg, b"missing-tag");
    let missing_tag_payload = BundlePayload {
        hash_alg: alg,
        profile,
        source_repo: repo_id,
        revset: "all()".to_owned(),
        bases: vec![],
        tips: vec![change_id.clone()],
        revisions: vec![change_id.clone()],
        objects: base_objects(),
        operations: vec![stored_op.clone()],
        signers: vec![signer_bytes.clone()],
        delegations: vec![],
        branches: vec![(b"main".to_vec(), change_id.clone())],
        tags: vec![(b"v1.0.0".to_vec(), change_id.clone())],
        tag_objects: vec![(b"v1.0.0".to_vec(), missing_tag_id)],
    };
    let err = build_and_verify("missing", missing_tag_payload).unwrap_err();
    assert!(
        err.to_string().contains("missing Tag object"),
        "expected missing Tag object error, got: {err}"
    );

    // 2. Invalid native Tag signature (corrupted signature byte inside Tag object)
    let mut bad_tag = Tag::sign(
        change_id.clone(),
        b"Alice".to_vec(),
        1_700_000_000_000,
        b"release".to_vec(),
        None,
        &kp,
    )
    .expect("sign tag");
    bad_tag.signature.as_mut().unwrap().signature[0] ^= 0xFF;
    let bad_tag_raw = bad_tag.encode().expect("encode bad tag");
    let bad_tag_id = ObjectId::of_encoded(alg, &bad_tag_raw);
    let mut objs_with_bad_tag = base_objects();
    objs_with_bad_tag.push((bad_tag_id.clone(), bad_tag_raw));
    objs_with_bad_tag.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
    let bad_sig_payload = BundlePayload {
        hash_alg: alg,
        profile,
        source_repo: repo_id,
        revset: "all()".to_owned(),
        bases: vec![],
        tips: vec![change_id.clone()],
        revisions: vec![change_id.clone()],
        objects: objs_with_bad_tag,
        operations: vec![stored_op.clone()],
        signers: vec![signer_bytes.clone()],
        delegations: vec![],
        branches: vec![],
        tags: vec![(b"v1.0.0".to_vec(), change_id.clone())],
        tag_objects: vec![(b"v1.0.0".to_vec(), bad_tag_id)],
    };
    let err = build_and_verify("bad-sig", bad_sig_payload).unwrap_err();
    assert!(
        err.to_string()
            .contains("native signature failed verification"),
        "expected invalid native tag signature error, got: {err}"
    );

    // 3. Valid signed Tag passes verify_bundle_file
    let good_tag = Tag::sign(
        change_id.clone(),
        b"Alice".to_vec(),
        1_700_000_000_000,
        b"release".to_vec(),
        None,
        &kp,
    )
    .expect("sign tag");
    let good_tag_raw = good_tag.encode().expect("encode good tag");
    let good_tag_id = ObjectId::of_encoded(alg, &good_tag_raw);
    let mut objs_with_good_tag = base_objects();
    objs_with_good_tag.push((good_tag_id.clone(), good_tag_raw));
    objs_with_good_tag.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
    let good_payload = BundlePayload {
        hash_alg: alg,
        profile,
        source_repo: repo_id,
        revset: "all()".to_owned(),
        bases: vec![],
        tips: vec![change_id.clone()],
        revisions: vec![change_id.clone()],
        objects: objs_with_good_tag,
        operations: vec![stored_op],
        signers: vec![signer_bytes],
        delegations: vec![],
        branches: vec![(b"main".to_vec(), change_id.clone())],
        tags: vec![(b"v1.0.0".to_vec(), change_id)],
        tag_objects: vec![(b"v1.0.0".to_vec(), good_tag_id)],
    };
    let verified =
        build_and_verify("good", good_payload).expect("valid signed tag bundle should verify");
    assert_eq!(verified.version, BundleVersion::V2);
    assert_eq!(verified.verified_tags.len(), 1);
    assert_eq!(verified.verified_tags[0].kind.as_str(), "signed");
}

#[test]
fn non_adjacent_ref_prefix_conflicts_fail_closed() {
    let alg = HashAlgorithm::Sha384;
    let id1 = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");

    // '-' (0x2D) sorts before '/' (0x2F), separating "a" and "a/c" with "a-b".
    let branch_entries = vec![
        (b"a".to_vec(), id1.clone()),
        (b"a-b".to_vec(), id1.clone()),
        (b"a/c".to_vec(), id1.clone()),
    ];
    let err = validate_ref_table(&branch_entries, "branches", true).unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle branches contains conflicting ref hierarchy: 'a' and 'a/c'"),
        "unexpected error: {err}"
    );

    // '.' (0x2E) sorts before '/' (0x2F), separating "v1" and "v1/rc1" with "v1.0".
    let tag_entries = vec![
        (b"v1".to_vec(), id1.clone()),
        (b"v1.0".to_vec(), id1.clone()),
        (b"v1/rc1".to_vec(), id1.clone()),
    ];
    let err = validate_ref_table(&tag_entries, "tags", false).unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle tags contains conflicting ref hierarchy: 'v1' and 'v1/rc1'"),
        "unexpected error: {err}"
    );

    // Deeper nested non-adjacent prefix conflict: "a/b", "a/b-c", "a/b/d".
    let nested_entries = vec![
        (b"a/b".to_vec(), id1.clone()),
        (b"a/b-c".to_vec(), id1.clone()),
        (b"a/b/d".to_vec(), id1.clone()),
    ];
    let err = validate_ref_table(&nested_entries, "branches", true).unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle branches contains conflicting ref hierarchy: 'a/b' and 'a/b/d'"),
        "unexpected error: {err}"
    );

    // Non-conflicting siblings with '-' and '.' prefixes must succeed.
    let valid_entries = vec![
        (b"a-b".to_vec(), id1.clone()),
        (b"a/b".to_vec(), id1.clone()),
        (b"a/c".to_vec(), id1.clone()),
        (b"v1.0".to_vec(), id1.clone()),
        (b"v1/rc1".to_vec(), id1.clone()),
    ];
    validate_ref_table(&valid_entries, "branches", true).expect("siblings should be valid");

    // Verify BundlePayload::encode rejects non-adjacent branch and tag conflicts.
    let mut bad_branches = sample_v1_payload();
    bad_branches.branches = branch_entries;
    let err = bad_branches.encode().unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle branches contains conflicting ref hierarchy: 'a' and 'a/c'"),
        "unexpected encode error: {err}"
    );

    let mut bad_tags = sample_v1_payload();
    bad_tags.tags = tag_entries;
    let err = bad_tags.encode().unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle tags contains conflicting ref hierarchy: 'v1' and 'v1/rc1'"),
        "unexpected encode error: {err}"
    );

    // Verify decode_container rejects raw v2 payload bytes with non-adjacent conflicts.
    let base = sample_v1_payload();
    let mut raw_payload = base
        .encode_version(BundleVersion::V1)
        .expect("encode v1 base");
    raw_payload.extend_from_slice(&3u32.to_be_bytes());
    for name in [b"a".as_slice(), b"a-b".as_slice(), b"a/c".as_slice()] {
        raw_payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(name);
        let alg_name = id1.alg().name().as_bytes();
        raw_payload.extend_from_slice(&(alg_name.len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(alg_name);
        raw_payload.extend_from_slice(&(id1.digest().len() as u32).to_be_bytes());
        raw_payload.extend_from_slice(id1.digest());
    }
    raw_payload.extend_from_slice(&0u32.to_be_bytes());
    raw_payload.extend_from_slice(&0u32.to_be_bytes());
    let container = encode_container(&raw_payload, b"sig").expect("container");
    let err = decode_container(&container).unwrap_err();
    assert!(
        err.to_string()
            .contains("bundle branches contains conflicting ref hierarchy: 'a' and 'a/c'"),
        "unexpected decode error: {err}"
    );
}

#[test]
fn malformed_object_kind_errors_in_verify_and_refs_use_lowercase_display_labels() {
    use pqvcs_kernel::artifact::{ArtifactDigest, Claims, SignatureFile};
    use pqvcs_kernel::chunk::{ChunkerParams, CHUNKER_ID};
    use pqvcs_kernel::crypto::KeyPair;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree};
    use pqvcs_kernel::object::{Blob, FileManifest};
    use pqvcs_kernel::record::{
        op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
    };

    use super::format::{object_id_sort_key, BUNDLE_VERSION_V2};
    use super::verify::verify_bundle_file;

    let alg = HashAlgorithm::Sha384;
    let profile = Profile::Default;
    let kp = KeyPair::generate(profile).expect("keygen");
    let repo_id = [0x66u8; 16];

    let blob_raw = Blob {
        content: b"not a tree".to_vec(),
    }
    .encode()
    .expect("blob encode");
    let blob_id = ObjectId::of_encoded(alg, &blob_raw);

    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree encode");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);

    let manifest_raw = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: ChunkerParams {
            min: 1,
            avg: 2,
            max: 3,
            normalization: 1,
        },
        total_length: 4,
        chunks: vec![(blob_id.clone(), 4)],
    }
    .encode()
    .expect("manifest encode");
    let manifest_id = ObjectId::of_encoded(alg, &manifest_raw);

    let change_raw = Change {
        id: ChangeId::random().expect("change id"),
        parents: vec![],
        predecessors: vec![],
        tree: tree_id.clone(),
        description: b"ok".to_vec(),
        time: 1_700_000_000_000,
    }
    .encode()
    .expect("change encode");
    let change_id = ObjectId::of_encoded(alg, &change_raw);

    let op_rec = LocalOperationRecord {
        repository: repo_id.to_vec(),
        signer: kp.public().key_id(),
        previous: vec![0u8; alg.digest(b"").len()],
        client_time: 1_700_000_000_000,
        operation_type: op_type::SAVE,
        inputs: vec![],
        outputs: vec![change_id.clone(), change_id.clone()],
        delegation: None,
        agent_run: None,
    };
    let signed_op = SignedRecord::sign(&op_rec, &kp, profile).expect("sign op");
    let stored_op = StoredRecord::from_signed(&signed_op)
        .encode()
        .expect("encode op");
    let signer_bytes = PublicKeyFile {
        key: kp.public().clone(),
    }
    .encode()
    .expect("pk file");

    let build_and_verify = |name: &str,
                            mut objects: Vec<(ObjectId, Vec<u8>)>,
                            revisions: Vec<ObjectId>,
                            tags: Vec<(Vec<u8>, ObjectId)>,
                            tag_objects: Vec<(Vec<u8>, ObjectId)>| {
        objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
        let payload = BundlePayload {
            hash_alg: alg,
            profile,
            source_repo: repo_id,
            revset: "all()".to_owned(),
            bases: vec![],
            tips: revisions.clone(),
            revisions,
            objects,
            operations: vec![stored_op.clone()],
            signers: vec![signer_bytes.clone()],
            delegations: vec![],
            branches: vec![],
            tags,
            tag_objects,
        };
        let p_bytes = payload.encode().expect("encode payload");
        let digest = ArtifactDigest::new(alg, &alg.digest(&p_bytes)).expect("digest");
        let claims = Claims::new(1_700_000_000_000).with_name(BUNDLE_VERSION_V2.as_bytes());
        let sig = SignatureFile::sign(&kp, digest, p_bytes.len() as u64, claims)
            .expect("sign bundle")
            .encode()
            .expect("encode sig");
        let container = encode_container(&p_bytes, &sig).expect("container");
        let dir = crate::test_tmp::temp_root()
            .join(format!("bundle-kind-unit-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("test.ordb");
        std::fs::write(&path, container).expect("write");
        let res = verify_bundle_file(&path, None, true);
        let _ = std::fs::remove_dir_all(&dir);
        res
    };

    // 1. verify.rs: exported revision has unexpected object kind (`file manifest`, not `FileManifest`)
    let err = build_and_verify(
        "rev-kind",
        vec![
            (manifest_id.clone(), manifest_raw.clone()),
            (blob_id.clone(), blob_raw.clone()),
        ],
        vec![manifest_id.clone()],
        vec![],
        vec![],
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("has unexpected object kind file manifest") && !err.contains("FileManifest"),
        "unexpected error text: {err}"
    );

    // 2. verify.rs: Change child expected Tree, found `blob` (not `Blob`)
    let bad_tree_change_raw = Change {
        id: ChangeId::random().expect("change id"),
        parents: vec![],
        predecessors: vec![],
        tree: blob_id.clone(),
        description: b"bad tree".to_vec(),
        time: 1_700_000_000_000,
    }
    .encode()
    .expect("bad change encode");
    let bad_tree_change_id = ObjectId::of_encoded(alg, &bad_tree_change_raw);
    let err = build_and_verify(
        "tree-child",
        vec![
            (bad_tree_change_id.clone(), bad_tree_change_raw),
            (blob_id.clone(), blob_raw.clone()),
        ],
        vec![bad_tree_change_id],
        vec![],
        vec![],
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("found blob") && !err.contains("Blob"),
        "unexpected error text: {err}"
    );

    // 3. verify.rs: FileManifest child expected Chunk, found `blob` (not `Blob`)
    let err = build_and_verify(
        "chunk-child",
        vec![
            (change_id.clone(), change_raw.clone()),
            (tree_id.clone(), tree_raw.clone()),
            (manifest_id.clone(), manifest_raw),
            (blob_id.clone(), blob_raw.clone()),
        ],
        vec![change_id.clone()],
        vec![],
        vec![],
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("found blob") && !err.contains("Blob"),
        "unexpected error text: {err}"
    );

    // 4. refs.rs: packaged tag object has unexpected kind `blob` (not `Blob`)
    let err = build_and_verify(
        "tag-kind",
        vec![
            (change_id.clone(), change_raw),
            (tree_id, tree_raw),
            (blob_id.clone(), blob_raw),
        ],
        vec![change_id.clone()],
        vec![(b"v1.0.0".to_vec(), change_id)],
        vec![(b"v1.0.0".to_vec(), blob_id)],
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("has unexpected kind blob") && !err.contains("Blob"),
        "unexpected error text: {err}"
    );
}
