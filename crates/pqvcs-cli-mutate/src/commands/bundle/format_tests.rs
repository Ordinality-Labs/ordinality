use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::format::{
    decode_container, encode_container, encode_container_version, BundlePayload, BundleVersion,
    BUNDLE_MAGIC_V2,
};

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
fn non_adjacent_slash_prefix_conflicts_fail_closed() {
    use super::refs::validate_ref_table;

    let alg = HashAlgorithm::Sha384;
    let id = ObjectId::of_encoded(alg, b"pqvcs/blob/v1\0\0\0\0\x02hi");

    // '-' (0x2D) sorts before '/' (0x2F), separating "a" and "a/c".
    let branches = vec![
        (b"a".to_vec(), id.clone()),
        (b"a-b".to_vec(), id.clone()),
        (b"a/c".to_vec(), id.clone()),
    ];
    let err = validate_ref_table(&branches, "branches", true).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("conflicting ref hierarchy: 'a' and 'a/c'"),
        "expected shorter prefix first ('a' and 'a/c'), got: {msg}"
    );

    // '.' (0x2E) sorts before '/' (0x2F), separating "v1" and "v1/rc1".
    let tags = vec![
        (b"v1".to_vec(), id.clone()),
        (b"v1.0".to_vec(), id.clone()),
        (b"v1/rc1".to_vec(), id.clone()),
    ];
    let err = validate_ref_table(&tags, "tags", false).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("conflicting ref hierarchy: 'v1' and 'v1/rc1'"),
        "expected shorter prefix first ('v1' and 'v1/rc1'), got: {msg}"
    );

    // Multi-level non-adjacent conflict ("a/b", "a/b-c", "a/b/d").
    let nested = vec![
        (b"a/b".to_vec(), id.clone()),
        (b"a/b-c".to_vec(), id.clone()),
        (b"a/b/d".to_vec(), id.clone()),
    ];
    let err = validate_ref_table(&nested, "branches", true).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("conflicting ref hierarchy: 'a/b' and 'a/b/d'"),
        "expected shorter prefix first ('a/b' and 'a/b/d'), got: {msg}"
    );

    // Non-conflicting similar prefixes should succeed.
    let ok_refs = vec![
        (b"a".to_vec(), id.clone()),
        (b"a-b".to_vec(), id.clone()),
        (b"a.c".to_vec(), id.clone()),
        (b"aa/b".to_vec(), id),
    ];
    validate_ref_table(&ok_refs, "branches", true).expect("non-conflicting refs should pass");
}

#[test]
fn multi_branch_fast_forward_plan_with_shared_ancestors() {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::path::PathBuf;

    use pqvcs_kernel::artifact::ArtifactDigest;
    use pqvcs_kernel::crypto::KeyId;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    use super::format::object_id_sort_key;
    use super::import::build_import_plan;
    use super::verify::VerifiedBundle;
    use super::BundleImportArgs;

    struct CountingStore {
        objects: HashMap<ObjectId, Vec<u8>>,
        get_calls: Cell<usize>,
        contains_calls: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            unimplemented!("not needed for read-only plan tests")
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.get_calls.set(self.get_calls.get().saturating_add(1));
            self.objects
                .get(id)
                .cloned()
                .ok_or_else(|| KernelError::NotFound(id.clone()))
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.contains_calls
                .set(self.contains_calls.get().saturating_add(1));
            Ok(self.objects.contains_key(id))
        }
    }

    let alg = HashAlgorithm::Sha384;
    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree encode");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);

    let make_change = |parents: Vec<ObjectId>, desc: &[u8]| -> (ObjectId, Vec<u8>) {
        let ch = Change {
            id: ChangeId::random().expect("change id"),
            parents,
            predecessors: vec![],
            tree: tree_id.clone(),
            description: desc.to_vec(),
            time: 1_700_000_000_000,
        };
        let raw = ch.encode().expect("encode change");
        let id = ObjectId::of_encoded(alg, &raw);
        (id, raw)
    };

    // Store holds root -> store_mid (shared ancestor in local store).
    let (root_id, root_raw) = make_change(vec![], b"root");
    let (store_mid_id, store_mid_raw) = make_change(vec![root_id.clone()], b"store-mid");

    // Bundle holds bundle_shared (child of store_mid) -> tip_a, tip_b, tip_c.
    let (bundle_shared_id, bundle_shared_raw) =
        make_change(vec![store_mid_id.clone()], b"bundle-shared");
    let (tip_a_id, tip_a_raw) = make_change(vec![bundle_shared_id.clone()], b"tip-a");
    let (tip_b_id, tip_b_raw) = make_change(vec![bundle_shared_id.clone()], b"tip-b");
    let (tip_c_id, tip_c_raw) = make_change(vec![bundle_shared_id.clone()], b"tip-c");

    let mut store_map = HashMap::new();
    store_map.insert(root_id.clone(), root_raw);
    store_map.insert(store_mid_id.clone(), store_mid_raw);
    let store = CountingStore {
        objects: store_map,
        get_calls: Cell::new(0),
        contains_calls: Cell::new(0),
    };

    let mut bundle_objects = vec![
        (tree_id.clone(), tree_raw),
        (bundle_shared_id, bundle_shared_raw),
        (tip_a_id.clone(), tip_a_raw),
        (tip_b_id.clone(), tip_b_raw),
        (tip_c_id.clone(), tip_c_raw),
    ];
    bundle_objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    let view = View::new(
        root_id.clone(),
        vec![
            (b"branch-a".to_vec(), root_id.clone()),
            (b"branch-b".to_vec(), root_id.clone()),
            (b"branch-c".to_vec(), root_id.clone()),
        ],
    )
    .expect("view");

    let payload = BundlePayload {
        hash_alg: alg,
        profile: Profile::Default,
        source_repo: [0x33; 16],
        revset: "all()".to_owned(),
        bases: vec![store_mid_id],
        tips: vec![tip_a_id.clone(), tip_b_id.clone(), tip_c_id.clone()],
        revisions: vec![tip_a_id.clone(), tip_b_id.clone(), tip_c_id.clone()],
        objects: bundle_objects,
        operations: vec![],
        signers: vec![],
        delegations: vec![],
        branches: vec![
            (b"branch-a".to_vec(), tip_a_id.clone()),
            (b"branch-b".to_vec(), tip_b_id.clone()),
            (b"branch-c".to_vec(), tip_c_id.clone()),
        ],
        tags: vec![],
        tag_objects: vec![],
    };

    let verified = VerifiedBundle {
        version: BundleVersion::V2,
        payload,
        payload_digest: ArtifactDigest::new(alg, &alg.digest(b"test")).expect("digest"),
        exporter_key_id: KeyId::from_slice(&[0x44; 48]).expect("key id"),
        signing_time: 1_700_000_000_000,
        signers: vec![],
        verified_tags: vec![],
    };

    let args = BundleImportArgs {
        path: PathBuf::from("test.ordb"),
        branch: None,
        prefix: None,
        no_tags: false,
        revision: None,
        force: false,
        allow_untrusted: true,
        local_trust_only: true,
    };

    let plan = build_import_plan(&store, &view, &verified, &args)
        .expect("all three branches should fast-forward from shared root");
    assert_eq!(plan.branches.len(), 3);
    assert!(plan.branches.iter().all(|b| !b.created));
    // Shared store ancestor (`store_mid`) is fetched and decoded only once across all 3 branches.
    assert_eq!(store.get_calls.get(), 1);

    // Divergent branch (sibling of root, not an ancestor of tip_a) must fail without --force.
    let (divergent_id, _) = make_change(vec![], b"divergent");
    let divergent_view = View::new(root_id.clone(), vec![(b"branch-a".to_vec(), divergent_id)])
        .expect("divergent view");
    let err = match build_import_plan(&store, &divergent_view, &verified, &args) {
        Err(err) => err,
        Ok(_) => panic!("expected non-fast-forward error"),
    };
    assert!(
        err.to_string().contains("is not an ancestor"),
        "expected non-fast-forward error, got: {err}"
    );

    // Direct BundleAncestryChecker edge cases:
    // 1. Missing object IDs are cached as None (store.contains is only called once).
    // 2. Corrupt Change bytes propagate decode errors immediately.
    use super::import::BundleAncestryChecker;

    let missing_id = ObjectId::of_encoded(alg, b"missing-change");
    let (dangling_tip_id, dangling_tip_raw) =
        make_change(vec![missing_id.clone()], b"dangling-tip");
    let corrupt_id = ObjectId::of_encoded(alg, b"not-a-valid-change");
    let edge_objects = vec![
        (dangling_tip_id.clone(), dangling_tip_raw),
        (corrupt_id.clone(), b"not-a-valid-change".to_vec()),
    ];
    let edge_store = CountingStore {
        objects: HashMap::new(),
        get_calls: Cell::new(0),
        contains_calls: Cell::new(0),
    };
    let mut checker = BundleAncestryChecker::new(&edge_store, &edge_objects);
    assert!(checker
        .is_fast_forward(&root_id, &root_id)
        .expect("trivial equal check"));
    assert_eq!(edge_store.contains_calls.get(), 0);

    assert!(!checker
        .is_fast_forward(&root_id, &dangling_tip_id)
        .expect("missing ancestor returns false"));
    let first_contains = edge_store.contains_calls.get();
    assert_eq!(first_contains, 1);
    assert!(!checker
        .is_fast_forward(&root_id, &dangling_tip_id)
        .expect("cached missing ancestor returns false"));
    assert_eq!(edge_store.contains_calls.get(), first_contains);

    let corrupt_err = checker
        .is_fast_forward(&root_id, &corrupt_id)
        .expect_err("corrupt change must propagate decode error");
    assert!(!corrupt_err.to_string().is_empty());
}

#[test]
fn synthetic_v2_bundle_scaling_check() {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use pqvcs_kernel::artifact::ArtifactDigest;
    use pqvcs_kernel::crypto::KeyId;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    use super::format::object_id_sort_key;
    use super::import::build_import_plan;
    use super::refs::validate_ref_table;
    use super::verify::VerifiedBundle;
    use super::BundleImportArgs;

    struct MemStore(HashMap<ObjectId, Vec<u8>>);
    impl ObjectStore for MemStore {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            unimplemented!()
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0
                .get(id)
                .cloned()
                .ok_or_else(|| KernelError::NotFound(id.clone()))
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            Ok(self.0.contains_key(id))
        }
    }

    let alg = HashAlgorithm::Sha384;
    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree encode");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);

    let make_change = |parents: Vec<ObjectId>, desc: &[u8]| -> (ObjectId, Vec<u8>) {
        let ch = Change {
            id: ChangeId::random().expect("change id"),
            parents,
            predecessors: vec![],
            tree: tree_id.clone(),
            description: desc.to_vec(),
            time: 1_700_000_000_000,
        };
        let raw = ch.encode().expect("encode change");
        let id = ObjectId::of_encoded(alg, &raw);
        (id, raw)
    };

    // Build a shared chain of 100 commits in the bundle descending from a base in store.
    let (base_id, base_raw) = make_change(vec![], b"base");
    let mut store_map = HashMap::new();
    store_map.insert(base_id.clone(), base_raw);
    let store = MemStore(store_map);

    let mut objects = vec![(tree_id.clone(), tree_raw)];
    let mut prev = base_id.clone();
    for i in 0..100usize {
        let (id, raw) = make_change(vec![prev], format!("shared-{i}").as_bytes());
        objects.push((id.clone(), raw));
        prev = id;
    }
    let shared_head = prev;

    // Add 1,000 extra blob objects to simulate a realistic object table.
    for i in 0..1000usize {
        let blob = format!("pqvcs/blob/v1\0\0\0\0\x04{:04}", i).into_bytes();
        let id = ObjectId::of_encoded(alg, &blob);
        objects.push((id, blob));
    }

    // Build 400 branches and 400 tags.
    let mut branches = Vec::with_capacity(400);
    let mut tags = Vec::with_capacity(400);
    let mut view_branches = Vec::with_capacity(400);
    for i in 0..400usize {
        let name = format!("topic/{i:04}").into_bytes();
        let (tip_id, tip_raw) = make_change(vec![shared_head.clone()], &name);
        objects.push((tip_id.clone(), tip_raw));
        branches.push((name, tip_id.clone()));
        view_branches.push((format!("topic/{i:04}").into_bytes(), base_id.clone()));
        tags.push((format!("rel/v{i:04}").into_bytes(), tip_id));
    }
    objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    validate_ref_table(&branches, "branches", true).expect("branches valid");
    validate_ref_table(&tags, "tags", false).expect("tags valid");

    let view = View::new(base_id.clone(), view_branches).expect("view");
    let payload = BundlePayload {
        hash_alg: alg,
        profile: Profile::Default,
        source_repo: [0x55; 16],
        revset: "all()".to_owned(),
        bases: vec![base_id],
        tips: vec![],
        revisions: vec![],
        objects,
        operations: vec![],
        signers: vec![],
        delegations: vec![],
        branches,
        tags,
        tag_objects: vec![],
    };
    let verified = VerifiedBundle {
        version: BundleVersion::V2,
        payload,
        payload_digest: ArtifactDigest::new(alg, &alg.digest(b"bench")).expect("digest"),
        exporter_key_id: KeyId::from_slice(&[0x66; 48]).expect("key id"),
        signing_time: 1_700_000_000_000,
        signers: vec![],
        verified_tags: vec![],
    };
    let args = BundleImportArgs {
        path: PathBuf::from("bench.ordb"),
        branch: None,
        prefix: None,
        no_tags: true,
        revision: None,
        force: false,
        allow_untrusted: true,
        local_trust_only: true,
    };

    let plan = build_import_plan(&store, &view, &verified, &args).expect("plan");
    assert_eq!(plan.branches.len(), 400);
}
