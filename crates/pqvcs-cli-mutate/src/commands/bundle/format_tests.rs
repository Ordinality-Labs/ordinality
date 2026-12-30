use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::format::{
    decode_container, encode_container, encode_container_version, object_id_sort_key,
    BundlePayload, BundleVersion, BUNDLE_MAGIC_V2,
};
use super::import::{build_import_plan, BundleAncestryChecker};
use super::refs::{validate_ref_table, BundleTagKind, VerifiedBundleTag};
use super::verify::VerifiedBundle;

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

struct CountingStore {
    objects: HashMap<ObjectId, Vec<u8>>,
    get_calls: AtomicUsize,
    contains_calls: AtomicUsize,
}

impl ObjectStore for CountingStore {
    fn put(&self, _data: &[u8]) -> Result<ObjectId, KernelError> {
        unimplemented!()
    }
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        self.objects
            .get(id)
            .cloned()
            .ok_or(KernelError::InvalidParams("object not found"))
    }
    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.contains_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.objects.contains_key(id))
    }
}

fn make_test_change(
    alg: HashAlgorithm,
    tree_id: &ObjectId,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> (ObjectId, Vec<u8>) {
    let ch = Change {
        id: ChangeId::random().expect("change id"),
        parents,
        predecessors: vec![],
        tree: tree_id.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    let raw = ch.encode().expect("encode change");
    (ObjectId::of_encoded(alg, &raw), raw)
}

fn default_import_args(force: bool) -> super::BundleImportArgs {
    super::BundleImportArgs {
        path: std::path::PathBuf::from("test.ordb"),
        branch: None,
        prefix: None,
        no_tags: false,
        revision: None,
        force,
        allow_untrusted: true,
        local_trust_only: true,
    }
}

fn make_verified_bundle(
    alg: HashAlgorithm,
    tips: Vec<ObjectId>,
    objects: Vec<(ObjectId, Vec<u8>)>,
    branches: Vec<(Vec<u8>, ObjectId)>,
    tags: Vec<(Vec<u8>, ObjectId)>,
    verified_tags: Vec<VerifiedBundleTag>,
) -> VerifiedBundle {
    VerifiedBundle {
        version: BundleVersion::V2,
        payload: BundlePayload {
            hash_alg: alg,
            profile: Profile::Default,
            source_repo: [0x44; 16],
            revset: "all()".to_owned(),
            bases: vec![],
            tips: tips.clone(),
            revisions: tips,
            objects,
            operations: vec![],
            signers: vec![],
            delegations: vec![],
            branches,
            tags,
            tag_objects: vec![],
        },
        payload_digest: ArtifactDigest::new(alg, &alg.digest(b"test-bundle")).expect("digest"),
        exporter_key_id: KeyId::from_slice(&[0u8; 48]).expect("key id"),
        signing_time: 1_700_000_000_000,
        signers: vec![],
        verified_tags,
    }
}

#[test]
fn multi_branch_fast_forward_shares_ancestors_and_caches_decodes() {
    let alg = HashAlgorithm::Sha384;
    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);

    // Shared history: root (store) -> mid_store (store) -> mid_bundle (bundle) -> tip_a / tip_b (bundle)
    let (root_id, root_raw) = make_test_change(alg, &tree_id, vec![], "root", 1);
    let (mid_store_id, mid_store_raw) =
        make_test_change(alg, &tree_id, vec![root_id.clone()], "mid-store", 2);
    let (mid_bundle_id, mid_bundle_raw) =
        make_test_change(alg, &tree_id, vec![mid_store_id.clone()], "mid-bundle", 3);
    let (tip_a_id, tip_a_raw) =
        make_test_change(alg, &tree_id, vec![mid_bundle_id.clone()], "tip-a", 4);
    let (tip_b_id, tip_b_raw) =
        make_test_change(alg, &tree_id, vec![mid_bundle_id.clone()], "tip-b", 5);
    let (divergent_id, divergent_raw) =
        make_test_change(alg, &tree_id, vec![root_id.clone()], "divergent", 6);

    let store = CountingStore {
        objects: HashMap::from([
            (root_id.clone(), root_raw),
            (mid_store_id.clone(), mid_store_raw),
            (divergent_id.clone(), divergent_raw),
        ]),
        get_calls: AtomicUsize::new(0),
        contains_calls: AtomicUsize::new(0),
    };

    let mut bundle_objects = vec![
        (tree_id, tree_raw),
        (mid_bundle_id, mid_bundle_raw),
        (tip_a_id.clone(), tip_a_raw),
        (tip_b_id.clone(), tip_b_raw),
    ];
    bundle_objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));

    let mut checker = BundleAncestryChecker::new(&store, &bundle_objects);

    // Trivial equal check must not build the bundle object map.
    assert!(checker
        .is_fast_forward(&tip_a_id, &tip_a_id)
        .expect("equal fast-forward"));
    assert!(!checker.has_built_object_map());

    // First non-trivial check builds the object map and decodes mid_store from store once.
    assert!(checker
        .is_fast_forward(&root_id, &tip_a_id)
        .expect("tip_a fast-forwards root"));
    assert!(checker.has_built_object_map());
    let gets_after_first = store.get_calls.load(Ordering::Relaxed);
    assert_eq!(gets_after_first, 1, "only mid_store should be fetched");

    // Second branch sharing mid_bundle -> mid_store -> root reuses cached parents (zero new store gets).
    assert!(checker
        .is_fast_forward(&root_id, &tip_b_id)
        .expect("tip_b fast-forwards root"));
    assert_eq!(
        store.get_calls.load(Ordering::Relaxed),
        gets_after_first,
        "shared store ancestor must be decoded at most once"
    );

    // Non-fast-forward check returns false.
    assert!(!checker
        .is_fast_forward(&divergent_id, &tip_b_id)
        .expect("divergent is not an ancestor"));

    // Missing object ID is cached as None and does not re-query store on repeated lookups.
    let missing_id = ObjectId::of_encoded(alg, b"missing-commit");
    let contains_before = store.contains_calls.load(Ordering::Relaxed);
    assert!(!checker
        .is_fast_forward(&root_id, &missing_id)
        .expect("missing target returns false"));
    let contains_after_first = store.contains_calls.load(Ordering::Relaxed);
    assert_eq!(contains_after_first, contains_before + 1);
    assert!(!checker
        .is_fast_forward(&root_id, &missing_id)
        .expect("repeated missing target returns false"));
    assert_eq!(
        store.contains_calls.load(Ordering::Relaxed),
        contains_after_first,
        "missing object ID must be cached as None"
    );

    // Invalid Change bytes in bundle propagate decode errors immediately.
    let corrupt_id = ObjectId::of_encoded(alg, b"not-a-valid-change");
    let corrupt_objects = vec![(corrupt_id.clone(), b"not-a-valid-change".to_vec())];
    let mut corrupt_checker = BundleAncestryChecker::new(&store, &corrupt_objects);
    assert!(corrupt_checker
        .is_fast_forward(&root_id, &corrupt_id)
        .is_err());

    // Multi-branch build_import_plan succeeds for fast-forward branches and rejects non-fast-forward without --force.
    let mut tips = vec![tip_a_id.clone(), tip_b_id.clone()];
    tips.sort_by(|a, b| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
    let verified = make_verified_bundle(
        alg,
        tips,
        bundle_objects,
        vec![
            (b"feat-a".to_vec(), tip_a_id),
            (b"feat-b".to_vec(), tip_b_id),
        ],
        vec![],
        vec![],
    );
    let ff_view = View::new(
        root_id.clone(),
        vec![
            (b"feat-a".to_vec(), root_id.clone()),
            (b"feat-b".to_vec(), mid_store_id),
        ],
    )
    .expect("ff view");
    let plan = build_import_plan(&store, &ff_view, &verified, &default_import_args(false))
        .expect("ff import plan");
    assert_eq!(plan.branches.len(), 2);
    assert!(plan.branches.iter().all(|b| !b.created));

    let non_ff_view = View::new(
        root_id.clone(),
        vec![
            (b"feat-a".to_vec(), divergent_id),
            (b"feat-b".to_vec(), root_id),
        ],
    )
    .expect("non-ff view");
    let err = build_import_plan(&store, &non_ff_view, &verified, &default_import_args(false))
        .err()
        .expect("non-ff should fail without --force");
    assert!(err.to_string().contains("is not an ancestor"), "got: {err}");
    let forced = build_import_plan(&store, &non_ff_view, &verified, &default_import_args(true))
        .expect("forced import plan");
    assert_eq!(forced.branches.len(), 2);
}

#[test]
fn synthetic_v2_bundle_scaling_check() {
    let alg = HashAlgorithm::Sha384;
    let tree_raw = Tree::new(vec![])
        .expect("empty tree")
        .encode()
        .expect("tree");
    let tree_id = ObjectId::of_encoded(alg, &tree_raw);

    let mut store_map = HashMap::new();
    let mut bundle_objects = vec![(tree_id.clone(), tree_raw)];

    // 100-commit shared chain: first 50 in local store, next 50 in bundle.
    let mut prev_id: Option<ObjectId> = None;
    let mut store_chain_ids = Vec::new();
    for i in 0..100u32 {
        let (id, raw) = make_test_change(
            alg,
            &tree_id,
            prev_id.clone().into_iter().collect(),
            &format!("shared-{i}"),
            1_700_000_000_000 + u64::from(i),
        );
        if i < 50 {
            store_map.insert(id.clone(), raw);
            store_chain_ids.push(id.clone());
        } else {
            bundle_objects.push((id.clone(), raw));
        }
        prev_id = Some(id);
    }
    let shared_tip = prev_id.expect("shared tip");

    let num_refs = 300usize;
    let mut view_branches = Vec::with_capacity(num_refs);
    let mut bundle_branches = Vec::with_capacity(num_refs);
    let mut bundle_tags = Vec::with_capacity(num_refs);
    let mut verified_tags = Vec::with_capacity(num_refs);
    let mut tips = Vec::with_capacity(num_refs);
    for i in 0..num_refs {
        let (tip_id, raw) = make_test_change(
            alg,
            &tree_id,
            vec![shared_tip.clone()],
            &format!("tip-{i}"),
            1_700_000_100_000 + i as u64,
        );
        bundle_objects.push((tip_id.clone(), raw));
        tips.push(tip_id.clone());

        let bname = format!("team/group-{:02}/branch-{:04}", i / 25, i).into_bytes();
        let existing_id = store_chain_ids[i % store_chain_ids.len()].clone();
        view_branches.push((bname.clone(), existing_id));
        bundle_branches.push((bname, tip_id.clone()));

        let tname = format!("releases/v1.{:02}/tag-{:04}", i / 25, i).into_bytes();
        bundle_tags.push((tname.clone(), tip_id.clone()));
        verified_tags.push(VerifiedBundleTag {
            name: tname,
            target: tip_id,
            kind: BundleTagKind::Lightweight,
            tag_object: None,
            signer_key_id: None,
        });
    }
    bundle_objects.sort_by(|(a, _), (b, _)| object_id_sort_key(a).cmp(&object_id_sort_key(b)));
    bundle_branches.sort_by(|(a, _), (b, _)| a.cmp(b));
    bundle_tags.sort_by(|(a, _), (b, _)| a.cmp(b));

    validate_ref_table(&bundle_branches, "branches", true).expect("valid branches");
    validate_ref_table(&bundle_tags, "tags", false).expect("valid tags");

    let verified = make_verified_bundle(
        alg,
        tips,
        bundle_objects,
        bundle_branches,
        bundle_tags,
        verified_tags,
    );
    let view = View::new(store_chain_ids[0].clone(), view_branches).expect("view");
    let store = CountingStore {
        objects: store_map,
        get_calls: AtomicUsize::new(0),
        contains_calls: AtomicUsize::new(0),
    };
    let plan = build_import_plan(&store, &view, &verified, &default_import_args(false))
        .expect("import plan");
    assert_eq!(plan.branches.len(), num_refs);
    assert_eq!(plan.tags.len(), num_refs);
    // Each of the 50 store commits in the shared chain must be fetched at most once across all 300 branches.
    assert!(
        store.get_calls.load(Ordering::Relaxed) <= 50,
        "expected <= 50 store gets across {num_refs} branches, got {}",
        store.get_calls.load(Ordering::Relaxed)
    );
}
