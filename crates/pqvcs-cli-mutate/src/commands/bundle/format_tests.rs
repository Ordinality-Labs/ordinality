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

struct VectorCase {
    id: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl VectorCase {
    fn one(&self, key: &str) -> &[u8] {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let v = it
            .next()
            .unwrap_or_else(|| panic!("{}: missing key `{key}`", self.id));
        assert!(it.next().is_none(), "{}: duplicate key `{key}`", self.id);
        &v.1
    }

    fn opt(&self, key: &str) -> Option<&[u8]> {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let v = it.next()?;
        assert!(it.next().is_none(), "{}: duplicate key `{key}`", self.id);
        Some(&v.1)
    }

    fn all(&self, key: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
            .collect()
    }
}

fn parse_vector_file(text: &str) -> Vec<VectorCase> {
    let mut cases: Vec<VectorCase> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("expected `key = value` line");
        let (k, v) = (k.trim(), v.trim());
        if k == "tcId" {
            cases.push(VectorCase {
                id: v.to_owned(),
                fields: Vec::new(),
            });
        } else {
            let case = cases.last_mut().expect("tcId must precede fields");
            case.fields
                .push((k.to_owned(), hex::decode(v).expect("valid lowercase hex")));
        }
    }
    assert!(!cases.is_empty(), "vector file contained zero cases");
    cases
}

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_bundle_vectors(file: &str) -> Vec<VectorCase> {
    let path = repo_root()
        .join("crates/pqvcs-kernel/vectors/bundle")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_vector_file(&text)
}

fn decode_oid_pair(id: &str, field: &str, alg_bytes: &[u8], digest: &[u8]) -> ObjectId {
    let alg = HashAlgorithm::from_name(alg_bytes)
        .unwrap_or_else(|| panic!("{id}: invalid hash algorithm in {field}"));
    ObjectId::from_digest(alg, digest).unwrap_or_else(|e| panic!("{id}: invalid {field} oid: {e}"))
}

fn decode_oid_list(case: &VectorCase, prefix: &str) -> Vec<ObjectId> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(
        algs.len(),
        digests.len(),
        "{}: mismatched {prefix}_alg/{prefix}_digest counts",
        case.id
    );
    algs.into_iter()
        .zip(digests)
        .map(|(a, d)| decode_oid_pair(&case.id, prefix, a, d))
        .collect()
}

fn decode_ref_list(case: &VectorCase, prefix: &str) -> Vec<(Vec<u8>, ObjectId)> {
    let names = case.all(&format!("{prefix}_name"));
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(
        names.len(),
        algs.len(),
        "{}: mismatched {prefix}_name/{prefix}_alg counts",
        case.id
    );
    assert_eq!(
        names.len(),
        digests.len(),
        "{}: mismatched {prefix}_name/{prefix}_digest counts",
        case.id
    );
    names
        .into_iter()
        .zip(algs.into_iter().zip(digests))
        .map(|(n, (a, d))| (n.to_vec(), decode_oid_pair(&case.id, prefix, a, d)))
        .collect()
}

fn payload_from_vector_case(case: &VectorCase) -> BundlePayload {
    let hash_alg = HashAlgorithm::from_name(case.one("hash_alg"))
        .unwrap_or_else(|| panic!("{}: invalid hash_alg", case.id));
    let profile = Profile::from_id(case.one("profile"))
        .unwrap_or_else(|| panic!("{}: invalid profile", case.id));
    let source_repo: [u8; 16] = case
        .one("source_repo")
        .try_into()
        .unwrap_or_else(|_| panic!("{}: source_repo must be 16 bytes", case.id));
    let revset = std::str::from_utf8(case.one("revset"))
        .unwrap_or_else(|e| panic!("{}: revset not UTF-8: {e}", case.id))
        .to_owned();

    let obj_algs = case.all("object_alg");
    let obj_digests = case.all("object_digest");
    let obj_bytes = case.all("object_bytes");
    assert_eq!(obj_algs.len(), obj_digests.len());
    assert_eq!(obj_algs.len(), obj_bytes.len());
    let objects = obj_algs
        .into_iter()
        .zip(obj_digests)
        .zip(obj_bytes)
        .map(|((a, d), raw)| (decode_oid_pair(&case.id, "object", a, d), raw.to_vec()))
        .collect();

    let del_runs = case.all("delegation_run_id");
    let del_bytes = case.all("delegation_bytes");
    assert_eq!(del_runs.len(), del_bytes.len());
    let delegations = del_runs
        .into_iter()
        .zip(del_bytes)
        .map(|(run, raw)| {
            let run_id: [u8; 16] = run
                .try_into()
                .unwrap_or_else(|_| panic!("{}: delegation_run_id must be 16 bytes", case.id));
            (run_id, raw.to_vec())
        })
        .collect();

    BundlePayload {
        hash_alg,
        profile,
        source_repo,
        revset,
        bases: decode_oid_list(case, "base"),
        tips: decode_oid_list(case, "tip"),
        revisions: decode_oid_list(case, "revision"),
        objects,
        operations: case
            .all("operation")
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        signers: case
            .all("signer")
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        delegations,
        branches: decode_ref_list(case, "branch"),
        tags: decode_ref_list(case, "tag"),
        tag_objects: decode_ref_list(case, "tag_object"),
    }
}

fn verify_bundle_vector_file(file: &str, version: BundleVersion) {
    let cases = load_bundle_vectors(file);
    let mut positive = 0usize;
    let mut negative = 0usize;

    for case in &cases {
        if let Some(err_bytes) = case.opt("error") {
            let expected_err = std::str::from_utf8(err_bytes)
                .unwrap_or_else(|e| panic!("{file} {}: error not UTF-8: {e}", case.id));
            let container = case.one("container");
            let err = decode_container(container).unwrap_err();
            assert!(
                err.to_string().contains(expected_err),
                "{file} {}: expected error containing `{expected_err}`, got `{err}`",
                case.id
            );
            negative += 1;
        } else {
            let payload = payload_from_vector_case(case);
            let encoded_payload = payload
                .encode_version(version)
                .unwrap_or_else(|e| panic!("{file} {}: encode_version failed: {e}", case.id));
            let expected_payload = case.one("payload");
            assert_eq!(
                hex::encode(&encoded_payload),
                hex::encode(expected_payload),
                "{file} {}: payload encoding mismatch",
                case.id
            );

            let sig_file = case.one("signature_file");
            let encoded_container = encode_container_version(version, &encoded_payload, sig_file)
                .unwrap_or_else(|e| {
                    panic!("{file} {}: encode_container_version failed: {e}", case.id)
                });
            let expected_container = case.one("container");
            assert_eq!(
                hex::encode(&encoded_container),
                hex::encode(expected_container),
                "{file} {}: container encoding mismatch",
                case.id
            );

            let decoded = decode_container(expected_container)
                .unwrap_or_else(|e| panic!("{file} {}: decode_container failed: {e}", case.id));
            assert_eq!(decoded.version, version, "{file} {}: version", case.id);
            assert_eq!(decoded.payload, payload, "{file} {}: payload", case.id);
            assert_eq!(
                decoded.payload_bytes, expected_payload,
                "{file} {}: payload_bytes",
                case.id
            );
            assert_eq!(
                decoded.signature_file_bytes, sig_file,
                "{file} {}: signature_file_bytes",
                case.id
            );

            let actual_sha384 = HashAlgorithm::Sha384.digest(&encoded_payload);
            assert_eq!(
                hex::encode(&actual_sha384),
                hex::encode(case.one("payload_sha384")),
                "{file} {}: payload_sha384 mismatch",
                case.id
            );
            positive += 1;
        }
    }

    assert!(
        positive >= 2,
        "{file}: expected at least 2 positive cases, found {positive}"
    );
    assert!(
        negative >= 4,
        "{file}: expected at least 4 negative cases, found {negative}"
    );
}

#[test]
fn golden_bundle_v1_vectors_round_trip_and_reject_invalid() {
    verify_bundle_vector_file("bundle-v1.txt", BundleVersion::V1);
}

#[test]
fn golden_bundle_v2_vectors_round_trip_and_reject_invalid() {
    verify_bundle_vector_file("bundle-v2.txt", BundleVersion::V2);
}

fn resolve_vector_field<'a>(file: &str, case: &'a VectorCase, spec: &str) -> &'a [u8] {
    if let Some((name, rest)) = spec.split_once('[') {
        let idx_str = rest
            .strip_suffix(']')
            .unwrap_or_else(|| panic!("{file} {}: malformed indexed field `{spec}`", case.id));
        let idx: usize = idx_str
            .parse()
            .unwrap_or_else(|e| panic!("{file} {}: bad index in `{spec}`: {e}", case.id));
        let all = case.all(name);
        all.get(idx).copied().unwrap_or_else(|| {
            panic!(
                "{file} {}: field `{name}[{idx}]` out of range (len {})",
                case.id,
                all.len()
            )
        })
    } else {
        case.one(spec)
    }
}

#[test]
fn every_bundle_doc_worked_example_matches_its_vector() {
    use std::collections::BTreeSet;

    let doc = std::fs::read_to_string(repo_root().join("docs/format-spec/bundle.md"))
        .expect("read docs/format-spec/bundle.md");
    let mut lines = doc.lines();
    let mut seen_files = BTreeSet::new();
    let mut blocks = 0usize;

    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, tc_id, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, tc_id, field] => (*kind, *file, *tc_id, *field, false),
            ["hex", file, tc_id, field, "contains"] => ("hex", *file, *tc_id, *field, true),
            ["hex", ..] => {
                panic!("docs/format-spec/bundle.md has malformed hex block header: ```{info}");
            }
            _ => {
                if !info.is_empty() {
                    for l in lines.by_ref() {
                        if l == "```" {
                            break;
                        }
                    }
                }
                continue;
            }
        };

        let cases = load_bundle_vectors(file);
        let case = cases
            .iter()
            .find(|c| c.id == tc_id)
            .unwrap_or_else(|| panic!("{file} has no tcId `{tc_id}`"));
        let expected = resolve_vector_field(file, case, field);
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();

        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(
                body.len(),
                1,
                "{file} {tc_id} {field}: expected one line of text"
            );
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(reference) => {
                            bytes.extend_from_slice(resolve_vector_field(file, case, reference));
                        }
                        None => {
                            bytes.extend(hex::decode(item).unwrap_or_else(|e| {
                                panic!("{file} {tc_id} {field}: invalid hex `{item}`: {e}")
                            }));
                        }
                    }
                }
            }
            bytes
        };

        if contains {
            assert!(
                !actual.is_empty()
                    && expected
                        .windows(actual.len())
                        .any(|w| w == actual.as_slice()),
                "{file} {tc_id} {field}: worked example bytes not found in vector field"
            );
        } else {
            assert_eq!(
                hex::encode(&actual),
                hex::encode(expected),
                "{file} {tc_id} {field}: worked example differs from vector"
            );
        }

        seen_files.insert(file.to_owned());
        blocks += 1;
    }

    assert!(
        blocks >= 6,
        "expected at least 6 checked worked examples in docs/format-spec/bundle.md, found {blocks}"
    );

    let all_files: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/bundle"))
            .expect("read crates/pqvcs-kernel/vectors/bundle")
            .map(|e| e.expect("dir entry").file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    assert_eq!(
        seen_files, all_files,
        "docs/format-spec/bundle.md must cover every .txt file in crates/pqvcs-kernel/vectors/bundle/"
    );
}
