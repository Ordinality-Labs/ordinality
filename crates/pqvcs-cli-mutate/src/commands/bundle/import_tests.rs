use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;

use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::format::{object_id_sort_key, BundlePayload, BundleVersion};
use super::import::{build_import_plan, BundleAncestryChecker};
use super::refs::validate_ref_table;
use super::verify::VerifiedBundle;
use super::BundleImportArgs;

#[test]
fn multi_branch_fast_forward_plan_with_shared_ancestors() {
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
