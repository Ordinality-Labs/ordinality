use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::create::{collect_change_ancestors, collect_object_closure};
use super::format::{object_id_sort_key, BundlePayload, BundleVersion};
use super::import::{build_import_plan, BundleAncestryChecker};
use super::refs::{validate_ref_table, BundleTagKind, VerifiedBundleTag};
use super::stage::stage_verified_objects;
use super::verify::VerifiedBundle;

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
    let plan = build_import_plan(
        &store,
        &ff_view,
        &verified,
        &default_import_args(false),
        NameFolding::default(),
    )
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
    let err = build_import_plan(
        &store,
        &non_ff_view,
        &verified,
        &default_import_args(false),
        NameFolding::default(),
    )
    .err()
    .expect("non-ff should fail without --force");
    assert!(err.to_string().contains("is not an ancestor"), "got: {err}");
    let forced = build_import_plan(
        &store,
        &non_ff_view,
        &verified,
        &default_import_args(true),
        NameFolding::default(),
    )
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
    let plan = build_import_plan(
        &store,
        &view,
        &verified,
        &default_import_args(false),
        NameFolding::default(),
    )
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

struct BatchRecordingStore {
    alg: HashAlgorithm,
    objects: HashMap<ObjectId, Vec<u8>>,
    hint_calls: Mutex<Vec<(u64, u64)>>,
    put_calls: AtomicUsize,
    put_batch_calls: Mutex<Vec<usize>>,
    get_calls: AtomicUsize,
    get_batch_calls: Mutex<Vec<Vec<ObjectId>>>,
    override_written_id: Option<ObjectId>,
}

impl BatchRecordingStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            objects: HashMap::new(),
            hint_calls: Mutex::new(Vec::new()),
            put_calls: AtomicUsize::new(0),
            put_batch_calls: Mutex::new(Vec::new()),
            get_calls: AtomicUsize::new(0),
            get_batch_calls: Mutex::new(Vec::new()),
            override_written_id: None,
        }
    }
}

impl ObjectStore for BatchRecordingStore {
    fn put(&self, data: &[u8]) -> Result<ObjectId, KernelError> {
        self.put_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .override_written_id
            .clone()
            .unwrap_or_else(|| ObjectId::of_encoded(self.alg, data)))
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.put_batch_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(encoded.len());
        Ok(encoded
            .iter()
            .map(|raw| {
                self.override_written_id
                    .clone()
                    .unwrap_or_else(|| ObjectId::of_encoded(self.alg, raw))
            })
            .collect())
    }

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        self.hint_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((expected_objects, expected_bytes));
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        self.objects
            .get(id)
            .cloned()
            .ok_or(KernelError::InvalidParams("object not found"))
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ids.iter().map(|id| (*id).clone()).collect());
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let raw = self
                .objects
                .get(*id)
                .cloned()
                .ok_or(KernelError::InvalidParams("object not found"))?;
            out.push(raw);
        }
        Ok(out)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.objects.contains_key(id))
    }
}

#[test]
fn stage_verified_objects_hints_and_uses_put_batch_for_empty_single_and_multi() {
    let alg = HashAlgorithm::Sha384;
    let empty_tree = Tree::new(vec![]).unwrap().encode().unwrap();
    let tree_id = ObjectId::of_encoded(alg, &empty_tree);
    let (ch1_id, ch1_raw) = make_test_change(alg, &tree_id, vec![], "one", 1);
    let (ch2_id, ch2_raw) = make_test_change(alg, &tree_id, vec![ch1_id.clone()], "two", 2);

    // Empty batch
    let store_empty = BatchRecordingStore::new(alg);
    assert_eq!(stage_verified_objects(&store_empty, &[]).unwrap(), 0);
    assert_eq!(store_empty.put_calls.load(Ordering::Relaxed), 0);
    assert_eq!(*store_empty.hint_calls.lock().unwrap(), vec![(0, 0)]);
    assert_eq!(*store_empty.put_batch_calls.lock().unwrap(), vec![0]);

    // Single-object batch
    let store_single = BatchRecordingStore::new(alg);
    let single = vec![(tree_id.clone(), empty_tree.clone())];
    assert_eq!(stage_verified_objects(&store_single, &single).unwrap(), 1);
    assert_eq!(store_single.put_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        *store_single.hint_calls.lock().unwrap(),
        vec![(1, empty_tree.len() as u64)]
    );
    assert_eq!(*store_single.put_batch_calls.lock().unwrap(), vec![1]);

    // Multi-object batch
    let store_multi = BatchRecordingStore::new(alg);
    let multi = vec![(tree_id, empty_tree), (ch1_id, ch1_raw), (ch2_id, ch2_raw)];
    let total_bytes: u64 = multi.iter().map(|(_, r)| r.len() as u64).sum();
    assert_eq!(stage_verified_objects(&store_multi, &multi).unwrap(), 3);
    assert_eq!(store_multi.put_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        *store_multi.hint_calls.lock().unwrap(),
        vec![(3, total_bytes)]
    );
    assert_eq!(*store_multi.put_batch_calls.lock().unwrap(), vec![3]);
}

#[test]
fn stage_verified_objects_rejects_digest_mismatch() {
    let alg = HashAlgorithm::Sha384;
    let empty_tree = Tree::new(vec![]).unwrap().encode().unwrap();
    let expected_id = ObjectId::of_encoded(alg, &empty_tree);
    let wrong_id = ObjectId::of_encoded(alg, b"different-object-bytes");

    let mut store = BatchRecordingStore::new(alg);
    store.override_written_id = Some(wrong_id.clone());

    let err = stage_verified_objects(&store, &[(expected_id.clone(), empty_tree)])
        .err()
        .unwrap();
    let msg = err.to_string();
    assert!(
        msg.contains("staged object digest mismatch: expected")
            && msg.contains(&expected_id.render())
            && msg.contains(&wrong_id.render()),
        "unexpected error: {msg}"
    );
}

#[test]
fn collect_change_ancestors_and_closure_use_get_batch_and_deduplicate() {
    let alg = HashAlgorithm::Sha384;
    let leaf_raw = Tree::new(vec![]).unwrap().encode().unwrap();
    let leaf_id = ObjectId::of_encoded(alg, &leaf_raw);
    let shared_tree_raw = Tree::new(vec![
        TreeEntry {
            name: b"dir-a".to_vec(),
            kind: EntryKind::Directory,
            target: leaf_id.clone(),
        },
        TreeEntry {
            name: b"dir-b".to_vec(),
            kind: EntryKind::Directory,
            target: leaf_id.clone(),
        },
    ])
    .unwrap()
    .encode()
    .unwrap();
    let shared_tree_id = ObjectId::of_encoded(alg, &shared_tree_raw);

    let (base_root_id, base_root_raw) = make_test_change(alg, &leaf_id, vec![], "base-root", 1);
    let (base_a_id, base_a_raw) =
        make_test_change(alg, &leaf_id, vec![base_root_id.clone()], "base-a", 2);
    let (base_b_id, base_b_raw) =
        make_test_change(alg, &leaf_id, vec![base_root_id.clone()], "base-b", 3);
    let (rev_a_id, rev_a_raw) =
        make_test_change(alg, &shared_tree_id, vec![base_a_id.clone()], "rev-a", 4);
    let (rev_b_id, rev_b_raw) =
        make_test_change(alg, &shared_tree_id, vec![base_b_id.clone()], "rev-b", 5);

    let mut store = BatchRecordingStore::new(alg);
    store.objects = HashMap::from([
        (leaf_id.clone(), leaf_raw),
        (shared_tree_id.clone(), shared_tree_raw),
        (base_root_id.clone(), base_root_raw),
        (base_a_id.clone(), base_a_raw),
        (base_b_id.clone(), base_b_raw),
        (rev_a_id.clone(), rev_a_raw),
        (rev_b_id.clone(), rev_b_raw),
    ]);

    let base_ancestors =
        collect_change_ancestors(&store, &[base_a_id.clone(), base_b_id.clone()]).unwrap();
    assert_eq!(store.get_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        base_ancestors,
        HashSet::from([base_root_id.clone(), base_a_id.clone(), base_b_id.clone()])
    );
    let ancestor_batches = store.get_batch_calls.lock().unwrap().clone();
    assert_eq!(ancestor_batches.len(), 2);
    assert_eq!(ancestor_batches[0].len(), 2);
    assert_eq!(ancestor_batches[1], vec![base_root_id]);

    store.get_batch_calls.lock().unwrap().clear();
    let closure = collect_object_closure(
        &store,
        &[rev_a_id.clone(), rev_b_id.clone()],
        &base_ancestors,
    )
    .unwrap();
    assert_eq!(store.get_calls.load(Ordering::Relaxed), 0);
    assert_eq!(closure.len(), 4);
    assert!(closure.contains_key(&rev_a_id));
    assert!(closure.contains_key(&rev_b_id));
    assert!(closure.contains_key(&shared_tree_id));
    assert!(closure.contains_key(&leaf_id));
    let closure_batches = store.get_batch_calls.lock().unwrap().clone();
    assert_eq!(closure_batches.len(), 3);
    assert_eq!(closure_batches[0].len(), 2);
    assert_eq!(closure_batches[1], vec![shared_tree_id]);
    assert_eq!(closure_batches[2], vec![leaf_id]);
}
