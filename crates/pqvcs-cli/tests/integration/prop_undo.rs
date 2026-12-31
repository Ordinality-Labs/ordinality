// Feature: m2-local-daily-driver, Property 15: Undo restores the state before the undone operation
//! Property 15: Undo restores the state before the undone operation.
//!
//! Requirements 12.1, 12.2, 12.3, 12.4, 12.5.
//!
//! Each case builds its initial repository and init Operation through the
//! library API so the generated operations have exact shapes. `ord save`
//! itself is driven as the compiled CLI.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::rc::Rc;

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record_batch_coalesced, CheckpointPolicy, OpIndex, PendingOp};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::checkout::{execute_transaction, CheckoutTx};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{disk_files as read_disk_files, DiskSkip};
use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::reference::undo_model::{
    FileState, ModelOp, OpKind, SaveResult, UndoModel,
};
use pqvcs_cli_test_support::{
    self as common, agent_signer_with_key, inspect_read_only, join, key_store, load_change,
    load_view, with_write_repo, write_work, OrdHarness, Rng,
};

const PATHS: &[&str] = &[
    "a.txt",
    "b.txt",
    "notes.md",
    "z.txt",
    "dir/a.txt",
    "dir/sub/c.txt",
    "x/y.bin",
];

struct InitFixture {
    op: ObjectId,
    view: ObjectId,
}

struct ShardTemplate {
    repo: RepoTemplate,
    init: InitFixture,
    agent: Signer,
}

fn build_shard_template(shard: usize, holder: &OrdHarness) -> ShardTemplate {
    let (_, agent_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let mut built = None;
    let repo = RepoTemplate::sharing_keys(&format!("prop-undo-template-{shard}"), holder, |ord| {
        let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = key_store(ord);
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();

        let batch = repo.store().batch();
        let empty_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&change.encode().unwrap()).unwrap();
        let view = View::new(revision.clone(), Vec::new()).unwrap();
        batch.put(&view.encode().unwrap()).unwrap();
        let res = execute_transaction(
            &repo,
            &mut idx,
            &signer,
            CheckoutTx {
                from: &empty_tree,
                to: &empty_tree,
                ops: &[PendingOp {
                    op_type: op_type::INIT,
                    view: &view,
                    created: std::slice::from_ref(&revision),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: None,
                skip_checkout: true,
            },
        )
        .unwrap();
        let init_op = res.op;
        let init_view = idx.by_id(&init_op).unwrap().output_view.clone();

        let mut state = CaseState::new(init_op.clone(), init_view.clone());
        verify_model(
            ord,
            &repo,
            &idx,
            &mut state,
            &[],
            false,
            "initial repository",
        );

        let agent = agent_signer_with_key(
            &repo,
            &signer,
            agent_secret.key_pair().unwrap(),
            [15; 16],
            b"local:undo-property",
            false,
        );
        built = Some((
            InitFixture {
                op: init_op,
                view: init_view,
            },
            agent,
        ));
    });
    let (init, agent) = built.unwrap();
    ShardTemplate { repo, init, agent }
}

/// Adds rescue and run closed Operations that do not change the View, then
/// verifies the updated Operation_Log inside the same write-repo handle.
fn inject_rescue_and_run_closed(
    ord: &OrdHarness,
    agent: &Signer,
    state: &mut CaseState,
    new_positions: &[usize],
    context: &str,
) {
    with_write_repo(ord, |repo, idx, signer| {
        let view_id = idx.current_view().cloned().unwrap();
        let view = load_view(repo, &view_id);
        let current = load_change(repo, &view.working_copy);
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: b"rescued by the undo property".to_vec(),
            time: SystemClock.now(),
        };
        let batch = repo.store().batch();
        let rescue_revision = batch.put(&rescue_change.encode().unwrap()).unwrap();
        batch.finish().unwrap();
        record_batch_coalesced(
            repo,
            idx,
            signer,
            &[PendingOp {
                op_type: op_type::RESCUE,
                view: &view,
                created: std::slice::from_ref(&rescue_revision),
                second_input: None,
            }],
            None,
            false,
            CheckpointPolicy::Defer,
        )
        .unwrap();

        let start = record_batch_coalesced(
            repo,
            idx,
            agent,
            &[PendingOp {
                op_type: op_type::RUN_START,
                view: &view,
                created: &[],
                second_input: None,
            }],
            None,
            false,
            CheckpointPolicy::Defer,
        )
        .unwrap()
        .pop()
        .unwrap();
        record_batch_coalesced(
            repo,
            idx,
            signer,
            &[PendingOp {
                op_type: op_type::RUN_CLOSED,
                view: &view,
                created: &[],
                second_input: Some(&start),
            }],
            None,
            false,
            CheckpointPolicy::Write,
        )
        .unwrap();
        verify_model(ord, repo, idx, state, new_positions, false, context);
    });
}

fn run_ok(out: Output, command: &str) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn path_bytes(path: &str) -> Vec<u8> {
    path.as_bytes().to_vec()
}

fn remove_work(ord: &OrdHarness, path: &str) {
    fs::remove_file(ord.work().join(path)).unwrap();
}

fn disk_files(root: &Path) -> FileState {
    read_disk_files(root, DiskSkip::AnyOrdAndGit)
}

#[derive(Default)]
struct ViewObjectCache {
    trees: HashMap<ObjectId, Rc<Tree>>,
    files: HashMap<ObjectId, Vec<u8>>,
}

impl ViewObjectCache {
    fn tree(&mut self, repo: &Repo, id: &ObjectId) -> Rc<Tree> {
        if let Some(tree) = self.trees.get(id) {
            return Rc::clone(tree);
        }
        let tree = Rc::new(Tree::decode(&repo.store().get(id).unwrap()).unwrap());
        self.trees.insert(id.clone(), Rc::clone(&tree));
        tree
    }

    fn file(&mut self, repo: &Repo, id: &ObjectId) -> Vec<u8> {
        if let Some(bytes) = self.files.get(id) {
            return bytes.clone();
        }
        let bytes = read_file(repo.store(), id).unwrap();
        self.files.insert(id.clone(), bytes.clone());
        bytes
    }
}

#[derive(Default)]
struct TrackedObjects {
    objects: HashMap<ObjectId, (PathBuf, u64)>,
    tracked_ops: usize,
}

impl TrackedObjects {
    fn record_id(&mut self, repo: &Repo, id: &ObjectId) -> bool {
        if self.objects.contains_key(id) {
            return false;
        }
        let path = repo.store().object_path(id);
        let len = fs::metadata(&path).unwrap().len();
        self.objects.insert(id.clone(), (path, len));
        true
    }

    fn record_tree(&mut self, repo: &Repo, tree_id: &ObjectId, cache: &mut ViewObjectCache) {
        if !self.record_id(repo, tree_id) {
            return;
        }
        let tree = cache.tree(repo, tree_id);
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Directory => self.record_tree(repo, &entry.target, cache),
                EntryKind::File | EntryKind::Executable => {
                    self.record_id(repo, &entry.target);
                }
                other => panic!("the generated trees contain no {other:?} entries"),
            }
        }
    }

    fn record_new_ops(&mut self, repo: &Repo, idx: &OpIndex, cache: &mut ViewObjectCache) {
        for op in &idx.ops()[self.tracked_ops..] {
            let mut revisions = Vec::new();
            if self.record_id(repo, &op.output_view) {
                let view = load_view(repo, &op.output_view);
                revisions.push(view.working_copy.clone());
                revisions.extend(view.branches().iter().map(|(_, rev)| rev.clone()));
            }
            revisions.extend(op.created.iter().cloned());
            for rev_id in revisions {
                if self.record_id(repo, &rev_id) {
                    let change = load_change(repo, &rev_id);
                    self.record_tree(repo, &change.tree, cache);
                }
            }
        }
        self.tracked_ops = idx.ops().len();
    }

    fn assert_preserved(&self, context: &str) {
        for (path, len) in self.objects.values() {
            let meta = fs::metadata(path).unwrap_or_else(|e| {
                panic!("undo removed object {} in {context}: {e}", path.display())
            });
            assert!(
                meta.is_file(),
                "undo replaced object {} with non-file in {context}",
                path.display()
            );
            assert_eq!(
                meta.len(),
                *len,
                "undo changed object {} in {context}",
                path.display()
            );
        }
    }
}

struct CaseState {
    model: UndoModel,
    op_ids: Vec<ObjectId>,
    view_ids: Vec<ObjectId>,
    cache: ViewObjectCache,
    tracked: TrackedObjects,
}

impl CaseState {
    fn new(init_op: ObjectId, init_view: ObjectId) -> Self {
        Self {
            model: UndoModel::new(),
            op_ids: vec![init_op],
            view_ids: vec![init_view],
            cache: ViewObjectCache::default(),
            tracked: TrackedObjects::default(),
        }
    }
}

fn files_in_view(repo: &Repo, view_id: &ObjectId, cache: &mut ViewObjectCache) -> FileState {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let mut out = FileState::new();
    flatten_tree(repo, &change.tree, b"", cache, &mut out);
    out
}

fn flatten_tree(
    repo: &Repo,
    tree_id: &ObjectId,
    prefix: &[u8],
    cache: &mut ViewObjectCache,
    out: &mut FileState,
) {
    let tree = cache.tree(repo, tree_id);
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(repo, &entry.target, &path, cache, out),
            EntryKind::File | EntryKind::Executable => {
                out.insert(path, cache.file(repo, &entry.target));
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

/// Checks the whole Operation_Log against the model, learns the object IDs of
/// newly appended Operations and Views, and compares both the disk and the
/// current View's Tree with the model file state.
fn verify_model(
    ord: &OrdHarness,
    repo: &Repo,
    idx: &OpIndex,
    state: &mut CaseState,
    new_positions: &[usize],
    check_preserved: bool,
    context: &str,
) {
    let model = &state.model;
    let op_ids = &mut state.op_ids;
    let view_ids = &mut state.view_ids;
    assert_eq!(
        idx.ops().len(),
        model.ops().len(),
        "operation count mismatch in {context}"
    );
    for &position in new_positions {
        assert_eq!(
            position,
            op_ids.len(),
            "model positions are not contiguous in {context}"
        );
        op_ids.push(idx.ops()[position].op_id.clone());
    }
    assert_eq!(op_ids.len(), model.ops().len());

    let flags = model.undone_flags();
    for (position, (actual, expected)) in idx.ops().iter().zip(model.ops()).enumerate() {
        let expected: &ModelOp = expected;
        assert_eq!(
            actual.op_type,
            expected.kind.code(),
            "operation type mismatch at {position} in {context}"
        );
        assert_eq!(
            actual.undone, flags[position],
            "undone flag mismatch at {position} in {context}"
        );
        assert_eq!(
            actual.op_id, op_ids[position],
            "operation id mismatch at {position} in {context}"
        );
        match expected.input_view {
            Some(input) => assert_eq!(
                actual.input_view.as_ref(),
                Some(&view_ids[input]),
                "input View mismatch at {position} in {context}"
            ),
            None => assert!(actual.input_view.is_none()),
        }
        if expected.output_view == view_ids.len() {
            let output = actual.output_view.clone();
            view_ids.push(output);
        }
        assert_eq!(
            actual.output_view, view_ids[expected.output_view],
            "output View mismatch at {position} in {context}"
        );
        if position > 0 {
            assert_eq!(
                actual.input_view.as_ref(),
                Some(&idx.ops()[position - 1].output_view),
                "view chain mismatch at {position} in {context}"
            );
        }
        match expected.second_input {
            Some(target) => assert_eq!(
                actual.second_input.as_ref(),
                Some(&op_ids[target]),
                "second input mismatch at {position} in {context}"
            ),
            None => assert!(actual.second_input.is_none()),
        }
        let created = match expected.kind {
            OpKind::Init | OpKind::Snapshot | OpKind::Restore | OpKind::Rescue => Some(1),
            OpKind::Save => Some(2),
            OpKind::Undo | OpKind::RunStart | OpKind::RunEnd | OpKind::RunClosed => Some(0),
            OpKind::UndoRun => None,
        };
        if let Some(count) = created {
            assert_eq!(
                actual.created.len(),
                count,
                "created Revision count mismatch at {position} in {context}"
            );
        }
    }

    assert_eq!(
        idx.current_view(),
        Some(&view_ids[model.current_view()]),
        "current View mismatch in {context}"
    );
    let want_disk = model.disk().clone();
    assert_eq!(
        disk_files(&ord.work()),
        want_disk,
        "working copy mismatch in {context}"
    );
    assert_eq!(
        files_in_view(repo, idx.current_view().unwrap(), &mut state.cache),
        model.current_files().clone(),
        "current View tree mismatch in {context}"
    );
    if check_preserved {
        state.tracked.assert_preserved(context);
    }
    state.tracked.record_new_ops(repo, idx, &mut state.cache);
}

fn sync_model(
    ord: &OrdHarness,
    state: &mut CaseState,
    new_positions: &[usize],
    check_preserved: bool,
    context: &str,
) {
    inspect_read_only(ord, |repo, idx| {
        verify_model(
            ord,
            repo,
            idx,
            state,
            new_positions,
            check_preserved,
            context,
        );
    });
}

fn generated_bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.range(0, 48);
    (0..len).map(|_| rng.below(256) as u8).collect()
}

fn do_edit(ord: &OrdHarness, model: &mut UndoModel, rng: &mut Rng) {
    for _ in 0..rng.range(1, 3) {
        let path = *rng.pick(PATHS);
        let bytes_path = path_bytes(path);
        if model.disk().contains_key(&bytes_path) && rng.chance(1, 4) {
            remove_work(ord, path);
            model.remove(&bytes_path);
        } else {
            let bytes = generated_bytes(rng);
            write_work(ord, path, &bytes);
            model.write(&bytes_path, &bytes);
        }
    }
}

fn do_save(
    ord: &OrdHarness,
    state: &mut CaseState,
    save_revisions: &mut Vec<String>,
    case: u64,
    step: usize,
) {
    let expected: SaveResult = state.model.save();
    let message = format!("case {case} step {step}");
    run_ok(
        ord.run_in_process(["save", "--allow-empty", "-m", message.as_str()]),
        "ord save",
    );
    let context = format!("save at case {case} step {step}");
    let revision = inspect_read_only(ord, |repo, idx| {
        verify_model(ord, repo, idx, state, &expected.positions, false, &context);
        hex::encode(idx.ops()[expected.op_position].created[0].digest())
    });
    assert_eq!(save_revisions.len(), expected.save_point);
    save_revisions.push(revision);
}

fn path_ancestors(path: &[u8], out: &mut BTreeSet<Vec<u8>>) {
    for (index, _) in path.iter().enumerate().filter(|&(_, &b)| b == b'/') {
        out.insert(path[..index].to_vec());
    }
}

fn choose_restore_paths(rng: &mut Rng, current: &FileState, source: &FileState) -> Vec<Vec<u8>> {
    if rng.chance(1, 2) {
        return Vec::new();
    }
    let mut candidates = BTreeSet::new();
    for path in current.keys().chain(source.keys()) {
        candidates.insert(path.clone());
        path_ancestors(path, &mut candidates);
    }
    candidates.remove(&Vec::new());
    if candidates.is_empty() {
        return Vec::new();
    }
    let candidates: Vec<Vec<u8>> = candidates.into_iter().collect();
    vec![rng.pick(&candidates).clone()]
}

fn do_restore(
    ord: &OrdHarness,
    state: &mut CaseState,
    save_revisions: &[String],
    rng: &mut Rng,
    context: &str,
) {
    let save_point = rng.below(state.model.save_point_count());
    let source = state.model.save_point_files(save_point).unwrap().clone();
    let paths = choose_restore_paths(rng, state.model.disk(), &source);
    let expected = state.model.restore(save_point, &paths);
    let revision = save_revisions[save_point].clone();
    let mut args = vec!["restore".to_string(), "--from".to_string(), revision];
    for path in &paths {
        args.push(String::from_utf8(path.clone()).unwrap());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ok(ord.run_in_process(arg_refs), "ord restore");
    sync_model(ord, state, &expected, false, context);
}

fn do_plain_undo(ord: &OrdHarness, state: &mut CaseState, case: u64, step: usize) {
    let positions = state.model.undo_plain();
    assert_eq!(
        state.model.ops()[*positions.last().unwrap()].kind,
        OpKind::Undo,
        "the model produced no undo Operation"
    );
    run_ok(ord.run_in_process(["undo"]), "ord undo");
    let context = format!("plain undo at case {case} step {step}");
    sync_model(ord, state, &positions, true, &context);
}

fn choose_op_target(model: &UndoModel, rng: &mut Rng) -> Option<usize> {
    let undo_positions: Vec<usize> = model
        .ops()
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, op)| op.kind == OpKind::Undo)
        .map(|(position, _)| position)
        .collect();
    if !undo_positions.is_empty() && rng.chance(7, 10) {
        return Some(*rng.pick(&undo_positions));
    }
    let positions: Vec<usize> = model
        .ops()
        .iter()
        .enumerate()
        .skip(1)
        .map(|(p, _)| p)
        .collect();
    (!positions.is_empty()).then(|| *rng.pick(&positions))
}

fn do_op_undo(
    ord: &OrdHarness,
    state: &mut CaseState,
    rng: &mut Rng,
    case: u64,
    step: usize,
) -> bool {
    let Some(target) = choose_op_target(&state.model, rng) else {
        return false;
    };
    let is_redo = state.model.ops()[target].kind == OpKind::Undo;
    let target_hex = hex::encode(state.op_ids[target].digest());
    let positions = state.model.undo_op(target);
    run_ok(
        ord.run_in_process(["undo", "--op", target_hex.as_str()]),
        "ord undo --op",
    );
    let context = format!("undo --op at case {case} step {step}, target {target}");
    sync_model(ord, state, &positions, true, &context);
    is_redo
}

fn do_inject(ord: &OrdHarness, agent: &Signer, state: &mut CaseState, case: u64, step: usize) {
    let positions = state.model.inject_rescue_and_run_closed();
    let context = format!("rescue/run closed injection at case {case} step {step}");
    inject_rescue_and_run_closed(ord, agent, state, &positions, &context);
}

/// Edit is weight 4, save 2, restore 2, plain undo 3, undo --op 2, and the
/// non-target injection 1. Unavailable actions contribute no weight.
fn choose_action(
    rng: &mut Rng,
    can_restore: bool,
    can_plain_undo: bool,
    can_op_undo: bool,
    can_inject: bool,
) -> usize {
    let weights = [
        (0, 4),
        (1, 2),
        (2, if can_restore { 2 } else { 0 }),
        (3, if can_plain_undo { 3 } else { 0 }),
        (4, if can_op_undo { 2 } else { 0 }),
        (5, if can_inject { 1 } else { 0 }),
    ];
    let total: usize = weights.iter().map(|(_, weight)| weight).sum();
    let mut choice = rng.below(total);
    for (action, weight) in weights {
        if choice < weight {
            return action;
        }
        choice -= weight;
    }
    unreachable!("weighted action choice fell through")
}

fn run_case(case: u64, template: &ShardTemplate) -> bool {
    let mut rng = Rng::new(case);
    let name = format!("prop-undo-{case}");
    let ord = template.repo.instantiate(&name);
    let mut state = CaseState::new(template.init.op.clone(), template.init.view.clone());
    let mut save_revisions = Vec::new();
    let mut injected = false;
    let mut redo_seen = false;

    let steps = rng.range(8, 11);
    for step in 0..steps {
        let action = choose_action(
            &mut rng,
            state.model.save_point_count() != 0,
            state.model.plain_undo_possible(),
            state.model.ops().len() > 1,
            !injected,
        );
        match action {
            0 => do_edit(&ord, &mut state.model, &mut rng),
            1 => do_save(&ord, &mut state, &mut save_revisions, case, step),
            2 => {
                let context = format!("restore at case {case} step {step}");
                do_restore(&ord, &mut state, &save_revisions, &mut rng, &context);
            }
            3 => do_plain_undo(&ord, &mut state, case, step),
            4 => {
                redo_seen |= do_op_undo(&ord, &mut state, &mut rng, case, step);
            }
            5 => {
                do_inject(&ord, &template.agent, &mut state, case, step);
                injected = true;
            }
            other => unreachable!("unknown undo property action {other}"),
        }
    }
    redo_seen
}

fn undo_restores_the_state_before_the_undone_operation_shard(shard: usize) {
    let total = common::cases(100);
    let cases =
        common::shard_indices_with_offset(total, shard, 8, common::shard_offset("prop_undo"));
    if cases.is_empty() {
        return;
    }
    let holder = common::shared_keys();
    let template = build_shard_template(shard, holder);
    let cases_with_redo = std::sync::atomic::AtomicUsize::new(0);
    common::run_parallel(
        &cases,
        |case| format!("undo property case seed {case} failed"),
        |&case| {
            if run_case(case, &template) {
                cases_with_redo.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
    if total >= 100 {
        assert!(
            cases_with_redo.into_inner() > 0,
            "the generated cases never exercised undo --op of an undo Operation"
        );
    }
}

// Feature: m2-local-daily-driver, Property 15: Undo restores the state before the undone operation
#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_0() {
    undo_restores_the_state_before_the_undone_operation_shard(0);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_1() {
    undo_restores_the_state_before_the_undone_operation_shard(1);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_2() {
    undo_restores_the_state_before_the_undone_operation_shard(2);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_3() {
    undo_restores_the_state_before_the_undone_operation_shard(3);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_4() {
    undo_restores_the_state_before_the_undone_operation_shard(4);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_5() {
    undo_restores_the_state_before_the_undone_operation_shard(5);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_6() {
    undo_restores_the_state_before_the_undone_operation_shard(6);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_7() {
    undo_restores_the_state_before_the_undone_operation_shard(7);
}
