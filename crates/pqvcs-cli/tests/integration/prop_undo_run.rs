// Feature: m2-local-daily-driver, Property 17: Undo by agent run reverts exactly the run
//! Requirements 13.9, 13.10, 14.3, 14.4, 14.5, 14.6, 14.7.
//!
//! Like Property 15, this seeds init through the library. The run fixture
//! holds the real `active` lock and releases it without an end record to
//! simulate wrapper death without a platform-specific process or timing race.
//! The compiled CLI records interleaved device work, saves as the agent,
//! closes dead runs, and performs the undo and checkout.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::rc::Rc;

use pqvcs_cli::keys::{device_signer, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli::ops::{
    record_batch, record_batch_coalesced, CheckpointPolicy, IndexedOp, OpIndex, PendingOp,
};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::{execute_transaction, CheckoutTx};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SecretText};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{disk_files as read_disk_files, DiskSkip};
use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::reference::undo_run_model::{
    Conflict as ModelConflict, FileState, OpKind, ResultTree, Side, UndoRunModel,
};
use pqvcs_cli_test_support::{
    self as common, agent_signer_with_key, inspect_read_only, join, key_store, load_view, run_ok,
    write_work, OrdHarness, Rng,
};

struct ShardTemplate {
    repo: RepoTemplate,
    initial: Vec<IndexedOp>,
    device: Signer,
    device_key: KeyId,
    agent: Signer,
    agent_secret_text: SecretText,
    run: [u8; 16],
    run_hex: String,
}

fn build_shard_template(shard: usize, holder: &OrdHarness) -> ShardTemplate {
    let (_, agent_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let agent_secret_text = agent_secret.to_text().unwrap();
    let run = u128::from((shard as u64) + 1).to_le_bytes();
    let run_hex = hex::encode(run);
    let mut built = None;
    let repo =
        RepoTemplate::sharing_keys(&format!("prop-undo-run-template-{shard}"), holder, |ord| {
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
            execute_transaction(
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

            let empty = FileState::new();
            assert_eq!(disk_files(&ord.work()), empty, "disk after init");
            let mut cache = ViewObjectCache::default();
            assert_files_in_view(
                &repo,
                idx.current_view().unwrap(),
                &empty,
                &mut cache,
                "init",
            );
            let initial = idx.ops().to_vec();
            let [init] = initial.as_slice() else {
                panic!("expected one init Operation");
            };
            let device_key = init.signer;
            assert_op(init, op_type::INIT, device_key, None, None, 1);

            let agent = agent_signer_with_key(
                &repo,
                &signer,
                agent_secret.key_pair().unwrap(),
                run,
                b"local:undo-run-property",
                true,
            );
            built = Some((initial, signer, device_key, agent));
        });
    let (initial, device, device_key, agent) = built.unwrap();
    ShardTemplate {
        repo,
        initial,
        device,
        device_key,
        agent,
        agent_secret_text,
        run,
        run_hex,
    }
}

fn scan_changed(repo: &Repo, idx: &OpIndex) -> (scan::RevisionScan, View, Vec<ObjectId>) {
    let batch = repo.store().batch();
    let scan = scan::scan_revision_with_store(repo, idx, &[], &batch).unwrap();
    let (view, rev) = scan.changed.clone().unwrap();
    batch.finish().unwrap();
    let created = if scan.created.is_empty() {
        vec![rev]
    } else {
        scan.created.clone()
    };
    (scan, view, created)
}

fn pending_op<'a>(op_type: u64, view: &'a View, created: &'a [ObjectId]) -> PendingOp<'a> {
    PendingOp {
        op_type,
        view,
        created,
        second_input: None,
    }
}

fn remove_work(ord: &OrdHarness, path: &str) {
    let work = ord.work();
    let path = work.join(path);
    fs::remove_file(&path).unwrap();
    for parent in path.ancestors().skip(1) {
        if parent == work.as_path() {
            break;
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
}

fn edit_work(ord: &OrdHarness, before: &FileState, after: &FileState) {
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        remove_work(ord, std::str::from_utf8(path).unwrap());
    }
    for (path, bytes) in after {
        if before.get(path) != Some(bytes) {
            write_work(ord, std::str::from_utf8(path).unwrap(), bytes);
        }
    }
}

fn disk_files(root: &Path) -> FileState {
    read_disk_files(root, DiskSkip::RootOrd)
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

fn tree_in_loaded_view(repo: &Repo, view: &View, cache: &mut ViewObjectCache) -> ResultTree {
    let change = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let mut files = FileState::new();
    let mut conflicts = BTreeMap::new();
    flatten_view_tree(repo, &change.tree, b"", cache, &mut files, &mut conflicts);
    ResultTree { files, conflicts }
}

fn flatten_view_tree(
    repo: &Repo,
    tree_id: &ObjectId,
    prefix: &[u8],
    cache: &mut ViewObjectCache,
    files: &mut FileState,
    conflicts: &mut BTreeMap<Vec<u8>, ModelConflict>,
) {
    let tree = cache.tree(repo, tree_id);
    assert!(prefix.is_empty() || !tree.entries().is_empty());
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => {
                flatten_view_tree(repo, &entry.target, &path, cache, files, conflicts);
            }
            EntryKind::File => {
                files.insert(path, cache.file(repo, &entry.target));
            }
            EntryKind::Conflict => {
                let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
                assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
                conflicts.insert(
                    path,
                    ModelConflict {
                        base: read_side(repo, &conflict.base, cache),
                        current: read_side(repo, &conflict.current, cache),
                        other: read_side(repo, &conflict.other, cache),
                    },
                );
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

fn read_side(repo: &Repo, side: &ConflictSide, cache: &mut ViewObjectCache) -> Option<Side> {
    match (side.kind, &side.target) {
        (None, None) => None,
        (Some(EntryKind::File), Some(target)) => Some(Side::File(cache.file(repo, target))),
        (Some(EntryKind::Directory), Some(target)) => {
            let mut files = FileState::new();
            let mut conflicts = BTreeMap::new();
            flatten_view_tree(repo, target, b"", cache, &mut files, &mut conflicts);
            assert!(conflicts.is_empty());
            assert!(!files.is_empty());
            Some(Side::Directory(files))
        }
        _ => panic!("unexpected conflict side: {side:?}"),
    }
}

fn verify_tree_objects_preserved(
    repo: &Repo,
    tree_id: &ObjectId,
    cache: &mut ViewObjectCache,
    verified: &mut HashSet<ObjectId>,
) {
    if !verified.insert(tree_id.clone()) {
        return;
    }
    let tree = cache.tree(repo, tree_id);
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Directory => {
                verify_tree_objects_preserved(repo, &entry.target, cache, verified);
            }
            EntryKind::File => {
                if verified.insert(entry.target.clone()) {
                    let _ = cache.file(repo, &entry.target);
                }
            }
            other => panic!("pre-undo trees contain no {other:?} entries"),
        }
    }
}

fn verify_pre_undo_objects(repo: &Repo, pre_undo_ops: &[IndexedOp], cache: &mut ViewObjectCache) {
    let mut verified = HashSet::new();
    for op in pre_undo_ops {
        let mut revisions = Vec::new();
        if verified.insert(op.output_view.clone()) {
            let view = load_view(repo, &op.output_view);
            revisions.push(view.working_copy.clone());
            revisions.extend(view.branches().iter().map(|(_, rev)| rev.clone()));
        }
        revisions.extend(op.created.iter().cloned());
        for rev_id in revisions {
            if verified.insert(rev_id.clone()) {
                let change = Change::decode(&repo.store().get(&rev_id).unwrap()).unwrap();
                verify_tree_objects_preserved(repo, &change.tree, cache, &mut verified);
            }
        }
    }
}

fn assert_files_in_loaded_view(
    repo: &Repo,
    view: &View,
    expected: &FileState,
    cache: &mut ViewObjectCache,
    context: &str,
) {
    let actual = tree_in_loaded_view(repo, view, cache);
    assert!(
        actual.conflicts.is_empty(),
        "unexpected conflict in {context}"
    );
    assert_eq!(&actual.files, expected, "view tree after {context}");
}

fn assert_files_in_view(
    repo: &Repo,
    view_id: &ObjectId,
    expected: &FileState,
    cache: &mut ViewObjectCache,
    context: &str,
) {
    let view = load_view(repo, view_id);
    assert_files_in_loaded_view(repo, &view, expected, cache, context);
}

fn appended<'a>(before: &[IndexedOp], after: &'a [IndexedOp]) -> &'a [IndexedOp] {
    assert!(after.starts_with(before), "an earlier Operation changed");
    let new = &after[before.len()..];
    for (previous, next) in after
        .iter()
        .zip(after.iter().skip(1))
        .skip(before.len().saturating_sub(1))
    {
        assert_eq!(next.input_view.as_ref(), Some(&previous.output_view));
    }
    new
}

fn assert_op(
    op: &IndexedOp,
    kind: u64,
    signer: KeyId,
    run: Option<&[u8]>,
    second_input: Option<&ObjectId>,
    revisions: usize,
) {
    assert_eq!(op.op_type, kind, "Operation at position {}", op.position);
    assert_eq!(op.signer, signer, "wrong signer for Operation {op:?}");
    assert_eq!(op.run.as_deref(), run);
    assert_eq!(op.second_input.as_ref(), second_input);
    assert_eq!(op.created.len(), revisions);
}

#[derive(Clone, Copy)]
enum Ending {
    Normal,
    Dead,
    Live,
}

struct Scenario {
    before: FileState,
    first_agent: FileState,
    device: FileState,
    saved: FileState,
    after: FileState,
    later: FileState,
    ending: Ending,
}

const PATHS: &[&[u8]] = &[
    b"a.txt",
    b"b.txt",
    b"notes.md",
    b"dir/a.txt",
    b"dir/sub/c.txt",
];

fn generated_bytes(rng: &mut Rng, phase: u8) -> Vec<u8> {
    if rng.chance(1, 2) {
        let mut bytes = format!("{phase}:{:016x}", rng.next_u64()).into_bytes();
        if rng.chance(1, 2) {
            bytes.push(b'\n');
        }
        bytes
    } else {
        let mut bytes = vec![0, phase];
        bytes.extend((0..rng.range(0, 48)).map(|_| rng.below(256) as u8));
        bytes
    }
}

fn write_generated(files: &mut FileState, rng: &mut Rng, phase: u8, paths: &[&[u8]]) {
    for path in paths {
        files.insert(path.to_vec(), generated_bytes(rng, phase));
    }
}

fn do_edit(files: &mut FileState, rng: &mut Rng, phase: u8) {
    for _ in 0..rng.range(1, 3) {
        let path = *rng.pick(PATHS);
        if !rng.chance(1, 4) || files.remove(path).is_none() {
            files.insert(path.to_vec(), generated_bytes(rng, phase));
        }
    }
}

impl Scenario {
    fn generate(case: u64) -> Self {
        let mut rng = Rng::new(case);
        let ending = match case % 3 {
            0 => Ending::Normal,
            1 => Ending::Dead,
            _ => Ending::Live,
        };
        let file_first = case % 4 != 2;
        let dir_first = case % 4 != 1;
        let mut before = FileState::new();
        write_generated(
            &mut before,
            &mut rng,
            1,
            &[
                b"shared.txt",
                b"revert.txt",
                b"removed.txt",
                b"reset.txt",
                b"device.txt",
                b"deleted-later.txt",
                b"shape/keep.txt",
            ],
        );
        if file_first {
            write_generated(&mut before, &mut rng, 1, &[b"shape/file-first"]);
        }
        if dir_first {
            write_generated(
                &mut before,
                &mut rng,
                1,
                &[
                    b"shape/dir-first/nested/agent.txt",
                    b"shape/dir-first/keep.txt",
                ],
            );
        }
        do_edit(&mut before, &mut rng, 1);

        let mut first_agent = before.clone();
        first_agent.remove(b"removed.txt".as_slice());
        write_generated(
            &mut first_agent,
            &mut rng,
            2,
            &[
                b"shared.txt",
                b"revert.txt",
                b"added.txt",
                b"reset.txt",
                b"deleted-later.txt",
            ],
        );
        if file_first {
            if case % 8 < 4 {
                first_agent.remove(b"shape/file-first".as_slice());
            } else {
                write_generated(&mut first_agent, &mut rng, 2, &[b"shape/file-first"]);
            }
        }
        if dir_first {
            write_generated(
                &mut first_agent,
                &mut rng,
                2,
                &[b"shape/dir-first/nested/agent.txt"],
            );
        }
        do_edit(&mut first_agent, &mut rng, 2);

        let mut device = first_agent.clone();
        write_generated(&mut device, &mut rng, 3, &[b"device.txt", b"shared.txt"]);
        do_edit(&mut device, &mut rng, 3);

        let mut saved = device.clone();
        let reset = b"reset.txt".as_slice();
        saved.insert(reset.to_vec(), before[reset].clone());
        do_edit(&mut saved, &mut rng, 4);

        let mut after = saved.clone();
        if !matches!(ending, Ending::Live) {
            write_generated(&mut after, &mut rng, 5, &[b"end-only.txt"]);
            do_edit(&mut after, &mut rng, 5);
        }

        let mut later = after.clone();
        later.remove(b"deleted-later.txt".as_slice());
        write_generated(
            &mut later,
            &mut rng,
            6,
            &[b"shared.txt", b"later.txt", b"reset.txt"],
        );
        if file_first {
            later.remove(b"shape/file-first".as_slice());
            write_generated(
                &mut later,
                &mut rng,
                6,
                &[
                    b"shape/file-first/one.txt",
                    b"shape/file-first/nested/two.txt",
                ],
            );
        }
        if dir_first {
            later.remove(b"shape/dir-first/nested/agent.txt".as_slice());
            later.remove(b"shape/dir-first/keep.txt".as_slice());
            write_generated(&mut later, &mut rng, 6, &[b"shape/dir-first"]);
        }
        do_edit(&mut later, &mut rng, 6);

        Self {
            before,
            first_agent,
            device,
            saved,
            after,
            later,
            ending,
        }
    }
}

fn run_case(case: u64, template: &ShardTemplate) {
    let scenario = Scenario::generate(case);
    let ord = template.repo.instantiate(&format!("prop-undo-run-{case}"));
    let initial = &template.initial;
    let device_key = template.device_key;
    let agent = &template.agent;
    let agent_key = agent.key().key_id();
    let agent_run = Some(template.run.as_slice());
    let run_hex = template.run_hex.as_str();
    let mut model = UndoRunModel::new(&scenario.before);

    let active = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        edit_work(&ord, &FileState::new(), &scenario.before);
        let (_, baseline_view, baseline_created) = scan_changed(&repo, &idx);
        let baseline_op = pending_op(op_type::SNAPSHOT, &baseline_view, &baseline_created);
        record_batch_coalesced(
            &repo,
            &mut idx,
            &template.device,
            std::slice::from_ref(&baseline_op),
            None,
            false,
            CheckpointPolicy::Defer,
        )
        .unwrap();
        let active = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(repo.dir().join("runs").join(run_hex).join("active"))
            .unwrap();
        active.lock().unwrap();
        edit_work(&ord, &scenario.before, &scenario.first_agent);
        let (mut first_scan, first_view, first_created) = scan_changed(&repo, &idx);
        let ops = [
            pending_op(op_type::RUN_START, &baseline_view, &[]),
            pending_op(op_type::SNAPSHOT, &first_view, &first_created),
        ];
        record_batch(&repo, &mut idx, agent, &ops).unwrap();
        first_scan.persist_state(&repo).unwrap();
        active
    };
    model.record(OpKind::Agent, &scenario.first_agent);

    edit_work(&ord, &scenario.first_agent, &scenario.device);
    run_ok(
        ord.run_in_process(["status"]),
        "ord status with active lock held",
    );
    model.record(OpKind::Device, &scenario.device);

    edit_work(&ord, &scenario.device, &scenario.saved);
    run_ok(
        ord.run_in_process_with_env(
            &ord.work(),
            ["save", "--allow-empty", "-m", "undo run property"],
            &[
                (AGENT_RUN_VAR, Some(OsStr::new(run_hex))),
                (
                    AGENT_KEY_VAR,
                    Some(OsStr::new(template.agent_secret_text.as_str())),
                ),
            ],
        ),
        "agent-signed ord save",
    );
    model.record(OpKind::Agent, &scenario.saved);

    edit_work(&ord, &scenario.saved, &scenario.after);
    let mut live = Some(active);
    match scenario.ending {
        Ending::Normal => {
            let active = live.take().unwrap();
            {
                let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
                let (mut idx, _) = OpIndex::open(&repo).unwrap();
                let (mut end_scan, end_view, end_created) = scan_changed(&repo, &idx);
                let ops = [
                    pending_op(op_type::SNAPSHOT, &end_view, &end_created),
                    pending_op(op_type::RUN_END, &end_view, &[]),
                ];
                record_batch(&repo, &mut idx, agent, &ops).unwrap();
                end_scan.persist_state(&repo).unwrap();
            }
            drop(active);
            model.record(OpKind::Agent, &scenario.after);
        }
        Ending::Dead => {
            drop(live.take());
            run_ok(
                ord.run_in_process(["status"]),
                "ord status after wrapper death",
            );
            model.record(OpKind::RunClosed, &scenario.after);
        }
        Ending::Live => {}
    }

    edit_work(&ord, &scenario.after, &scenario.later);
    let expected = model.undo(&scenario.later);
    let log_path = ord.work().join(".ord/oplog");
    let log_before = fs::read(&log_path).unwrap();
    run_ok(
        ord.run_in_process(["undo", "--run", run_hex, "--yes"]),
        "ord undo --run",
    );
    drop(live);
    inspect_read_only(&ord, |repo, idx| {
        let ops = appended(initial, idx.ops());
        let mut cache = ViewObjectCache::default();

        let [baseline, start, first, rest @ ..] = ops else {
            panic!(
                "expected baseline, run start and first agent snapshot; got {} ops: {ops:?}",
                ops.len()
            );
        };
        assert_op(baseline, op_type::SNAPSHOT, device_key, None, None, 1);
        assert_op(start, op_type::RUN_START, agent_key, agent_run, None, 0);
        assert_eq!(baseline.output_view, start.output_view);
        assert_op(first, op_type::SNAPSHOT, agent_key, agent_run, None, 1);
        assert_files_in_view(
            repo,
            &baseline.output_view,
            &scenario.before,
            &mut cache,
            "run start",
        );
        assert_files_in_view(
            repo,
            &first.output_view,
            &scenario.first_agent,
            &mut cache,
            "first agent snapshot",
        );
        let start_op_id = &start.op_id;

        let [interleaved, rest @ ..] = rest else {
            panic!(
                "expected interleaved device status snapshot after first agent snapshot; got {ops:?}"
            );
        };
        assert_eq!(
            interleaved.op_type,
            op_type::SNAPSHOT,
            "an active run must not be closed by the device command; ops: {ops:?}"
        );
        assert_op(interleaved, op_type::SNAPSHOT, device_key, None, None, 1);
        assert_files_in_view(
            repo,
            &interleaved.output_view,
            &scenario.device,
            &mut cache,
            "interleaved device status",
        );

        let [save_snapshot, save, rest @ ..] = rest else {
            panic!("expected an agent snapshot and save; remaining ops: {rest:?}");
        };
        assert_op(
            save_snapshot,
            op_type::SNAPSHOT,
            agent_key,
            agent_run,
            None,
            1,
        );
        assert_op(save, op_type::SAVE, agent_key, agent_run, None, 2);
        let save_view = load_view(repo, &save.output_view);
        assert_eq!(save_view.branch(b"main"), save.created.first());
        assert_files_in_loaded_view(repo, &save_view, &scenario.saved, &mut cache, "agent save");

        let rest = match scenario.ending {
            Ending::Normal => {
                let [end_snapshot, end, rest @ ..] = rest else {
                    panic!("expected an agent end snapshot and run end; remaining ops: {rest:?}");
                };
                assert_op(
                    end_snapshot,
                    op_type::SNAPSHOT,
                    agent_key,
                    agent_run,
                    None,
                    1,
                );
                assert_op(end, op_type::RUN_END, agent_key, agent_run, None, 0);
                assert_eq!(end_snapshot.output_view, end.output_view);
                assert_files_in_view(
                    repo,
                    &end.output_view,
                    &scenario.after,
                    &mut cache,
                    "normal run end",
                );
                rest
            }
            Ending::Dead => {
                let [close, rest @ ..] = rest else {
                    panic!(
                        "expected a single run closed Operation before the status snapshot; remaining ops: {rest:?}"
                    );
                };
                assert_op(
                    close,
                    op_type::RUN_CLOSED,
                    device_key,
                    None,
                    Some(start_op_id),
                    1,
                );
                assert_files_in_view(
                    repo,
                    &close.output_view,
                    &scenario.after,
                    &mut cache,
                    "dead run closure",
                );
                rest
            }
            Ending::Live => rest,
        };

        let [snapshot, undo] = rest else {
            panic!(
                "expected the later device snapshot and one undo-by-run Operation; remaining ops: {rest:?}"
            );
        };
        assert_op(snapshot, op_type::SNAPSHOT, device_key, None, None, 1);
        assert_files_in_view(
            repo,
            &snapshot.output_view,
            &scenario.later,
            &mut cache,
            "pre-undo snapshot",
        );
        assert_op(
            undo,
            op_type::UNDO_RUN,
            device_key,
            None,
            Some(start_op_id),
            1,
        );
        let undo_view = load_view(repo, &undo.output_view);
        assert_eq!(
            undo.created.as_slice(),
            std::slice::from_ref(&undo_view.working_copy)
        );
        assert_eq!(
            undo_view.branches(),
            save_view.branches(),
            "undo moved a branch"
        );
        assert_eq!(
            tree_in_loaded_view(repo, &undo_view, &mut cache),
            expected,
            "undo tree and conflict sides"
        );

        let pre_undo_ops = &idx.ops()[..idx.ops().len() - 2];
        verify_pre_undo_objects(repo, pre_undo_ops, &mut cache);
    });
    let expected_disk = expected.disk();
    assert_eq!(disk_files(&ord.work()), expected_disk, "undo checkout");
    for path in expected.conflicts.keys() {
        if !expected_disk.contains_key(path) {
            let path = ord.work().join(std::str::from_utf8(path).unwrap());
            assert!(!path.exists(), "unexpected materialization at {path:?}");
        }
    }
    assert!(
        fs::read(log_path).unwrap().starts_with(&log_before),
        "undo rewrote the signed log"
    );
}

fn undo_by_agent_run_reverts_exactly_the_run_shard(shard: usize) {
    let cases = common::shard_indices_with_offset(
        common::cases(100),
        shard,
        16,
        common::shard_offset("prop_undo_run"),
    );
    if cases.is_empty() {
        return;
    }
    let holder = common::shared_keys();
    let template = build_shard_template(shard, holder);
    common::run_parallel(
        &cases,
        |case| format!("undo-by-run property case seed {case} failed"),
        |&case| {
            run_case(case, &template);
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

macro_rules! undo_run_shard_tests {
    ($($name:ident => $shard:literal),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                undo_by_agent_run_reverts_exactly_the_run_shard($shard);
            }
        )+
    };
}

undo_run_shard_tests!(
    undo_by_agent_run_reverts_exactly_the_run_shard_0 => 0,
    undo_by_agent_run_reverts_exactly_the_run_shard_1 => 1,
    undo_by_agent_run_reverts_exactly_the_run_shard_2 => 2,
    undo_by_agent_run_reverts_exactly_the_run_shard_3 => 3,
    undo_by_agent_run_reverts_exactly_the_run_shard_4 => 4,
    undo_by_agent_run_reverts_exactly_the_run_shard_5 => 5,
    undo_by_agent_run_reverts_exactly_the_run_shard_6 => 6,
    undo_by_agent_run_reverts_exactly_the_run_shard_7 => 7,
    undo_by_agent_run_reverts_exactly_the_run_shard_8 => 8,
    undo_by_agent_run_reverts_exactly_the_run_shard_9 => 9,
    undo_by_agent_run_reverts_exactly_the_run_shard_10 => 10,
    undo_by_agent_run_reverts_exactly_the_run_shard_11 => 11,
    undo_by_agent_run_reverts_exactly_the_run_shard_12 => 12,
    undo_by_agent_run_reverts_exactly_the_run_shard_13 => 13,
    undo_by_agent_run_reverts_exactly_the_run_shard_14 => 14,
    undo_by_agent_run_reverts_exactly_the_run_shard_15 => 15,
);
