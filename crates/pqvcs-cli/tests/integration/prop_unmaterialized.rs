//! Property 11: Paths the disk can't hold are never recorded as deleted.
//!
//! Requirements 3.4, 3.6, 8.5, 8.8, 8.9, 8.12, 10.4, 10.5.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex, PendingOp};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::{execute_transaction, marker_path, CheckoutReport, CheckoutTx};
use pqvcs_cli::wc::portable::{case_clashes, windows_name_problem};
use pqvcs_cli::wc::scan::{snapshot_with_rules_and_options, SnapshotReport};
use pqvcs_cli::wc::state::{Entry, FlatEntries, PathState, WcState};
use pqvcs_cli::wc::{build_tree, GitWcRules};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::TestDir;

const CONTROL: [&str; 3] = ["control/a.txt", "control/b.txt", "control/c.txt"];

/// Names that at least one target filesystem cannot hold. None is a Tree-format
/// violation: they have no `/` or zero byte, are not `.` or `..`, and fit 255
/// bytes. `/` and NUL, the names Unix can't hold, cannot be represented in a
/// Tree. All of these are invalid on Windows; `nonutf8-\xff` is also rejected
/// by macOS APFS (`EILSEQ`), while Linux filesystems accept all of them.
const WINDOWS_ONLY_NAMES: &[&[u8]] = &[
    b"nul.txt",
    b"CON",
    b"aux",
    b"bad:name",
    b"bad*name",
    b"bad\\name",
    b"trail.",
    b"trail ",
    b"bad\x1fname",
    b"nonutf8-\xff",
];

#[derive(Debug, Clone)]
enum Edit {
    Write(usize, Vec<u8>),
    Remove(usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    (
        0usize..CONTROL.len(),
        prop::bool::weighted(0.7),
        prop::collection::vec(any::<u8>(), 1..24),
    )
        .prop_map(|(which, write, bytes)| {
            if write {
                Edit::Write(which, bytes)
            } else {
                Edit::Remove(which)
            }
        })
}

fn windows_name() -> impl Strategy<Value = Vec<u8>> {
    prop::sample::select(WINDOWS_ONLY_NAMES.to_vec()).prop_map(<[u8]>::to_vec)
}

type CaseInput = (u64, Vec<Vec<u8>>, bool, bool, bool, bool, Vec<Edit>);

fn case_input() -> impl Strategy<Value = CaseInput> {
    (
        any::<u64>(),
        prop::collection::vec(windows_name(), 1..4),
        prop::bool::weighted(0.8),
        prop::bool::weighted(0.75),
        prop::bool::weighted(0.5),
        prop::bool::weighted(0.25),
        prop::collection::vec(edit(), 1..4),
    )
}

const CASES: u32 = 100;
const UNMATERIALIZED_SHARD_SEEDS: [u64; 16] = [
    0x4b91_2e7a_d308_c51f,
    0xa73e_8c15_60f4_b29d,
    0x1d68_f04b_9e23_7a5c,
    0x8c24_59d1_0a7e_3f6b,
    0x6e41_b832_c590_4d7a,
    0xf207_3a6e_18d5_9c43,
    0x39b5_c480_7e12_6a8f,
    0xd05c_71f9_4b3a_e826,
    0x5a13_9e4c_72b0_8f61,
    0xb47f_02d8_e156_3c9a,
    0x2c89_6b31_f40d_5e72,
    0x9e30_d5a7_18c4_6b2f,
    0x71f6_4a8e_30d9_c258,
    0xe842_1c75_9b60_d3af,
    0x46d1_8f29_a3e7_0b54,
    0xc3a8_57e0_6419_f9d2,
];

fn shard_case_count(shard: usize) -> u32 {
    pqvcs_cli_test_support::shard_case_count(
        CASES,
        shard,
        UNMATERIALIZED_SHARD_SEEDS.len(),
        pqvcs_cli_test_support::shard_offset("prop_unmaterialized"),
    )
}

fn disk_config(shard: usize, test_name: &'static str) -> ProptestConfig {
    // Disk- and signature-touching properties use 100 cases (design.md,
    // "Testing Strategy"). The generated seed is part of every printed case.
    let mut config = ProptestConfig::with_cases(shard_case_count(shard));
    config.rng_seed = RngSeed::Fixed(UNMATERIALIZED_SHARD_SEEDS[shard]);
    config.source_file = Some(file!());
    config.test_name = Some(test_name);
    config
}

struct FixtureTemplate {
    template: RepoTemplate,
    device: Signer,
}

static FIXTURE_TEMPLATE: OnceLock<FixtureTemplate> = OnceLock::new();

fn stage_change_view(
    store: &dyn ObjectStore,
    predecessors: Vec<ObjectId>,
    tree: ObjectId,
    description: &[u8],
) -> (ObjectId, View) {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors,
        tree,
        description: description.to_vec(),
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    store.put(&view.encode().unwrap()).unwrap();
    (rev, view)
}

fn shared_template() -> &'static FixtureTemplate {
    FIXTURE_TEMPLATE.get_or_init(|| {
        let entry = device_entry_name(default_composite_algorithm());
        let template = RepoTemplate::cached("prop-unmaterialized", |ord| {
            let (key, _) = pqvcs_cli_test_support::key_store(ord)
                .load_or_create_key_pair(entry, Profile::Default)
                .unwrap();
            let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
            let (mut idx, _) = OpIndex::open(&repo).unwrap();
            let (rev, view) = repo
                .with_store_batch(|b| {
                    let tree = b.put(&Tree::empty().encode()?)?;
                    Ok(stage_change_view(b, vec![], tree, b""))
                })
                .unwrap();
            let device = Signer::Device(key);
            record(&repo, &mut idx, &device, op_type::INIT, &view, &[rev], None).unwrap();
        });
        let ks = KeyStore::file(template.key_dir());
        let device = Signer::Device(ks.load_key_pair(entry).unwrap().unwrap());
        FixtureTemplate { template, device }
    })
}

struct Fixture<'a> {
    _dir: TestDir,
    repo: Repo,
    idx: OpIndex,
    signer: &'a Signer,
}

fn fixture(template: &FixtureTemplate) -> Fixture<'_> {
    let dir = TestDir::new("prop-unmaterialized");
    copy_dir_linking_objects(&template.template.work(), dir.path());
    let repo = Repo::open(dir.path(), LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    Fixture {
        _dir: dir,
        repo,
        idx,
        signer: &template.device,
    }
}

fn blob_in(store: &dyn ObjectStore, hash: HashAlgorithm, bytes: &[u8]) -> ObjectId {
    store_file(store, hash, bytes, &ChunkerParams::default()).unwrap()
}

fn file_entry_in(store: &dyn ObjectStore, hash: HashAlgorithm, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob_in(store, hash, bytes),
    }
}

fn seeded_bytes(seed: u64, label: &str) -> Vec<u8> {
    format!("{label}:{seed:016x}").into_bytes()
}

fn flatten(store: &dyn ObjectStore, tree: &Tree, prefix: &[u8], out: &mut FlatEntries) {
    for e in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&e.name);
        if e.kind == EntryKind::Directory
            && let Ok(sub) = Tree::decode(&store.get(&e.target).unwrap())
        {
            flatten(store, &sub, &path, out);
            continue;
        }
        out.insert(
            path,
            Entry {
                kind: e.kind,
                target: e.target.clone(),
            },
        );
    }
}

fn current_tree(f: &Fixture<'_>) -> ObjectId {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    Change::decode(&store.get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

fn current_flat(f: &Fixture<'_>) -> FlatEntries {
    let store = f.repo.store();
    let root = Tree::decode(&store.get(&current_tree(f)).unwrap()).unwrap();
    let mut flat = FlatEntries::new();
    flatten(store, &root, b"", &mut flat);
    flat
}

/// What a restore command does before Checkout: coalesce the restore Operation
/// and working-copy checkout via `execute_transaction`.
fn checkout_tree(
    f: &mut Fixture<'_>,
    to: &ObjectId,
    wc_state: Option<WcState>,
) -> (CheckoutReport, WcState) {
    let store = f.repo.store();
    let prev = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    let from = Change::decode(&store.get(&prev).unwrap()).unwrap().tree;
    let batch = store.batch();
    let (rev, view) = stage_change_view(&batch, vec![prev], to.clone(), b"property 11 target");
    let op = PendingOp {
        op_type: op_type::RESTORE,
        view: &view,
        created: std::slice::from_ref(&rev),
        second_input: None,
    };
    let tx_res = execute_transaction(
        &f.repo,
        &mut f.idx,
        f.signer,
        CheckoutTx {
            from: &from,
            to,
            ops: std::slice::from_ref(&op),
            batch: Some(batch),
            wc_state,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    assert!(!marker_path(&f.repo).exists());
    (tx_res.report, tx_res.wc_state.unwrap())
}

fn snapshot_state(
    f: &mut Fixture<'_>,
    state: &mut WcState,
    flat: &mut Option<FlatEntries>,
) -> SnapshotReport {
    let prev_state = std::mem::take(state);
    let (report, next_state, snapshot_tree) = snapshot_with_rules_and_options(
        &f.repo,
        &mut f.idx,
        f.signer,
        &[],
        &[],
        GitWcRules::default(),
        Some(prev_state),
        true,
        pqvcs_cli::wc::tree::SnapshotRetention::FOR_STATUS,
    )
    .unwrap();
    *state = next_state;
    if let Some(entries) = snapshot_tree.and_then(|tree| tree.entries) {
        *flat = Some(entries);
    } else if flat.is_none() {
        *flat = Some(current_flat(f));
    }
    report
}

fn write_unknown_object(f: &Fixture<'_>, encoded: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(f.repo.config().hash, encoded);
    let path = f.repo.store().object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, encoded).unwrap();
    id
}

#[cfg(unix)]
fn tree_os_path(root: &Path, path: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut out = root.to_path_buf();
    for component in path.split(|&b| b == b'/') {
        out.push(OsStr::from_bytes(component));
    }
    Some(out)
}

#[cfg(not(unix))]
fn tree_os_path(root: &Path, path: &[u8]) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for component in path.split(|&b| b == b'/') {
        out.push(OsStr::new(std::str::from_utf8(component).ok()?));
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Expect {
    Materialized,
    Unmaterialized,
}

#[derive(Debug)]
struct Special {
    path: Vec<u8>,
    entry: Entry,
    expect: Expect,
}

fn assert_specials(
    f: &Fixture<'_>,
    state: &WcState,
    flat: &FlatEntries,
    specials: &[Special],
    seed: u64,
) {
    for special in specials {
        assert_eq!(
            flat.get(&special.path),
            Some(&special.entry),
            "seed {seed:016x}: {:?} changed in the tree",
            special.path
        );
        let record = state.records.get(&special.path);
        match special.expect {
            Expect::Unmaterialized => assert!(
                matches!(
                    record.map(|r| &r.state),
                    Some(PathState::Unmaterialized { entry, .. }) if entry == &special.entry
                ),
                "seed {seed:016x}: {:?} is not an Unmaterialized_Path: {:?}",
                special.path,
                record
            ),
            Expect::Materialized => {
                let materialized = match record.map(|r| &r.state) {
                    Some(PathState::Normal(entry)) => entry == &special.entry,
                    // Windows users without the symlink privilege get the
                    // plain-file fallback; Snapshot still reads the Symlink
                    // entry back exactly (Requirement 10.5).
                    Some(PathState::SymlinkAsFile { target }) => {
                        special.entry.kind == EntryKind::Symlink && target == &special.entry.target
                    }
                    _ => false,
                };
                assert!(
                    materialized,
                    "seed {seed:016x}: materializable {:?} is not materialized: {:?}",
                    special.path, record
                );
                let disk = tree_os_path(f.repo.root(), &special.path);
                assert!(
                    disk.as_ref()
                        .is_some_and(|p| fs::symlink_metadata(p).is_ok()),
                    "seed {seed:016x}: materializable {:?} is absent on disk",
                    special.path
                );
            }
        }
    }
}

struct PendingExpect<'a> {
    path: &'a [u8],
    wanted: &'a Entry,
    disk: &'a ObjectId,
}

fn assert_specials_and_pending(
    f: &Fixture<'_>,
    state: &WcState,
    flat: Option<&FlatEntries>,
    specials: &[Special],
    p: &PendingExpect<'_>,
    seed: u64,
) {
    assert_specials(f, state, flat.unwrap(), specials, seed);
    assert!(
        matches!(
            state.records.get(p.path).map(|r| &r.state),
            Some(PathState::Pending { wanted: Some(w), disk: d, .. })
                if w == p.wanted && d == p.disk
        ),
        "seed {seed:016x}: pending path state: {:?}",
        state.records.get(p.path)
    );
}

fn run_case(case: CaseInput, template: &FixtureTemplate) {
    let (seed, names, with_clash, with_alias, nest, with_unreadable, edits) = case;
    let mut f = fixture(template);
    let mut map = BTreeMap::new();
    let mut specials = Vec::new();
    let mut add = |path: Vec<u8>, entry: Entry, expect: Expect| {
        map.insert(path.clone(), entry.clone());
        specials.push(Special {
            path,
            entry,
            expect,
        });
    };

    let hash = f.repo.config().hash;
    let batch = f.repo.store().batch();

    // One to three platform-restricted names. On Linux they are ordinary names;
    // on Windows checkout must leave all of them unwritten; on macOS APFS
    // non-UTF-8 names must remain unmaterialized.
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name.clone()) {
            continue;
        }
        let mut path = if nest { b"w/".to_vec() } else { Vec::new() };
        path.extend_from_slice(&name);
        let entry = file_entry_in(&batch, hash, &seeded_bytes(seed, &format!("name-{name:?}")));
        let expect = if (cfg!(windows) && windows_name_problem(&name).is_some())
            || (cfg!(target_os = "macos") && std::str::from_utf8(&name).is_err())
        {
            Expect::Unmaterialized
        } else {
            Expect::Materialized
        };
        add(path, entry, expect);
    }

    // A sibling case clash. The pure portability rule picks the loser; the
    // repository's own case probe decides whether this disk has a clash.
    if with_clash {
        let first = &b"CaseName.txt"[..];
        let second = &b"casename.txt"[..];
        let losers = case_clashes(&[first, second]);
        for (i, name) in [first, second].into_iter().enumerate() {
            let mut path = b"clash/".to_vec();
            path.extend_from_slice(name);
            let entry = file_entry_in(&batch, hash, &seeded_bytes(seed, &format!("clash-{i}")));
            let expect = if f.repo.config().case_insensitive && losers.contains(&i) {
                Expect::Unmaterialized
            } else {
                Expect::Materialized
            };
            add(path, entry, expect);
        }
    }

    // `longfilename.txt` usually owns the 8.3 alias `LONGFI~1.TXT` on an
    // 8.3-enabled NTFS volume. Seed the long file before checkout so the
    // alias lookup has something to answer; detect rather than assume 8.3.
    if with_alias {
        let dir = f.repo.root().join("alias");
        fs::create_dir_all(&dir).unwrap();
        let long_bytes = seeded_bytes(seed, "alias-long");
        fs::write(dir.join("longfilename.txt"), &long_bytes).unwrap();
        let alias_active = cfg!(windows) && fs::symlink_metadata(dir.join("LONGFI~1.TXT")).is_ok();
        let long_entry = file_entry_in(&batch, hash, &long_bytes);
        add(
            b"alias/longfilename.txt".to_vec(),
            long_entry,
            Expect::Materialized,
        );
        let alias_entry = file_entry_in(&batch, hash, &seeded_bytes(seed, "alias-short"));
        let alias_expect = if alias_active {
            Expect::Unmaterialized
        } else {
            Expect::Materialized
        };
        add(b"alias/LONGFI~1.TXT".to_vec(), alias_entry, alias_expect);
    }

    // Requirement 3.4: a target whose tag this build doesn't read.
    let unknown = write_unknown_object(&f, b"pqvcs/sealed/v1\0\0\0\0\x05bytes");
    add(
        b"unknown.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: unknown,
        },
        Expect::Unmaterialized,
    );

    // Requirement 3.6: known target kinds that don't fit their Entry_Kinds.
    let empty_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
    add(
        b"wrong-file".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: empty_tree,
        },
        Expect::Unmaterialized,
    );
    let not_tree = blob_in(&batch, hash, &seeded_bytes(seed, "not-a-tree"));
    add(
        b"wrong-dir".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: not_tree,
        },
        Expect::Unmaterialized,
    );

    // Kinds the disk may represent approximately rather than exactly.
    // Snapshots still preserve their Tree entries byte-for-byte.
    let executable = Entry {
        kind: EntryKind::Executable,
        target: blob_in(&batch, hash, &seeded_bytes(seed, "executable")),
    };
    add(
        b"kinds/executable".to_vec(),
        executable,
        Expect::Materialized,
    );
    let link = Entry {
        kind: EntryKind::Symlink,
        target: blob_in(&batch, hash, b"kinds/executable"),
    };
    add(b"kinds/link".to_vec(), link, Expect::Materialized);

    // Ordinary portable paths, used only for edits beside the special paths.
    for path in CONTROL {
        let entry = file_entry_in(&batch, hash, &seeded_bytes(seed, path));
        map.insert(path.as_bytes().to_vec(), entry);
    }
    let pending_path = b"pending.txt".to_vec();
    let pending_old = file_entry_in(&batch, hash, &seeded_bytes(seed, "pending-old"));
    map.insert(pending_path.clone(), pending_old.clone());
    map.insert(
        b"nested/inner.txt".to_vec(),
        file_entry_in(&batch, hash, &seeded_bytes(seed, "nested-old")),
    );
    if with_unreadable {
        map.insert(
            b"locked.txt".to_vec(),
            file_entry_in(&batch, hash, &seeded_bytes(seed, "locked-old")),
        );
    }

    let target = build_tree(&batch, &map).unwrap();
    batch.finish().unwrap();
    let (report, mut state) = checkout_tree(&mut f, &target, None);

    let want_unmat: BTreeSet<Vec<u8>> = specials
        .iter()
        .filter(|s| s.expect == Expect::Unmaterialized)
        .map(|s| s.path.clone())
        .collect();
    let got_unmat: BTreeSet<Vec<u8>> = report.unmaterialized.iter().cloned().collect();
    assert_eq!(
        got_unmat, want_unmat,
        "seed {seed:016x}: unmaterialized path set"
    );
    assert!(report.pending.is_empty(), "seed {seed:016x}: {report:?}");
    let mut flat = Some(current_flat(&f));
    assert_specials(&f, &state, flat.as_ref().unwrap(), &specials, seed);

    // The first Snapshot after Checkout is already the exact target Tree:
    // the unwritable paths are kept, not deleted, and writable ones read back.
    let first = snapshot_state(&mut f, &mut state, &mut flat);
    assert_eq!(
        first.op, None,
        "seed {seed:016x}: first snapshot changed the tree"
    );
    assert_eq!(current_tree(&f), target, "seed {seed:016x}");

    // Requirement 8.12: when Checkout can't replace a read-only file, the
    // wanted entry is Pending. Snapshots keep that wanted Tree entry while
    // the disk still holds the old bytes.
    let pending_abs = f.repo.root().join("pending.txt");
    let mut readonly = fs::metadata(&pending_abs).unwrap().permissions();
    readonly.set_readonly(true);
    fs::set_permissions(&pending_abs, readonly).unwrap();

    let mut target2_map = map.clone();
    let batch2 = f.repo.store().batch();
    let pending_new = file_entry_in(&batch2, hash, &seeded_bytes(seed, "pending-new"));
    let pending = PendingExpect {
        path: &pending_path,
        wanted: &pending_new,
        disk: &pending_old.target,
    };
    target2_map.insert(pending_path.clone(), pending_new.clone());
    let target2 = build_tree(&batch2, &target2_map).unwrap();
    batch2.finish().unwrap();
    let (second, next_state) = checkout_tree(&mut f, &target2, Some(state));
    state = next_state;
    flat = None;
    assert_eq!(
        second.pending,
        vec![pending_path.clone()],
        "seed {seed:016x}: read-only replacement pending paths"
    );
    let pending_snap = snapshot_state(&mut f, &mut state, &mut flat);
    assert_eq!(
        pending_snap.op, None,
        "seed {seed:016x}: snapshot replaced or deleted a pending path"
    );
    assert_eq!(current_tree(&f), target2, "seed {seed:016x}");
    assert_specials_and_pending(&f, &state, flat.as_ref(), &specials, &pending, seed);

    // Requirement 8.5: once a directory is a nested repository, Snapshot
    // cannot trust or enumerate it. Changed bytes below it are not a delete
    // or a replacement of the last readable Tree entry.
    let nested_abs = f.repo.root().join("nested");
    fs::write(
        nested_abs.join("inner.txt"),
        seeded_bytes(seed, "nested-hidden-edit"),
    )
    .unwrap();
    fs::create_dir(nested_abs.join(".git")).unwrap();
    let hidden = snapshot_state(&mut f, &mut state, &mut flat);
    assert_eq!(
        hidden.op, None,
        "seed {seed:016x}: nested repository contents changed the tree"
    );
    assert_eq!(
        current_tree(&f),
        target2,
        "seed {seed:016x}: nested repository path changed in the tree"
    );
    fs::remove_dir(nested_abs.join(".git")).unwrap();
    let visible = snapshot_state(&mut f, &mut state, &mut flat);
    assert!(
        visible.op.is_some(),
        "seed {seed:016x}: edit did not appear after the nested repository marker left"
    );
    assert_specials_and_pending(&f, &state, flat.as_ref(), &specials, &pending, seed);

    // Requirement 8.8: an unreadable changed file keeps its last readable
    // entry. Windows can express that portably with a no-sharing handle;
    // Unix uses permission bits (and skips only when the process can still
    // read through them, as root can).
    if with_unreadable {
        let locked_abs = f.repo.root().join("locked.txt");
        let pre_locked_tree = current_tree(&f);
        let ran_locked = {
            #[cfg(windows)]
            {
                use std::io::Write;
                use std::os::windows::fs::OpenOptionsExt;
                let len = fs::metadata(&locked_abs).unwrap().len() as usize;
                let mut handle = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&locked_abs)
                    .unwrap();
                handle.write_all(&vec![b'x'; len]).unwrap();
                handle.flush().unwrap();
                let hidden = snapshot_state(&mut f, &mut state, &mut flat);
                assert_eq!(
                    hidden.op, None,
                    "seed {seed:016x}: unreadable file changed the tree"
                );
                assert_eq!(
                    current_tree(&f),
                    pre_locked_tree,
                    "seed {seed:016x}: unreadable file changed the tree"
                );
                drop(handle);
                let visible = snapshot_state(&mut f, &mut state, &mut flat);
                assert!(
                    visible.op.is_some(),
                    "seed {seed:016x}: unlocked edit was not snapshotted"
                );
                true
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::write(&locked_abs, seeded_bytes(seed, "locked-hidden-edit")).unwrap();
                fs::set_permissions(&locked_abs, fs::Permissions::from_mode(0o0)).unwrap();
                if fs::read(&locked_abs).is_ok() {
                    fs::set_permissions(&locked_abs, fs::Permissions::from_mode(0o644)).unwrap();
                    false
                } else {
                    let hidden = snapshot_state(&mut f, &mut state, &mut flat);
                    assert_eq!(
                        hidden.op, None,
                        "seed {seed:016x}: unreadable file changed the tree"
                    );
                    assert_eq!(
                        current_tree(&f),
                        pre_locked_tree,
                        "seed {seed:016x}: unreadable file changed the tree"
                    );
                    fs::set_permissions(&locked_abs, fs::Permissions::from_mode(0o644)).unwrap();
                    let visible = snapshot_state(&mut f, &mut state, &mut flat);
                    assert!(
                        visible.op.is_some(),
                        "seed {seed:016x}: readable edit was not snapshotted"
                    );
                    true
                }
            }
        };
        if ran_locked {
            assert_specials_and_pending(&f, &state, flat.as_ref(), &specials, &pending, seed);
        }
    }

    // A sequence of edits to other paths, each followed by a Snapshot. No
    // special path is deleted or replaced by whatever the disk can hold there.
    let mut present = [true; CONTROL.len()];
    for (step, edit) in edits.iter().enumerate() {
        match edit {
            Edit::Write(which, bytes) => {
                let path = CONTROL[*which];
                let abs = f.repo.root().join(path);
                fs::create_dir_all(abs.parent().unwrap()).unwrap();
                let mut bytes = bytes.clone();
                bytes.extend_from_slice(format!("-seed-{seed:016x}-edit-{step}").as_bytes());
                fs::write(&abs, &bytes).unwrap();
                present[*which] = true;
            }
            Edit::Remove(which) => {
                if !present[*which] {
                    continue;
                }
                fs::remove_file(f.repo.root().join(CONTROL[*which])).unwrap();
                present[*which] = false;
            }
        }
        let snap = snapshot_state(&mut f, &mut state, &mut flat);
        assert!(
            snap.op.is_some(),
            "seed {seed:016x}: edit {step} was not snapshotted"
        );
        assert_specials_and_pending(&f, &state, flat.as_ref(), &specials, &pending, seed);
    }

    let last = snapshot_state(&mut f, &mut state, &mut flat);
    assert_eq!(last.op, None, "seed {seed:016x}: final clean snapshot");
    // Verify on-disk WcState persistence once after the final snapshot.
    let persisted = WcState::load(&f.repo).unwrap();
    assert_specials_and_pending(&f, &persisted, flat.as_ref(), &specials, &pending, seed);

    // TestDir deletion cannot remove a read-only file on Windows.
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut writable = fs::metadata(&pending_abs).unwrap().permissions();
        writable.set_readonly(false);
        fs::set_permissions(&pending_abs, writable).unwrap();
    }
}

fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
    shard: usize,
    test_name: &'static str,
) {
    if shard_case_count(shard) == 0 {
        return;
    }
    let template = shared_template();
    let mut runner = prop::test_runner::TestRunner::new(disk_config(shard, test_name));
    runner
        .run(&case_input(), |case| {
            run_case(case, template);
            Ok(())
        })
        .unwrap();
}

#[test]
fn disk_config_carries_the_forked_test_name() {
    let config = disk_config(0, "forked-test");
    assert_eq!(config.test_name, Some("forked-test"));
}

macro_rules! unmaterialized_shards {
    ($($name:ident => $shard:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
                    $shard,
                    concat!(module_path!(), "::", stringify!($name)),
                );
            }
        )+
    };
}

// Feature: m2-local-daily-driver, Property 11: Paths the disk can't hold are never recorded as deleted
unmaterialized_shards!(
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_0 => 0,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_1 => 1,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_2 => 2,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_3 => 3,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_4 => 4,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_5 => 5,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_6 => 6,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_7 => 7,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_8 => 8,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_9 => 9,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_10 => 10,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_11 => 11,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_12 => 12,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_13 => 13,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_14 => 14,
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_15 => 15,
);
