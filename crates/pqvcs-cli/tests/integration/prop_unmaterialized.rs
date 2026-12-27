//! Property 11: Paths the disk can't hold are never recorded as deleted.
//!
//! Requirements 3.4, 3.6, 8.5, 8.8, 8.9, 8.12, 10.4, 10.5.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::build_tree;
use pqvcs_cli::wc::checkout::{begin, checkout, CheckoutReport};
use pqvcs_cli::wc::portable::{case_clashes, windows_name_problem};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_cli::wc::state::{Entry, PathState, WcState};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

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
const UNMATERIALIZED_SHARD_SEEDS: [u64; 8] = [
    0x4b91_2e7a_d308_c51f,
    0xa73e_8c15_60f4_b29d,
    0x1d68_f04b_9e23_7a5c,
    0x8c24_59d1_0a7e_3f6b,
    0x6e41_b832_c590_4d7a,
    0xf207_3a6e_18d5_9c43,
    0x39b5_c480_7e12_6a8f,
    0xd05c_71f9_4b3a_e826,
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

struct Fixture<'a> {
    _dir: TestDir,
    repo: Repo,
    idx: OpIndex,
    signer: &'a Signer,
}

fn fixture(signer: &Signer) -> Fixture<'_> {
    let dir = TestDir::new("prop-unmaterialized");
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();

    let store = repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(&repo, &mut idx, signer, op_type::INIT, &view, &[rev], None).unwrap();

    Fixture {
        _dir: dir,
        repo,
        idx,
        signer,
    }
}

fn blob(f: &Fixture<'_>, store: &dyn ObjectStore, bytes: &[u8]) -> ObjectId {
    store_file(
        store,
        f.repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn file_entry(f: &Fixture<'_>, store: &dyn ObjectStore, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, store, bytes),
    }
}

fn seeded_bytes(seed: u64, label: &str) -> Vec<u8> {
    format!("{label}:{seed:016x}").into_bytes()
}

fn flatten(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) {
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

fn current_flat(f: &Fixture<'_>) -> BTreeMap<Vec<u8>, Entry> {
    let store = f.repo.store();
    let root = Tree::decode(&store.get(&current_tree(f)).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(store, &root, b"", &mut flat);
    flat
}

/// What a restore command does before Checkout: the marker, then a restore
/// Operation whose Working_Copy_Change has the Tree `to`.
fn checkout_tree(f: &mut Fixture<'_>, to: &ObjectId) -> CheckoutReport {
    let from = current_tree(f);
    begin(&f.repo, &from, to).unwrap();
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![view.working_copy.clone()],
        tree: to.clone(),
        description: b"property 11 target".to_vec(),
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let v = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.signer,
        op_type::RESTORE,
        &v,
        &[rev],
        None,
    )
    .unwrap();
    checkout(&f.repo, &mut f.idx, f.signer, &from, to).unwrap()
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

fn assert_pending(state: &WcState, path: &[u8], wanted: &Entry, disk: &ObjectId, seed: u64) {
    assert!(
        matches!(
            state.records.get(path).map(|r| &r.state),
            Some(PathState::Pending {
                wanted: Some(w),
                disk: d,
                ..
            }) if w == wanted && d == disk
        ),
        "seed {seed:016x}: pending path state: {:?}",
        state.records.get(path)
    );
}

fn assert_specials(f: &Fixture<'_>, state: &WcState, specials: &[Special], seed: u64) {
    let flat = current_flat(f);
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

fn assert_specials_and_pending(
    f: &Fixture<'_>,
    specials: &[Special],
    path: &[u8],
    wanted: &Entry,
    disk: &ObjectId,
    seed: u64,
) {
    let state = WcState::load(&f.repo).unwrap();
    assert_specials(f, &state, specials, seed);
    assert_pending(&state, path, wanted, disk, seed);
}

fn add_special(
    map: &mut BTreeMap<Vec<u8>, Entry>,
    specials: &mut Vec<Special>,
    path: Vec<u8>,
    entry: Entry,
    expect: Expect,
) {
    map.insert(path.clone(), entry.clone());
    specials.push(Special {
        path,
        entry,
        expect,
    });
}

fn run_case(case: CaseInput, signer: &Signer) {
    let (seed, names, with_clash, with_alias, nest, with_unreadable, edits) = case;
    let mut f = fixture(signer);
    let mut map = BTreeMap::new();
    let mut specials = Vec::new();

    // Requirement 3.4: a target whose tag this build doesn't read.
    // Kept outside `FsStoreBatch` because it writes an invalid object tag
    // directly to disk.
    let unknown = write_unknown_object(&f, b"pqvcs/sealed/v1\0\0\0\0\x05bytes");

    let pending_path = b"pending.txt".to_vec();
    let (pending_old, target) = f
        .repo
        .with_store_batch(|batch| {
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
                let bytes = seeded_bytes(seed, &format!("name-{name:?}"));
                let entry = file_entry(&f, batch, &bytes);
                let expect = if (cfg!(windows) && windows_name_problem(&name).is_some())
                    || (cfg!(target_os = "macos") && std::str::from_utf8(&name).is_err())
                {
                    Expect::Unmaterialized
                } else {
                    Expect::Materialized
                };
                add_special(&mut map, &mut specials, path, entry, expect);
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
                    let bytes = seeded_bytes(seed, &format!("clash-{i}"));
                    let entry = file_entry(&f, batch, &bytes);
                    let expect = if f.repo.config().case_insensitive && losers.contains(&i) {
                        Expect::Unmaterialized
                    } else {
                        Expect::Materialized
                    };
                    add_special(&mut map, &mut specials, path, entry, expect);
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
                let alias_active =
                    cfg!(windows) && fs::symlink_metadata(dir.join("LONGFI~1.TXT")).is_ok();

                let mut long_path = b"alias/".to_vec();
                long_path.extend_from_slice(b"longfilename.txt");
                let long_entry = file_entry(&f, batch, &long_bytes);
                add_special(
                    &mut map,
                    &mut specials,
                    long_path,
                    long_entry,
                    Expect::Materialized,
                );

                let alias_bytes = seeded_bytes(seed, "alias-short");
                let mut alias_path = b"alias/".to_vec();
                alias_path.extend_from_slice(b"LONGFI~1.TXT");
                let alias_entry = file_entry(&f, batch, &alias_bytes);
                add_special(
                    &mut map,
                    &mut specials,
                    alias_path,
                    alias_entry,
                    if alias_active {
                        Expect::Unmaterialized
                    } else {
                        Expect::Materialized
                    },
                );
            }

            add_special(
                &mut map,
                &mut specials,
                b"unknown.bin".to_vec(),
                Entry {
                    kind: EntryKind::File,
                    target: unknown,
                },
                Expect::Unmaterialized,
            );

            // Requirement 3.6: known target kinds that don't fit their Entry_Kinds.
            let empty_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
            add_special(
                &mut map,
                &mut specials,
                b"wrong-file".to_vec(),
                Entry {
                    kind: EntryKind::File,
                    target: empty_tree,
                },
                Expect::Unmaterialized,
            );
            let not_tree = blob(&f, batch, &seeded_bytes(seed, "not-a-tree"));
            add_special(
                &mut map,
                &mut specials,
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
                target: blob(&f, batch, &seeded_bytes(seed, "executable")),
            };
            add_special(
                &mut map,
                &mut specials,
                b"kinds/executable".to_vec(),
                executable,
                Expect::Materialized,
            );
            let link = Entry {
                kind: EntryKind::Symlink,
                target: blob(&f, batch, b"kinds/executable"),
            };
            add_special(
                &mut map,
                &mut specials,
                b"kinds/link".to_vec(),
                link,
                Expect::Materialized,
            );

            // Ordinary portable paths, used only for edits beside the special paths.
            for path in CONTROL {
                let entry = file_entry(&f, batch, &seeded_bytes(seed, path));
                map.insert(path.as_bytes().to_vec(), entry);
            }
            let pending_old = file_entry(&f, batch, &seeded_bytes(seed, "pending-old"));
            map.insert(pending_path.clone(), pending_old.clone());
            map.insert(
                b"nested/inner.txt".to_vec(),
                file_entry(&f, batch, &seeded_bytes(seed, "nested-old")),
            );
            if with_unreadable {
                map.insert(
                    b"locked.txt".to_vec(),
                    file_entry(&f, batch, &seeded_bytes(seed, "locked-old")),
                );
            }

            let target = build_tree(batch, &map)?;
            Ok((pending_old, target))
        })
        .unwrap();
    let report = checkout_tree(&mut f, &target);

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
    let state = WcState::load(&f.repo).unwrap();
    assert_specials(&f, &state, &specials, seed);

    // The first Snapshot after Checkout is already the exact target Tree:
    // the unwritable paths are kept, not deleted, and writable ones read back.
    let first = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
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
    let (pending_new, target2) = f
        .repo
        .with_store_batch(|batch| {
            let pending_new = file_entry(&f, batch, &seeded_bytes(seed, "pending-new"));
            target2_map.insert(pending_path.clone(), pending_new.clone());
            let target2 = build_tree(batch, &target2_map)?;
            Ok((pending_new, target2))
        })
        .unwrap();
    let second = checkout_tree(&mut f, &target2);
    assert_eq!(
        second.pending,
        vec![pending_path.clone()],
        "seed {seed:016x}: read-only replacement pending paths"
    );
    let pending_snap = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
    assert_eq!(
        pending_snap.op, None,
        "seed {seed:016x}: snapshot replaced or deleted a pending path"
    );
    assert_eq!(current_tree(&f), target2, "seed {seed:016x}");
    assert_specials_and_pending(
        &f,
        &specials,
        &pending_path,
        &pending_new,
        &pending_old.target,
        seed,
    );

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
    let hidden = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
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
    let visible = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
    assert!(
        visible.op.is_some(),
        "seed {seed:016x}: edit did not appear after the nested repository marker left"
    );
    assert_specials_and_pending(
        &f,
        &specials,
        &pending_path,
        &pending_new,
        &pending_old.target,
        seed,
    );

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
                let hidden = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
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
                let visible = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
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
                    let hidden = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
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
                    let visible = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
                    assert!(
                        visible.op.is_some(),
                        "seed {seed:016x}: readable edit was not snapshotted"
                    );
                    true
                }
            }
        };
        if ran_locked {
            assert_specials_and_pending(
                &f,
                &specials,
                &pending_path,
                &pending_new,
                &pending_old.target,
                seed,
            );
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
        let snap = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
        assert!(
            snap.op.is_some(),
            "seed {seed:016x}: edit {step} was not snapshotted"
        );
        assert_specials_and_pending(
            &f,
            &specials,
            &pending_path,
            &pending_new,
            &pending_old.target,
            seed,
        );
    }

    let last = snapshot_with(&f.repo, &mut f.idx, f.signer, &[]).unwrap();
    assert_eq!(last.op, None, "seed {seed:016x}: final clean snapshot");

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
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let mut runner = prop::test_runner::TestRunner::new(disk_config(shard, test_name));
    runner
        .run(&case_input(), |case| {
            run_case(case, &signer);
            Ok(())
        })
        .unwrap();
}

#[test]
fn disk_config_carries_the_forked_test_name() {
    let config = disk_config(0, "forked-test");
    assert_eq!(config.test_name, Some("forked-test"));
}

// Feature: m2-local-daily-driver, Property 11: Paths the disk can't hold are never recorded as deleted
#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_0() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        0,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_0"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_1() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        1,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_1"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_2() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        2,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_2"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_3() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        3,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_3"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_4() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        4,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_4"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_5() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        5,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_5"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_6() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        6,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_6"
        ),
    );
}

#[test]
fn paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_7() {
    paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard(
        7,
        concat!(
            module_path!(),
            "::paths_the_disk_cant_hold_are_never_recorded_as_deleted_shard_7"
        ),
    );
}
