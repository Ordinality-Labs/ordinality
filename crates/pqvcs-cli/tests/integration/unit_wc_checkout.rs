//! Public-API `wc::checkout` unit tests relocated from `src/wc/checkout.rs`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_cli::ops::record;
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::build_tree;
use pqvcs_cli::wc::checkout::*;
use pqvcs_cli::wc::portable::{NameFolding, Normalization};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_cli::wc::state::{Entry, PathState, WcState};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::common::lib_fixture::{fixture, flatten_tree, init, Fixture};

fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: Vec<u8>, entry: Entry) {
    let below: Vec<Vec<u8>> = map
        .keys()
        .filter(|k| k.len() > path.len() && k.starts_with(&path) && k[path.len()] == b'/')
        .cloned()
        .collect();
    for k in below {
        map.remove(&k);
    }
    let mut cur = path.as_slice();
    while let Some(pos) = cur.iter().rposition(|&b| b == b'/') {
        cur = &cur[..pos];
        map.remove(cur);
    }
    map.insert(path, entry);
}

fn working_copy_tree(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
) -> Result<ObjectId, pqvcs_cli::CliError> {
    let view = View::decode(&store.get(view_id)?).unwrap();
    let change = Change::decode(&store.get(view.default_working_copy().unwrap())?).unwrap();
    Ok(change.tree)
}

fn load_flat(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<(Tree, BTreeMap<Vec<u8>, Entry>), pqvcs_cli::CliError> {
    let tree = Tree::decode(&store.get(tree_id)?).unwrap();
    let mut flat = BTreeMap::new();
    flatten_tree(store, &tree, b"", &mut flat);
    Ok((tree, flat))
}

fn setup() -> Fixture {
    let mut f = fixture();
    init(&mut f);
    f
}

fn root(f: &Fixture) -> PathBuf {
    f.repo.root().to_path_buf()
}

fn write(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

fn write_with_stale_mtime(f: &Fixture, path: &str, bytes: &[u8]) {
    write(f, path, bytes);
    let p = root(f).join(path);
    let stale = std::time::SystemTime::now() - Duration::from_secs(10);
    File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(stale)
        .unwrap();
}

fn rewrite_same_len_keeping_mtime(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    let m = fs::metadata(&p).unwrap();
    assert_eq!(m.len(), bytes.len() as u64);
    let time = m.modified().unwrap();
    fs::write(&p, bytes).unwrap();
    File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn read(f: &Fixture, path: &str) -> Option<Vec<u8>> {
    fs::read(root(f).join(path)).ok()
}

/// Snapshots and returns whether it recorded an Operation.
fn snap(f: &mut Fixture) -> bool {
    snapshot_with(&f.repo, &mut f.idx, &f.device, &[])
        .unwrap()
        .op
        .is_some()
}

fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        f.repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn file(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn current_tree(f: &Fixture) -> ObjectId {
    working_copy_tree(f.repo.store(), f.idx.current_view().unwrap()).unwrap()
}

fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    load_flat(f.repo.store(), &current_tree(f)).unwrap().1
}

fn tree_of(f: &Fixture, map: &BTreeMap<Vec<u8>, Entry>) -> ObjectId {
    build_tree(f.repo.store(), map).unwrap()
}

fn with(
    mut map: BTreeMap<Vec<u8>, Entry>,
    path: &str,
    e: Option<Entry>,
) -> BTreeMap<Vec<u8>, Entry> {
    match e {
        Some(e) => put_path(&mut map, path.as_bytes().to_vec(), e),
        None => {
            map.remove(path.as_bytes());
        }
    }
    map
}

/// What a restore command does before Checkout: the marker, then a
/// restore Operation whose Working_Copy_Change has the Tree `to`.
fn record_restore(f: &mut Fixture, to: &ObjectId) -> ObjectId {
    let from = current_tree(f);
    begin(&f.repo, &from, to).unwrap();
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![view.default_working_copy().unwrap().clone()],
        tree: to.clone(),
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let v = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESTORE,
        &v,
        &[rev],
        None,
    )
    .unwrap();
    from
}

fn go(f: &mut Fixture, to: &ObjectId) -> CheckoutReport {
    let from = record_restore(f, to);
    let report = checkout(&f.repo, &mut f.idx, &f.device, &from, to).unwrap();
    assert!(!marker_path(&f.repo).exists());
    assert_no_temp_files(&root(f));
    report
}

fn assert_no_temp_files(dir: &Path) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".ord-tmp-"), "temporary file left: {name}");
        let ft = e.file_type().unwrap();
        if ft.is_dir() && !ft.is_symlink() && name != ".ord" {
            assert_no_temp_files(&e.path());
        }
    }
}

/// The content of `path` in the Revision `rev`'s Tree.
fn content_in(f: &Fixture, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev).unwrap()).unwrap();
    let flat = load_flat(store, &change.tree).unwrap().1;
    flat.get(path.as_bytes())
        .map(|e| read_file(store, &e.target).unwrap())
}

fn record_of(f: &Fixture, path: &str) -> Option<PathState> {
    WcState::load(&f.repo)
        .unwrap()
        .records
        .get(path.as_bytes())
        .map(|r| r.state.clone())
}

/// Each path with the reason WC_State records for it.
fn with_reasons(f: &Fixture, paths: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = WcState::load(&f.repo).unwrap();
    paths
        .iter()
        .map(|p| {
            let why = match &s.records[p].state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    reason.clone()
                }
                other => panic!("{other:?}"),
            };
            (p.clone(), why)
        })
        .collect()
}

const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};

const HFSX: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::Hfs,
};

/// Reopens the fixture's repository with `folding` in its config, as if
/// the probes had found a disk that compares names that way.
fn with_folding(f: Fixture, folding: NameFolding) -> Fixture {
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    let text: String = text
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("case_insensitive", _)) => format!("case_insensitive = {}\n", folding.case),
            Some(("normalization", _)) => {
                format!("normalization = {}\n", folding.normalization.as_str())
            }
            _ => format!("{l}\n"),
        })
        .collect();
    fs::write(&config_path, text).unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli::repo::LockMode::Write).unwrap();
    assert_eq!(repo.config().name_folding(), folding);
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

/// Whether this disk keeps `a` and `b` apart, so a test can hold both.
fn disk_keeps_apart(f: &Fixture, a: &str, b: &str) -> bool {
    let dir = root(f).join("keeps-apart-probe");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(a), b"a").unwrap();
    fs::write(dir.join(b), b"b").unwrap();
    let apart = fs::read_dir(&dir).unwrap().count() == 2;
    fs::remove_dir_all(&dir).unwrap();
    apart
}

fn dir_entries(dir: impl AsRef<Path>) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            (name != ".ord").then_some(name)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn writes_and_removes_only_changed_paths_and_round_trips() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "keep.txt", b"same");
    write(&f, "d/e/b.txt", b"two");
    assert!(snap(&mut f));
    let to = current_flat(&f);
    let to = with(to, "a.txt", Some(file(&f, b"ONE")));
    let to = with(to, "d/e/b.txt", None);
    let to = with(to, "n/m/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &to);
    let keep_meta = fs::metadata(root(&f).join("keep.txt"))
        .unwrap()
        .modified()
        .unwrap();
    let r = go(&mut f, &to);
    assert!(r.rescues.is_empty() && r.rescued.is_empty(), "{r:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"ONE");
    assert_eq!(read(&f, "n/m/new.txt").unwrap(), b"new");
    assert!(
        !root(&f).join("d").exists(),
        "emptied directories are removed"
    );
    assert_eq!(
        fs::metadata(root(&f).join("keep.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        keep_meta,
        "an unchanged path is not rewritten"
    );
    assert_eq!(r.removed, vec![b"d/e/b.txt".to_vec()]);
    // The disk now reads back as the target Tree: nothing to record.
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_file_replaces_a_directory_and_back() {
    let mut f = setup();
    write(&f, "x/y", b"in a directory");
    assert!(snap(&mut f));
    let before = current_tree(&f);
    let to = tree_of(&f, &with(BTreeMap::new(), "x", Some(file(&f, b"a file"))));
    go(&mut f, &to);
    assert_eq!(read(&f, "x").unwrap(), b"a file");
    assert!(!snap(&mut f));
    go(&mut f, &before);
    assert_eq!(read(&f, "x/y").unwrap(), b"in a directory");
    assert!(!snap(&mut f));
}

#[test]
fn a_directory_with_untracked_files_stays() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.log\n");
    write(&f, "d/x", b"tracked");
    write(&f, "d/junk.log", b"ignored");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "d/x", None));
    let r = go(&mut f, &to);
    assert!(read(&f, "d/x").is_none());
    assert_eq!(read(&f, "d/junk.log").unwrap(), b"ignored");
    assert!(r.rescues.is_empty());
}

#[test]
fn unrecorded_content_is_rescued_before_it_is_replaced() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let wc_before = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .default_working_copy()
        .unwrap()
        .clone();
    write(&f, "a.txt", b"edited, never snapshotted");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1);
    let rescue = &r.rescues[0];
    assert_eq!(r.rescued, vec![rescue.revision.clone()]);
    assert_eq!(rescue.paths, vec![b"a.txt".to_vec()]);
    assert_eq!(
        content_in(&f, &rescue.revision, "a.txt").unwrap(),
        b"edited, never snapshotted"
    );
    let change = Change::decode(&f.repo.store().get(&rescue.revision).unwrap()).unwrap();
    assert_eq!(change.parents, vec![wc_before]);
    assert_eq!(change.description, RESCUE_DESCRIPTION);
    // The rescue Operation keeps the View and names the Revision.
    let last = f.idx.ops().last().unwrap();
    assert_eq!(last.op_type, op_type::RESCUE);
    assert_eq!(last.created, vec![rescue.revision.clone()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn an_ignored_file_where_a_directory_goes_is_rescued() {
    let mut f = setup();
    write(&f, ".gitignore", b"p\n");
    write(&f, "p", b"mine");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "p/q", Some(file(&f, b"tracked"))),
    );
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1);
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "p").unwrap(),
        b"mine"
    );
    assert_eq!(read(&f, "p/q").unwrap(), b"tracked");
}

#[test]
fn a_same_length_rewrite_keeping_time_is_rescued_before_removal() {
    let mut f = setup();
    write_with_stale_mtime(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    rewrite_same_len_keeping_mtime(&f, "a.txt", b"new");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", None));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"new"
    );
    assert!(read(&f, "a.txt").is_none());
}

#[test]
fn a_same_length_rewrite_keeping_time_is_rescued_before_replacement() {
    let mut f = setup();
    write_with_stale_mtime(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    rewrite_same_len_keeping_mtime(&f, "a.txt", b"new");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"new"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn targets_that_cant_be_written_are_unmaterialized_and_kept() {
    let mut f = setup();
    write(&f, "ok.txt", b"fine");
    assert!(snap(&mut f));
    let store = f.repo.store();
    // A later object kind, stored as its bytes.
    let sealed = b"pqvcs/sealed/v1\0\0\0\0\x05bytes".to_vec();
    let sealed_id = ObjectId::of_encoded(f.repo.config().hash, &sealed);
    let obj = store.object_path(&sealed_id);
    fs::create_dir_all(obj.parent().unwrap()).unwrap();
    fs::write(&obj, &sealed).unwrap();
    let empty = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let map = with(
        current_flat(&f),
        "secret",
        Some(Entry {
            kind: EntryKind::File,
            target: sealed_id,
        }),
    );
    let map = with(
        map,
        "wrong",
        Some(Entry {
            kind: EntryKind::File,
            target: empty,
        }),
    );
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![
            (b"secret".to_vec(), b"unsupported object kind".to_vec()),
            (b"wrong".to_vec(), b"kind mismatch".to_vec()),
        ]
    );
    assert!(read(&f, "secret").is_none() && read(&f, "wrong").is_none());
    assert!(matches!(
        record_of(&f, "secret"),
        Some(PathState::Unmaterialized { .. })
    ));
    // Snapshot keeps them: never recorded as deleted.
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_case_clash_writes_the_first_name_only() {
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    let map = with(BTreeMap::new(), "README", Some(file(&f, b"upper")));
    let map = with(map, "readme", Some(file(&f, b"lower")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(b"readme".to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "README").unwrap(), b"upper");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn ntfs_writes_both_normalization_equivalent_names() {
    let f = setup();
    let nfc = "caf\u{e9}.txt";
    let nfd = "cafe\u{301}.txt";
    if !disk_keeps_apart(&f, nfc, nfd) {
        return;
    }
    let mut f = with_folding(f, NTFS);
    let map = with(BTreeMap::new(), nfc, Some(file(&f, b"nfc")));
    let map = with(map, nfd, Some(file(&f, b"nfd")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert_eq!(read(&f, nfc).unwrap(), b"nfc");
    assert_eq!(read(&f, nfd).unwrap(), b"nfd");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn hfs_restores_tn1150_excluded_names_side_by_side() {
    let f = setup();
    let compatibility = "\u{f900}.txt";
    let unified = "\u{8c48}.txt";
    if !disk_keeps_apart(&f, compatibility, unified) {
        return;
    }
    let mut f = with_folding(f, HFSX);
    write(&f, compatibility, b"compat-before");
    write(&f, unified, b"unified-before");
    assert!(snap(&mut f));
    let before = current_tree(&f);
    write(&f, unified, b"unified-after");
    assert!(snap(&mut f));

    let r = go(&mut f, &before);

    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert_eq!(read(&f, compatibility).unwrap(), b"compat-before");
    assert_eq!(read(&f, unified).unwrap(), b"unified-before");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), before);
}

#[test]
fn a_restore_beside_an_ignored_normalization_equivalent_name_keeps_it() {
    for folding in [NTFS, APFS] {
        let f = setup();
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        if !disk_keeps_apart(&f, nfc, nfd) {
            return;
        }
        let mut f = with_folding(f, folding);
        write(&f, ".gitignore", format!("{nfd}\n").as_bytes());
        write(&f, nfc, b"saved");
        assert!(snap(&mut f));
        write(&f, nfd, b"ignored");
        assert!(!snap(&mut f), "the NFD spelling is ignored");
        write(&f, nfc, b"edited");
        assert!(snap(&mut f));

        let to = tree_of(&f, &with(current_flat(&f), nfc, Some(file(&f, b"saved"))));
        let r = go(&mut f, &to);
        assert!(r.unmaterialized.is_empty(), "{folding:?}: {r:?}");
        assert!(r.rescues.is_empty(), "{folding:?}: {r:?}");
        assert_eq!(read(&f, nfc).unwrap(), b"saved", "{folding:?}");
        assert_eq!(read(&f, nfd).unwrap(), b"ignored", "{folding:?}");
    }
}

#[test]
fn a_decomposed_case_clash_writes_the_first_name_only() {
    for folding in [NTFS, APFS] {
        let mut f = with_folding(setup(), folding);
        let map = with(BTreeMap::new(), "J\u{30c}", Some(file(&f, b"upper")));
        let map = with(map, "j\u{30c}", Some(file(&f, b"lower")));
        let to = tree_of(&f, &map);
        let r = go(&mut f, &to);
        assert_eq!(
            with_reasons(&f, &r.unmaterialized),
            vec![("j\u{30c}".as_bytes().to_vec(), b"case clash".to_vec())],
            "{folding:?}"
        );
        assert_eq!(read(&f, "J\u{30c}").unwrap(), b"upper", "{folding:?}");
        assert!(r.rescues.is_empty(), "{r:?}");
        assert!(!snap(&mut f));
        assert_eq!(current_tree(&f), to);
    }
}

#[test]
fn a_unicode_normalization_clash_writes_the_first_name_only() {
    let mut f = with_folding(setup(), APFS);
    let map = with(BTreeMap::new(), "caf\u{00e9}", Some(file(&f, b"nfc")));
    let map = with(map, "cafe\u{0301}", Some(file(&f, b"nfd")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![("caf\u{00e9}".as_bytes().to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "cafe\u{0301}").unwrap(), b"nfd");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Case + normalization combination: `CAF\u{00c9}` wins over `cafe\u{0301}`.
    let map = with(BTreeMap::new(), "CAF\u{00c9}", Some(file(&f, b"upper-nfc")));
    let map = with(map, "cafe\u{0301}", Some(file(&f, b"lower-nfd")));
    let to2 = tree_of(&f, &map);
    let r2 = go(&mut f, &to2);
    assert_eq!(
        with_reasons(&f, &r2.unmaterialized),
        vec![("cafe\u{0301}".as_bytes().to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "CAF\u{00c9}").unwrap(), b"upper-nfc");
    assert!(r2.rescues.is_empty(), "{r2:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to2);
}

#[cfg(windows)]
#[test]
fn windows_names_are_unmaterialized() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "nul.txt", Some(file(&f, b"x")));
    let map = with(map, "a.", Some(file(&f, b"y")));
    let map = with(map, "fine", Some(file(&f, b"z")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![
            (b"a.".to_vec(), b"trailing dot or space".to_vec()),
            (b"nul.txt".to_vec(), b"reserved name".to_vec()),
        ]
    );
    assert_eq!(read(&f, "fine").unwrap(), b"z");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_read_only_file_is_pending_until_retried() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let path = root(&f).join("a.txt");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"a.txt".to_vec(), b"read-only file".to_vec())]
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    // The wanted entry stays wanted across a Snapshot (Requirement 8.12).
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();
    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert!(matches!(record_of(&f, "a.txt"), Some(PathState::Normal(_))));
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn a_file_held_open_is_pending_until_retried() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"a.txt".to_vec(), b"file in use".to_vec())]
    );
    drop(held);
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    assert!(!snap(&mut f));
    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn conflict_entries_write_markers_and_read_back() {
    let mut f = setup();
    write(&f, "c.txt", b"mine\n");
    assert!(snap(&mut f));
    let store = f.repo.store();
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::entry(EntryKind::File, blob(&f, b"agent\n")),
        current: ConflictSide::entry(EntryKind::File, blob(&f, b"mine\n")),
        other: ConflictSide::entry(EntryKind::File, blob(&f, b"old\n")),
    };
    let cid = store.put(&conflict.encode().unwrap()).unwrap();
    let to = tree_of(
        &f,
        &with(
            current_flat(&f),
            "c.txt",
            Some(Entry {
                kind: EntryKind::Conflict,
                target: cid,
            }),
        ),
    );
    let r = go(&mut f, &to);
    assert!(r.rescues.is_empty());
    let text = read(&f, "c.txt").unwrap();
    assert!(text.starts_with(b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n"));
    assert!(matches!(
        record_of(&f, "c.txt"),
        Some(PathState::ConflictWritten {
            written: Some(_),
            ..
        })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn resume_removes_a_marker_whose_operation_was_never_recorded() {
    let mut f = setup();
    write(&f, "a", b"1");
    assert!(snap(&mut f));
    let from = current_tree(&f);
    let to = tree_of(&f, &with(current_flat(&f), "a", Some(file(&f, b"2"))));
    begin(&f.repo, &from, &to).unwrap();
    assert!(resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .is_none());
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "a").unwrap(), b"1");
    // No marker: nothing to do.
    assert!(resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .is_none());
}

#[cfg(unix)]
#[test]
fn the_execute_bit_is_set_and_cleared() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = setup();
    write(&f, "run", b"#!/bin/sh\n");
    assert!(snap(&mut f));
    let exec = Entry {
        kind: EntryKind::Executable,
        target: blob(&f, b"#!/bin/sh\n"),
    };
    let to = tree_of(&f, &with(current_flat(&f), "run", Some(exec)));
    let back = current_tree(&f);
    go(&mut f, &to);
    let mode = fs::metadata(root(&f).join("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o100, 0);
    assert!(!snap(&mut f));
    go(&mut f, &back);
    let mode = fs::metadata(root(&f).join("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0);
}

#[test]
fn symlinks_round_trip_or_fall_back_to_a_file() {
    let mut f = setup();
    let link = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target.txt"),
    };
    let map = with(BTreeMap::new(), "l", Some(link));
    let map = with(map, "target.txt", Some(file(&f, b"t")));
    let to = tree_of(&f, &map);
    go(&mut f, &to);
    match record_of(&f, "l") {
        Some(PathState::Normal(_)) => {
            let t = fs::read_link(root(&f).join("l")).unwrap();
            assert_eq!(t, Path::new("target.txt"));
        }
        Some(PathState::SymlinkAsFile { .. }) => {
            #[cfg(unix)]
            panic!("unix makes real links");
            #[cfg(not(unix))]
            assert_eq!(read(&f, "l").unwrap(), b"target.txt");
        }
        other => panic!("{other:?}"),
    }
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn removals_go_deepest_first_and_writes_shallowest_first() {
    let mut f = setup();
    write(&f, "a/b/c", b"1");
    write(&f, "a/z", b"2");
    assert!(snap(&mut f));
    let map = with(BTreeMap::new(), "a", Some(file(&f, b"file now")));
    let map = with(map, "q/r/s", Some(file(&f, b"deep")));
    let map = with(map, "q/t", Some(file(&f, b"shallow")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        r.removed,
        vec![b"a/z".to_vec(), b"a/b/c".to_vec()]
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        r.written,
        vec![b"a".to_vec(), b"q/t".to_vec(), b"q/r/s".to_vec()]
    );
    assert!(!snap(&mut f));
}

#[test]
fn case_only_rename_writes_new_spelling_both_directions() {
    let mut f = setup();
    write(&f, "readme.txt", b"hello");
    assert!(snap(&mut f));

    let upper = tree_of(
        &f,
        &with(BTreeMap::new(), "README.txt", Some(file(&f, b"hello"))),
    );
    let r = go(&mut f, &upper);
    assert!(r.rescues.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["README.txt"]);
    assert_eq!(read(&f, "README.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), upper);

    let lower = tree_of(
        &f,
        &with(BTreeMap::new(), "readme.txt", Some(file(&f, b"hello"))),
    );
    let r = go(&mut f, &lower);
    assert!(r.rescues.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    assert_eq!(read(&f, "readme.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), lower);
}

#[test]
fn blocked_file_to_directory_replacement_resumes_after_clearing_readonly() {
    let mut f = setup();
    write(&f, "config", b"old");
    assert!(snap(&mut f));
    let path = root(&f).join("config");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(
        &f,
        &with(
            BTreeMap::new(),
            "config/settings.toml",
            Some(file(&f, b"new")),
        ),
    );
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"config".to_vec(), b"read-only file".to_vec())]
    );
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(
            b"config/settings.toml".to_vec(),
            reason::PATH_IN_THE_WAY.to_vec()
        )]
    );
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Pending { wanted: None, .. })
    ));
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Retrying while still read-only must keep both the pending removal and
    // the blocked replacement record intact.
    let r_still_blocked = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        with_reasons(&f, &r_still_blocked.pending),
        vec![(b"config".to_vec(), b"read-only file".to_vec())]
    );
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();

    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.removed, vec![b"config".to_vec()]);
    assert_eq!(r.written, vec![b"config/settings.toml".to_vec()]);
    assert_eq!(read(&f, "config/settings.toml").unwrap(), b"new");
    assert!(record_of(&f, "config").is_none());
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn blocked_directory_to_file_replacement_resumes_after_clearing_readonly() {
    let mut f = setup();
    write(&f, "config/sub/settings.toml", b"old");
    assert!(snap(&mut f));
    let path = root(&f).join("config/sub/settings.toml");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(&f, &with(BTreeMap::new(), "config", Some(file(&f, b"new"))));
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(
            b"config/sub/settings.toml".to_vec(),
            b"read-only file".to_vec()
        )]
    );
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(b"config".to_vec(), reason::DIRECTORY_IN_THE_WAY.to_vec())]
    );
    assert!(matches!(
        record_of(&f, "config/sub/settings.toml"),
        Some(PathState::Pending { wanted: None, .. })
    ));
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Retrying while still read-only must keep the blocked parent target.
    let r_still_blocked = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        with_reasons(&f, &r_still_blocked.pending),
        vec![(
            b"config/sub/settings.toml".to_vec(),
            b"read-only file".to_vec()
        )]
    );
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();

    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.removed, vec![b"config/sub/settings.toml".to_vec()]);
    assert_eq!(r.written, vec![b"config".to_vec()]);
    assert_eq!(read(&f, "config").unwrap(), b"new");
    assert!(record_of(&f, "config/sub/settings.toml").is_none());
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn resolving_case_clash_materializes_surviving_entry() {
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    let readme_entry = file(&f, b"lower");
    let map = with(BTreeMap::new(), "README", Some(file(&f, b"upper")));
    let map = with(map, "readme", Some(readme_entry.clone()));
    let clash = tree_of(&f, &map);
    let r = go(&mut f, &clash);
    assert_eq!(r.written, vec![b"README".to_vec()]);
    assert!(matches!(
        record_of(&f, "readme"),
        Some(PathState::Unmaterialized { .. })
    ));

    // Drop README while keeping the exact same readme entry.
    let resolved = tree_of(&f, &with(BTreeMap::new(), "readme", Some(readme_entry)));
    let r = go(&mut f, &resolved);
    assert_eq!(r.removed, vec![b"README".to_vec()]);
    assert_eq!(r.written, vec![b"readme".to_vec()]);
    assert_eq!(dir_entries(root(&f)), vec!["readme"]);
    assert_eq!(read(&f, "readme").unwrap(), b"lower");
    assert!(matches!(
        record_of(&f, "readme"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), resolved);

    // Also test a previously unmaterialized directory subtree becoming legal.
    let map = with(BTreeMap::new(), "DIR", Some(file(&f, b"blocker")));
    let map = with(map, "dir/nested.txt", Some(file(&f, b"nested")));
    let dir_clash = tree_of(&f, &map);
    let r = go(&mut f, &dir_clash);
    assert_eq!(r.written, vec![b"DIR".to_vec()]);
    assert!(matches!(
        record_of(&f, "dir"),
        Some(PathState::Unmaterialized { .. })
    ));

    let dir_resolved = tree_of(
        &f,
        &with(BTreeMap::new(), "dir/nested.txt", Some(file(&f, b"nested"))),
    );
    let r = go(&mut f, &dir_resolved);
    assert_eq!(r.removed, vec![b"DIR".to_vec()]);
    assert_eq!(r.written, vec![b"dir/nested.txt".to_vec()]);
    assert_eq!(read(&f, "dir/nested.txt").unwrap(), b"nested");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), dir_resolved);
}

/// Signature-dependent tests for the M3 submodule checkout rules: they
/// record restore Operations, so the backend filter includes them.
#[cfg(test)]
mod git_tests {
    use super::*;

    fn submodule(f: &Fixture) -> Entry {
        let git_id = GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap();
        let target = f
            .repo
            .store()
            .put(&GitLink { id: git_id }.encode().unwrap())
            .unwrap();
        Entry {
            kind: EntryKind::Submodule,
            target,
        }
    }

    #[test]
    fn checkout_never_touches_a_submodule_path() {
        let mut f = setup();
        write(&f, "sub", b"the submodule checkout on disk");
        assert!(snap(&mut f));
        let sub = submodule(&f);
        let map = with(current_flat(&f), "sub", Some(sub.clone()));
        let map = with(map, "missing", Some(sub));
        let to = tree_of(&f, &map);
        let r = go(&mut f, &to);
        assert_eq!(read(&f, "sub").unwrap(), b"the submodule checkout on disk");
        assert!(!root(&f).join("missing").exists());
        assert!(r.rescues.is_empty(), "{r:?}");
        assert!(r.unmaterialized.is_empty(), "{r:?}");
        assert!(r.pending.is_empty(), "{r:?}");
        assert!(r.written.is_empty(), "{r:?}");
        assert!(r.removed.is_empty(), "{r:?}");
        assert!(r.left.is_empty(), "{r:?}");
        assert!(!snap(&mut f));
        assert_eq!(current_tree(&f), to);
    }

    #[test]
    fn a_submodule_target_of_the_wrong_kind_is_a_kind_mismatch() {
        let mut f = setup();
        write(&f, "bad", b"still the submodule checkout on disk");
        assert!(snap(&mut f));
        let bad = Entry {
            kind: EntryKind::Submodule,
            target: blob(&f, b"not a Git_Link"),
        };
        let to = tree_of(&f, &with(current_flat(&f), "bad", Some(bad)));
        let r = go(&mut f, &to);
        assert_eq!(
            read(&f, "bad").unwrap(),
            b"still the submodule checkout on disk"
        );
        assert_eq!(
            with_reasons(&f, &r.unmaterialized),
            vec![(b"bad".to_vec(), b"kind mismatch".to_vec())]
        );
        assert!(r.rescues.is_empty(), "{r:?}");
        assert!(r.removed.is_empty(), "{r:?}");
        assert!(!snap(&mut f));
        assert_eq!(current_tree(&f), to);
    }
}
