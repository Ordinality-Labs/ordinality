//! Library-level repository and Git environment fixtures for external
//! public-API unit tests relocated from `crates/pqvcs-cli/src/`.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
pub use pqvcs_cli::test_env::{apply_to_command, EnvGuard};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

static OPS_COUNTER: AtomicU64 = AtomicU64::new(0);
static GIT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory for library-level repository tests, removed on drop.
#[derive(Debug)]
pub struct OpsTestDir(pub PathBuf);

impl OpsTestDir {
    pub fn new() -> Self {
        let n = OPS_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sor-ops-ext-{}-{n}-{}",
            std::process::id(),
            hex::encode(ChangeId::random().unwrap().0)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for OpsTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An initialized repository with an open [`OpIndex`] and device [`Signer`].
pub struct Fixture {
    pub _dir: OpsTestDir,
    pub repo: Repo,
    pub idx: OpIndex,
    pub device: Signer,
}

pub fn fixture() -> Fixture {
    let dir = OpsTestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    Fixture {
        _dir: dir,
        repo,
        idx,
        device,
    }
}

/// Stores a Revision of `id` with `parent` and an empty Tree.
pub fn revision(
    repo: &Repo,
    id: ChangeId,
    parent: Option<&ObjectId>,
    description: &[u8],
) -> ObjectId {
    let store = repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id,
        parents: parent.into_iter().cloned().collect(),
        predecessors: vec![],
        tree,
        description: description.to_vec(),
        time: 0,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

/// A View with the Working_Copy_Change at `wc` and `main` at `main`.
pub fn view(wc: &ObjectId, main: Option<&ObjectId>) -> View {
    let branches = main.map(|m| (b"main".to_vec(), m.clone())).into_iter();
    View::new(wc.clone(), branches.collect()).unwrap()
}

/// Records init with one Revision, as `ord init` would. Returns it.
pub fn init(f: &mut Fixture) -> ObjectId {
    let rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::INIT,
        &view(&rev, None),
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    rev
}

/// Records a snapshot that gives a new Revision of `change`. Returns (Op_ID, Revision).
pub fn snapshot(f: &mut Fixture, change: ChangeId, tag: &[u8]) -> (ObjectId, ObjectId) {
    let rev = revision(&f.repo, change, None, tag);
    let op = record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view(&rev, None),
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    (op, rev)
}

/// Records an undo naming `target`, with the View before `target`.
pub fn undo(f: &mut Fixture, target: &ObjectId) -> ObjectId {
    let before = f.idx.by_id(target).unwrap().input_view.clone().unwrap();
    let bytes = f.repo.store().get(&before).unwrap();
    let v = View::decode(&bytes).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::UNDO,
        &v,
        &[],
        Some(target),
    )
    .unwrap()
}

const ISOLATED_REMOVED_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_DEFAULT_HASH",
    "GIT_DEFAULT_REF_FORMAT",
    "GIT_TEMPLATE_DIR",
];

/// A temporary directory for Git-binary tests, removed on drop.
#[derive(Debug)]
pub struct GitTestDir(PathBuf);

impl GitTestDir {
    pub fn new(name: &str) -> Self {
        let n = GIT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("pqvcs-git-ext-{}-{n}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for GitTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes a fake Git script and returns its path.
pub fn fake_git(dir: &Path, name: &str, _unix: &str, _windows: &str) -> PathBuf {
    #[cfg(windows)]
    let path = dir.join(format!("{name}.bat"));
    #[cfg(not(windows))]
    let path = dir.join(name);
    #[cfg(windows)]
    fs::write(&path, _windows).unwrap();
    #[cfg(not(windows))]
    {
        fs::write(&path, _unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

/// Points Git's user configuration at `home` and clears repository-directing variables.
pub fn isolate_git_env(env: &mut EnvGuard, home: &Path) {
    env.set("HOME", home);
    env.set("USERPROFILE", home);
    env.set("XDG_CONFIG_HOME", home.join(".config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.set("GIT_ATTR_NOSYSTEM", "1");
    env.set("GIT_AUTHOR_NAME", "Sor Test Author");
    env.set("GIT_AUTHOR_EMAIL", "author@ord.invalid");
    env.set("GIT_COMMITTER_NAME", "Sor Test Committer");
    env.set("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in ISOLATED_REMOVED_VARS {
        env.remove(variable);
    }
}

/// Runs the real Git binary in a scratch repository with thread-local env overrides.
pub fn real_git(dir: &Path, args: &[&str]) -> Output {
    let mut command = Command::new("git");
    apply_to_command(&mut command);
    command.current_dir(dir).args(args).output().unwrap()
}

/// Flattens a hierarchical `Tree` into a path-to-`Entry` map, preserving opaque
/// directories (whose target is not a `Tree`) as entries.
pub fn flatten_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut std::collections::BTreeMap<Vec<u8>, pqvcs_cli::wc::state::Entry>,
) {
    for entry in tree.entries() {
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(&entry.name);
        if entry.kind == pqvcs_kernel::history::EntryKind::Directory {
            if let Ok(bytes) = store.get(&entry.target) {
                if let Ok(sub) = Tree::decode(&bytes) {
                    flatten_tree(store, &sub, &path, out);
                    continue;
                }
            }
        }
        out.insert(
            path,
            pqvcs_cli::wc::state::Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            },
        );
    }
}

/// Single-quotes a path for a Unix shell script.
#[cfg(not(windows))]
pub fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}
