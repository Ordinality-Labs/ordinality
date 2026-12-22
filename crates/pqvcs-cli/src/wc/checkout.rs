//! Checkout, rescues and resuming (Requirements 3.4, 3.6, 9, 10.1 to 10.3,
//! 10.5; design.md, "CLI: checkout", "Crash safety" and "Windows").
//!
//! A command that rewrites the Working_Copy calls [`begin`] (the
//! `.sor/checkout-pending` marker, flushed), appends its Operation, and then
//! calls [`checkout`]. Every writing command first calls [`retry_pending`] and
//! [`resume`], before its Snapshot.
//!
//! [`checkout`] moves the disk from one Tree to another:
//!
//! 1. Diffs the Trees into per-path changes: removals deepest first, then
//!    writes shallowest first.
//! 2. Leaves unmaterialized every path it can't write: an unknown target
//!    kind, a kind mismatch, a case clash, a Windows name problem or an 8.3
//!    short-name alias.
//! 3. The rescue pre-pass: anything it will replace or remove whose content
//!    WC_State doesn't record goes into one Rescue_Revision, recorded in a
//!    rescue Operation before anything is touched.
//! 4. Per path: parents must be real directories (a link, junction or file
//!    in the way is removed, never written through); the disk is looked at
//!    again just before the rename or removal, and anything new is rescued in
//!    its own Operation; files go through a temporary file, `sync_all` and
//!    `rename`; read-only files and files held by other programs become
//!    Pending_Paths.
//! 5. Updates WC_State and removes the marker.
//!
//! The invariant: no byte that isn't in the Object_Store is replaced or
//! removed, and nothing is written outside the Working_Copy root.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
#[cfg(unix)]
use std::io::Read;
use std::io::{self, Write};
use std::ops::Bound::{Excluded, Included};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(any(test, not(feature = "fault-injection")))]
use std::time::Duration;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Conflict, EntryKind, Tree, View};
use pqvcs_kernel::object::ObjectKind;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
#[cfg(unix)]
use rustix::fs::{
    fstat, mkdirat, open, openat, readlinkat, renameat, statat, symlinkat, unlinkat, AtFlags,
    FileType, Mode as FsMode, OFlags, Stat as UnixStat,
};
#[cfg(unix)]
use rustix::io::Errno;

use crate::error::CliError;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, Repo};
use crate::wc::conflict;
#[cfg(not(target_os = "linux"))]
use crate::wc::file_kind;
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem, NameFolding, Problem};
#[cfg(unix)]
use crate::wc::state::FAST_PATH_MARGIN_NS;
use crate::wc::state::{self, mtime_ns, Entry, PathState, WcRecord, WcState};
#[cfg(test)]
use crate::wc::tree::{build_tree, flatten};
use crate::wc::tree::{join, CachedObject, EmptyDirs, TreeBudget, TreeCache, TreePatch};

/// The marker's file name in `.sor` (Requirement 9.7).
pub const MARKER: &str = "checkout-pending";

/// The description of every Rescue_Revision (Requirement 9.4).
pub const RESCUE_DESCRIPTION: &[u8] = b"rescued by ord before checkout";

/// The waits between tries of a rename or removal that fails with access
/// denied or a sharing violation (Requirement 9.5).
pub const BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// Waits between checkout retry attempts in production; unit tests and
/// fault-injection builds skip the wall-clock delay while keeping the retry
/// schedule and fault hooks intact.
#[cfg(not(any(test, feature = "fault-injection")))]
fn wait_for_retry(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

#[cfg(any(test, feature = "fault-injection"))]
fn wait_for_retry(_ms: u64) {}

/// Reasons this module records besides those in [`state::reason`] and
/// [`Problem::reason`].
pub mod reason {
    /// A directory holding ignored or untracked files is where a file must go.
    pub const DIRECTORY_IN_THE_WAY: &[u8] = b"directory in the way";
    /// Something that can't be removed is where a directory must go.
    pub const PATH_IN_THE_WAY: &[u8] = b"path in the way";
}

const REPOSITORY_ALIAS: &[u8] = b"repository directory alias";

/// Maximum number of same-depth write entries staged before running parallel
/// `File::sync_all()` calls, capping open file descriptors and temporary files.
const WRITE_BATCH_SIZE: usize = 64;

/// Maximum number of scoped worker threads used to overlap `sync_all()` calls
/// for staged files and dirty directories.
const SYNC_WORKERS: usize = 16;

/// Default maximum number of verified subdirectory FDs kept open in
/// [`DirFdCache`] per checkout (excluding the pinned working-copy root FD).
#[cfg(unix)]
const DEFAULT_DIR_FD_CACHE_CAP: usize = 128;

/// Cap for pre-allocating a file read buffer from `st_size` so a corrupt or
/// sparse size cannot trigger an oversized allocation.
#[cfg(unix)]
const MAX_PREALLOC_FILE_BYTES: usize = 16 * 1024 * 1024;

/// One rescue Operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rescue {
    /// The rescue Operation's Op_ID.
    pub op: ObjectId,
    /// The Rescue_Revision.
    pub revision: ObjectId,
    /// Its Change_ID, for `ord restore --from <prefix>`.
    pub change: ChangeId,
    /// The rescued paths.
    pub paths: Vec<Vec<u8>>,
}

/// What a Checkout did. Paths are `/`-separated. The first three fields are
/// the settled contract; the reasons for Unmaterialized_Paths and
/// Pending_Paths are in WC_State, which `ord status` reads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CheckoutReport {
    /// The Rescue_Revisions recorded, in order.
    pub rescued: Vec<ObjectId>,
    /// Paths left as Unmaterialized_Paths.
    pub unmaterialized: Vec<Vec<u8>>,
    /// Paths left as Pending_Paths.
    pub pending: Vec<Vec<u8>>,
    /// Paths written.
    pub written: Vec<Vec<u8>>,
    /// Paths removed from disk.
    pub removed: Vec<Vec<u8>>,
    /// Each rescue Operation with its Change_ID and paths, in the order
    /// recorded (the same Revisions as `rescued`).
    pub rescues: Vec<Rescue>,
    /// Paths left alone because the disk held something that is neither
    /// side's entry and couldn't be stored, or (when resuming) anything that
    /// is neither side's entry. The following Snapshot records them.
    pub left: Vec<Vec<u8>>,
}

/// The test-only fault-injection hook (design.md, "Testing Strategy"): a
/// closure called at each point below that can stop the command there, as a
/// crash would. Built only for unit tests and with the `fault-injection`
/// feature, which is off by default.
#[cfg(any(test, feature = "fault-injection"))]
pub mod fault {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// [`super::begin`] wrote and flushed the marker.
        MarkerWritten,
        /// [`super::checkout`] started: the command's Operation is recorded.
        Started,
        /// Just before the disk at this path is looked at again and replaced
        /// or removed. A hook may change the file here.
        BeforeReplace(Vec<u8>),
        /// A staged temporary file or symlink was created and synced, before
        /// renaming it into place.
        TempCreated(Vec<u8>),
        /// A mutation hit access denied or a sharing violation and is about
        /// to wait before retrying.
        RetryWait(Vec<u8>),
        /// A rescue Operation was appended.
        RescueRecorded,
        /// This many paths are finished.
        PathDone(usize),
    }

    type Hook = Box<dyn FnMut(&Point) -> bool>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Installs `hook` for this thread. It returns `true` to stop the command
    /// at that point with an error.
    pub fn set(hook: impl FnMut(&Point) -> bool + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Removes this thread's hook.
    pub fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn hit(point: Point) -> Result<(), CliError> {
        let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
        if stop {
            Err(CliError::Kernel(KernelError::InvalidParams(
                "fault injected",
            )))
        } else {
            Ok(())
        }
    }
}

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
mod fault {
    use crate::error::CliError;

    // The fields are only read by the test hook.
    #[allow(dead_code)]
    pub(super) enum Point {
        MarkerWritten,
        Started,
        BeforeReplace(Vec<u8>),
        TempCreated(Vec<u8>),
        RetryWait(Vec<u8>),
        RescueRecorded,
        PathDone(usize),
    }

    #[inline]
    pub(super) fn hit(_point: Point) -> Result<(), CliError> {
        Ok(())
    }
}

use fault::Point;

/// The path of `.sor/checkout-pending`.
pub fn marker_path(repo: &Repo) -> PathBuf {
    repo.dir().join(MARKER)
}

/// Which stage of checkout `.sor/checkout-pending` represents.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerDirty {
    /// Legacy marker written before planned dirty directories were persisted.
    Legacy,
    /// Marker written by [`begin`] before Step 4 mutated the working copy.
    Pending,
    /// Step 4 planned (and may have started) mutating these working-copy
    /// relative parent directories (`b""` is the working-copy root).
    Planned(BTreeSet<Vec<u8>>),
}

/// The decoded `.sor/checkout-pending` marker.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Marker {
    from: ObjectId,
    to: ObjectId,
    /// Per-checkout random token embedded in staged temp names, so recovery
    /// removes only temp files owned by this interrupted checkout.
    nonce: Option<String>,
    /// Working-copy parent directories planned to be mutated by Step 4.
    dirty: MarkerDirty,
}

fn format_marker(marker: &Marker) -> String {
    let mut text = format!(
        "from = {}\nto = {}\n",
        marker.from.render(),
        marker.to.render()
    );
    if let Some(nonce) = &marker.nonce {
        text.push_str(&format!("nonce = {nonce}\n"));
    }
    match &marker.dirty {
        MarkerDirty::Legacy => {}
        MarkerDirty::Pending => text.push_str("dirty = pending\n"),
        MarkerDirty::Planned(dirs) => {
            text.push_str("dirty = planned\n");
            for dir in dirs {
                if dir.is_empty() {
                    text.push_str("dir = .\n");
                } else {
                    text.push_str(&format!("dir = {}\n", hex::encode(dir)));
                }
            }
        }
    }
    text
}

fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    let text = format_marker(marker);
    let dir = repo.dir();
    let target = marker_path(repo);
    let temp = dir.join(format!(
        "{MARKER}.tmp-{}-{}",
        std::process::id(),
        random_hex()?
    ));
    let written = File::create_new(&temp)
        .and_then(|mut f| {
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&temp, &target));
    if let Err(e) = written {
        // Best effort: the temporary file is ours and useless now.
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, e));
    }
    flush_dir(dir)
}

/// Writes `.sor/checkout-pending` naming the source and target Trees, flushed,
/// before the command appends its Operation (Requirement 9.7).
///
/// The text is `from = <Object_ID>`, `to = <Object_ID>`, `nonce = <hex>`, and
/// `dirty = pending` (updated to `dirty = planned` with planned parent
/// directories before Step 4 mutates the working copy), one per line, with LF
/// endings. It is written to a temporary file and renamed into place.
pub fn begin(repo: &Repo, from: &ObjectId, to: &ObjectId) -> Result<(), CliError> {
    let marker = Marker {
        from: from.clone(),
        to: to.clone(),
        nonce: Some(random_hex()?),
        dirty: MarkerDirty::Pending,
    };
    write_marker(repo, &marker)?;
    fault::hit(Point::MarkerWritten)
}

/// Reads the marker: `None` when there is none.
fn read_marker(repo: &Repo) -> Result<Option<Marker>, CliError> {
    let path = marker_path(repo);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(&path, e)),
    };
    parse_marker(&bytes).map(Some).ok_or_else(|| {
        io_err(
            &path,
            io::Error::new(io::ErrorKind::InvalidData, "corrupt checkout-pending"),
        )
    })
}

fn valid_marker_dir(rel: &[u8]) -> bool {
    rel.split(|&b| b == b'/')
        .all(|c| !c.is_empty() && c != b"." && c != b".." && !c.contains(&b'\0'))
}

fn parse_marker(bytes: &[u8]) -> Option<Marker> {
    let text = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    let mut lines = text.split('\n').peekable();
    let from = ObjectId::parse(lines.next()?.strip_prefix("from = ")?).ok()?;
    let to = ObjectId::parse(lines.next()?.strip_prefix("to = ")?).ok()?;
    let nonce = if let Some(line) = lines.peek().copied() {
        if let Some(hex) = line.strip_prefix("nonce = ") {
            lines.next();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(hex.to_string())
        } else {
            None
        }
    } else {
        None
    };
    let dirty = match lines.next() {
        None => MarkerDirty::Legacy,
        Some("dirty = pending") => {
            if lines.next().is_some() {
                return None;
            }
            MarkerDirty::Pending
        }
        Some("dirty = planned") => {
            let mut dirs = BTreeSet::new();
            for line in lines {
                let spec = line.strip_prefix("dir = ")?;
                let dir = if spec == "." {
                    Vec::new()
                } else {
                    if spec.is_empty() {
                        return None;
                    }
                    let decoded = hex::decode(spec).ok()?;
                    if !valid_marker_dir(&decoded) {
                        return None;
                    }
                    decoded
                };
                dirs.insert(dir);
            }
            MarkerDirty::Planned(dirs)
        }
        Some(_) => return None,
    };
    Some(Marker {
        from,
        to,
        nonce,
        dirty,
    })
}

fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => flush_dir(repo.dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(&path, e)),
    }
}

/// Moves the Working_Copy from the Tree `from` to the Tree `to` (design.md,
/// "CLI: checkout"), then updates WC_State and removes the marker.
///
/// The command has already called [`begin`] and appended its Operation.
/// Rescue Operations are signed by `signer`; a Rescue_Revision's parent is
/// the Working_Copy_Change's Revision before that Operation.
pub fn checkout(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    from: &ObjectId,
    to: &ObjectId,
) -> Result<CheckoutReport, CliError> {
    fault::hit(Point::Started)?;
    let marker = read_marker(repo)?;
    run(repo, idx, signer, from, to, Mode::Normal, marker)
}

/// Finishes or discards a Checkout that a crash interrupted (Requirement
/// 9.8). With no marker, does nothing. See [`resume_report`].
pub fn resume(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    resume_report(repo, idx, signer).map(|_| ())
}

/// [`resume`], returning what the finished Checkout did, or `None` when
/// there was no marker or it was removed.
///
/// When the last Operation's View has the marker's target Tree, the
/// Operation was recorded, so the Checkout resumes: a path whose disk holds
/// its target entry is done, a path whose disk holds its source entry is
/// written after the same rescue pre-pass, and anything else is left for the
/// following Snapshot. Otherwise the Operation never was appended, no file
/// was changed, and the marker is removed.
pub fn resume_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<Option<CheckoutReport>, CliError> {
    let Some(marker) = read_marker(repo)? else {
        return Ok(None);
    };
    let recorded = match idx.current_view() {
        Some(view) => {
            let view = view.clone();
            working_copy_tree(repo.store(), &view)? == marker.to
        }
        None => false,
    };
    if !recorded {
        remove_marker(repo)?;
        return Ok(None);
    }
    let from = marker.from.clone();
    let to = marker.to.clone();
    run(repo, idx, signer, &from, &to, Mode::Resume, Some(marker)).map(Some)
}

/// Tries each Pending_Path once more, before the command's Snapshot
/// (Requirement 9.6). A path whose disk content changed since it became
/// pending is the user's edit and is left to the Snapshot.
pub fn retry_pending(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    retry_pending_report(repo, idx, signer).map(|_| ())
}

/// [`retry_pending`], returning what it did.
pub fn retry_pending_report(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<CheckoutReport, CliError> {
    let old = WcState::load(repo)?;
    let mut pending_removals: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    let mut pending_writes: Vec<(Vec<u8>, Entry, ObjectId)> = Vec::new();
    for (p, r) in &old.records {
        if let PathState::Pending { wanted, disk, .. } = &r.state {
            match wanted {
                None => pending_removals.push((p.clone(), disk.clone())),
                Some(entry) => pending_writes.push((p.clone(), entry.clone(), disk.clone())),
            }
        }
    }
    let Some(view) = idx.current_view().cloned() else {
        return Ok(CheckoutReport::default());
    };
    if pending_removals.is_empty() && pending_writes.is_empty() {
        return Ok(CheckoutReport::default());
    }
    pending_removals.sort_by(|a, b| depth(&b.0).cmp(&depth(&a.0)).then_with(|| b.0.cmp(&a.0)));
    pending_writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    let store = repo.store();
    let parent = View::decode(&store.get(&view)?)
        .map_err(KernelError::from)?
        .working_copy;
    let tree = working_copy_tree(store, &view)?;
    let to_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.clone())
        .collect();
    let cache = TreeCache::new(store);
    let mut ctx = Ctx::new(
        repo, idx, signer, old, parent, &tree, &tree, to_unmat, cache, false, None,
    )?;

    let mut removed_pending: Vec<Vec<u8>> = Vec::new();
    for (path, disk_id) in pending_removals {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        if disk.is_absent() || other_case {
            ctx.next.records.remove(&path);
            removed_pending.push(path);
            continue;
        }
        if disk.content() != Some(&disk_id) {
            continue;
        }
        ctx.known.insert(path.clone(), disk_id);
        ctx.remove(&path)?;
        if !matches!(
            ctx.next.records.get(&path).map(|r| &r.state),
            Some(PathState::Pending { .. })
        ) {
            removed_pending.push(path);
        }
    }

    if !removed_pending.is_empty() {
        let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
        for d in dirs_of(removed_pending.iter()) {
            if !ctx.has_materialized_to_dir(&d)? {
                empty_dirs.push(d);
            }
        }
        empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
        for dir in &empty_dirs {
            if ctx.remove_empty_dir(dir)? {
                ctx.note_listing(dir, false);
            }
        }
    }

    for (path, entry, disk_id) in pending_writes {
        let disk = ctx.inspect(&path, true)?;
        let other_case = !disk.is_absent() && ctx.actual_disk_path(&path)?.is_some();
        let unchanged = !other_case && disk.content() == Some(&disk_id);
        if unchanged {
            ctx.known.insert(path.clone(), disk_id);
        } else if !disk.is_absent() {
            continue;
        }
        ctx.write(&path, &entry)?;
    }

    if !removed_pending.is_empty() {
        let mut revisit: Vec<(Vec<u8>, Entry)> = ctx
            .next
            .records
            .iter()
            .filter_map(|(p, r)| match &r.state {
                PathState::Unmaterialized { entry, reason }
                    if (reason == reason::PATH_IN_THE_WAY
                        || reason == reason::DIRECTORY_IN_THE_WAY)
                        && removed_pending
                            .iter()
                            .any(|rem| is_below(p, rem) || is_below(rem, p)) =>
                {
                    Some((p.clone(), entry.clone()))
                }
                _ => None,
            })
            .collect();
        revisit.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));
        for (path, entry) in revisit {
            let disk = ctx.inspect(&path, true)?;
            if let Some(id) = disk.content() {
                if ctx.is_stored(&path, id) {
                    ctx.known.insert(path.clone(), id.clone());
                }
            }
            ctx.write(&path, &entry)?;
        }
    }

    ctx.next.save(repo)?;
    Ok(ctx.report)
}

/// The Tree of the Working_Copy_Change in the View `view`.
fn working_copy_tree(store: &dyn ObjectStore, view: &ObjectId) -> Result<ObjectId, CliError> {
    let view = View::decode(&store.get(view)?).map_err(KernelError::from)?;
    let change = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    Ok(change.tree)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Resume,
}

/// What the pre-pass decided for a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// The disk already holds the target entry.
    Done,
    /// Write or remove it.
    Proceed,
    /// Leave it for the following Snapshot.
    Left,
}

/// What the target Tree asks for.
#[derive(Debug, Default)]
struct Plan {
    budget: TreeBudget,
    /// Leaves that can be written here, by path.
    wanted: BTreeMap<Vec<u8>, Entry>,
    /// Shallowest paths that can't, with their entries and reasons.
    unmat: BTreeMap<Vec<u8>, (Entry, Vec<u8>)>,
}

fn reason_of(p: Problem) -> Vec<u8> {
    p.reason().as_bytes().to_vec()
}

/// Whether `set` contains `path` or any path strictly below `path`.
fn has_at_or_below(set: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(path) {
        return true;
    }
    let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
    prefix.extend_from_slice(path);
    prefix.push(b'/');
    set.range(prefix.clone()..)
        .next()
        .is_some_and(|k| k.starts_with(&prefix))
}

/// Walks the target Tree `tree` against the source Tree `from` at the same
/// path, splitting the entries that differ into writable leaves and
/// Unmaterialized_Paths (Requirements 3.4, 3.6, 10.1, 10.2). Names are
/// checked in every directory that changed; an entry equal to the source's
/// is skipped unless it is at, above, or below a prior Unmaterialized_Path
/// that may now be materializable.
#[allow(clippy::too_many_arguments)]
fn plan_tree(
    cache: &mut TreeCache<'_>,
    tree: &Tree,
    from: Option<&Tree>,
    prefix: &[u8],
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    plan.budget.enter(tree, prefix)?;
    let names: Vec<&[u8]> = tree.entries().iter().map(|e| e.name.as_slice()).collect();
    let losers: BTreeSet<usize> = if folding.any() {
        clash_losers(&names, folding)
    } else {
        BTreeSet::new()
    };
    for (i, e) in tree.entries().iter().enumerate() {
        let path = join(prefix, &e.name);
        let entry = Entry {
            kind: e.kind,
            target: e.target.clone(),
        };
        if is_hfs_repository_alias(&e.name) {
            plan.unmat.insert(path, (entry, REPOSITORY_ALIAS.to_vec()));
            continue;
        }
        let name_problem = if cfg!(windows) {
            windows_name_problem(&e.name)
        } else {
            None
        };
        let problem = name_problem.or_else(|| losers.contains(&i).then_some(Problem::CaseClash));
        if let Some(p) = problem {
            plan.unmat.insert(path, (entry, reason_of(p)));
            continue;
        }
        let had = from.and_then(|t| t.get(&e.name));
        let revisit = in_unmat || has_at_or_below(prior_unmat, &path);
        if !revisit && had.is_some_and(|h| h.kind == e.kind && h.target == e.target) {
            continue;
        }
        match cache.inspect_object(&e.target)? {
            CachedObject::Other(None) => {
                plan.unmat
                    .insert(path, (entry, state::reason::UNSUPPORTED_KIND.to_vec()));
            }
            // A submodule checkout belongs to Git: Checkout never materializes,
            // replaces or removes it (Requirement 11.2). A non-Git_Link target is
            // still the kind mismatch of Requirement 3.6 below.
            CachedObject::Other(Some(ObjectKind::GitLink)) if e.kind == EntryKind::Submodule => {}
            CachedObject::Tree(sub) if e.kind == EntryKind::Directory => {
                let had_sub = match had {
                    Some(h) if h.kind == EntryKind::Directory => cache.try_load(&h.target)?,
                    _ => None,
                };
                let child_in_unmat = in_unmat || prior_unmat.contains(&path);
                plan_tree(
                    cache,
                    &sub,
                    had_sub.as_deref(),
                    &path,
                    folding,
                    prior_unmat,
                    child_in_unmat,
                    plan,
                )?;
            }
            CachedObject::Other(Some(kind)) => {
                let fits = matches!(
                    (e.kind, kind),
                    (
                        EntryKind::File | EntryKind::Executable,
                        ObjectKind::Blob | ObjectKind::FileManifest
                    ) | (EntryKind::Symlink, ObjectKind::Blob)
                        | (EntryKind::Conflict, ObjectKind::Conflict)
                );
                if fits {
                    plan.wanted.insert(path, entry);
                } else {
                    plan.unmat
                        .insert(path, (entry, state::reason::KIND_MISMATCH.to_vec()));
                }
            }
            CachedObject::Tree(_) => {
                plan.unmat
                    .insert(path, (entry, state::reason::KIND_MISMATCH.to_vec()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn load_flat(
    store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<(Tree, BTreeMap<Vec<u8>, Entry>), CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Omit)?;
    Ok((root, flat))
}

/// Puts `entry` at `path`, removing entries below it and leaf entries above it.
#[cfg(test)]
fn put_path(map: &mut BTreeMap<Vec<u8>, Entry>, path: Vec<u8>, entry: Entry) {
    let (start, end) = descendant_bounds(&path);
    let below: Vec<Vec<u8>> = map
        .range((Included(start), Excluded(end)))
        .map(|(k, _)| k.clone())
        .collect();
    for k in below {
        map.remove(&k);
    }
    for a in ancestors(&path) {
        map.remove(a);
    }
    map.insert(path, entry);
}

/// Whether `path` is strictly below `dir`.
fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

fn descendant_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut start = path.to_vec();
    start.push(b'/');
    let mut end = path.to_vec();
    end.push(b'0');
    (start, end)
}

fn drop_records(records: &mut BTreeMap<Vec<u8>, WcRecord>, path: &[u8]) {
    #[cfg(test)]
    if legacy_drop::enabled() {
        legacy_drop::drop_records(records, path);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let below: Vec<Vec<u8>> = records
        .range((Included(start), Excluded(end)))
        .map(|(k, _)| {
            note_key_scan();
            k.clone()
        })
        .collect();
    for k in below {
        note_key_probe();
        records.remove(&k);
    }
    for a in ancestors(path) {
        note_key_probe();
        records.remove(a);
    }
}

fn drop_records_keeping(
    records: &mut BTreeMap<Vec<u8>, WcRecord>,
    path: &[u8],
    keep: impl Fn(&WcRecord) -> bool,
) {
    #[cfg(test)]
    if legacy_drop::enabled() {
        legacy_drop::drop_records_keeping(records, path, keep);
        return;
    }
    note_key_probe();
    records.remove(path);
    let (start, end) = descendant_bounds(path);
    let below: Vec<Vec<u8>> = records
        .range((Included(start), Excluded(end)))
        .inspect(|_| note_key_scan())
        .filter(|(_, r)| !keep(r))
        .map(|(k, _)| k.clone())
        .collect();
    for k in below {
        note_key_probe();
        records.remove(&k);
    }
    for a in ancestors(path) {
        note_key_probe();
        if records.get(a).is_some_and(|r| !keep(r)) {
            records.remove(a);
        }
    }
}

#[cfg(test)]
#[inline]
fn note_key_scan() {
    drop_probe::note_scan();
}

#[cfg(not(test))]
#[inline]
fn note_key_scan() {}

#[cfg(test)]
#[inline]
fn note_key_probe() {
    drop_probe::note_probe();
}

#[cfg(not(test))]
#[inline]
fn note_key_probe() {}

#[cfg(test)]
mod drop_probe {
    use std::cell::Cell;

    thread_local! {
        static SCANNED: Cell<u64> = const { Cell::new(0) };
        static PROBES: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn reset() {
        SCANNED.with(|c| c.set(0));
        PROBES.with(|c| c.set(0));
    }

    pub(super) fn note_scan() {
        SCANNED.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(super) fn note_probe() {
        PROBES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(super) fn counts() -> (u64, u64) {
        (SCANNED.with(Cell::get), PROBES.with(Cell::get))
    }
}

#[cfg(test)]
mod legacy_drop {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use crate::wc::state::WcRecord;

    use super::{ancestors, is_below};

    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn set(enabled: bool) {
        ENABLED.with(|e| e.set(enabled));
    }

    pub(super) fn enabled() -> bool {
        ENABLED.with(Cell::get)
    }

    pub(super) fn drop_records(records: &mut BTreeMap<Vec<u8>, WcRecord>, path: &[u8]) {
        let below: Vec<Vec<u8>> = records
            .keys()
            .filter(|k| {
                super::note_key_scan();
                k.as_slice() == path || is_below(k, path)
            })
            .cloned()
            .collect();
        for k in below {
            super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::note_key_probe();
            records.remove(a);
        }
    }

    pub(super) fn drop_records_keeping(
        records: &mut BTreeMap<Vec<u8>, WcRecord>,
        path: &[u8],
        keep: impl Fn(&WcRecord) -> bool,
    ) {
        let below: Vec<Vec<u8>> = records
            .iter()
            .filter(|(k, r)| {
                super::note_key_scan();
                k.as_slice() == path || (is_below(k, path) && !keep(r))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in below {
            super::note_key_probe();
            records.remove(&k);
        }
        for a in ancestors(path) {
            super::note_key_probe();
            if records.get(a).is_some_and(|r| !keep(r)) {
                records.remove(a);
            }
        }
    }
}

#[cfg(test)]
#[inline]
fn note_ancestor_lookup() {
    checkout_probe::note_ancestor_lookup();
}

#[cfg(not(test))]
#[inline]
fn note_ancestor_lookup() {}

#[cfg(test)]
#[inline]
fn note_file_read() {
    checkout_probe::note_file_read();
}

#[cfg(not(test))]
#[inline]
fn note_file_read() {}

#[cfg(all(test, unix))]
#[inline]
fn note_recheck_hit() {
    checkout_probe::note_recheck_hit();
}

#[cfg(all(not(test), unix))]
#[inline]
fn note_recheck_hit() {}

#[cfg(all(test, unix))]
#[inline]
fn note_dir_fd_eviction() {
    checkout_probe::note_dir_fd_eviction();
}

#[cfg(all(not(test), unix))]
#[inline]
fn note_dir_fd_eviction() {}

#[cfg(all(test, unix))]
fn configured_dir_fd_cache_cap() -> usize {
    checkout_probe::dir_fd_cache_cap().unwrap_or(DEFAULT_DIR_FD_CACHE_CAP)
}

#[cfg(all(not(test), unix))]
fn configured_dir_fd_cache_cap() -> usize {
    DEFAULT_DIR_FD_CACHE_CAP
}

#[cfg(test)]
mod checkout_probe {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct Counts {
        pub(super) ancestor_lookups: u64,
        pub(super) file_reads: u64,
        pub(super) recheck_hits: u64,
        pub(super) dir_fd_evictions: u64,
    }

    thread_local! {
        static ANCESTOR_LOOKUPS: Cell<u64> = const { Cell::new(0) };
        static FILE_READS: Cell<u64> = const { Cell::new(0) };
        static RECHECK_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_FD_EVICTIONS: Cell<u64> = const { Cell::new(0) };
        #[cfg(unix)]
        static DIR_FD_CAP_OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn reset() {
        ANCESTOR_LOOKUPS.with(|c| c.set(0));
        FILE_READS.with(|c| c.set(0));
        RECHECK_HITS.with(|c| c.set(0));
        DIR_FD_EVICTIONS.with(|c| c.set(0));
    }

    pub(super) fn note_ancestor_lookup() {
        ANCESTOR_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(super) fn note_file_read() {
        FILE_READS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(super) fn note_recheck_hit() {
        RECHECK_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(super) fn note_dir_fd_eviction() {
        DIR_FD_EVICTIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(super) fn set_dir_fd_cache_cap(cap: Option<usize>) {
        DIR_FD_CAP_OVERRIDE.with(|c| c.set(cap));
    }

    #[cfg(unix)]
    pub(super) fn dir_fd_cache_cap() -> Option<usize> {
        DIR_FD_CAP_OVERRIDE.with(Cell::get)
    }

    pub(super) fn counts() -> Counts {
        Counts {
            ancestor_lookups: ANCESTOR_LOOKUPS.with(Cell::get),
            file_reads: FILE_READS.with(Cell::get),
            recheck_hits: RECHECK_HITS.with(Cell::get),
            dir_fd_evictions: DIR_FD_EVICTIONS.with(Cell::get),
        }
    }
}

/// Every proper ancestor directory of `path`, shallowest first.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

fn depth(path: &[u8]) -> usize {
    path.iter().filter(|&&b| b == b'/').count()
}

/// The parent of `path` and its last component.
fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(i) => (
            path.get(..i).unwrap_or_default(),
            path.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (b"", path),
    }
}

/// Every directory that holds one of `paths`.
fn dirs_of<'a>(paths: impl Iterator<Item = &'a Vec<u8>>) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    for p in paths {
        for a in ancestors(p) {
            dirs.insert(a.to_vec());
        }
    }
    dirs
}

/// One component as an OS name: raw bytes on Unix; elsewhere UTF-8 that
/// Windows can hold as written (Requirement 10.2), else `None`.
#[cfg(unix)]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    (!is_hfs_repository_alias(c)).then(|| OsStr::from_bytes(c))
}

#[cfg(not(unix))]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    if is_hfs_repository_alias(c) || windows_name_problem(c).is_some() {
        return None;
    }
    std::str::from_utf8(c).ok().map(OsStr::new)
}

/// `root` joined with each component of `rel`, or `None` when a component
/// can't be named on this platform (then nothing of the Tree's is there).
/// Components are pushed one at a time, so no separator inside one is ever
/// parsed; Tree names never hold `/`, `.` or `..` (`check_entry_name`).
fn abs_path(root: &Path, rel: &[u8]) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for c in rel.split(|&b| b == b'/') {
        p.push(os_name(c)?);
    }
    Some(p)
}

/// A name as Tree bytes, or `None` where the platform's name isn't Unicode.
#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

/// Indices of names that lose a case or Unicode-normalization clash in a
/// single directory: each group of names with one [`NameFolding::key`]
/// keeps its first name in byte order, and the others are returned.
fn clash_losers(names: &[&[u8]], folding: NameFolding) -> BTreeSet<usize> {
    let mut order: Vec<usize> = (0..names.len()).collect();
    order.sort_by_key(|&i| (names.get(i).copied().unwrap_or_default(), i));
    let mut seen = BTreeSet::new();
    let mut losers = BTreeSet::new();
    for i in order {
        let key = folding.key(names.get(i).copied().unwrap_or_default());
        if !seen.insert(key) {
            losers.insert(i);
        }
    }
    losers
}

/// Whether `a` and `b` are one directory entry reached by two spellings.
#[cfg(unix)]
fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Whether `a` and `b` are one directory entry reached by two spellings.
/// std has no stable file ID on Windows, so this compares what each reports.
#[cfg(not(unix))]
fn same_entry(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.file_type() == b.file_type()
        && a.len() == b.len()
        && a.modified().ok() == b.modified().ok()
        && a.created().ok() == b.created().ok())
}

/// A real directory: not a symlink, junction or other link std reports as one.
fn is_real_dir(m: &Metadata) -> bool {
    m.file_type().is_dir() && !m.file_type().is_symlink()
}

/// Whether `name` in the directory `parent` is another entry's 8.3 short
/// name (Requirement 10.2): it holds `~` and a digit, something answers to
/// it, and `read_dir` lists no entry of that long name.
#[cfg(windows)]
fn is_short_alias(parent: &Path, name: &[u8]) -> io::Result<bool> {
    if !name
        .windows(2)
        .any(|w| matches!(w, [b'~', d] if d.is_ascii_digit()))
    {
        return Ok(false);
    }
    let Some(os) = os_name(name) else {
        return Ok(false);
    };
    match fs::symlink_metadata(parent.join(os)) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    // NTFS folds case on the original spelling, without normalizing.
    let key = crate::wc::portable::fold_key(name);
    for e in fs::read_dir(parent)? {
        if os_bytes(&e?.file_name()).is_some_and(|n| crate::wc::portable::fold_key(&n) == key) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(all(not(unix), not(windows)))]
fn is_short_alias(_parent: &Path, _name: &[u8]) -> io::Result<bool> {
    Ok(false)
}

/// Access denied or a sharing violation (Requirement 9.5).
fn is_busy(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
        || (cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32)))
}

/// Creating a symlink failed for lack of privilege (Windows
/// `ERROR_PRIVILEGE_NOT_HELD`, or access denied).
#[cfg(windows)]
fn no_link_privilege(e: &io::Error) -> bool {
    e.raw_os_error() == Some(1314) || e.kind() == io::ErrorKind::PermissionDenied
}

fn random_hex() -> Result<String, KernelError> {
    let id = ChangeId::random()?;
    Ok(hex::encode(id.0.get(..6).unwrap_or_default()))
}

/// `.<name>.sor-tmp-<nonce>-<seq>` next to `abs`; the name is cut to 64
/// bytes (on a character boundary) so the temporary name stays within 255.
fn temp_path_with(abs: &Path, nonce: &str, seq: u64) -> PathBuf {
    let parent = abs.parent().unwrap_or(Path::new("."));
    let name = abs
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default();
    let name = name.get(..name.floor_char_boundary(64)).unwrap_or_default();
    parent.join(format!(".{name}.sor-tmp-{nonce}-{seq}"))
}

#[cfg(test)]
fn temp_path(abs: &Path) -> io::Result<PathBuf> {
    let nonce = random_hex().map_err(io::Error::other)?;
    Ok(temp_path_with(abs, &nonce, 1))
}

/// Sets (or clears) the owner execute bit, with group and other execute
/// where they can read (Requirement 9.9).
#[cfg(unix)]
fn set_exec(f: &File, exec: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = f.metadata()?.permissions();
    let mode = perm.mode();
    let mode = if exec {
        mode | ((mode & 0o444) >> 2)
    } else {
        mode & !0o111
    };
    perm.set_mode(mode);
    f.set_permissions(perm)
}

#[cfg(not(unix))]
fn set_exec(_f: &File, _exec: bool) -> io::Result<()> {
    Ok(())
}

/// Whether the link `m` is a Windows directory link (or junction), which
/// `remove_dir` removes; the link itself, never its target.
#[cfg(windows)]
fn is_dir_link(m: &Metadata) -> bool {
    use std::os::windows::fs::FileTypeExt;
    m.file_type().is_symlink_dir()
}

#[cfg(not(windows))]
fn is_dir_link(_m: &Metadata) -> bool {
    false
}

/// Removes the file or link at `abs`: the link itself, never what it names.
fn remove_entry(abs: &Path, dir_link: bool) -> io::Result<()> {
    if dir_link {
        fs::remove_dir(abs)
    } else {
        fs::remove_file(abs)
    }
}

/// What a path's directory entry looked like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stat {
    /// 0 nothing, 1 file, 2 link, 3 directory, 4 other.
    kind: u8,
    len: u64,
    mtime: u64,
    readonly: bool,
}

impl Stat {
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn of(m: &Metadata) -> Self {
        let ft = m.file_type();
        let kind = if ft.is_symlink() {
            2
        } else if ft.is_dir() {
            3
        } else if ft.is_file() {
            1
        } else {
            4
        };
        Self {
            kind,
            len: m.len(),
            mtime: mtime_ns(m),
            readonly: m.permissions().readonly(),
        }
    }
}

/// What the disk holds at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disk {
    /// Nothing, or a path this platform can't name.
    Absent,
    /// This ancestor is not a real directory, so nothing of ours is below it.
    Blocked(Vec<u8>),
    /// An 8.3 short name of another entry, or a path through one.
    #[cfg_attr(unix, allow(dead_code))]
    Alias,
    /// A real directory.
    Dir(Stat),
    /// A regular file. `content` is `None` when it couldn't be read or stored.
    File {
        stat: Stat,
        content: Option<ObjectId>,
        exec: bool,
    },
    /// A symlink or junction; `content` is its stored target text.
    Link {
        stat: Stat,
        content: Option<ObjectId>,
        dir_link: bool,
    },
    /// A socket, device, FIFO or anything else.
    Other(Stat),
}

impl Disk {
    fn content(&self) -> Option<&ObjectId> {
        match self {
            Self::File { content, .. } | Self::Link { content, .. } => content.as_ref(),
            _ => None,
        }
    }

    /// Nothing of the Tree's can be here.
    fn is_absent(&self) -> bool {
        matches!(self, Self::Absent | Self::Blocked(_) | Self::Alias)
    }
}

/// One directory's listed names, grouped by fold key.
type Listing = HashMap<Vec<u8>, Vec<Vec<u8>>>;

#[cfg(unix)]
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn unix_time_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    (sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nsec as u64))
        .unwrap_or(0)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_mtime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_ctime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_of_unix(st: &UnixStat) -> Stat {
    let ft = FileType::from_raw_mode(st.st_mode as _);
    let kind = match ft {
        FileType::Symlink => 2,
        FileType::Directory => 3,
        FileType::RegularFile => 1,
        _ => 4,
    };
    let mode = st.st_mode as u32;
    Stat {
        kind,
        len: u64::try_from(st.st_size).unwrap_or(0),
        mtime: stat_mtime_ns(st),
        readonly: (mode & 0o222) == 0,
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_exec_bit(st: &UnixStat) -> bool {
    (st.st_mode as u32) & 0o100 != 0
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    mode: u32,
}

#[cfg(unix)]
impl FileFingerprint {
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(st: &UnixStat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: stat_mtime_ns(st),
            ctime_ns: stat_ctime_ns(st),
            mode: st.st_mode as u32,
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone)]
struct PrepassFile {
    fingerprint: FileFingerprint,
    observed_ns: u64,
    disk: Disk,
}

#[cfg(unix)]
fn is_non_dir_errno(e: Errno) -> bool {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    if e == Errno::MLINK {
        return true;
    }
    matches!(e, Errno::NOTDIR | Errno::LOOP)
}

#[cfg(unix)]
fn abs_path_or_root(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        abs_path(root, rel).unwrap_or_else(|| root.to_path_buf())
    }
}

#[cfg(unix)]
enum DirLookup<'a> {
    /// Verified real directory FD (the pinned root FD or a cached entry).
    Dir(BorrowedFd<'a>),
    /// A component cannot be named on this platform.
    Unnameable,
    /// The directory or one of its ancestors does not exist.
    Absent,
    /// An ancestor or the directory itself is not a real directory.
    Blocked(Vec<u8>),
    /// A real directory that is search-only (execute without read) on a Unix
    /// platform without `O_PATH`; caller falls back to verified path lookup.
    #[cfg(not(target_os = "linux"))]
    SearchOnly,
}

#[cfg(unix)]
struct CachedDirFd {
    fd: OwnedFd,
    last_used: u64,
}

/// Bounded LRU cache of verified real-directory file descriptors anchored at
/// the working-copy root FD (Requirements 9.3). Every cached entry was opened
/// component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[cfg(unix)]
struct DirFdCache {
    root_fd: OwnedFd,
    entries: HashMap<Vec<u8>, CachedDirFd>,
    clock: u64,
    cap: usize,
}

#[cfg(unix)]
impl DirFdCache {
    fn new(root: &Path, cap: usize) -> Result<Self, CliError> {
        let root_fd = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            FsMode::empty(),
        )
        .map_err(|e| io_err(root, io::Error::from(e)))?;
        Ok(Self {
            root_fd,
            entries: HashMap::new(),
            clock: 0,
            cap: cap.max(1),
        })
    }

    fn insert(&mut self, rel: Vec<u8>, fd: OwnedFd) {
        if !self.entries.contains_key(&rel) && self.entries.len() >= self.cap {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
                note_dir_fd_eviction();
            }
        }
        self.clock = self.clock.saturating_add(1);
        self.entries.insert(
            rel,
            CachedDirFd {
                fd,
                last_used: self.clock,
            },
        );
    }

    /// Invalidates `rel` and every cached descendant directory below it.
    fn invalidate(&mut self, rel: &[u8]) {
        if rel.is_empty() {
            self.entries.clear();
            return;
        }
        self.entries
            .retain(|k, _| k.as_slice() != rel && !is_below(k, rel));
    }

    /// Resolves `dir` (`b""` for the working-copy root) to a verified real
    /// directory FD, opening only components not already cached.
    fn resolve(&mut self, root: &Path, dir: &[u8]) -> Result<DirLookup<'_>, CliError> {
        if dir.is_empty() {
            return Ok(DirLookup::Dir(self.root_fd.as_fd()));
        }
        if let Some(entry) = self.entries.get_mut(dir) {
            self.clock = self.clock.saturating_add(1);
            entry.last_used = self.clock;
        } else {
            // Collect all prefixes of `dir` (shallowest to deepest) and find
            // the deepest one already present in the cache.
            let mut prefixes: Vec<&[u8]> = Vec::new();
            for anc in ancestors(dir) {
                prefixes.push(anc);
            }
            prefixes.push(dir);

            let mut start_idx = 0usize;
            for (idx, pref) in prefixes.iter().enumerate().rev() {
                if let Some(entry) = self.entries.get_mut(*pref) {
                    self.clock = self.clock.saturating_add(1);
                    entry.last_used = self.clock;
                    start_idx = idx.saturating_add(1);
                    break;
                }
            }

            for cur_rel in prefixes.iter().skip(start_idx) {
                let (parent_rel, comp) = split_last(cur_rel);
                let Some(comp_os) = os_name(comp) else {
                    return Ok(DirLookup::Unnameable);
                };
                note_ancestor_lookup();
                let opened = {
                    let parent_fd = if parent_rel.is_empty() {
                        self.root_fd.as_fd()
                    } else {
                        match self.entries.get(parent_rel) {
                            Some(entry) => entry.fd.as_fd(),
                            None => return Ok(DirLookup::Absent),
                        }
                    };
                    openat(
                        parent_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        FsMode::empty(),
                    )
                };
                match opened {
                    Ok(fd) => {
                        self.insert(cur_rel.to_vec(), fd);
                    }
                    Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                    Err(e) if is_non_dir_errno(e) => {
                        return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                    }
                    Err(Errno::ACCESS) => {
                        #[cfg(target_os = "linux")]
                        {
                            let path_opened = {
                                let parent_fd = if parent_rel.is_empty() {
                                    self.root_fd.as_fd()
                                } else {
                                    match self.entries.get(parent_rel) {
                                        Some(entry) => entry.fd.as_fd(),
                                        None => return Ok(DirLookup::Absent),
                                    }
                                };
                                openat(
                                    parent_fd,
                                    comp_os,
                                    OFlags::PATH
                                        | OFlags::DIRECTORY
                                        | OFlags::NOFOLLOW
                                        | OFlags::CLOEXEC,
                                    FsMode::empty(),
                                )
                            };
                            match path_opened {
                                Ok(fd) => {
                                    self.insert(cur_rel.to_vec(), fd);
                                }
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) if is_non_dir_errno(e) => {
                                    return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                                }
                                Err(e) => {
                                    return Err(io_err(
                                        &abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let st = {
                                let parent_fd = if parent_rel.is_empty() {
                                    self.root_fd.as_fd()
                                } else {
                                    match self.entries.get(parent_rel) {
                                        Some(entry) => entry.fd.as_fd(),
                                        None => return Ok(DirLookup::Absent),
                                    }
                                };
                                statat(parent_fd, comp_os, AtFlags::SYMLINK_NOFOLLOW)
                            };
                            match st {
                                Ok(st)
                                    if FileType::from_raw_mode(st.st_mode as _)
                                        == FileType::Directory =>
                                {
                                    return Ok(DirLookup::SearchOnly);
                                }
                                Ok(_) => return Ok(DirLookup::Blocked(cur_rel.to_vec())),
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) => {
                                    return Err(io_err(
                                        &abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        return Err(io_err(&abs_path_or_root(root, cur_rel), io::Error::from(e)));
                    }
                }
            }
        }

        match self.entries.get(dir) {
            Some(entry) => Ok(DirLookup::Dir(entry.fd.as_fd())),
            None => Ok(DirLookup::Absent),
        }
    }
}

/// Portable per-checkout ancestor verification cache for non-Unix targets.
#[cfg(not(unix))]
#[derive(Default)]
struct DirCache {
    verified: HashSet<Vec<u8>>,
}

#[cfg(not(unix))]
impl DirCache {
    fn is_verified(&self, dir: &[u8]) -> bool {
        dir.is_empty() || self.verified.contains(dir)
    }

    fn mark_verified(&mut self, dir: &[u8]) {
        if !dir.is_empty() {
            self.verified.insert(dir.to_vec());
        }
    }

    fn invalidate(&mut self, rel: &[u8]) {
        if rel.is_empty() {
            self.verified.clear();
            return;
        }
        self.verified
            .retain(|k| k.as_slice() != rel && !is_below(k, rel));
    }
}

/// One Checkout's working state.
struct Ctx<'a> {
    repo: &'a Repo,
    idx: &'a mut OpIndex,
    signer: &'a Signer,
    params: ChunkerParams,
    /// WC_State as loaded: what is stored for each path.
    old: WcState,
    /// WC_State as it will be saved.
    next: WcState,
    /// For each path, the stored content of what the disk holds now.
    known: HashMap<Vec<u8>, ObjectId>,
    /// The Rescue_Revisions' parent.
    parent: ObjectId,
    /// The source Tree root: the base of every Rescue_Revision.
    from_root: ObjectId,
    /// The target Tree root.
    to_root: ObjectId,
    /// Unmaterialized target prefixes excluded from target directory queries.
    to_unmat: BTreeSet<Vec<u8>>,
    /// Shared TreeCache for diff-scoped tree queries and incremental rescue splicing.
    cache: TreeCache<'a>,
    /// Whether to wait and retry on access denied and sharing violations.
    retry: bool,
    report: CheckoutReport,
    done: usize,
    /// How names compare on this disk (the case and normalization probes).
    folding: NameFolding,
    /// For disks that fold names: per directory, the listed names by their
    /// fold key, read once and kept up to date as this Checkout changes it.
    listings: HashMap<Vec<u8>, Listing>,
    /// For disks that fold names: each recorded disk content by the fold key
    /// of its path, since another spelling of the name reaches the same file.
    folded: HashMap<Vec<u8>, Vec<ObjectId>>,
    /// Per-checkout token embedded in staged temp names.
    temp_nonce: String,
    /// Monotonic counter for temp names within this checkout.
    temp_seq: u64,
    /// Working-copy directories whose entries this checkout changed. They are
    /// flushed before WC_State and marker removal may commit the checkout.
    dirty_dirs: BTreeSet<PathBuf>,
    /// Active `.sor/checkout-pending` marker while Step 4 runs, so a directory
    /// recreated after planning persists its parent before `create_dir`.
    marker: Option<Marker>,
    /// Bounded cache of verified parent directory FDs (Unix) or verified
    /// ancestor paths (non-Unix).
    #[cfg(unix)]
    dir_cache: DirFdCache,
    #[cfg(not(unix))]
    dir_cache: DirCache,
    /// Step 3 `fstat` fingerprints for regular files read during this checkout.
    #[cfg(unix)]
    prepass_files: HashMap<Vec<u8>, PrepassFile>,
    /// Wall-clock timestamp captured before Step 3 begins, used as the
    /// conservative racy-clean reference for single-read Step 4 rechecks.
    #[cfg(unix)]
    observed_ns: u64,
}

impl<'a> Ctx<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        repo: &'a Repo,
        idx: &'a mut OpIndex,
        signer: &'a Signer,
        old: WcState,
        parent: ObjectId,
        from: &ObjectId,
        to: &ObjectId,
        to_unmat: BTreeSet<Vec<u8>>,
        cache: TreeCache<'a>,
        retry: bool,
        temp_nonce: Option<String>,
    ) -> Result<Self, CliError> {
        let folding = repo.config().name_folding();
        let mut folded: HashMap<Vec<u8>, Vec<ObjectId>> = HashMap::new();
        if folding.any() {
            for (p, r) in &old.records {
                if let Some(id) = r.state.disk_content() {
                    folded.entry(folding.key(p)).or_default().push(id.clone());
                }
            }
        }
        let temp_nonce = match temp_nonce {
            Some(n) => n,
            None => random_hex()?,
        };
        #[cfg(unix)]
        let dir_cache = DirFdCache::new(repo.root(), configured_dir_fd_cache_cap())?;
        #[cfg(not(unix))]
        let dir_cache = DirCache::default();
        Ok(Self {
            repo,
            idx,
            signer,
            params: ChunkerParams::default(),
            next: old.clone(),
            old,
            known: HashMap::new(),
            parent,
            from_root: from.clone(),
            to_root: to.clone(),
            to_unmat,
            cache,
            retry,
            report: CheckoutReport::default(),
            done: 0,
            folding,
            listings: HashMap::new(),
            folded,
            temp_nonce,
            temp_seq: 0,
            dirty_dirs: BTreeSet::new(),
            marker: None,
            dir_cache,
            #[cfg(unix)]
            prepass_files: HashMap::new(),
            #[cfg(unix)]
            observed_ns: now_ns(),
        })
    }

    fn has_materialized_to_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        self.cache
            .has_descendant_not_under(&self.to_root, dir, EmptyDirs::Omit, &self.to_unmat)
    }

    fn root(&self) -> &Path {
        self.repo.root()
    }

    fn temp_path(&mut self, abs: &Path) -> PathBuf {
        self.temp_seq = self.temp_seq.saturating_add(1);
        temp_path_with(abs, &self.temp_nonce, self.temp_seq)
    }

    /// Notes that the directory entry `path` was created, renamed or removed.
    fn note_dirty_parent(&mut self, path: &Path) {
        if let Some(parent) = path.parent() {
            self.dirty_dirs.insert(parent.to_path_buf());
        }
    }

    /// Ensures the relative parent of `rel` is durably recorded in the checkout
    /// marker before Step 4 creates or replaces `rel` (for example, when an
    /// empty directory disappeared after `planned_dirty_dirs` ran).
    fn persist_dirty_parent(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let Some(marker) = self.marker.as_mut() else {
            return Ok(());
        };
        if let MarkerDirty::Planned(dirs) = &mut marker.dirty {
            let parent = split_last(rel).0.to_vec();
            if dirs.insert(parent) {
                write_marker(self.repo, marker)?;
            }
        }
        Ok(())
    }

    /// Notes `rel` (`b""` for the working-copy root) if it and every ancestor
    /// along it are still real directories on disk (never following a symlink).
    fn note_surviving_dir(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let mut cur = self.root().to_path_buf();
        if rel.is_empty() {
            self.dirty_dirs.insert(cur);
            return Ok(());
        }
        for comp in rel.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                return Ok(());
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {}
                Ok(_) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(io_err(&cur, e)),
            }
        }
        self.dirty_dirs.insert(cur);
        Ok(())
    }

    /// Notes the working-copy root and every surviving real ancestor directory
    /// of `rel`. Legacy fallback on resume when a marker predates persisted
    /// planned dirty directories.
    fn note_surviving_ancestors(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let (parent, _) = split_last(rel);
        let mut cur = self.root().to_path_buf();
        self.dirty_dirs.insert(cur.clone());
        if parent.is_empty() {
            return Ok(());
        }
        for comp in parent.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                break;
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {
                    self.dirty_dirs.insert(cur.clone());
                }
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(io_err(&cur, e)),
            }
        }
        Ok(())
    }

    /// Flushes every working-copy directory whose entries changed. Until this
    /// barrier and the WC_State write both succeed, the checkout marker stays
    /// in place and recovery remains responsible for the materialization.
    fn flush_dirty_dirs(&self) -> Result<(), CliError> {
        let mut surviving: Vec<&PathBuf> = Vec::with_capacity(self.dirty_dirs.len());
        for dir in &self.dirty_dirs {
            match fs::symlink_metadata(dir) {
                Ok(metadata) if is_real_dir(&metadata) => surviving.push(dir),
                // A later checkout step can replace or remove a directory
                // whose entries changed earlier. Its own parent is recorded
                // for that later mutation, so only still-existing directories
                // need a barrier here.
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(e) => return Err(io_err(dir, e)),
            }
        }
        if surviving.is_empty() {
            return Ok(());
        }
        if let [only] = surviving.as_slice() {
            return flush_dir(only);
        }
        #[cfg(test)]
        for dir in &surviving {
            crate::repo::dir_flush_log::record(dir);
        }
        let mut queue_items: Vec<(usize, &Path)> = surviving
            .iter()
            .enumerate()
            .map(|(idx, dir)| (idx, dir.as_path()))
            .collect();
        queue_items.reverse();
        let workers = queue_items.len().min(SYNC_WORKERS);
        let queue = Mutex::new(queue_items);
        let first_err: Mutex<Option<(usize, CliError)>> = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    if first_err
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some()
                    {
                        break;
                    }
                    let item = queue.lock().unwrap_or_else(|e| e.into_inner()).pop();
                    let Some((idx, dir)) = item else {
                        break;
                    };
                    if let Err(err) = crate::repo::flush_dir_raw(dir) {
                        let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                            *guard = Some((idx, err));
                        }
                        break;
                    }
                });
            }
        });
        if let Some((_, err)) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
            return Err(err);
        }
        Ok(())
    }

    /// The name the disk lists for `path` on a disk that folds names, when it
    /// differs from the last component of `path` but has the same fold key.
    /// `None` when the disk lists the exact name.
    fn other_case_name(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        let (parent, name) = split_last(path);
        if !self.listings.contains_key(parent) {
            let root = self.root();
            let abs = if parent.is_empty() {
                Some(root.to_path_buf())
            } else {
                abs_path(root, parent)
            };
            let mut names = HashMap::new();
            if let Some(abs) = abs {
                match fs::read_dir(&abs) {
                    Ok(rd) => {
                        for e in rd {
                            let e = e.map_err(|e| io_err(&abs, e))?;
                            if let Some(n) = os_bytes(&e.file_name()) {
                                let names: &mut Vec<Vec<u8>> =
                                    names.entry(self.folding.key(&n)).or_default();
                                names.push(n);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err(&abs, e)),
                }
            }
            self.listings.insert(parent.to_vec(), names);
        }
        let listed = self
            .listings
            .get(parent)
            .and_then(|m| m.get(&self.folding.key(name)));
        Ok(match listed {
            Some(names) if !names.iter().any(|n| n.as_slice() == name) => names.first().cloned(),
            _ => None,
        })
    }

    /// On a case-insensitive disk, returns the actual on-disk relative path
    /// for `path` when any component differs in case; `None` when every
    /// component matches `path` exactly (or on case-sensitive disks).
    fn actual_disk_path(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        if !self.folding.any() {
            return Ok(None);
        }
        let mut actual = Vec::new();
        let mut differed = false;
        for c in path.split(|&b| b == b'/') {
            let probe = join(&actual, c);
            let comp = match self.other_case_name(&probe)? {
                Some(other) => {
                    differed = true;
                    other
                }
                None => c.to_vec(),
            };
            actual = join(&actual, &comp);
        }
        Ok(differed.then_some(actual))
    }

    /// The relative path of another listed spelling of `path` (see
    /// [`Self::other_case_name`]) that is the very entry answering at `abs`.
    fn other_alias_of(&mut self, path: &[u8], abs: &Path) -> Result<Option<Vec<u8>>, CliError> {
        let Some(other) = self.other_case_name(path)? else {
            return Ok(None);
        };
        let (parent, _) = split_last(path);
        let other = join(parent, &other);
        let Some(other_abs) = abs_path(self.root(), &other) else {
            return Ok(None);
        };
        let same = same_entry(abs, &other_abs).map_err(|e| io_err(abs, e))?;
        Ok(same.then_some(other))
    }

    /// Keeps the listing of `path`'s directory up to date: `Some(name)` after
    /// writing it, `None` after removing it.
    fn note_listing(&mut self, path: &[u8], present: bool) {
        let (parent, name) = split_last(path);
        let key = self.folding.key(name);
        if let Some(m) = self.listings.get_mut(parent) {
            let names = m.entry(key.clone()).or_default();
            let exact = names.iter().position(|n| n.as_slice() == name);
            match (present, exact) {
                (true, None) => names.push(name.to_vec()),
                (true, Some(_)) => {}
                (false, Some(i)) => {
                    names.remove(i);
                }
                // Removing a name the disk didn't list removed what answered to it.
                (false, None) => names.clear(),
            }
            if names.is_empty() {
                m.remove(&key);
            }
        }
    }

    fn store(&self) -> &'a dyn ObjectStore {
        self.repo.store()
    }

    /// The recorded `ObjectId` for `path` when its kind, size, and non-zero
    /// mtime still match the disk entry (fallback when a file cannot be read).
    fn recorded_content_in(
        old: &WcState,
        path: &[u8],
        len: u64,
        mtime: u64,
        link: bool,
    ) -> Option<ObjectId> {
        old.records.get(path).and_then(|r| {
            let rec_link = matches!(
                r.state,
                PathState::Normal(Entry {
                    kind: EntryKind::Symlink,
                    ..
                })
            );
            let same = r.size == len && r.mtime_ns == mtime && r.mtime_ns != 0;
            let id = r.state.disk_content()?;
            (rec_link == link && same).then(|| id.clone())
        })
    }

    /// Stores the content of the file or link at `abs`, always read from
    /// disk: Checkout replaces or removes what it looks at, so WC_State's
    /// size and modification time can't stand in for the bytes (a rewrite
    /// that keeps both would be lost unrescued). Only when the file can't be
    /// read (another program holds it), so it can't change unseen, does a
    /// record whose size and modification time still match give the content.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    fn content(
        &self,
        path: &[u8],
        abs: &Path,
        m: &Metadata,
        link: bool,
    ) -> Result<Option<ObjectId>, CliError> {
        let recorded = Self::recorded_content_in(&self.old, path, m.len(), mtime_ns(m), link);
        let data = if link {
            fs::read_link(abs)
                .ok()
                .and_then(|t| os_bytes(t.as_os_str()))
        } else {
            note_file_read();
            fs::read(abs).ok()
        };
        match data {
            Some(d) => Ok(Some(store_file(
                self.store(),
                self.repo.config().hash,
                &d,
                &self.params,
            )?)),
            None => Ok(recorded),
        }
    }

    /// Whether the existing entry at `path` answers to an 8.3 short name of
    /// another entry (Windows only).
    #[cfg(not(unix))]
    fn is_alias(&self, path: &[u8]) -> Result<bool, CliError> {
        let (parent, name) = split_last(path);
        let Some(parent_abs) = abs_path(self.root(), parent).filter(|_| !parent.is_empty()) else {
            return is_short_alias(self.root(), name).map_err(|e| io_err(self.root(), e));
        };
        is_short_alias(&parent_abs, name).map_err(|e| io_err(&parent_abs, e))
    }

    /// Path-based fallback for `inspect` on non-Unix platforms (and non-Linux
    /// Unix when an ancestor directory is search-only).
    #[cfg(not(target_os = "linux"))]
    fn inspect_via_path(&mut self, path: &[u8], with_content: bool) -> Result<Disk, CliError> {
        let root = self.repo.root();
        for a in ancestors(path) {
            #[cfg(not(unix))]
            if self.dir_cache.is_verified(a) {
                continue;
            }
            let Some(abs) = abs_path(root, a) else {
                return Ok(Disk::Absent);
            };
            note_ancestor_lookup();
            match fs::symlink_metadata(&abs) {
                Ok(m) if is_real_dir(&m) => {
                    #[cfg(not(unix))]
                    {
                        if self.is_alias(a)? {
                            return Ok(Disk::Alias);
                        }
                        self.dir_cache.mark_verified(a);
                    }
                }
                Ok(_) => return Ok(Disk::Blocked(a.to_vec())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Disk::Absent),
                Err(e) => return Err(io_err(&abs, e)),
            }
        }
        let Some(abs) = abs_path(root, path) else {
            return Ok(Disk::Absent);
        };
        let m = match fs::symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Disk::Absent),
            Err(e) => return Err(io_err(&abs, e)),
        };
        #[cfg(not(unix))]
        if self.is_alias(path)? {
            return Ok(Disk::Alias);
        }
        let stat = Stat::of(&m);
        let ft = m.file_type();
        Ok(if ft.is_symlink() {
            Disk::Link {
                stat,
                content: if with_content {
                    self.content(path, &abs, &m, true)?
                } else {
                    None
                },
                dir_link: is_dir_link(&m),
            }
        } else if ft.is_dir() {
            Disk::Dir(stat)
        } else if ft.is_file() {
            Disk::File {
                stat,
                content: if with_content {
                    self.content(path, &abs, &m, false)?
                } else {
                    None
                },
                exec: file_kind::owner_exec_bit(&m),
            }
        } else {
            Disk::Other(stat)
        })
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    fn inspect_unix_stat(
        repo: &Repo,
        old: &WcState,
        params: &ChunkerParams,
        parent_fd: BorrowedFd<'_>,
        name_os: &OsStr,
        path: &[u8],
        st: &UnixStat,
        with_content: bool,
    ) -> Result<Disk, CliError> {
        let stat = stat_of_unix(st);
        #[allow(clippy::unnecessary_cast)]
        let ft = FileType::from_raw_mode(st.st_mode as _);
        Ok(match ft {
            FileType::Symlink => {
                let content = if with_content {
                    match readlinkat(parent_fd, name_os, Vec::new()) {
                        Ok(target) => Some(store_file(
                            repo.store(),
                            repo.config().hash,
                            &target.into_bytes(),
                            params,
                        )?),
                        Err(_) => Self::recorded_content_in(old, path, stat.len, stat.mtime, true),
                    }
                } else {
                    None
                };
                Disk::Link {
                    stat,
                    content,
                    dir_link: false,
                }
            }
            FileType::Directory => Disk::Dir(stat),
            FileType::RegularFile => Disk::File {
                stat,
                content: if with_content {
                    Self::recorded_content_in(old, path, stat.len, stat.mtime, false)
                } else {
                    None
                },
                exec: stat_exec_bit(st),
            },
            _ => Disk::Other(stat),
        })
    }

    /// Looks at the disk at `path`, walking its parents without following
    /// any link. `with_content` also stores what a file or link holds.
    fn inspect(&mut self, path: &[u8], with_content: bool) -> Result<Disk, CliError> {
        #[cfg(not(unix))]
        {
            self.inspect_via_path(path, with_content)
        }
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let Some(name_os) = os_name(name) else {
                return Ok(Disk::Absent);
            };
            let repo = self.repo;
            let root = repo.root();
            let lookup = self.dir_cache.resolve(root, parent)?;
            let parent_fd = match lookup {
                DirLookup::Dir(fd) => fd,
                DirLookup::Unnameable | DirLookup::Absent => return Ok(Disk::Absent),
                DirLookup::Blocked(a) => return Ok(Disk::Blocked(a)),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => return self.inspect_via_path(path, with_content),
            };

            if !with_content {
                return match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => Self::inspect_unix_stat(
                        repo,
                        &self.old,
                        &self.params,
                        parent_fd,
                        name_os,
                        path,
                        &st,
                        false,
                    ),
                    Err(Errno::NOENT) => Ok(Disk::Absent),
                    Err(e) => Err(io_err(&abs_path_or_root(root, path), io::Error::from(e))),
                };
            }

            // Open regular files once via `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)`
            // (with `O_NONBLOCK` so FIFOs never block), capture `fstat`, and read
            // bytes from that same FD.
            match openat(
                parent_fd,
                name_os,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                FsMode::empty(),
            ) {
                Ok(fd) => {
                    let st =
                        fstat(&fd).map_err(|e| io_err(&abs_path_or_root(root, path), e.into()))?;
                    #[allow(clippy::unnecessary_cast)]
                    let ft = FileType::from_raw_mode(st.st_mode as _);
                    if ft == FileType::RegularFile {
                        let stat = stat_of_unix(&st);
                        let exec = stat_exec_bit(&st);
                        let fp = FileFingerprint::from_stat(&st);
                        let cap = usize::try_from(st.st_size)
                            .unwrap_or(0)
                            .min(MAX_PREALLOC_FILE_BYTES);
                        let mut buf = Vec::with_capacity(cap);
                        let mut file = File::from(fd);
                        note_file_read();
                        let content = match file.read_to_end(&mut buf) {
                            Ok(_) => Some(store_file(
                                repo.store(),
                                repo.config().hash,
                                &buf,
                                &self.params,
                            )?),
                            Err(_) => Self::recorded_content_in(
                                &self.old, path, stat.len, stat.mtime, false,
                            ),
                        };
                        let disk = Disk::File {
                            stat,
                            content,
                            exec,
                        };
                        if matches!(
                            disk,
                            Disk::File {
                                content: Some(_),
                                ..
                            }
                        ) {
                            let observed_ns = self.observed_ns;
                            self.prepass_files.insert(
                                path.to_vec(),
                                PrepassFile {
                                    fingerprint: fp,
                                    observed_ns,
                                    disk: disk.clone(),
                                },
                            );
                        }
                        Ok(disk)
                    } else {
                        drop(fd);
                        Self::inspect_unix_stat(
                            repo,
                            &self.old,
                            &self.params,
                            parent_fd,
                            name_os,
                            path,
                            &st,
                            true,
                        )
                    }
                }
                Err(Errno::NOENT) => Ok(Disk::Absent),
                Err(e)
                    if is_non_dir_errno(e)
                        || matches!(
                            e,
                            Errno::ACCESS
                                | Errno::PERM
                                | Errno::NXIO
                                | Errno::OPNOTSUPP
                                | Errno::ISDIR
                        ) =>
                {
                    match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => Self::inspect_unix_stat(
                            repo,
                            &self.old,
                            &self.params,
                            parent_fd,
                            name_os,
                            path,
                            &st,
                            true,
                        ),
                        Err(Errno::NOENT) => Ok(Disk::Absent),
                        Err(err) => {
                            Err(io_err(&abs_path_or_root(root, path), io::Error::from(err)))
                        }
                    }
                }
                Err(e) => Err(io_err(&abs_path_or_root(root, path), io::Error::from(e))),
            }
        }
    }

    /// The content a conflict entry writes, as stored, or `None` for no file.
    fn conflict_content(&self, target: &ObjectId) -> Result<Option<(ObjectId, Vec<u8>)>, CliError> {
        let store = self.store();
        let c = Conflict::decode(&store.get(target)?).map_err(KernelError::from)?;
        match conflict::render(store, &c)? {
            Some(bytes) => {
                let id = store_file(store, self.repo.config().hash, &bytes, &self.params)?;
                Ok(Some((id, bytes)))
            }
            None => Ok(None),
        }
    }

    /// Whether `disk` holds `entry` (`None`: nothing). `exact` also compares
    /// the execute bit where the platform has one.
    fn holds(&self, disk: &Disk, entry: Option<&Entry>, exact: bool) -> Result<bool, CliError> {
        let Some(e) = entry else {
            return Ok(matches!(
                disk,
                Disk::Absent | Disk::Blocked(_) | Disk::Alias | Disk::Dir(_)
            ));
        };
        Ok(match (e.kind, disk) {
            (
                EntryKind::File | EntryKind::Executable,
                Disk::File {
                    content: Some(id),
                    exec,
                    ..
                },
            ) => {
                *id == e.target
                    && (!exact || !cfg!(unix) || *exec == (e.kind == EntryKind::Executable))
            }
            (
                EntryKind::Symlink,
                Disk::Link {
                    content: Some(id), ..
                },
            ) => *id == e.target,
            (
                EntryKind::Symlink,
                Disk::File {
                    content: Some(id), ..
                },
            ) => !cfg!(unix) && *id == e.target,
            (EntryKind::Conflict, d) => match self.conflict_content(&e.target)? {
                Some((want, _)) => d.content() == Some(&want) && matches!(d, Disk::File { .. }),
                None => d.is_absent(),
            },
            (EntryKind::Directory, d) => d.is_absent(),
            _ => false,
        })
    }

    /// Whether the source Tree's entry at `path` was on disk.
    fn was_materialized(&self, path: &[u8]) -> bool {
        !std::iter::once(path).chain(ancestors(path)).any(|a| {
            matches!(
                self.old.records.get(a).map(|r| &r.state),
                Some(PathState::Unmaterialized { .. })
            )
        })
    }

    /// Whether content `id` at `path` is already in history: WC_State records
    /// it, or this Checkout stored it.
    fn is_stored(&self, path: &[u8], id: &ObjectId) -> bool {
        self.known.get(path) == Some(id)
            || self
                .old
                .records
                .get(path)
                .and_then(|r| r.state.disk_content())
                == Some(id)
            || self
                .folded
                .get(&self.folding.key(path))
                .is_some_and(|ids| ids.contains(id))
    }

    /// The entry a rescue records for what the disk holds at `path`.
    fn disk_entry(&mut self, path: &[u8], disk: &Disk) -> Option<Entry> {
        match disk {
            Disk::Link {
                content: Some(id), ..
            } => Some(Entry {
                kind: EntryKind::Symlink,
                target: id.clone(),
            }),
            Disk::File {
                content: Some(id),
                exec,
                ..
            } => {
                let was_exec = !cfg!(unix)
                    && self
                        .cache
                        .entry_at(&self.from_root, path)
                        .ok()
                        .flatten()
                        .is_some_and(|e| e.kind == EntryKind::Executable);
                let kind = if *exec || was_exec {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                Some(Entry {
                    kind,
                    target: id.clone(),
                })
            }
            _ => None,
        }
    }

    /// A rescue already appended by the interrupted attempt of this checkout,
    /// when its Revision holds exactly `root`. Rescues are contiguous after
    /// the command's Operation because every writing command resumes the
    /// checkout before doing anything else; stopping at the first non-rescue
    /// therefore looks only at this checkout's recovery attempts.
    fn recorded_rescue(&self, root: &ObjectId) -> Result<Option<Rescue>, CliError> {
        for op in self.idx.ops().iter().rev() {
            if op.op_type != op_type::RESCUE {
                break;
            }
            for revision in &op.created {
                let change =
                    Change::decode(&self.store().get(revision)?).map_err(KernelError::from)?;
                if change.tree == *root && change.description == RESCUE_DESCRIPTION {
                    return Ok(Some(Rescue {
                        op: op.op_id.clone(),
                        revision: revision.clone(),
                        change: change.id,
                        paths: Vec::new(),
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Records one Rescue_Revision holding `items` in a rescue Operation
    /// (Requirement 9.4). Nothing for no items. A crash after that append is
    /// idempotent: recovery reuses the already recorded rescue of the same
    /// Tree instead of appending a duplicate.
    fn rescue(&mut self, items: Vec<(Vec<u8>, Entry)>) -> Result<(), CliError> {
        if items.is_empty() {
            return Ok(());
        }
        let patches: Vec<(Vec<u8>, TreePatch)> = items
            .iter()
            .map(|(p, e)| (p.clone(), TreePatch::Set(e.clone())))
            .collect();
        let root = self.cache.splice(&self.from_root, &patches)?;
        let store = self.store();
        let paths: Vec<Vec<u8>> = items.iter().map(|(p, _)| p.clone()).collect();
        if let Some(mut rescued) = self.recorded_rescue(&root)? {
            for (p, e) in &items {
                self.known.insert(p.clone(), e.target.clone());
            }
            rescued.paths = paths;
            self.report.rescued.push(rescued.revision.clone());
            self.report.rescues.push(rescued);
            return Ok(());
        }
        let change_id = ChangeId::random()?;
        let change = Change {
            id: change_id,
            parents: vec![self.parent.clone()],
            predecessors: vec![],
            tree: root,
            description: RESCUE_DESCRIPTION.to_vec(),
            time: SystemClock.now(),
        };
        let revision = store.put(&change.encode()?)?;
        let view_id = self
            .idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams("rescue needs a current view"))?;
        let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
        let op = record(
            self.repo,
            self.idx,
            self.signer,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&revision),
            None,
        )?;
        for (p, e) in &items {
            self.known.insert(p.clone(), e.target.clone());
        }
        self.report.rescued.push(revision.clone());
        self.report.rescues.push(Rescue {
            op,
            revision,
            change: change_id,
            paths,
        });
        fault::hit(Point::RescueRecorded)
    }

    /// The pre-pass for one path: stores what the disk holds and says
    /// whether it must be rescued. `None` when it can't be stored, so the
    /// path must not be touched.
    fn prepass_content(
        &mut self,
        path: &[u8],
        disk: &Disk,
        rescue: &mut Vec<(Vec<u8>, Entry)>,
    ) -> Option<()> {
        match disk {
            Disk::Absent | Disk::Blocked(_) | Disk::Alias | Disk::Dir(_) => Some(()),
            Disk::Other(_) => None,
            Disk::File { content, .. } | Disk::Link { content, .. } => {
                let id = content.as_ref()?;
                if !self.is_stored(path, id) {
                    rescue.push((path.to_vec(), self.disk_entry(path, disk)?));
                }
                self.known.insert(path.to_vec(), id.clone());
                Some(())
            }
        }
    }

    /// Attempts to reuse the Step 3 regular-file inspection result via
    /// `statat(SYMLINK_NOFOLLOW)` against the cached parent FD. Succeeds only
    /// when every fingerprint field matches `(dev, ino, size, mtime_ns,
    /// ctime_ns, mode)`, `ctime` is strictly older than the racy-clean
    /// threshold, and the stored content is already known.
    #[cfg(unix)]
    fn try_reuse_prepass(&mut self, path: &[u8]) -> Result<Option<Disk>, CliError> {
        let Some(cached) = self.prepass_files.get(path).cloned() else {
            return Ok(None);
        };
        let Some(id) = cached.disk.content() else {
            return Ok(None);
        };
        if !self.is_stored(path, id) {
            return Ok(None);
        }
        let fp = cached.fingerprint;
        if fp.ctime_ns == 0 || fp.mtime_ns == 0 {
            return Ok(None);
        }
        if !fp
            .ctime_ns
            .checked_add(FAST_PATH_MARGIN_NS)
            .is_some_and(|threshold| threshold < cached.observed_ns)
        {
            return Ok(None);
        }
        let (parent, name) = split_last(path);
        let Some(name_os) = os_name(name) else {
            return Ok(None);
        };
        let root = self.repo.root();
        let parent_fd = match self.dir_cache.resolve(root, parent)? {
            DirLookup::Dir(fd) => fd,
            _ => return Ok(None),
        };
        let Ok(st) = statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) else {
            return Ok(None);
        };
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
            return Ok(None);
        }
        if FileFingerprint::from_stat(&st) != fp {
            return Ok(None);
        }
        note_recheck_hit();
        Ok(Some(cached.disk))
    }

    /// Just before `path` is replaced or removed: verifies the disk entry
    /// again, and rescues in its own Operation anything that changed since the
    /// pre-pass and isn't stored (Requirement 9.4). On Unix, non-racy regular
    /// files whose `statat` fingerprint `(dev, ino, size, mtime_ns, ctime_ns,
    /// mode)` matches Step 3 reuse the Step 3 read; all other cases force a
    /// full read and hash. `None` when what is there now can't be stored, so
    /// it must not be touched. `retrying` is true after a backoff wait
    /// following a busy error, where the fault point already fired.
    fn recheck_attempt(&mut self, path: &[u8], retrying: bool) -> Result<Option<Disk>, CliError> {
        if !retrying {
            fault::hit(Point::BeforeReplace(path.to_vec()))?;
            #[cfg(unix)]
            if let Some(disk) = self.try_reuse_prepass(path)? {
                return Ok(Some(disk));
            }
        }
        let disk = self.inspect(path, true)?;
        match &disk {
            Disk::File { content, .. } | Disk::Link { content, .. } => {
                let Some(id) = content.clone() else {
                    return Ok(None);
                };
                if !self.is_stored(path, &id) {
                    let entry = self.disk_entry(path, &disk);
                    self.rescue(entry.map(|e| (path.to_vec(), e)).into_iter().collect())?;
                }
                self.known.insert(path.to_vec(), id);
                Ok(Some(disk))
            }
            Disk::Other(_) => Ok(None),
            _ => Ok(Some(disk)),
        }
    }

    fn path_done(&mut self) -> Result<(), CliError> {
        self.done = self.done.saturating_add(1);
        fault::hit(Point::PathDone(self.done))
    }

    /// Removes the records at, below and (leaf records) above `path`.
    fn drop_record(&mut self, path: &[u8]) {
        drop_records(&mut self.next.records, path);
    }

    /// Like [`drop_record`], but keeps records above or below `path` matching
    /// `keep` so a blocked file-directory replacement retains both sides across
    /// initial checkout and failed retries.
    fn drop_record_keeping(&mut self, path: &[u8], keep: impl Fn(&WcRecord) -> bool) {
        drop_records_keeping(&mut self.next.records, path, keep);
    }

    /// Records `state` at `path`, with the disk's size and modification time.
    fn set_record(&mut self, path: &[u8], state: PathState) {
        let (size, mtime) = if matches!(&state, PathState::Unmaterialized { .. }) {
            (0, 0)
        } else {
            #[cfg(unix)]
            {
                let (parent, name) = split_last(path);
                let root = self.repo.root();
                match os_name(name) {
                    Some(name_os) => match self.dir_cache.resolve(root, parent) {
                        Ok(DirLookup::Dir(parent_fd)) => {
                            match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                                Ok(st) => {
                                    (u64::try_from(st.st_size).unwrap_or(0), stat_mtime_ns(&st))
                                }
                                Err(_) => (0, 0),
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        Ok(DirLookup::SearchOnly) => abs_path(root, path)
                            .and_then(|a| fs::symlink_metadata(a).ok())
                            .map_or((0, 0), |m| (m.len(), mtime_ns(&m))),
                        _ => (0, 0),
                    },
                    None => (0, 0),
                }
            }
            #[cfg(not(unix))]
            {
                abs_path(self.root(), path)
                    .and_then(|a| fs::symlink_metadata(a).ok())
                    .map_or((0, 0), |m| (m.len(), mtime_ns(&m)))
            }
        };
        match &state {
            PathState::Unmaterialized { .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Pending { wanted: None, .. })
            }),
            PathState::Pending { wanted: None, .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Unmaterialized { .. })
            }),
            _ => self.drop_record(path),
        }
        self.next.records.insert(
            path.to_vec(),
            WcRecord {
                state,
                size,
                mtime_ns: mtime,
            },
        );
    }

    fn unmat(&mut self, path: &[u8], entry: &Entry, reason: &[u8]) {
        self.set_record(
            path,
            PathState::Unmaterialized {
                entry: entry.clone(),
                reason: reason.to_vec(),
            },
        );
        self.report.unmaterialized.push(path.to_vec());
    }

    /// Leaves `path` for the following Snapshot, which re-reads it.
    fn leave(&mut self, path: &[u8]) {
        if let Some(r) = self.next.records.get_mut(path) {
            r.mtime_ns = 0;
        }
        self.report.left.push(path.to_vec());
    }

    /// Makes `path` a Pending_Path (Requirements 9.5, 9.11). Without a stored
    /// content for what is there, it stays as it is for the next Snapshot.
    fn pending(&mut self, path: &[u8], wanted: Option<&Entry>, reason: &[u8]) {
        let Some(disk) = self.known.get(path).cloned() else {
            match wanted {
                Some(e) => self.unmat(path, e, reason),
                None => self.leave(path),
            }
            return;
        };
        self.set_record(
            path,
            PathState::Pending {
                wanted: wanted.cloned(),
                disk,
                reason: reason.to_vec(),
            },
        );
        self.report.pending.push(path.to_vec());
    }

    /// The record a path gets when the disk holds its target entry `e`.
    fn done_state(&self, e: &Entry, disk: &Disk) -> Result<PathState, CliError> {
        Ok(match e.kind {
            EntryKind::Conflict => PathState::ConflictWritten {
                conflict: e.target.clone(),
                written: self.conflict_content(&e.target)?.map(|(id, _)| id),
            },
            EntryKind::Symlink if matches!(disk, Disk::File { .. }) => PathState::SymlinkAsFile {
                target: e.target.clone(),
            },
            _ => PathState::Normal(e.clone()),
        })
    }

    /// Removes a non-directory entry (or Windows directory link) at `path`
    /// without following symlinks, routing through the verified parent FD on
    /// Unix.
    fn unlink_entry(&mut self, path: &[u8], abs: &Path, dir_link: bool) -> io::Result<()> {
        #[cfg(unix)]
        {
            let _ = dir_link;
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    unlinkat(parent_fd, name_os, AtFlags::empty()).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => remove_entry(abs, false),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => remove_entry(abs, false),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            remove_entry(abs, dir_link)
        }
    }

    /// Removes an empty real directory at `path` without following symlinks,
    /// routing through the verified parent FD on Unix.
    fn rmdir_entry(&mut self, path: &[u8], abs: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    unlinkat(parent_fd, name_os, AtFlags::REMOVEDIR).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => fs::remove_dir(abs),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => fs::remove_dir(abs),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            fs::remove_dir(abs)
        }
    }

    /// Prunes an empty real directory at `dir` if it exists, matches exact
    /// disk casing, and is empty. Invalidates cached directory state on
    /// removal.
    fn remove_empty_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        let Some(abs) = abs_path(self.root(), dir) else {
            return Ok(false);
        };
        if !matches!(self.inspect(dir, false)?, Disk::Dir(_)) {
            return Ok(false);
        }
        if self.actual_disk_path(dir)?.is_some() {
            return Ok(false);
        }
        if self.rmdir_entry(dir, &abs).is_ok() {
            self.dir_cache.invalidate(dir);
            #[cfg(unix)]
            self.prepass_files.remove(dir);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes a file or link the source Tree had at `path` (Requirement 9.12).
    fn remove(&mut self, path: &[u8]) -> Result<(), CliError> {
        let Some(abs) = abs_path(self.root(), path) else {
            self.next.records.remove(path);
            return Ok(());
        };
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(disk) = self.recheck_attempt(path, retrying)? else {
                self.leave(path);
                return Ok(());
            };
            if !disk.is_absent() && self.actual_disk_path(path)?.is_some() {
                self.next.records.remove(path);
                return Ok(());
            }
            let (dir_link, readonly) = match &disk {
                Disk::File { stat, .. } => (false, stat.readonly),
                Disk::Link { dir_link, .. } => (*dir_link, false),
                Disk::Other(_) => {
                    self.leave(path);
                    return Ok(());
                }
                _ => {
                    self.next.records.remove(path);
                    return Ok(());
                }
            };
            if readonly {
                self.pending(path, None, state::reason::READ_ONLY);
                return Ok(());
            }
            match self.unlink_entry(path, &abs, dir_link) {
                Ok(()) => {
                    self.dir_cache.invalidate(path);
                    #[cfg(unix)]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    self.next.records.remove(path);
                    self.note_listing(path, false);
                    self.report.removed.push(path.to_vec());
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.dir_cache.invalidate(path);
                    #[cfg(unix)]
                    self.prepass_files.remove(path);
                    self.next.records.remove(path);
                    self.note_listing(path, false);
                    return Ok(());
                }
                Err(e) if is_busy(&e) => {
                    if self.retry {
                        if let Some(&ms) = waits.next() {
                            fault::hit(Point::RetryWait(path.to_vec()))?;
                            wait_for_retry(ms);
                            retrying = true;
                            continue;
                        }
                    }
                    self.pending(path, None, state::reason::IN_USE);
                    return Ok(());
                }
                Err(e) => return Err(io_err(&abs, e)),
            }
        }
    }

    /// Removes the file or link at `path` that is where a directory or a
    /// differently cased name must go, rescuing it first if it isn't
    /// stored. `false` when it can't be removed.
    fn clear_in_the_way(&mut self, path: &[u8]) -> Result<bool, CliError> {
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(false);
        };
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(disk) = self.recheck_attempt(path, retrying)? else {
                return Ok(false);
            };
            let dir_link = match &disk {
                Disk::Absent => return Ok(true),
                Disk::File { stat, .. } if stat.readonly => return Ok(false),
                Disk::File { .. } => false,
                Disk::Link { dir_link, .. } => *dir_link,
                _ => return Ok(false),
            };
            if !self.known.contains_key(path) {
                return Ok(false);
            }
            self.persist_dirty_parent(path)?;
            match self.unlink_entry(path, &abs, dir_link) {
                Ok(()) => {
                    self.dir_cache.invalidate(path);
                    #[cfg(unix)]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    self.next.records.remove(path);
                    self.note_listing(path, false);
                    self.report.removed.push(path.to_vec());
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.dir_cache.invalidate(path);
                    #[cfg(unix)]
                    self.prepass_files.remove(path);
                    self.note_listing(path, false);
                    return Ok(true);
                }
                Err(e) if is_busy(&e) => {
                    if self.retry {
                        if let Some(&ms) = waits.next() {
                            fault::hit(Point::RetryWait(path.to_vec()))?;
                            wait_for_retry(ms);
                            retrying = true;
                            continue;
                        }
                    }
                    return Ok(false);
                }
                Err(e) => return Err(io_err(&abs, e)),
            }
        }
    }

    /// Makes every parent of `path` a real directory (Requirement 9.3):
    /// a missing one is created with `mkdirat`/`create_dir`; anything else is
    /// removed first, as a link and never through it. `Err(reason)` when it
    /// can't.
    fn make_parents(&mut self, path: &[u8]) -> Result<Result<(), Vec<u8>>, CliError> {
        #[cfg(unix)]
        {
            let (parent, _) = split_last(path);
            if parent.is_empty() {
                return Ok(Ok(()));
            }
            let root = self.root().to_path_buf();
            // Fast path: if the full parent chain is already verified and cached,
            // no ancestor syscalls are needed.
            match self.dir_cache.resolve(&root, parent)? {
                DirLookup::Dir(_) => return Ok(Ok(())),
                DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                DirLookup::Absent | DirLookup::Blocked(_) => {}
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => return Ok(Ok(())),
            }

            let ancs: Vec<Vec<u8>> = ancestors(path).map(<[u8]>::to_vec).collect();
            for a in ancs {
                match self.dir_cache.resolve(&root, &a)? {
                    DirLookup::Dir(_) => continue,
                    DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => continue,
                    DirLookup::Blocked(blocker) => {
                        if blocker != a {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                        if !self.clear_in_the_way(&a)? {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                    }
                    DirLookup::Absent => {}
                }
                let Some(abs) = abs_path(&root, &a) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                self.persist_dirty_parent(&a)?;
                let (anc_parent, comp) = split_last(&a);
                let Some(comp_os) = os_name(comp) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                let mk_res = match self.dir_cache.resolve(&root, anc_parent)? {
                    DirLookup::Dir(parent_fd) => mkdirat(
                        parent_fd,
                        comp_os,
                        FsMode::RWXU | FsMode::RWXG | FsMode::RWXO,
                    )
                    .map_err(io::Error::from),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => fs::create_dir(&abs),
                    DirLookup::Unnameable => return Ok(Err(reason_of(Problem::NotUtf8))),
                    DirLookup::Absent | DirLookup::Blocked(_) => {
                        return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                    }
                };
                match mk_res {
                    Ok(()) => {
                        self.note_dirty_parent(&abs);
                        self.note_listing(&a, true);
                        // Cache the newly created directory FD immediately.
                        let _ = self.dir_cache.resolve(&root, &a)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        match self.dir_cache.resolve(&root, &a)? {
                            DirLookup::Dir(_) => {}
                            #[cfg(not(target_os = "linux"))]
                            DirLookup::SearchOnly => {}
                            _ => return Ok(Err(reason::PATH_IN_THE_WAY.to_vec())),
                        }
                    }
                    Err(e) => return Err(io_err(&abs, e)),
                }
            }
            Ok(Ok(()))
        }
        #[cfg(not(unix))]
        {
            let root = self.root().to_path_buf();
            let ancs: Vec<Vec<u8>> = ancestors(path).map(<[u8]>::to_vec).collect();
            for a in ancs {
                if self.dir_cache.is_verified(&a) {
                    continue;
                }
                let Some(abs) = abs_path(&root, &a) else {
                    return Ok(Err(reason_of(Problem::NotUtf8)));
                };
                note_ancestor_lookup();
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir(&m) => {
                        if self.is_alias(&a)? {
                            return Ok(Err(reason_of(Problem::ShortNameAlias)));
                        }
                        self.dir_cache.mark_verified(&a);
                        continue;
                    }
                    Ok(_) => {
                        if !self.clear_in_the_way(&a)? {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err(&abs, e)),
                }
                self.persist_dirty_parent(&a)?;
                match fs::create_dir(&abs) {
                    Ok(()) => {
                        self.dir_cache.mark_verified(&a);
                        self.note_dirty_parent(&abs);
                        self.note_listing(&a, true);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if !fs::symlink_metadata(&abs).is_ok_and(|m| is_real_dir(&m)) {
                            return Ok(Err(reason::PATH_IN_THE_WAY.to_vec()));
                        }
                        self.dir_cache.mark_verified(&a);
                    }
                    Err(e) => return Err(io_err(&abs, e)),
                }
            }
            Ok(Ok(()))
        }
    }

    /// Stages `bytes` into a temporary file next to `abs` without calling
    /// `sync_all()` yet, returning the temporary path and open `File` handle
    /// so the caller can flush a batch concurrently before renaming
    /// (Requirements 9.2, 9.9). Removes the temporary file if staging fails.
    fn stage_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
    ) -> io::Result<(PathBuf, File)> {
        let temp = self.temp_path(abs);
        #[cfg(unix)]
        {
            let (parent, _) = split_last(path);
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            let opened = match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    let create_res = openat(
                        parent_fd,
                        temp_name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                        FsMode::RUSR
                            | FsMode::WUSR
                            | FsMode::RGRP
                            | FsMode::WGRP
                            | FsMode::ROTH
                            | FsMode::WOTH,
                    )
                    .map_err(io::Error::from)
                    .and_then(|fd| {
                        let mut f = File::from(fd);
                        f.write_all(bytes)?;
                        if exec {
                            set_exec(&f, true)?;
                        }
                        Ok(f)
                    });
                    if create_res.is_err() {
                        let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                    }
                    create_res
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => {
                    let result = File::create_new(&temp).and_then(|mut f| {
                        f.write_all(bytes)?;
                        set_exec(&f, exec)?;
                        Ok(f)
                    });
                    if result.is_err() {
                        let _ = fs::remove_file(&temp);
                    }
                    result
                }
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => Err(io::Error::other("failed to resolve parent directory")),
            };
            opened.map(|file| (temp, file))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            let result = File::create_new(&temp).and_then(|mut f| {
                f.write_all(bytes)?;
                set_exec(&f, exec)?;
                Ok(f)
            });
            match result {
                Ok(file) => Ok((temp, file)),
                Err(e) => {
                    let _ = fs::remove_file(&temp);
                    Err(e)
                }
            }
        }
    }

    #[cfg(not(unix))]
    fn stage_file_synced(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
    ) -> io::Result<PathBuf> {
        let (temp, file) = self.stage_file(path, abs, bytes, exec)?;
        let res = file.sync_all();
        drop(file);
        if let Err(e) = res {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        Ok(temp)
    }

    /// Whether the link at `path` with target text `target` names a
    /// directory of the target Tree.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn link_names_dir(&mut self, path: &[u8], target: &[u8]) -> bool {
        if target.first().is_some_and(|b| matches!(b, b'/' | b'\\')) || target.contains(&b':') {
            return false;
        }
        let (parent, _) = split_last(path);
        let mut parts: Vec<&[u8]> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split(|&b| b == b'/').collect()
        };
        for c in target.split(|&b| b == b'/' || b == b'\\') {
            match c {
                b"" | b"." => {}
                b".." => {
                    if parts.pop().is_none() {
                        return false;
                    }
                }
                c => parts.push(c),
            }
        }
        if parts.is_empty() {
            // The working-copy root itself (escapes were rejected above).
            return !target.is_empty();
        }
        let want = parts.join(&b'/');
        if self.has_materialized_to_dir(&want).unwrap_or(false) {
            return true;
        }
        self.folding.any()
            && self
                .cache
                .has_folded_descendant_not_under(
                    &self.to_root,
                    &parts,
                    EmptyDirs::Omit,
                    &self.to_unmat,
                    self.folding,
                )
                .unwrap_or(false)
    }

    /// Stages a symlink at a temporary path next to `abs` holding `target`.
    /// Returns `(temp_path, is_dir_link, fell_back_to_plain_file)`
    /// (Requirement 10.5).
    #[cfg(unix)]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
    ) -> io::Result<(PathBuf, bool, bool)> {
        use std::os::unix::ffi::OsStrExt;
        let temp = self.temp_path(abs);
        let temp_name = temp
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
        let (parent, _) = split_last(path);
        let root = self.repo.root();
        let res = match self.dir_cache.resolve(root, parent) {
            Ok(DirLookup::Dir(parent_fd)) => {
                let r = symlinkat(OsStr::from_bytes(target), parent_fd, temp_name)
                    .map_err(io::Error::from);
                if r.is_err() {
                    let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                }
                r
            }
            Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
            }
            #[cfg(not(target_os = "linux"))]
            Ok(DirLookup::SearchOnly) => {
                let r = std::os::unix::fs::symlink(OsStr::from_bytes(target), &temp);
                if r.is_err() {
                    let _ = fs::remove_file(&temp);
                }
                r
            }
            Err(CliError::Io { source, .. }) => Err(source),
            Err(_) => Err(io::Error::other("failed to resolve parent directory")),
        };
        res?;
        Ok((temp, false, false))
    }

    #[cfg(windows)]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
    ) -> io::Result<(PathBuf, bool, bool)> {
        let Ok(text) = std::str::from_utf8(target) else {
            let temp = self.stage_file_synced(path, abs, target, false)?;
            return Ok((temp, false, true));
        };
        let is_dir = self.link_names_dir(path, target);
        let temp = self.temp_path(abs);
        let made = if is_dir {
            std::os::windows::fs::symlink_dir(text, &temp)
        } else {
            std::os::windows::fs::symlink_file(text, &temp)
        };
        match made {
            Ok(()) => Ok((temp, is_dir, false)),
            Err(e) if no_link_privilege(&e) => {
                let temp = self.stage_file_synced(path, abs, target, false)?;
                Ok((temp, false, true))
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
    ) -> io::Result<(PathBuf, bool, bool)> {
        let temp = self.stage_file_synced(path, abs, target, false)?;
        Ok((temp, false, true))
    }

    /// Removes abandoned temporary files/links owned by this checkout's
    /// marker nonce before recovery runs. `staging` holds the parents of the
    /// write plan's paths, the only directories a write stages into: a
    /// directory there that can't be read fails recovery. The root and the
    /// other target directories are cleaned as far as they can be read.
    fn cleanup_abandoned_temps(
        &mut self,
        nonce: &str,
        staging: &BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tag = format!(".sor-tmp-{nonce}-");
        let root = self.root().to_path_buf();
        let to_dirs =
            self.cache
                .collect_dirs_not_under(&self.to_root, EmptyDirs::Omit, &self.to_unmat)?;
        let dirs: BTreeSet<Vec<u8>> = std::iter::once(Vec::new())
            .chain(to_dirs)
            .chain(staging.iter().cloned())
            .collect();
        'dirs: for dir in dirs {
            let strict = staging.contains(&dir);
            let mut cur = root.to_path_buf();
            if !dir.is_empty() {
                for comp in dir.split(|&b| b == b'/') {
                    let Some(os) = os_name(comp) else {
                        continue 'dirs;
                    };
                    cur.push(os);
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if is_real_dir(&m) => {}
                        Ok(_) => continue 'dirs,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            continue 'dirs;
                        }
                        Err(e) if strict => return Err(io_err(&cur, e)),
                        Err(_) => continue 'dirs,
                    }
                }
            }
            let rd = match fs::read_dir(&cur) {
                Ok(rd) => rd,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(e) if strict => return Err(io_err(&cur, e)),
                Err(_) => continue,
            };
            for entry in rd {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) if strict => return Err(io_err(&cur, e)),
                    Err(_) => continue 'dirs,
                };
                let name = entry.file_name();
                let lossy = name.to_string_lossy();
                let Some((prefix, seq)) = lossy.rsplit_once(&tag) else {
                    continue;
                };
                if !prefix.starts_with('.')
                    || seq.is_empty()
                    || !seq.bytes().all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                let entry_path = entry.path();
                if let Ok(m) = fs::symlink_metadata(&entry_path) {
                    if !is_real_dir(&m) {
                        let _ = remove_entry(&entry_path, is_dir_link(&m));
                    }
                }
            }
        }
        Ok(())
    }

    /// Stages a regular file, retrying once after invalidating cached ancestors
    /// and recreating missing parents if an external process removed an empty
    /// parent directory after planning.
    fn stage_file_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
    ) -> Result<Result<(PathBuf, File), PreparedWrite>, CliError> {
        match self.stage_file(path, abs, bytes, exec) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.dir_cache.invalidate(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_file(path, abs, bytes, exec) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(io_err(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(io_err(abs, err)),
        }
    }

    /// Stages a symlink, retrying once after invalidating cached ancestors if
    /// an external process removed an empty parent directory after planning.
    fn stage_link_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
    ) -> Result<Result<(PathBuf, bool, bool), PreparedWrite>, CliError> {
        match self.stage_link(path, abs, bytes) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.dir_cache.invalidate(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_link(path, abs, bytes) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(io_err(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(io_err(abs, err)),
        }
    }

    /// Prepares (stages) the target entry `e` at `path` on the main thread
    /// without calling `File::sync_all()` yet.
    fn stage_write(&mut self, path: &[u8], e: &Entry) -> Result<PreparedWrite, CliError> {
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            return Ok(PreparedWrite::Unmat(REPOSITORY_ALIAS.to_vec()));
        }
        if let Err(r) = self.make_parents(path)? {
            return Ok(PreparedWrite::Unmat(r));
        }
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
        };

        match e.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(self.store(), &e.target)?;
                let (temp, file) = match self.stage_file_recreating_parents(
                    path,
                    &abs,
                    &bytes,
                    e.kind == EntryKind::Executable,
                )? {
                    Ok(staged) => staged,
                    Err(early) => return Ok(early),
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link: false,
                        state: PathState::Normal(e.clone()),
                    },
                    pending_sync: Some(file),
                })
            }
            EntryKind::Symlink => {
                let bytes = read_file(self.store(), &e.target)?;
                if cfg!(windows) && std::str::from_utf8(&bytes).is_err() {
                    return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
                }
                let (temp, dir_link, as_file) =
                    match self.stage_link_recreating_parents(path, &abs, &bytes)? {
                        Ok(v) => v,
                        Err(early) => return Ok(early),
                    };
                let state = if as_file {
                    PathState::SymlinkAsFile {
                        target: e.target.clone(),
                    }
                } else {
                    PathState::Normal(e.clone())
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link,
                        state,
                    },
                    pending_sync: None,
                })
            }
            EntryKind::Conflict => match self.conflict_content(&e.target)? {
                Some((id, bytes)) => {
                    let (temp, file) =
                        match self.stage_file_recreating_parents(path, &abs, &bytes, false)? {
                            Ok(staged) => staged,
                            Err(early) => return Ok(early),
                        };
                    Ok(PreparedWrite::Staged {
                        abs,
                        staged: Staged::Temp {
                            temp,
                            dir_link: false,
                            state: PathState::ConflictWritten {
                                conflict: e.target.clone(),
                                written: Some(id),
                            },
                        },
                        pending_sync: Some(file),
                    })
                }
                None => Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Absent {
                        state: PathState::ConflictWritten {
                            conflict: e.target.clone(),
                            written: None,
                        },
                    },
                    pending_sync: None,
                }),
            },
            EntryKind::Submodule => Ok(PreparedWrite::Unmat(
                state::reason::UNSUPPORTED_KIND.to_vec(),
            )),
            EntryKind::Directory => Ok(PreparedWrite::Unmat(state::reason::KIND_MISMATCH.to_vec())),
        }
    }

    /// Renames a staged temporary file into `path` within the same verified
    /// parent directory on Unix, or via `fs::rename` on non-Unix.
    fn rename_staged_into_place(&mut self, path: &[u8], temp: &Path, abs: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    renameat(parent_fd, temp_name, parent_fd, name_os).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => fs::rename(temp, abs),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => fs::rename(temp, abs),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            fs::rename(temp, abs)
        }
    }

    /// Commits a previously staged (and already synced) write on the main thread
    /// in deterministic order.
    fn commit_prepared_write(
        &mut self,
        path: &[u8],
        e: &Entry,
        prepared: PreparedWrite,
    ) -> Result<(), CliError> {
        let (abs, staged) = match prepared {
            PreparedWrite::Skip => return Ok(()),
            PreparedWrite::Leave => {
                self.leave(path);
                return Ok(());
            }
            PreparedWrite::Unmat(why) => {
                self.unmat(path, e, &why);
                return Ok(());
            }
            PreparedWrite::Pending(why) => {
                self.pending(path, Some(e), why);
                return Ok(());
            }
            PreparedWrite::Staged {
                abs,
                staged,
                pending_sync,
            } => {
                debug_assert!(pending_sync.is_none(), "staged file must be synced first");
                (abs, staged)
            }
        };

        if matches!(staged, Staged::Temp { .. }) {
            // Preserve `Point::TempCreated` crash semantics: if this hook stops
            // the checkout, this item's synced temp file remains on disk as an
            // abandoned temp for recovery while any remaining items in the
            // batch are cleaned up by the caller's `BatchGuard`.
            fault::hit(Point::TempCreated(path.to_vec()))?;
        }

        let mut staged_guard = StagedGuard(Some(staged));
        let mut waits = BACKOFF_MS.iter();
        let mut retrying = false;
        loop {
            let Some(mut disk) = self.recheck_attempt(path, retrying)? else {
                staged_guard.cleanup();
                self.leave(path);
                return Ok(());
            };
            // Another spelling with the same fold key answers on a disk that
            // folds names. Only that very entry is cleared: a distinct sibling
            // the disk keeps apart (NTFS keeps NFC and NFD apart) stays.
            if self.folding.any() && !disk.is_absent() {
                if let Some(other) = self.other_alias_of(path, &abs)? {
                    if !self.clear_in_the_way(&other)? {
                        staged_guard.cleanup();
                        self.unmat(path, e, reason::PATH_IN_THE_WAY);
                        return Ok(());
                    }
                    disk = self.inspect(path, false)?;
                }
            }
            match &disk {
                Disk::Alias => {
                    staged_guard.cleanup();
                    self.unmat(path, e, &reason_of(Problem::ShortNameAlias));
                    return Ok(());
                }
                Disk::Blocked(_) => {
                    staged_guard.cleanup();
                    self.unmat(path, e, reason::PATH_IN_THE_WAY);
                    return Ok(());
                }
                Disk::Dir(_) => {
                    // An empty directory holds nothing to lose; one with ignored or
                    // untracked files stays (Requirement 9.12).
                    if self.rmdir_entry(path, &abs).is_err() {
                        staged_guard.cleanup();
                        self.unmat(path, e, reason::DIRECTORY_IN_THE_WAY);
                        return Ok(());
                    }
                    self.dir_cache.invalidate(path);
                    self.note_dirty_parent(&abs);
                }
                Disk::Other(_) => {
                    staged_guard.cleanup();
                    self.leave(path);
                    return Ok(());
                }
                Disk::File { stat, .. } if stat.readonly => {
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::READ_ONLY);
                    return Ok(());
                }
                Disk::Link { dir_link: true, .. } => {
                    // rename can't replace a directory link; remove the link first.
                    if !self.clear_in_the_way(path)? {
                        staged_guard.cleanup();
                        self.pending(path, Some(e), state::reason::IN_USE);
                        return Ok(());
                    }
                }
                _ => {}
            }

            let op_res = match staged_guard.0.as_ref() {
                Some(Staged::Temp { temp, .. }) => self.rename_staged_into_place(path, temp, &abs),
                Some(Staged::Absent { .. }) => match &disk {
                    Disk::File { .. } | Disk::Link { .. } => {
                        let dir_link = matches!(disk, Disk::Link { dir_link: true, .. });
                        self.unlink_entry(path, &abs, dir_link)
                    }
                    _ => Ok(()),
                },
                None => Ok(()),
            };
            match op_res {
                Ok(()) => {
                    #[cfg(unix)]
                    self.prepass_files.remove(path);
                    self.note_dirty_parent(&abs);
                    if let Some(staged) = staged_guard.0.take() {
                        let (st, present) = match staged {
                            Staged::Temp { state, .. } => (state, true),
                            Staged::Absent { state } => (state, false),
                        };
                        self.set_record(path, st);
                        self.note_listing(path, present);
                        self.report.written.push(path.to_vec());
                    }
                    return Ok(());
                }
                Err(err) if is_busy(&err) => {
                    if self.retry {
                        if let Some(&ms) = waits.next() {
                            fault::hit(Point::RetryWait(path.to_vec()))?;
                            wait_for_retry(ms);
                            retrying = true;
                            continue;
                        }
                    }
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::IN_USE);
                    return Ok(());
                }
                Err(err) => {
                    staged_guard.cleanup();
                    return Err(io_err(&abs, err));
                }
            }
        }
    }

    /// Writes the target entry `e` at `path` (design.md, "CLI: checkout",
    /// step 4).
    fn write(&mut self, path: &[u8], e: &Entry) -> Result<(), CliError> {
        let mut prepared = self.stage_write(path, e)?;
        if let PreparedWrite::Staged {
            abs,
            staged,
            pending_sync,
        } = &mut prepared
        {
            if let Some(file) = pending_sync.take() {
                let res = file.sync_all();
                drop(file);
                if let Err(err) = res {
                    staged.cleanup();
                    return Err(io_err(abs, err));
                }
            }
        }
        self.commit_prepared_write(path, e, prepared)
    }

    /// Stages a bounded batch of same-depth writes on the main thread, runs
    /// `File::sync_all()` concurrently across the batch, and commits each item
    /// in deterministic order on the main thread. Any early error cleans up all
    /// remaining staged temporary files in the batch.
    fn write_batch(
        &mut self,
        batch: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<(), CliError> {
        let mut guard = BatchGuard(VecDeque::with_capacity(batch.len()));
        let mut pending_syncs: Vec<(usize, PathBuf, File)> = Vec::new();

        for (idx, (path, e)) in batch.iter().enumerate() {
            let mut prepared = match actions.get(path) {
                Some(Action::Proceed) => self.stage_write(path, e)?,
                Some(Action::Left) => PreparedWrite::Leave,
                _ => PreparedWrite::Skip,
            };
            if let PreparedWrite::Staged {
                abs, pending_sync, ..
            } = &mut prepared
            {
                if let Some(file) = pending_sync.take() {
                    pending_syncs.push((idx, abs.clone(), file));
                }
            }
            guard.0.push_back(prepared);
        }

        sync_staged_files(pending_syncs)?;

        for (path, e) in batch {
            if let Some(prepared) = guard.0.pop_front() {
                self.commit_prepared_write(path, e, prepared)?;
            }
            self.path_done()?;
        }
        Ok(())
    }
    /// Checks whether `rel` (`b""` for the working-copy root) is currently a
    /// real directory on disk, reusing `dir_cache`.
    fn is_real_dir_cached(&mut self, rel: &[u8]) -> Result<bool, CliError> {
        if rel.is_empty() {
            return Ok(true);
        }
        #[cfg(unix)]
        {
            let root = self.repo.root();
            match self.dir_cache.resolve(root, rel)? {
                DirLookup::Dir(_) => Ok(true),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => Ok(true),
                DirLookup::Unnameable | DirLookup::Absent | DirLookup::Blocked(_) => Ok(false),
            }
        }
        #[cfg(not(unix))]
        {
            if self.dir_cache.is_verified(rel) {
                return Ok(true);
            }
            let root = self.root().to_path_buf();
            for anc in ancestors(rel).chain(std::iter::once(rel)) {
                if self.dir_cache.is_verified(anc) {
                    continue;
                }
                let Some(abs) = abs_path(&root, anc) else {
                    return Ok(false);
                };
                note_ancestor_lookup();
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir(&m) => {
                        if self.is_alias(anc)? {
                            return Ok(false);
                        }
                        self.dir_cache.mark_verified(anc);
                    }
                    Ok(_) => return Ok(false),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Ok(false);
                    }
                    Err(e) => return Err(io_err(&abs, e)),
                }
            }
            Ok(true)
        }
    }

    /// Working-copy relative parent directories that Step 4 may modify:
    /// immediate parents of planned removals, existing empty-dir prunes, and
    /// planned writes, plus parents of write ancestors that do not currently
    /// exist as real directories on disk. Deduplicates ancestor checks across
    /// sibling writes and reuses `dir_cache`.
    fn planned_dirty_dirs(
        &mut self,
        removals: &[Vec<u8>],
        empty_dirs: &[Vec<u8>],
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<BTreeSet<Vec<u8>>, CliError> {
        let mut dirs = BTreeSet::new();
        for path in removals {
            if actions.get(path) == Some(&Action::Proceed) {
                dirs.insert(split_last(path).0.to_vec());
            }
        }
        for dir in empty_dirs {
            if self.is_real_dir_cached(dir)? {
                dirs.insert(split_last(dir).0.to_vec());
            }
        }
        // Cache ancestor existence per unique ancestor path across all writes
        // so sibling files check each shared parent at most once.
        let mut checked: HashMap<&[u8], bool> = HashMap::new();
        for (path, _) in writes {
            if actions.get(path) != Some(&Action::Proceed) {
                continue;
            }
            if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
                continue;
            }
            dirs.insert(split_last(path).0.to_vec());
            let mut ancestor_missing = false;
            for anc in ancestors(path) {
                if ancestor_missing {
                    dirs.insert(split_last(anc).0.to_vec());
                    continue;
                }
                let is_dir = if let Some(&cached) = checked.get(anc) {
                    cached
                } else {
                    let exists = self.is_real_dir_cached(anc)?;
                    checked.insert(anc, exists);
                    exists
                };
                if !is_dir {
                    ancestor_missing = true;
                    dirs.insert(split_last(anc).0.to_vec());
                }
            }
        }
        Ok(dirs)
    }
}

enum Staged {
    Temp {
        temp: PathBuf,
        dir_link: bool,
        state: PathState,
    },
    Absent {
        state: PathState,
    },
}

impl Staged {
    fn cleanup(&self) {
        if let Self::Temp { temp, dir_link, .. } = self {
            let _ = remove_entry(temp, *dir_link);
        }
    }
}

struct StagedGuard(Option<Staged>);

impl StagedGuard {
    fn cleanup(&mut self) {
        if let Some(staged) = self.0.take() {
            staged.cleanup();
        }
    }
}

impl Drop for StagedGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

enum PreparedWrite {
    Skip,
    Leave,
    Unmat(Vec<u8>),
    Pending(&'static [u8]),
    Staged {
        abs: PathBuf,
        staged: Staged,
        pending_sync: Option<File>,
    },
}

impl PreparedWrite {
    fn cleanup(&mut self) {
        if let Self::Staged {
            staged,
            pending_sync,
            ..
        } = self
        {
            drop(pending_sync.take());
            staged.cleanup();
        }
    }
}

struct BatchGuard(VecDeque<PreparedWrite>);

impl Drop for BatchGuard {
    fn drop(&mut self) {
        for item in &mut self.0 {
            item.cleanup();
        }
    }
}

/// Flushes a batch of staged temporary files concurrently using a bounded
/// `std::thread::scope` worker pool, closing each handle as its sync completes.
fn sync_staged_files(mut pending: Vec<(usize, PathBuf, File)>) -> Result<(), CliError> {
    if pending.is_empty() {
        return Ok(());
    }
    if pending.len() == 1 {
        if let Some((_, abs, file)) = pending.pop() {
            let res = file.sync_all();
            drop(file);
            return res.map_err(|err| io_err(&abs, err));
        }
        return Ok(());
    }
    pending.reverse();
    let workers = pending.len().min(SYNC_WORKERS);
    let queue = Mutex::new(pending);
    let first_err: Mutex<Option<(usize, PathBuf, io::Error)>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                {
                    break;
                }
                let item = queue.lock().unwrap_or_else(|e| e.into_inner()).pop();
                let Some((idx, abs, file)) = item else {
                    break;
                };
                let res = file.sync_all();
                drop(file);
                if let Err(err) = res {
                    let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.as_ref().is_none_or(|(prev, _, _)| idx < *prev) {
                        *guard = Some((idx, abs, err));
                    }
                    break;
                }
            });
        }
    });
    drop(queue);
    if let Some((_, abs, err)) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(io_err(&abs, err));
    }
    Ok(())
}

/// The Rescue_Revisions' parent: the Working_Copy_Change's Revision before
/// the command's Operation (the last one that isn't a rescue).
fn rescue_parent(store: &dyn ObjectStore, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(KernelError::InvalidParams(
            "checkout needs the init operation first",
        ))?;
    let view = op.input_view.as_ref().unwrap_or(&op.output_view);
    Ok(View::decode(&store.get(view)?)
        .map_err(KernelError::from)?
        .working_copy)
}

fn run(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    from: &ObjectId,
    to: &ObjectId,
    mode: Mode,
    mut marker: Option<Marker>,
) -> Result<CheckoutReport, CliError> {
    let marker_nonce = marker.as_ref().and_then(|m| m.nonce.clone());
    let store = repo.store();
    let old = WcState::load(repo)?;
    let prior_unmat: BTreeSet<Vec<u8>> = old
        .records
        .iter()
        .filter(|(_, r)| matches!(r.state, PathState::Unmaterialized { .. }))
        .map(|(p, _)| p.clone())
        .collect();
    let parent = rescue_parent(store, idx)?;
    let mut cache = TreeCache::new(store);
    let to_root = cache.load(to)?;
    let from_root = cache.load(from)?;
    let mut plan = Plan::default();
    plan_tree(
        &mut cache,
        &to_root,
        Some(&from_root),
        b"",
        repo.config().name_folding(),
        &prior_unmat,
        false,
        &mut plan,
    )?;
    let diff = cache.diff_trees_with(from, to, EmptyDirs::Omit)?;
    let to_unmat: BTreeSet<Vec<u8>> = plan.unmat.keys().cloned().collect();
    let mut ctx = Ctx::new(
        repo,
        idx,
        signer,
        old,
        parent,
        from,
        to,
        to_unmat,
        cache,
        true,
        marker_nonce.clone(),
    )?;

    // Step 1: the changes. A source leaf goes when the target has another
    // entry there that isn't written (none, or one that can't be), or when
    // it is now at or below an Unmaterialized_Path (such as a new case clash).
    // Whether the source or target Tree has a Submodule_Entry at or above a
    // path, Checkout leaves that whole path to Git (Requirement 11.2).
    let mut removal_candidates: BTreeSet<Vec<u8>> = diff
        .iter()
        .filter(|(_, d)| d.old.is_some())
        .map(|(p, _)| p.clone())
        .collect();
    if !plan.unmat.is_empty() {
        let mut unmat_from = BTreeMap::new();
        for u in plan.unmat.keys() {
            ctx.cache
                .collect_leaves_at_or_below(from, u, EmptyDirs::Omit, &mut unmat_from)?;
        }
        removal_candidates.extend(unmat_from.into_keys());
    }
    let mut removals: Vec<Vec<u8>> = Vec::new();
    for p in removal_candidates {
        let at_sub = ctx
            .cache
            .has_entry_kind_at_or_above(from, &p, EntryKind::Submodule)?
            || ctx
                .cache
                .has_entry_kind_at_or_above(to, &p, EntryKind::Submodule)?;
        if !at_sub && ctx.was_materialized(&p) && !plan.wanted.contains_key(&p) {
            removals.push(p);
        }
    }
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (p, e) in &plan.wanted {
        let at_sub = ctx
            .cache
            .has_entry_kind_at_or_above(from, p, EntryKind::Submodule)?
            || ctx
                .cache
                .has_entry_kind_at_or_above(to, p, EntryKind::Submodule)?;
        if at_sub {
            continue;
        }
        let changed = diff.get(p).is_some_and(|d| d.old.as_ref() != Some(e));
        if changed || !ctx.was_materialized(p) {
            writes.push((p.clone(), e.clone()));
        }
    }
    // The write plan is a function of the Trees and the WC_State saved
    // before the interrupted run, so its parents are where that run staged.
    if mode == Mode::Resume {
        if let Some(nonce) = marker_nonce.as_deref() {
            let staging: BTreeSet<Vec<u8>> = writes
                .iter()
                .map(|(p, _)| split_last(p).0.to_vec())
                .collect();
            ctx.cleanup_abandoned_temps(nonce, &staging)?;
        }
    }
    removals.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));
    writes.sort_by(|a, b| depth(&a.0).cmp(&depth(&b.0)).then_with(|| a.0.cmp(&b.0)));
    let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
    for d in dirs_of(removals.iter()) {
        if !ctx.has_materialized_to_dir(&d)? {
            empty_dirs.push(d);
        }
    }
    empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));

    // Step 3: the rescue pre-pass.
    let mut actions: HashMap<Vec<u8>, Action> = HashMap::new();
    let mut rescue = Vec::new();
    let mut looked: HashSet<Vec<u8>> = HashSet::new();
    let changes = removals
        .iter()
        .map(|p| (p, None))
        .chain(writes.iter().map(|(p, e)| (p, Some(e))));
    for (path, want) in changes {
        let disk = ctx.inspect(path, true)?;
        let other_case_path = if !disk.is_absent() {
            ctx.actual_disk_path(path)?
        } else {
            None
        };
        let had = if ctx.was_materialized(path) {
            ctx.cache.flat_entry_at_with(from, path, EmptyDirs::Omit)?
        } else {
            None
        };
        let mut action = match (&other_case_path, want) {
            // A differently-cased entry on disk means `path` itself is absent:
            // never delete another spelling on removal.
            (Some(_), None) => Action::Done,
            // A differently-cased entry on disk cannot satisfy a write target.
            (Some(actual), Some(_)) => {
                if mode == Mode::Resume {
                    match actions.get(actual) {
                        Some(Action::Proceed) => Action::Proceed,
                        _ => Action::Left,
                    }
                } else if actions.contains_key(actual) {
                    Action::Proceed
                } else if ctx.prepass_content(actual, &disk, &mut rescue).is_none() {
                    Action::Left
                } else {
                    Action::Proceed
                }
            }
            (None, _) => {
                if ctx.holds(&disk, want, true)? {
                    Action::Done
                } else if (mode == Mode::Resume && !ctx.holds(&disk, had.as_ref(), false)?)
                    || ctx.prepass_content(path, &disk, &mut rescue).is_none()
                {
                    Action::Left
                } else {
                    Action::Proceed
                }
            }
        };
        // In resume mode, propagate a leave decision from a blocking ancestor
        // to dependent writes so recovery never removes an edited or newly
        // created parent file. The blocker is looked up by its on-disk
        // spelling: on a case-insensitive disk `CONFIG` blocks `config/x`.
        if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action) {
            if mode == Mode::Resume {
                let a = ctx.actual_disk_path(a)?.unwrap_or_else(|| a.clone());
                let leave_blocker = match actions.get(&a) {
                    Some(Action::Left) => true,
                    Some(Action::Proceed) => false,
                    _ => {
                        let in_way = ctx.inspect(&a, true)?;
                        let had_a = if ctx.was_materialized(&a) {
                            ctx.cache.flat_entry_at_with(from, &a, EmptyDirs::Omit)?
                        } else {
                            None
                        };
                        !ctx.holds(&in_way, had_a.as_ref(), false)?
                    }
                };
                if leave_blocker {
                    action = Action::Left;
                }
            }
        }
        looked.insert(path.clone());
        if action == Action::Done {
            match want {
                Some(e) => {
                    let st = ctx.done_state(e, &disk)?;
                    ctx.set_record(path, st);
                }
                None => {
                    ctx.next.records.remove(path);
                }
            }
        }
        actions.insert(path.clone(), action);
        // Something that isn't a directory where a directory must go.
        if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action) {
            if looked.insert(a.clone()) {
                let in_way = ctx.inspect(a, true)?;
                // What can't be stored there stays, and the write is refused later.
                let _ = ctx.prepass_content(a, &in_way, &mut rescue);
            }
        }
    }
    ctx.rescue(rescue)?;

    // Persist the parent directories of planned Step 4 mutations before
    // touching the working copy so recovery flushes only directories that may
    // have changed, not unchanged search-only ancestors.
    let planned = ctx.planned_dirty_dirs(&removals, &empty_dirs, &writes, &actions)?;
    if let Some(ref mut m) = marker {
        match &m.dirty {
            MarkerDirty::Legacy if mode == Mode::Resume => {}
            MarkerDirty::Legacy | MarkerDirty::Pending => {
                m.dirty = MarkerDirty::Planned(planned);
                write_marker(repo, m)?;
            }
            MarkerDirty::Planned(existing) => {
                let mut merged = existing.clone();
                merged.extend(planned);
                if merged.len() > existing.len() {
                    m.dirty = MarkerDirty::Planned(merged);
                    write_marker(repo, m)?;
                } else {
                    // The previous attempt may have renamed the planned marker
                    // into place and stopped before syncing `.sor`. Flush `.sor`
                    // before mutating or finalizing on replay so a later power
                    // loss cannot revert the marker to `dirty = pending`.
                    flush_dir(repo.dir())?;
                }
            }
        }
    }
    ctx.marker = marker;

    // Step 4: removals deepest first, then directories, then writes
    // shallowest first.
    for path in &removals {
        match actions.get(path) {
            Some(Action::Proceed) => ctx.remove(path)?,
            Some(Action::Left) => ctx.leave(path),
            _ => {}
        }
        ctx.path_done()?;
    }
    for dir in &empty_dirs {
        if ctx.remove_empty_dir(dir)? {
            if let Some(abs) = abs_path(repo.root(), dir) {
                ctx.note_dirty_parent(&abs);
            }
            ctx.note_listing(dir, false);
        }
    }
    for same_depth in writes.chunk_by(|a, b| depth(&a.0) == depth(&b.0)) {
        for batch in same_depth.chunks(WRITE_BATCH_SIZE) {
            ctx.write_batch(batch, &actions)?;
        }
    }

    // Step 5: WC_State and the marker.
    for (path, (entry, why)) in &plan.unmat {
        ctx.unmat(path, entry, why);
    }
    let left: HashSet<Vec<u8>> = ctx.report.left.iter().cloned().collect();
    let mut prune_candidates: BTreeSet<Vec<u8>> = BTreeSet::new();
    for p in diff
        .keys()
        .chain(prior_unmat.iter())
        .chain(plan.unmat.keys())
    {
        prune_candidates.insert(p.clone());
        for a in ancestors(p) {
            prune_candidates.insert(a.to_vec());
        }
    }
    for p in prune_candidates {
        let Some(r) = ctx.next.records.get(&p) else {
            continue;
        };
        if matches!(r.state, PathState::Pending { .. })
            || left.contains(&p)
            || plan.unmat.contains_key(&p)
        {
            continue;
        }
        let in_to = ctx
            .cache
            .flat_entry_at_with(to, &p, EmptyDirs::Omit)?
            .is_some();
        if !in_to && !ctx.has_materialized_to_dir(&p)? {
            ctx.next.records.remove(&p);
        }
    }
    if mode == Mode::Resume {
        match ctx.marker.take().map(|m| m.dirty) {
            Some(MarkerDirty::Planned(dirs)) => {
                for dir in &dirs {
                    ctx.note_surviving_dir(dir)?;
                }
            }
            Some(MarkerDirty::Legacy) => {
                for path in removals
                    .iter()
                    .chain(empty_dirs.iter())
                    .chain(writes.iter().map(|(p, _)| p))
                {
                    ctx.note_surviving_ancestors(path)?;
                }
            }
            Some(MarkerDirty::Pending) | None => {}
        }
    }
    ctx.flush_dirty_dirs()?;
    ctx.next.save(repo)?;
    remove_marker(repo)?;
    Ok(ctx.report)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests;
