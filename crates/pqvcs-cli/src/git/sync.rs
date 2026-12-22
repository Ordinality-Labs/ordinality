//! Git export transactions and recovery of interrupted exports.
//!
//! `export.rs` plans the Git commits and ref targets; this module owns the
//! crash marker, the compare-and-swap ref transaction, `HEAD`, the index and
//! the git export Operation (design.md export steps 3 to 6). The marker makes
//! every crash window resumable: Git objects and commit records exist before
//! it is written, the Operation is appended only after the state is read back,
//! and the marker is removed only when the export and index update are done.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord, HeadState,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::Attributes;
use super::binary::Git;
use super::config::{self, GitConfig};
use super::convert::{self, AttributeScratch, Smudged};
use super::drift::{branch_for_ref, tag_for_ref};
use super::export::ExportReport;
use super::index::{self, CaptureOutcome, MarkOutcome, PendingReset, ResetOutcome, ResetTarget};
use super::mapping::Mapping;
use super::objects::{parse_tree, CatFile, GitTreeEntry};
use super::refs::{self, GitState, HeadUpdate, RefError, RefUpdate};
use super::MAX_EXPORT_MARKER_BYTES;
use crate::display::escape;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, Repo};
use crate::wc::checkout::RESCUE_DESCRIPTION;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{PathState, WcState};
use crate::wc::tree::TreeBudget;
use crate::CliError;

/// The marker's file name in `.sor/git` (Requirement 13.2).
pub const MARKER: &str = "export-pending";

/// Test-only: overrides each index-lock retry sleep in milliseconds in place of
/// `INDEX_LOCK_BACKOFF_MS` when built with debug assertions or `test-utils`.
#[cfg(any(debug_assertions, feature = "test-utils"))]
pub const INDEX_RETRY_DELAY_ENV: &str = "ORD_TEST_INDEX_RETRY_MS";

#[cfg(any(debug_assertions, feature = "test-utils"))]
fn index_retry_delay_ms(default_ms: u64, var: Option<&str>) -> u64 {
    var.and_then(|v| v.parse().ok()).unwrap_or(default_ms)
}

/// Waits between index-lock retry attempts in production; unit tests invoke
/// the thread-local hook without sleeping so backoff schedules stay intact.
#[cfg(not(test))]
fn wait_for_index_retry(ms: u64) {
    #[cfg(any(debug_assertions, feature = "test-utils"))]
    let ms = index_retry_delay_ms(ms, std::env::var(INDEX_RETRY_DELAY_ENV).ok().as_deref());
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(test)]
type IndexRetryWaitHook = Box<dyn FnMut(u64)>;

#[cfg(test)]
thread_local! {
    static INDEX_RETRY_WAIT_HOOK: std::cell::RefCell<Option<IndexRetryWaitHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn wait_for_index_retry(ms: u64) {
    INDEX_RETRY_WAIT_HOOK.with(|hook| {
        if let Some(callback) = hook.borrow_mut().as_mut() {
            callback(ms);
        }
    });
}

/// The test-only fault-injection hook, in the same style as checkout's.
/// Built only for unit tests and with the `fault-injection` feature, which is
/// off by default.
#[cfg(any(test, feature = "fault-injection"))]
pub mod fault {
    use std::cell::RefCell;

    use pqvcs_kernel::KernelError;

    use crate::error::CliError;

    /// Where the hook is called.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Point {
        /// The export marker was written and flushed.
        MarkerWritten,
        /// The Managed_Ref transaction is about to start.
        BeforeRefsTransaction,
        /// The Managed_Ref transaction committed in Git, before its durability barrier.
        BeforeRefsBarrier,
        /// The Managed_Ref transaction committed, before `HEAD` was written.
        RefsWritten,
        /// `HEAD` was written in Git, before its durability barrier.
        BeforeHeadBarrier,
        /// `HEAD` was written, before the index update.
        HeadWritten,
        /// An index rescue Operation was appended.
        RescueRecorded,
        /// The staged tree was captured, before the index reset.
        IndexCaptured,
        /// The replacement index was written and flushed, before the lock.
        IndexReplacementStaged,
        /// The owned index lock was acquired, before the compare-and-swap.
        IndexLockAcquired,
        /// The replacement index was renamed over `.git/index`, before the
        /// owned lock was removed.
        IndexRenamed,
        /// The index update finished, before the export Operation.
        IndexDone,
        /// The export Operation was appended, before marker removal.
        OperationRecorded,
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

    pub(crate) fn hit(point: Point) -> Result<(), CliError> {
        let stop = HOOK.with(|h| h.borrow_mut().as_mut().is_some_and(|f| f(&point)));
        if stop {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "fault injected",
            )));
        }
        #[cfg(feature = "fault-injection")]
        process::hit(&point)?;
        Ok(())
    }

    pub(crate) fn split_refs_and_head() -> bool {
        let hook_active = HOOK.with(|h| h.borrow().is_some());
        #[cfg(feature = "fault-injection")]
        {
            hook_active || crate::env::var_os(process::FAULT_ENV).is_some()
        }
        #[cfg(not(feature = "fault-injection"))]
        {
            hook_active
        }
    }

    impl Point {
        /// The point's name in [`process::FAULT_ENV`].
        pub fn name(&self) -> &'static str {
            match self {
                Self::MarkerWritten => "marker-written",
                Self::BeforeRefsTransaction => "before-refs-transaction",
                Self::BeforeRefsBarrier => "before-refs-barrier",
                Self::RefsWritten => "refs-written",
                Self::BeforeHeadBarrier => "before-head-barrier",
                Self::HeadWritten => "head-written",
                Self::RescueRecorded => "rescue-recorded",
                Self::IndexCaptured => "index-captured",
                Self::IndexReplacementStaged => "index-replacement-staged",
                Self::IndexLockAcquired => "index-lock-acquired",
                Self::IndexRenamed => "index-renamed",
                Self::IndexDone => "index-done",
                Self::OperationRecorded => "operation-recorded",
            }
        }

        /// The point named `name`, if there is one.
        pub fn from_name(name: &str) -> Option<Self> {
            [
                Self::MarkerWritten,
                Self::BeforeRefsTransaction,
                Self::BeforeRefsBarrier,
                Self::RefsWritten,
                Self::BeforeHeadBarrier,
                Self::HeadWritten,
                Self::RescueRecorded,
                Self::IndexCaptured,
                Self::IndexReplacementStaged,
                Self::IndexLockAcquired,
                Self::IndexRenamed,
                Self::IndexDone,
                Self::OperationRecorded,
            ]
            .into_iter()
            .find(|point| point.name() == name)
        }
    }

    /// Process-level faults for harnesses that drive the `ord` binary
    /// (Experiment 2), so a crash lands at the same code boundary on every
    /// platform without wrapping Git. `ORD_TEST_FAULT=<point>` exits the
    /// process at the first hit of `<point>` with [`FAULT_EXIT`], skipping
    /// every destructor as a crash would; `<point>:pause` instead waits there
    /// until `<point>.release` exists. Either way `<point>.reached` is written
    /// to `ORD_TEST_FAULT_DIR` first.
    #[cfg(feature = "fault-injection")]
    pub mod process {
        use std::fs::File;
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        use pqvcs_kernel::KernelError;

        use super::Point;
        use crate::error::CliError;

        /// Names the point and action.
        pub const FAULT_ENV: &str = "ORD_TEST_FAULT";
        /// The directory for the `.reached` and `.release` files.
        pub const FAULT_DIR_ENV: &str = "ORD_TEST_FAULT_DIR";
        /// The exit status of an injected exit.
        pub const FAULT_EXIT: i32 = 86;
        /// How long a pause waits for its release file.
        pub const PAUSE_LIMIT: Duration = Duration::from_secs(120);

        /// What to do at the point.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Action {
            /// Exit the process.
            Exit,
            /// Wait for the release file, then continue.
            Pause,
        }

        /// Parses a [`FAULT_ENV`] value.
        pub fn parse(spec: &str) -> Option<(Point, Action)> {
            let (name, action) = match spec.split_once(':') {
                None => (spec, Action::Exit),
                Some((name, "pause")) => (name, Action::Pause),
                Some((name, "exit")) => (name, Action::Exit),
                Some(_) => return None,
            };
            Point::from_name(name).map(|point| (point, action))
        }

        static FIRED: AtomicBool = AtomicBool::new(false);

        fn invalid(reason: &'static str) -> CliError {
            CliError::Kernel(KernelError::InvalidParams(reason))
        }

        fn io(path: &Path, source: std::io::Error) -> CliError {
            CliError::Io {
                path: path.to_path_buf(),
                source,
            }
        }

        pub(in crate::git::sync) fn hit(point: &Point) -> Result<(), CliError> {
            let Some(spec) = crate::env::var_os(FAULT_ENV) else {
                return Ok(());
            };
            let (target, action) = spec
                .to_str()
                .and_then(parse)
                .ok_or_else(|| invalid("ORD_TEST_FAULT names no export fault point"))?;
            if target != *point || FIRED.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let dir = crate::env::var_os(FAULT_DIR_ENV)
                .map(PathBuf::from)
                .ok_or_else(|| invalid("ORD_TEST_FAULT needs ORD_TEST_FAULT_DIR"))?;
            let reached = dir.join(format!("{}.reached", point.name()));
            File::create(&reached)
                .and_then(|file| file.sync_all())
                .map_err(|source| io(&reached, source))?;
            match action {
                Action::Exit => {
                    eprintln!("ord: test fault: exiting at {}", point.name());
                    std::process::exit(FAULT_EXIT);
                }
                Action::Pause => {
                    let release = dir.join(format!("{}.release", point.name()));
                    let start = Instant::now();
                    while !release.exists() {
                        if start.elapsed() > PAUSE_LIMIT {
                            return Err(invalid("ORD_TEST_FAULT pause was never released"));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Ok(())
                }
            }
        }
    }
}

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
pub(crate) mod fault {
    use crate::error::CliError;

    #[allow(dead_code)]
    pub(crate) enum Point {
        MarkerWritten,
        BeforeRefsTransaction,
        BeforeRefsBarrier,
        RefsWritten,
        BeforeHeadBarrier,
        HeadWritten,
        RescueRecorded,
        IndexCaptured,
        IndexReplacementStaged,
        IndexLockAcquired,
        IndexRenamed,
        IndexDone,
        OperationRecorded,
    }

    pub(crate) fn hit(_point: Point) -> Result<(), CliError> {
        Ok(())
    }

    pub(crate) const fn split_refs_and_head() -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingStage {
    Capture,
    Reset,
    Mark,
}

impl PendingStage {
    fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Reset => "reset",
            Self::Mark => "mark",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "capture" => Some(Self::Capture),
            "reset" => Some(Self::Reset),
            "mark" => Some(Self::Mark),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingIndex {
    stage: PendingStage,
    target: Option<ResetTarget>,
    sparse: Vec<Vec<u8>>,
    /// The staged tree the capture before a pending reset decided about; the
    /// retry resets only an index that still holds it.
    staged: Option<GitId>,
}

/// A Rescue_Revision the marker names, with the staged Git tree it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MarkerRescue {
    revision: ObjectId,
    /// Missing only in a marker written before `rescue-tree` was recorded.
    staged_tree: Option<GitId>,
}

#[derive(Debug, Clone)]
struct Marker {
    sync: ObjectId,
    from: Option<ObjectId>,
    /// `HEAD` as the export read it before its transaction. Missing only in
    /// a marker written before the observed values were recorded.
    before_head: Option<HeadState>,
    /// The commit `before_head` resolved to before the export transaction
    /// (`Some(None)` when unborn). Missing only in legacy markers.
    before_head_commit: Option<Option<GitId>>,
    /// Each managed ref observed before the export's transaction, plus every
    /// transaction ref absent then as `None`. The map itself is missing only
    /// in a marker written before the observed values were recorded.
    before_refs: Option<BTreeMap<Vec<u8>, Option<GitId>>>,
    index: Option<PendingIndex>,
    rescue: Option<MarkerRescue>,
    /// The Git_Sync_Record of the recorded export Operation: refs and `HEAD`
    /// are done and only index work remains.
    exported: Option<ObjectId>,
    /// The next Operation_Log position when the marker was written. The
    /// export Operation for this marker cannot appear before it.
    operation_cursor: Option<usize>,
}

fn marker_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(MARKER)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store<T: Canonical>(repo: &Repo, object: &T) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

fn render_head(head: &HeadState) -> String {
    match head {
        HeadState::Attached(name) => format!("attached {}", hex::encode(name)),
        HeadState::Unborn(name) => format!("unborn {}", hex::encode(name)),
        HeadState::Detached(id) => format!("detached {}", hex::encode(id.bytes())),
    }
}

fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    let path = marker_path(repo);
    let parent = path
        .parent()
        .ok_or(CliError::GitData("export marker path"))?;
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let mut text = format!("sync = {}\n", marker.sync.render());
    text.push_str(&match &marker.from {
        Some(from) => format!("from = {}\n", from.render()),
        None => "from = none\n".to_owned(),
    });
    if let Some(before_head) = &marker.before_head {
        text.push_str(&format!("before-head = {}\n", render_head(before_head)));
    }
    if let Some(before_head_commit) = &marker.before_head_commit {
        let value = before_head_commit
            .as_ref()
            .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
        text.push_str(&format!("before-head-commit = {value}\n"));
    }
    if let Some(before_refs) = &marker.before_refs {
        for (name, value) in before_refs {
            let value = value
                .as_ref()
                .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
            text.push_str(&format!("before-ref = {} {value}\n", hex::encode(name)));
        }
    }
    if let Some(rescue) = &marker.rescue {
        text.push_str(&format!("rescue = {}\n", rescue.revision.render()));
        if let Some(staged_tree) = &rescue.staged_tree {
            text.push_str(&format!(
                "rescue-tree = {}\n",
                hex::encode(staged_tree.bytes())
            ));
        }
    }
    if let Some(exported) = &marker.exported {
        text.push_str(&format!("exported = {}\n", exported.render()));
    }
    if let Some(operation_cursor) = marker.operation_cursor {
        text.push_str(&format!("operation-cursor = {operation_cursor}\n"));
    }
    if let Some(index) = &marker.index {
        text.push_str("index = pending\n");
        text.push_str(&format!("index-stage = {}\n", index.stage.name()));
        match &index.target {
            Some(ResetTarget::Commit(head)) => {
                text.push_str(&format!("index-head = {}\n", hex::encode(head.bytes())));
            }
            Some(ResetTarget::Empty) => text.push_str("index-head = empty\n"),
            None => {}
        }
        if let Some(staged) = &index.staged {
            text.push_str(&format!("index-staged = {}\n", hex::encode(staged.bytes())));
        }
        for path in &index.sparse {
            text.push_str(&format!("index-sparse = {}\n", hex::encode(path)));
        }
    }

    let temp = parent.join(format!("export-pending.tmp-{}", std::process::id()));
    let written = fs::File::create(&temp).and_then(|mut file| {
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
    });
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    if let Err(source) = fs::rename(&temp, &path) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&path, source));
    }
    flush_dir(parent)
}

fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(&path, e)),
    }
    if let Some(parent) = path.parent() {
        flush_dir(parent)?;
    }
    Ok(())
}

fn parse_object_id(value: &str) -> Result<ObjectId, CliError> {
    ObjectId::parse(value).map_err(|_| CliError::GitData("malformed export marker object ID"))
}

fn parse_git_id(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<GitId, CliError> {
    let bytes =
        hex::decode(value).map_err(|_| CliError::GitData("malformed export marker Git ID"))?;
    GitId::new(format, &bytes).map_err(|_| CliError::GitData("export marker Git ID length"))
}

fn parse_ref_name(value: &str) -> Result<Vec<u8>, CliError> {
    match hex::decode(value) {
        Ok(name) if !name.is_empty() => Ok(name),
        _ => Err(CliError::GitData("malformed export marker ref name")),
    }
}

fn parse_head(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<HeadState, CliError> {
    let malformed = CliError::GitData("malformed export marker HEAD");
    let Some((kind, value)) = value.split_once(' ') else {
        return Err(malformed);
    };
    match kind {
        "attached" => Ok(HeadState::Attached(parse_ref_name(value)?)),
        "unborn" => Ok(HeadState::Unborn(parse_ref_name(value)?)),
        "detached" => Ok(HeadState::Detached(parse_git_id(format, value)?)),
        _ => Err(malformed),
    }
}

fn parse_marker(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Result<Marker, CliError> {
    let path = marker_path(repo);
    let bytes = match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(io_err(&path, io::Error::from(io::ErrorKind::NotFound)));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData(
                ".sor/git/export-pending is not a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData(
                ".sor/git/export-pending exceeds size limit",
            ));
        }
        Err(e) => return Err(io_err(&path, e)),
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| CliError::GitData("export marker is not UTF-8"))?;
    let mut sync = None;
    let mut from = None;
    let mut before_head = None;
    let mut before_head_commit = None;
    let mut before_refs = BTreeMap::new();
    let mut before_refs_seen = false;
    let mut rescue = None;
    let mut rescue_tree = None;
    let mut exported = None;
    let mut operation_cursor = None;
    let mut index = false;
    let mut stage = None;
    let mut head = None;
    let mut staged = None;
    let mut sparse = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(CliError::GitData("malformed export marker line"));
        };
        match key {
            "sync" if sync.is_none() => sync = Some(parse_object_id(value)?),
            "from" if from.is_none() => {
                from = Some(if value == "none" {
                    None
                } else {
                    Some(parse_object_id(value)?)
                });
            }
            "before-head" if before_head.is_none() => {
                before_head = Some(parse_head(format, value)?)
            }
            "before-head-commit" if before_head_commit.is_none() => {
                before_head_commit = Some(if value == "none" {
                    None
                } else {
                    Some(parse_git_id(format, value)?)
                });
            }
            "before-ref" => {
                before_refs_seen = true;
                let (name, id) = value
                    .split_once(' ')
                    .ok_or(CliError::GitData("malformed export marker ref"))?;
                let id = if id == "none" {
                    None
                } else {
                    Some(parse_git_id(format, id)?)
                };
                if before_refs.insert(parse_ref_name(name)?, id).is_some() {
                    return Err(CliError::GitData("repeated export marker ref"));
                }
            }
            "rescue" if rescue.is_none() => rescue = Some(parse_object_id(value)?),
            "rescue-tree" if rescue_tree.is_none() => {
                rescue_tree = Some(parse_git_id(format, value)?);
            }
            "exported" if exported.is_none() => exported = Some(parse_object_id(value)?),
            "operation-cursor" if operation_cursor.is_none() => {
                operation_cursor =
                    Some(value.parse::<usize>().map_err(|_| {
                        CliError::GitData("malformed export marker operation cursor")
                    })?);
            }
            "index" if !index && value == "pending" => index = true,
            "index-stage" if stage.is_none() => {
                stage = Some(
                    PendingStage::parse(value)
                        .ok_or(CliError::GitData("unknown export marker index stage"))?,
                );
            }
            "index-head" if head.is_none() => {
                head = Some(if value == "empty" {
                    ResetTarget::Empty
                } else {
                    ResetTarget::Commit(parse_git_id(format, value)?)
                });
            }
            "index-staged" if staged.is_none() => staged = Some(parse_git_id(format, value)?),
            "index-sparse" => {
                sparse.push(
                    hex::decode(value)
                        .map_err(|_| CliError::GitData("malformed export marker sparse path"))?,
                );
            }
            _ => return Err(CliError::GitData("unknown or repeated export marker key")),
        }
    }
    let sync = sync.ok_or(CliError::GitData("export marker has no sync record"))?;
    let from = from.ok_or(CliError::GitData("export marker has no from record"))?;
    if before_head.is_none() && before_refs_seen {
        return Err(CliError::GitData(
            "export marker has before-ref without before-head",
        ));
    }
    if rescue.is_none() && rescue_tree.is_some() {
        return Err(CliError::GitData(
            "export marker has rescue-tree without rescue",
        ));
    }
    let before_refs = before_head.as_ref().map(|_| before_refs);
    let rescue = rescue.map(|revision| MarkerRescue {
        revision,
        staged_tree: rescue_tree,
    });
    let index = if index {
        let stage = stage.ok_or(CliError::GitData("pending index has no stage"))?;
        if matches!(stage, PendingStage::Capture | PendingStage::Reset) && head.is_none() {
            return Err(CliError::GitData("pending index reset has no head"));
        }
        Some(PendingIndex {
            stage,
            target: head,
            sparse,
            staged,
        })
    } else {
        if stage.is_some() || head.is_some() || staged.is_some() || !sparse.is_empty() {
            return Err(CliError::GitData(
                "export marker has index state without pending",
            ));
        }
        None
    };
    Ok(Marker {
        sync,
        from,
        before_head,
        before_head_commit,
        before_refs,
        index,
        rescue,
        exported,
        operation_cursor,
    })
}

fn marker_exists(repo: &Repo) -> bool {
    marker_path(repo).is_file()
}

fn print_warning(message: &str) {
    eprintln!("ord: warning: {message}");
}

fn print_git_unavailable(reason: &str) {
    print_warning(&format!(
        "Git bridge is off for this command ({reason}); install or repair Git 2.34 or newer, then run 'ord git sync'"
    ));
}

fn print_git_ownership_refused(message: &str) {
    let detail = escape(message.trim().as_bytes());
    print_warning(&format!(
        "Git bridge is off for this command: Git refused the repository ({detail}); review safe.directory, then run 'ord git sync'"
    ));
}

/// Whether the Bridge's remembered skip-worktree marks differ from `WcState`,
/// reusing cached `WcState` and `bridge_marked` sets when already loaded.
pub(crate) fn marks_need_update_with_cache(
    repo: &Repo,
    wc_state: Option<&WcState>,
    bridge_marked: Option<&BTreeSet<Vec<u8>>>,
) -> Result<bool, CliError> {
    Ok(mark_plan_with_cache(repo, wc_state, bridge_marked)?.changed)
}

fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn copy_updates(updates: &[RefUpdate]) -> Vec<RefUpdate> {
    updates
        .iter()
        .map(|update| RefUpdate {
            name: update.name.clone(),
            old: update.old.clone(),
            new: update.new.clone(),
        })
        .collect()
}

fn filter_updates(
    planned: Vec<RefUpdate>,
    operation: Option<&'static str>,
    attached: Option<&[u8]>,
) -> (Vec<RefUpdate>, bool) {
    let mut updates = Vec::new();
    let mut deferred = false;
    for update in planned {
        let skip_for_operation =
            operation.is_some() && attached.is_some_and(|name| name == update.name.as_slice());
        if skip_for_operation {
            deferred = true;
            print_warning(&format!(
                "left {} unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                escape(&update.name),
                operation.unwrap_or("operation")
            ));
            continue;
        }
        updates.push(update);
    }
    (updates, deferred)
}

fn planned_refs(observed: &GitState, updates: &[RefUpdate]) -> BTreeMap<Vec<u8>, GitId> {
    let mut refs = observed.refs.clone();
    for update in updates {
        match &update.new {
            Some(new) => {
                refs.insert(update.name.clone(), new.clone());
            }
            None => {
                refs.remove(&update.name);
            }
        }
    }
    refs
}

fn ref_error(error: RefError) -> CliError {
    match error {
        RefError::Moved => CliError::GitBusy,
        RefError::Cli(error) => error,
    }
}

enum ApplyRefsError {
    Refs(RefError),
    Head(RefError),
    Cli(CliError),
}

impl ApplyRefsError {
    fn into_cli(self) -> CliError {
        match self {
            Self::Refs(error) | Self::Head(error) => ref_error(error),
            Self::Cli(error) => error,
        }
    }
}

fn apply_refs_and_head(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<HeadUpdate>,
) -> Result<(), ApplyRefsError> {
    fault::hit(fault::Point::BeforeRefsTransaction).map_err(ApplyRefsError::Cli)?;
    if !fault::split_refs_and_head()
        && !updates.is_empty()
        && head.is_some()
        && refs::can_unify_transaction(git, updates, head.as_ref())
    {
        refs::transaction(cfg, git, updates, head.as_ref(), "export")
            .map_err(ApplyRefsError::Refs)?;
        return Ok(());
    }
    refs::transaction(cfg, git, updates, None, "export").map_err(ApplyRefsError::Refs)?;
    fault::hit(fault::Point::RefsWritten).map_err(ApplyRefsError::Cli)?;
    if let Some(head) = head {
        refs::transaction(cfg, git, &[], Some(&head), "export").map_err(ApplyRefsError::Head)?;
        fault::hit(fault::Point::HeadWritten).map_err(ApplyRefsError::Cli)?;
    }
    Ok(())
}

enum AttemptError {
    MovedInRefs { deletions: BTreeSet<Vec<u8>> },
    Cli(CliError),
}

impl From<CliError> for AttemptError {
    fn from(error: CliError) -> Self {
        Self::Cli(error)
    }
}

impl From<KernelError> for AttemptError {
    fn from(error: KernelError) -> Self {
        Self::Cli(error.into())
    }
}

fn commit_tree(git: &Git, id: &GitId) -> Result<Option<GitId>, CliError> {
    let mut reader = CatFile::start(git)?;
    let Some((kind, body)) = reader.read(id)? else {
        return Ok(None);
    };
    if kind != GitObjectType::Commit {
        return Err(CliError::GitData("Git ref does not name a commit"));
    }
    let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
    Ok(Some(parsed.tree))
}

fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    load(repo, view_id)
}

fn target_tree(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    match target {
        ResetTarget::Commit(commit) => commit_tree(git, commit),
        ResetTarget::Empty => Ok(Some(index::empty_tree(cfg.object_format))),
    }
}

/// The tree of an index reset target already known through the operation
/// log's Git commit records, without asking Git to read the commit object.
/// Reused commits are in `mapping`; commits written by this export are only
/// in `planned` until the export Operation is appended.
fn recorded_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    let ResetTarget::Commit(commit) = target else {
        return Ok(Some(index::empty_tree(cfg.object_format)));
    };
    let mut record_ids = Vec::new();
    if let Some(record_id) = mapping.commit_record(commit) {
        record_ids.push(record_id.clone());
    }
    for record_id in &planned.commits {
        if !record_ids.contains(record_id) {
            record_ids.push(record_id.clone());
        }
    }
    for record_id in record_ids {
        let record: GitCommitRecord = load(repo, &record_id)?;
        if record.id == *commit {
            let parsed =
                parse_commit_body(commit.format(), &record.body).map_err(KernelError::from)?;
            return Ok(Some(parsed.tree));
        }
    }
    Ok(None)
}

fn working_tree_for_comparison(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    let view = current_view(repo, idx)?;
    let working: Change = load(repo, &view.working_copy)?;
    let Some(parent_id) = working.parents.first() else {
        return Ok(None);
    };
    let parent: Change = load(repo, parent_id)?;
    if parent.tree != working.tree {
        return Ok(None);
    }
    target_tree(git, cfg, target)
}

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join_path(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

struct RescueFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    entries: std::vec::IntoIter<GitTreeEntry>,
    converted: Vec<TreeEntry>,
}

struct RescueTreeImporter<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    reader: &'a mut CatFile,
    scratch: AttributeScratch,
    warnings: Vec<String>,
}

impl RescueTreeImporter<'_> {
    fn object(&mut self, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
        match self.reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(body),
            Some(_) => Err(CliError::GitData(
                "unexpected object type in staged Git tree",
            )),
            None => Err(CliError::GitData("staged Git tree object is missing")),
        }
    }

    fn enter_directory(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        id: &GitId,
        prefix: Vec<u8>,
        depth: usize,
    ) -> Result<RescueFrame, CliError> {
        let body = self.object(id, GitObjectType::Tree)?;
        let entries = parse_tree(self.cfg.object_format, &body)?;
        budget.enter_raw(
            depth,
            prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        Ok(RescueFrame {
            parent_name,
            prefix,
            depth,
            entries: entries.into_iter(),
            converted: Vec::new(),
        })
    }

    fn tree(&mut self, id: &GitId, prefix: &[u8]) -> Result<ObjectId, CliError> {
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root = self.enter_directory(&mut budget, None, id, prefix.to_vec(), initial_depth)?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty staged Git tree rescue stack"));
                };
                for entry in frame.entries.by_ref() {
                    let path = join_path(&frame.prefix, &entry.name);
                    let valid_name = check_entry_name(&entry.name).is_ok()
                        && !is_hfs_repository_alias(&entry.name);
                    let supported_mode = matches!(
                        entry.mode,
                        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
                    );
                    if !valid_name || !supported_mode {
                        self.warnings.push(format!(
                            "skipped staged Git path '{}' that ord cannot represent during index rescue",
                            escape(&path)
                        ));
                        continue;
                    }
                    if entry.mode == 0o040000 {
                        next_child =
                            Some((entry.name, entry.id, path, frame.depth.saturating_add(1)));
                        break;
                    }
                    let converted_entry = match entry.mode {
                        0o160000 => {
                            let link = GitLink {
                                id: entry.id.clone(),
                            };
                            let target = store(self.repo, &link)?;
                            TreeEntry {
                                name: entry.name,
                                kind: EntryKind::Submodule,
                                target,
                            }
                        }
                        0o120000 => {
                            let blob = self.object(&entry.id, GitObjectType::Blob)?;
                            TreeEntry {
                                name: entry.name,
                                kind: EntryKind::Symlink,
                                target: store_blob(self.repo.store(), &blob)?,
                            }
                        }
                        0o100644 | 0o100664 | 0o100755 => {
                            let blob = self.object(&entry.id, GitObjectType::Blob)?;
                            let attrs = self.attrs.for_path(&path)?;
                            let bytes = match convert::smudge(&attrs, self.cfg, &blob)? {
                                Smudged::Bytes(bytes) => bytes,
                                Smudged::AskGit => convert::smudge_with_attributes(
                                    self.git,
                                    &mut self.scratch,
                                    self.attrs,
                                    &path,
                                    &entry.id,
                                )?,
                            };
                            let kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            TreeEntry {
                                name: entry.name,
                                kind,
                                target: store_file(
                                    self.repo.store(),
                                    self.repo.config().hash,
                                    &bytes,
                                    &ChunkerParams::default(),
                                )?,
                            }
                        }
                        _ => unreachable!("mode checked above"),
                    };
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((name, child_id, child_path, child_depth)) = next_child {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &child_id,
                    child_path,
                    child_depth,
                )?;
                stack.push(child);
                continue;
            }
            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty staged Git tree rescue stack"));
            };
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            let target = store(self.repo, &tree)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing rescued directory name"))?;
                parent.converted.push(TreeEntry {
                    name,
                    kind: EntryKind::Directory,
                    target,
                });
            } else {
                return Ok(target);
            }
        }
    }
}

fn rescue_parent(store: &dyn ObjectStore, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(KernelError::InvalidParams(
            "Git index rescue needs an earlier operation",
        ))?;
    let view = op.input_view.as_ref().unwrap_or(&op.output_view);
    Ok(View::decode(&store.get(view)?)
        .map_err(KernelError::from)?
        .working_copy)
}

fn record_rescue_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    revision: &ObjectId,
) -> Result<(), CliError> {
    if idx.creator(revision).is_some() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(revision),
        None,
    )?;
    fault::hit(fault::Point::RescueRecorded)
}

fn ensure_rescue(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    git: &Git,
    cfg: &GitConfig,
    staged_tree: &GitId,
    marker: &mut Marker,
) -> Result<(), CliError> {
    if let Some(rescue) = marker.rescue.clone() {
        if rescue.staged_tree.as_ref() == Some(staged_tree) {
            return record_rescue_operation(repo, idx, signer, &rescue.revision);
        }
        // The index changed after this rescue was taken: keep the earlier
        // rescue reachable, then rescue what is staged now.
        record_rescue_operation(repo, idx, signer, &rescue.revision)?;
    }

    let mut reader = CatFile::start_without_replacements(git)?;
    let attrs = Attributes::from_git_tree(repo, &mut reader, staged_tree, cfg)?;
    let mut importer = RescueTreeImporter {
        repo,
        git,
        cfg,
        attrs: &attrs,
        reader: &mut reader,
        scratch: AttributeScratch::new(repo, cfg),
        warnings: Vec::new(),
    };
    let tree = importer.tree(staged_tree, b"")?;
    for warning in &importer.warnings {
        print_warning(warning);
    }
    let parent = rescue_parent(repo.store(), idx)?;
    let change = Change {
        id: ChangeId::random()?,
        parents: vec![parent],
        predecessors: vec![],
        tree,
        description: RESCUE_DESCRIPTION.to_vec(),
        time: SystemClock.now(),
    };
    let revision = store(repo, &change)?;
    marker.rescue = Some(MarkerRescue {
        revision: revision.clone(),
        staged_tree: Some(staged_tree.clone()),
    });
    write_marker(repo, marker)?;
    record_rescue_operation(repo, idx, signer, &revision)
}

struct MarkPlan {
    mark: Vec<Vec<u8>>,
    unmark: Vec<Vec<u8>>,
    changed: bool,
}

fn mark_plan(repo: &Repo) -> Result<MarkPlan, CliError> {
    mark_plan_with_cache(repo, None, None)
}

fn mark_plan_with_cache(
    repo: &Repo,
    cached_state: Option<&WcState>,
    cached_marked: Option<&BTreeSet<Vec<u8>>>,
) -> Result<MarkPlan, CliError> {
    let loaded_state;
    let state = match cached_state {
        Some(state) => state,
        None => {
            loaded_state = WcState::load(repo)?;
            &loaded_state
        }
    };
    let wanted: BTreeSet<Vec<u8>> = state
        .records
        .iter()
        .filter(|(_, record)| {
            matches!(
                record.state,
                PathState::Unmaterialized { .. } | PathState::Pending { .. }
            )
        })
        .map(|(path, _)| path.clone())
        .collect();
    let loaded_marked;
    let marked = match cached_marked {
        Some(marked) => marked,
        None => {
            loaded_marked = index::bridge_marked(repo)?;
            &loaded_marked
        }
    };
    let unmark: Vec<Vec<u8>> = marked.difference(&wanted).cloned().collect();
    let mark: Vec<Vec<u8>> = wanted.iter().cloned().collect();
    let changed = *marked != wanted;
    Ok(MarkPlan {
        mark,
        unmark,
        changed,
    })
}

fn note_index_pending(
    repo: &Repo,
    marker: &mut Marker,
    stage: PendingStage,
    target: Option<ResetTarget>,
    sparse: Vec<Vec<u8>>,
    staged: Option<GitId>,
) -> Result<(), CliError> {
    marker.index = Some(PendingIndex {
        stage,
        target,
        sparse,
        staged,
    });
    write_marker(repo, marker)?;
    eprintln!(
        "ord: Git index update is pending because .git/index.lock is held; it will retry at the start of the next command"
    );
    Ok(())
}

fn head_matches_plan(
    git: &Git,
    cfg: &GitConfig,
    planned_head: &HeadState,
    new_commit: Option<&GitId>,
) -> Result<bool, CliError> {
    let (current_head, current_commit) = refs::read_head_and_commit(git.git_dir(), cfg, git)?;
    Ok(current_commit.as_ref() == new_commit
        && (new_commit.is_some() || current_head == *planned_head))
}

#[allow(clippy::too_many_arguments)]
fn perform_index_update(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    git: &Git,
    cfg: &GitConfig,
    old_commit: Option<&GitId>,
    mapping: &Mapping,
    planned: &GitSyncRecord,
    marker: &mut Marker,
) -> Result<bool, CliError> {
    const MAX_CHANGED_RETRIES: usize = 5;

    let planned_refs = sync_ref_map(planned);
    let new_commit = head_commit(&planned.head, &planned_refs);
    let stage = marker.index.as_ref().map(|pending| pending.stage);
    let reset_was_pending = matches!(stage, Some(PendingStage::Capture | PendingStage::Reset));
    let head_changed = old_commit != new_commit.as_ref();

    let head_still_matches = || -> Result<bool, CliError> {
        head_matches_plan(git, cfg, &planned.head, new_commit.as_ref())
    };
    let target = new_commit
        .clone()
        .map_or(ResetTarget::Empty, ResetTarget::Commit);

    if (head_changed || reset_was_pending)
        && stage != Some(PendingStage::Mark)
        && head_still_matches()?
    {
        if stage == Some(PendingStage::Reset) {
            let pending = marker
                .index
                .clone()
                .ok_or(CliError::GitData("pending reset is missing its state"))?;
            let mut reset = PendingReset {
                target: pending
                    .target
                    .clone()
                    .ok_or(CliError::GitData("pending reset is missing its head"))?,
                sparse: pending.sparse.clone(),
            };
            let reset_tree = target_tree(git, cfg, &reset.target)?;
            let mut checked = pending.staged.clone().or_else(|| reset_tree.clone());
            let working_tree = working_tree_for_comparison(repo, idx, git, cfg, &reset.target)?;
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            let mut first_attempt = true;
            loop {
                if !first_attempt && !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                first_attempt = false;
                let captured = match index::capture_staged_once(
                    git,
                    checked.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured)
                        if Some(&captured.staged) == reset_tree.as_ref() =>
                    {
                        captured
                    }
                    CaptureOutcome::Rescue(captured) => {
                        ensure_rescue(repo, idx, signer, git, cfg, &captured.staged, marker)?;
                        checked = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            note_index_pending(
                                repo,
                                marker,
                                PendingStage::Reset,
                                Some(reset.target),
                                reset.sparse,
                                checked,
                            )?;
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, &reset.target)?;
                match index::retry_pending_reset(
                    git,
                    cfg,
                    &reset,
                    &captured.snapshot,
                    cache_tree.as_ref(),
                )? {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(next_pending) => {
                        reset = next_pending;
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(next_pending) => {
                        reset = next_pending;
                        match waits.next() {
                            Some(&ms) => {
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                }
            }
        } else {
            let mut checked_tree = match old_commit {
                Some(commit) => commit_tree(git, commit)?,
                None => None,
            };
            let working_tree = working_tree_for_comparison(repo, idx, git, cfg, &target)?;
            let mut resume_reset: Option<PendingReset> = None;
            let mut last_staged: Option<GitId> = None;
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            let mut first_attempt = true;
            loop {
                if !first_attempt && !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                first_attempt = false;
                let captured = match index::capture_staged_once(
                    git,
                    checked_tree.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured) => {
                        ensure_rescue(repo, idx, signer, git, cfg, &captured.staged, marker)?;
                        checked_tree = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            if let Some(pending) = resume_reset {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                            } else {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Capture,
                                    Some(target),
                                    Vec::new(),
                                    None,
                                )?;
                            }
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: marker.index.take().and_then(|pending| pending.staged),
                        });
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let reset_target = resume_reset
                    .as_ref()
                    .map_or(&target, |pending| &pending.target);
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, reset_target)?;
                let reset_result = match &resume_reset {
                    Some(pending) => index::retry_pending_reset(
                        git,
                        cfg,
                        pending,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                    )?,
                    None => index::reset_to_head(
                        git,
                        cfg,
                        &target,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                    )?,
                };
                match reset_result {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(pending) => {
                        last_staged = Some(captured.staged);
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            resume_reset = Some(pending);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(pending) => {
                        last_staged = Some(captured.staged);
                        match waits.next() {
                            Some(&ms) => {
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: Some(captured.staged),
                        });
                        return Ok(true);
                    }
                }
            }
        }
    }

    {
        let plan = mark_plan(repo)?;
        match index::mark_skip_worktree(git, repo, &plan.mark, &plan.unmark)? {
            MarkOutcome::Applied => {}
            MarkOutcome::Pending => {
                note_index_pending(repo, marker, PendingStage::Mark, None, Vec::new(), None)?;
                return Ok(true);
            }
            MarkOutcome::InProgress(operation) => {
                print_warning(&format!(
                    "left Git skip-worktree marks unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                ));
                return Ok(false);
            }
        }
    }
    fault::hit(fault::Point::IndexDone)?;
    Ok(false)
}

#[derive(Debug, Default)]
struct Interference {
    refs: BTreeSet<Vec<u8>>,
    head: bool,
}

impl Interference {
    fn any(&self) -> bool {
        !self.refs.is_empty() || self.head
    }
}

fn recovery_ref_keys(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> BTreeSet<Vec<u8>> {
    let mut keys = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        keys.extend(before_refs.keys().cloned());
    } else {
        if let Some(previous) = previous {
            keys.extend(previous.refs().iter().map(|(name, _)| name.clone()));
        }
        keys.extend(planned.refs().iter().map(|(name, _)| name.clone()));
    }
    keys
}

fn recovery_before_ref(
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    name: &[u8],
) -> Option<GitId> {
    if let Some(before_refs) = &marker.before_refs {
        before_refs.get(name).cloned().flatten()
    } else {
        previous.and_then(|sync| sync_ref_map(sync).get(name).cloned())
    }
}

/// Values at neither their pre-export value nor the plan are Git-side
/// interference. They stay in Git, and the recorded Sync_Point uses their
/// previous values so Import applies the ordinary drift rule to them.
fn detect_interference(
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut keys = recovery_ref_keys(previous, marker, planned);
    keys.extend(current.refs.keys().cloned());
    let mut interference = Interference::default();
    for name in keys {
        let before = recovery_before_ref(previous, marker, &name);
        let target = planned_refs.get(&name).cloned();
        let now = current.refs.get(&name).cloned();
        if now != target && now != before {
            interference.refs.insert(name);
        }
    }
    let before_head = marker
        .before_head
        .clone()
        .or_else(|| previous.map(|sync| sync.head.clone()));
    if current.head != planned.head && before_head.is_some_and(|before| current.head != before) {
        interference.head = true;
    }
    interference
}

fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        refs: state.refs.clone(),
        raw_tag_oids: state.raw_tag_oids.clone(),
    }
}

fn same_git_state(left: &GitState, right: &GitState) -> bool {
    left.head == right.head && left.refs == right.refs
}

fn state_from_sync(sync: &GitSyncRecord) -> GitState {
    GitState {
        head: sync.head.clone(),
        refs: sync.refs().iter().cloned().collect(),
        raw_tag_oids: BTreeMap::new(),
    }
}

fn sync_for_state(
    format: pqvcs_kernel::git::ObjectFormat,
    state: &GitState,
) -> Result<GitSyncRecord, CliError> {
    Ok(GitSyncRecord::new(
        format,
        state.head.clone(),
        state
            .refs
            .iter()
            .map(|(name, id)| (name.clone(), id.clone()))
            .collect::<Vec<_>>(),
        Vec::new(),
        Vec::new(),
    )?)
}

fn first_sync_has_unreconciled_commit(state: &GitState) -> bool {
    !state.refs.is_empty() || head_commit(&state.head, &state.refs).is_some()
}

fn deletion_names(updates: &[RefUpdate]) -> BTreeSet<Vec<u8>> {
    updates
        .iter()
        .filter(|update| update.new.is_none())
        .map(|update| update.name.clone())
        .collect()
}

fn apply_carried_deletions(
    repo: &Repo,
    idx: &OpIndex,
    report: &ExportReport,
    updates: &mut Vec<RefUpdate>,
    carried: &BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if carried.is_empty() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    for name in carried {
        if updates.iter().any(|update| update.name == *name) {
            continue;
        }
        if let Some(branch) = branch_for_ref(name) {
            if view.branch(&branch).is_some() {
                continue;
            }
        } else if let Some(tag) = tag_for_ref(name) {
            if view.tag(&tag).is_some() {
                continue;
            }
        } else {
            continue;
        }
        let Some(old) = report.observed.raw_ref_oid(name).cloned() else {
            continue;
        };
        updates.push(RefUpdate {
            name: name.clone(),
            old: Some(old),
            new: None,
        });
    }
    updates.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(())
}

fn set_logical_ref(logical: &mut GitState, name: &[u8], value: Option<&GitId>) {
    if let Some(value) = value {
        logical.refs.insert(name.to_vec(), value.clone());
    } else {
        logical.refs.remove(name);
    }
}

/// The state Import compares against after a successful export with
/// interference. It starts from the state Git actually has, then rolls back
/// only the values Git interfered with. Rolling back an attached `HEAD` also
/// rolls back the ref it resolves through: otherwise the ref map beside it
/// makes the Repository's own export look like the old `HEAD` commit, while
/// resolving through the post-export ref loses the attached/detached
/// distinction when both commits are the same.
fn logical_sync_state(
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> GitState {
    let mut logical = copy_state(actual);
    for name in &interference.refs {
        let value = source.and_then(|state| state.refs.get(name));
        set_logical_ref(&mut logical, name, value);
    }
    if interference.head {
        if let Some(source) = source {
            logical.head = source.head.clone();
            if let HeadState::Attached(name) = &source.head {
                set_logical_ref(&mut logical, name, source.refs.get(name));
            }
        }
    }
    logical
}

fn marker_observed_state(marker: &Marker) -> Option<GitState> {
    let head = marker.before_head.clone()?;
    let before_refs = marker.before_refs.as_ref()?;
    let refs = before_refs
        .iter()
        .filter_map(|(name, id)| id.clone().map(|id| (name.clone(), id)))
        .collect();
    Some(GitState {
        head,
        refs,
        raw_tag_oids: BTreeMap::new(),
    })
}

fn planned_interference(planned: &GitSyncRecord, actual: &GitState) -> Interference {
    let planned_refs = sync_ref_map(planned);
    let mut names: BTreeSet<Vec<u8>> = planned_refs.keys().cloned().collect();
    names.extend(actual.refs.keys().cloned());
    let mut interference = Interference::default();
    for name in names {
        if planned_refs.get(&name) != actual.refs.get(&name) {
            interference.refs.insert(name);
        }
    }
    interference.head = planned.head != actual.head;
    interference
}

fn import_interference_if_needed(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    cfg: &GitConfig,
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> Result<(), CliError> {
    if !interference.any() {
        return Ok(());
    }
    let logical = logical_sync_state(source, actual, interference);
    let baseline = GitSyncRecord::new(
        cfg.object_format,
        logical.head,
        logical.refs.into_iter().collect(),
        Vec::new(),
        Vec::new(),
    )?;
    super::import::import_with_baseline(repo, idx, signer, Some(&baseline))
}

fn export_operation_sync(idx: &OpIndex, position: usize) -> Option<ObjectId> {
    idx.records()
        .get(position)
        .and_then(|stored| stored.to_signed::<LocalOperationRecord>().ok())
        .and_then(|signed| signed.decode_record().ok())
        .and_then(|operation| operation.outputs.get(1).cloned())
}

fn export_sync_already_recorded(idx: &OpIndex, sync_id: &ObjectId, cursor: usize) -> bool {
    idx.ops().iter().skip(cursor).any(|indexed| {
        indexed.op_type == op_type::GIT_EXPORT
            && export_operation_sync(idx, indexed.position).as_ref() == Some(sync_id)
    })
}

fn record_export_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    format: pqvcs_kernel::git::ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
) -> Result<ObjectId, CliError> {
    let refs: Vec<(Vec<u8>, GitId)> = state.refs.into_iter().collect();
    let sync = GitSyncRecord::new(format, state.head, refs, commits.to_vec(), Vec::new())?;
    let sync_id = store(repo, &sync)?;
    if dedupe_after.is_some_and(|cursor| export_sync_already_recorded(idx, &sync_id, cursor)) {
        return Ok(sync_id);
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_EXPORT,
        &view,
        std::slice::from_ref(&sync_id),
        None,
    )?;
    fault::hit(fault::Point::OperationRecorded)?;
    Ok(sync_id)
}

/// Kind of Git ref change applied during export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChangeKind {
    /// A new Git ref was created.
    Created,
    /// An existing Git ref was moved to a new commit.
    Updated,
    /// An existing Git ref was deleted.
    Deleted,
}

/// One Git ref update applied during export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRefChange {
    /// The full Git ref name (for example, `refs/heads/main`).
    pub name: Vec<u8>,
    /// Whether the ref was created, updated, or deleted.
    pub kind: RefChangeKind,
}

/// Summary of commits, refs, `HEAD` changes, and warnings from a Git export.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    /// Number of commits exported to Git.
    pub commits: usize,
    /// Git refs created, updated, or deleted during export.
    pub updates: Vec<ExportRefChange>,
    /// Applied `HEAD` update, if `HEAD` changed.
    pub head: Option<HeadState>,
    /// Warnings reported during export planning.
    pub warnings: Vec<String>,
    /// Commits and parked refs imported during export-retry loops.
    pub reimported: super::import::ImportSummary,
}

impl ExportSummary {
    /// Returns `true` when no commits, refs, `HEAD` changes, warnings, or
    /// retry imports were produced.
    pub fn is_empty(&self) -> bool {
        self.commits == 0
            && self.updates.is_empty()
            && self.head.is_none()
            && self.warnings.is_empty()
            && self.reimported.is_empty()
    }
}

fn summarize_ref_updates(updates: &[RefUpdate]) -> Vec<ExportRefChange> {
    updates
        .iter()
        .map(|update| {
            let kind = match (&update.old, &update.new) {
                (None, Some(_)) => RefChangeKind::Created,
                (Some(_), Some(_)) => RefChangeKind::Updated,
                (_, None) => RefChangeKind::Deleted,
            };
            ExportRefChange {
                name: update.name.clone(),
                kind,
            }
        })
        .collect()
}

enum AttemptOutcome {
    Unavailable,
    NoWrite {
        state: GitState,
        reconciled: bool,
        summary: ExportSummary,
    },
    Written(ExportSummary),
}

/// Runs export steps 3 to 6 for a planned export.
fn export_once(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
    expected: Option<&GitState>,
    observed: Option<GitState>,
    carried_deletions: &BTreeSet<Vec<u8>>,
) -> Result<AttemptOutcome, AttemptError> {
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_git_unavailable(unavailable.0);
            return Ok(AttemptOutcome::Unavailable);
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_git_ownership_refused(&message);
            return Ok(AttemptOutcome::Unavailable);
        }
        Err(error) => return Err(error.into()),
    };
    let interrupted_export = marker_exists(repo);
    let initial_state = if interrupted_export { None } else { observed };
    let report =
        super::export::export_with_config(repo, idx, signer, mapping, &git, &cfg, initial_state)?;
    for warning in &report.warnings {
        print_warning(warning);
    }

    let operation = index::in_progress(git.git_dir())?;
    let attached = match &report.observed.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => Some(name.as_slice()),
        HeadState::Detached(_) => None,
    };
    let mut updates = copy_updates(&report.updates);
    apply_carried_deletions(repo, idx, &report, &mut updates, carried_deletions)?;
    let (updates, mut deferred_for_operation) = filter_updates(updates, operation, attached);
    let stale_observation = !interrupted_export
        && match expected {
            Some(expected) => !same_git_state(&report.observed, expected),
            None => first_sync_has_unreconciled_commit(&report.observed),
        };
    if stale_observation {
        return Err(AttemptError::MovedInRefs {
            deletions: deletion_names(&updates),
        });
    }
    let planned_ref_map = planned_refs(&report.observed, &updates);
    let head = match &report.head {
        Some(target) if operation.is_some() => {
            deferred_for_operation = true;
            print_warning(&format!(
                "left HEAD unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                operation.unwrap_or("operation")
            ));
            None
        }
        Some(target) => {
            let head_ref_ready = match target {
                HeadState::Attached(name) => {
                    planned_ref_map.get(name) == report.head_commit.as_ref()
                }
                HeadState::Detached(_) | HeadState::Unborn(_) => true,
            };
            if head_ref_ready {
                Some(target.clone())
            } else {
                None
            }
        }
        None => None,
    };

    let marks_changed = mark_plan(repo)?.changed;
    let first_sync = mapping.sync_point().is_none();
    if report.commits.is_empty()
        && updates.is_empty()
        && head.is_none()
        && !marks_changed
        && !first_sync
    {
        let reconciled = report.warnings.is_empty() && !deferred_for_operation;
        let summary = ExportSummary {
            warnings: report.warnings,
            ..ExportSummary::default()
        };
        return Ok(AttemptOutcome::NoWrite {
            state: report.observed,
            reconciled,
            summary,
        });
    }

    let summary = ExportSummary {
        commits: report.commits.len(),
        updates: summarize_ref_updates(&updates),
        head: head.clone(),
        warnings: report.warnings,
        reimported: super::import::ImportSummary::default(),
    };

    let planned_head = head.clone().unwrap_or_else(|| report.observed.head.clone());
    let commit_records: Vec<ObjectId> = report
        .commits
        .iter()
        .map(|commit| commit.record.clone())
        .collect();
    let planned = GitSyncRecord::new(
        cfg.object_format,
        planned_head,
        planned_ref_map.into_iter().collect(),
        commit_records.clone(),
        Vec::new(),
    )?;
    let planned_id = store(repo, &planned)?;
    // An unfinished export's marker still owes the index its reset from where
    // that export started.
    let index_base_commit = if interrupted_export {
        let old_marker = parse_marker(repo, cfg.object_format)?;
        if let Some(commit) = old_marker.before_head_commit {
            commit
        } else if let Some(from) = old_marker.from {
            let sync: GitSyncRecord = load(repo, &from)?;
            head_commit(&sync.head, &sync_ref_map(&sync))
        } else {
            None
        }
    } else {
        head_commit(&report.observed.head, &report.observed.refs)
    };
    let from = idx.git_syncs().last().cloned();
    let mut marker = Marker {
        sync: planned_id,
        from,
        before_head: Some(report.observed.head.clone()),
        before_head_commit: Some(index_base_commit.clone()),
        before_refs: Some({
            let mut before: BTreeMap<Vec<u8>, Option<GitId>> = report
                .observed
                .refs
                .iter()
                .map(|(name, value)| (name.clone(), Some(value.clone())))
                .collect();
            for update in &updates {
                before
                    .entry(update.name.clone())
                    .or_insert_with(|| update.old.clone());
            }
            before
        }),
        index: None,
        rescue: None,
        exported: None,
        operation_cursor: Some(idx.ops().len()),
    };
    write_marker(repo, &marker)?;
    fault::hit(fault::Point::MarkerWritten)?;

    let head_update = head.map(|new| HeadUpdate {
        new,
        old: report.observed.head.clone(),
    });
    if let Err(error) = apply_refs_and_head(&cfg, &git, &updates, head_update) {
        if matches!(error, ApplyRefsError::Refs(RefError::Moved)) {
            return Err(AttemptError::MovedInRefs {
                deletions: deletion_names(&updates),
            });
        }
        return Err(AttemptError::Cli(error.into_cli()));
    }

    let pending = perform_index_update(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        index_base_commit.as_ref(),
        mapping,
        &planned,
        &mut marker,
    )?;
    let actual_state = refs::read_state_with_mapping(git.git_dir(), &cfg, &git, Some(mapping))?;
    let interference = planned_interference(&planned, &actual_state);
    let exported = record_export_operation(
        repo,
        idx,
        signer,
        cfg.object_format,
        copy_state(&actual_state),
        &commit_records,
        None,
    )?;
    import_interference_if_needed(
        repo,
        idx,
        signer,
        &cfg,
        Some(&report.observed),
        &actual_state,
        &interference,
    )?;
    if pending {
        marker.exported = Some(exported);
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
    }
    Ok(AttemptOutcome::Written(summary))
}

/// Runs an export, re-importing and replanning when Git moves after the
/// state reconciled by import or the compare-and-swap ref transaction reports
/// that it moved. Retry imports retain their imported history but publish the
/// original ref/`HEAD` state; only a successful export advances that state.
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
) -> Result<ExportSummary, CliError> {
    export_with_observed(repo, idx, signer, mapping, None)
}

pub(crate) fn export_with_observed(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    mapping: &Mapping,
    observed: Option<GitState>,
) -> Result<ExportSummary, CliError> {
    if idx.take_git_recovery_interference() {
        return Ok(ExportSummary::default());
    }
    let expected = mapping.sync_point().map(state_from_sync);
    match export_once(
        repo,
        idx,
        signer,
        mapping,
        expected.as_ref(),
        observed,
        &BTreeSet::new(),
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            let format = mapping
                .sync_point()
                .map(|sync| sync.format)
                .or_else(|| {
                    super::colocate::read_config(repo)
                        .ok()
                        .flatten()
                        .map(|cfg| cfg.object_format)
                })
                .ok_or(CliError::GitData(
                    "Git export needs a colocated object format",
                ))?;
            let published_sync = idx.git_syncs().last().cloned();
            let published = mapping.sync_point().map(state_from_sync);
            reimport_and_export(
                repo,
                idx,
                signer,
                3,
                format,
                expected,
                published,
                published_sync,
                deletions,
                super::import::ImportSummary::default(),
            )
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(AttemptOutcome::Unavailable) => Ok(ExportSummary::default()),
        Ok(AttemptOutcome::NoWrite { summary, .. } | AttemptOutcome::Written(summary)) => {
            Ok(summary)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reimport_and_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    imports_left: usize,
    format: pqvcs_kernel::git::ObjectFormat,
    mut expected: Option<GitState>,
    published: Option<GitState>,
    published_sync: Option<ObjectId>,
    mut carried_deletions: BTreeSet<Vec<u8>>,
    mut reimported: super::import::ImportSummary,
) -> Result<ExportSummary, CliError> {
    if imports_left == 0 {
        restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
        return Err(CliError::GitBusy);
    }
    if marker_exists(repo) {
        remove_marker(repo)?;
    }
    let baseline = expected
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    let publish = published
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    let mut observed_for_retry = None;
    if let Some((observed, import_summary)) =
        super::import::import_transient(repo, idx, signer, baseline.as_ref(), publish.as_ref())?
    {
        observed_for_retry = Some(copy_state(&observed));
        expected = Some(observed);
        reimported.extend(import_summary);
    }
    let mapping = super::mapping::load(repo, idx)?;
    match export_once(
        repo,
        idx,
        signer,
        &mapping,
        expected.as_ref(),
        observed_for_retry,
        &carried_deletions,
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            carried_deletions.extend(deletions);
            if imports_left == 1 {
                restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
                Err(CliError::GitBusy)
            } else {
                reimport_and_export(
                    repo,
                    idx,
                    signer,
                    imports_left.saturating_sub(1),
                    format,
                    expected,
                    published,
                    published_sync,
                    carried_deletions,
                    reimported,
                )
            }
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(AttemptOutcome::NoWrite {
            state,
            reconciled,
            mut summary,
        }) => {
            if reconciled
                && published
                    .as_ref()
                    .is_none_or(|state_before| !same_git_state(state_before, &state))
            {
                record_export_operation(repo, idx, signer, format, state, &[], None)?;
            }
            summary.reimported = reimported;
            Ok(summary)
        }
        Ok(AttemptOutcome::Unavailable) => Ok(ExportSummary {
            reimported,
            ..ExportSummary::default()
        }),
        Ok(AttemptOutcome::Written(mut summary)) => {
            summary.reimported = reimported;
            Ok(summary)
        }
    }
}

/// Re-appends the original Sync_Point after retry exhaustion. Retry imports
/// already kept its refs and `HEAD` in their records; this final no-change
/// import makes the log tip exact again without discarding their history.
fn restore_sync_point(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    sync_id: Option<&ObjectId>,
) -> Result<(), CliError> {
    let Some(sync_id) = sync_id else {
        return Ok(());
    };
    if idx.git_syncs().last() == Some(sync_id) {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_IMPORT,
        &view,
        std::slice::from_ref(sync_id),
        None,
    )?;
    Ok(())
}

fn commit_exists(reader: &mut CatFile, id: &GitId) -> Result<bool, CliError> {
    Ok(matches!(reader.read(id)?, Some((GitObjectType::Commit, _))))
}

/// Finishes the interrupted export's transaction under the compare-and-swap
/// it started with: a ref or `HEAD` is set to its planned value only while it
/// still holds the value the export observed, including absence, and only if
/// the target commit exists in Git.
fn finish_interrupted_refs(
    cfg: &GitConfig,
    git: &Git,
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<Interference, CliError> {
    let interference = detect_interference(current, previous, marker, planned);
    for name in &interference.refs {
        print_warning(&format!(
            "left {} unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
            escape(name)
        ));
    }
    if interference.head {
        print_warning(
            "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
        );
    }
    let planned_refs = sync_ref_map(planned);
    let mut reader = CatFile::start(git)?;
    let mut updates = Vec::new();
    let mut barrier_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before) in before_refs {
            let target = planned_refs.get(name).cloned();
            let now = current.refs.get(name).cloned();
            if now == target {
                if *before != target {
                    barrier_refs.insert(name.clone());
                }
                continue;
            }
            if now == *before {
                if let Some(target_id) = &target {
                    if !commit_exists(&mut reader, target_id)? {
                        print_warning(&format!(
                            "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                            escape(name),
                            hex::encode(target_id.bytes())
                        ));
                        continue;
                    }
                }
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: now,
                    new: target,
                });
            }
        }
        for (name, target_id) in &planned_refs {
            if !before_refs.contains_key(name) && current.refs.get(name) == Some(target_id) {
                barrier_refs.insert(name.clone());
            }
        }
    } else {
        // Legacy markers carry no observed refs. Keep them readable and use
        // the previous Sync_Point exactly as recovery did before the keys existed.
        let previous_refs = previous.map(sync_ref_map).unwrap_or_default();
        let mut names = BTreeSet::new();
        names.extend(previous_refs.keys().cloned());
        names.extend(planned_refs.keys().cloned());
        let no_previous = previous.is_none();
        for name in names {
            let before = previous_refs.get(&name).cloned();
            let target = planned_refs.get(&name).cloned();
            let now = current.refs.get(&name).cloned();
            if now == target {
                if before != target || (no_previous && target.is_some()) {
                    barrier_refs.insert(name);
                }
                continue;
            }
            if no_previous || now == before || now == target {
                if let Some(target_id) = &target {
                    if !commit_exists(&mut reader, target_id)? {
                        print_warning(&format!(
                            "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                            escape(&name),
                            hex::encode(target_id.bytes())
                        ));
                        continue;
                    }
                }
                updates.push(RefUpdate {
                    name,
                    old: now,
                    new: target,
                });
            }
        }
    }

    // An attached HEAD moves only onto a ref that holds its planned commit,
    // never onto one Git moved while the export was interrupted. A detached
    // HEAD moves only to a commit present in Git.
    let head_ref_ready = match &planned.head {
        HeadState::Attached(name) => {
            updates.iter().any(|update| update.name == *name)
                || current.refs.get(name) == planned_refs.get(name)
        }
        HeadState::Detached(id) => commit_exists(&mut reader, id)?,
        HeadState::Unborn(_) => true,
    };
    drop(reader);
    let mut head_update = None;
    let mut barrier_head = false;
    if current.head != planned.head {
        let can_replay = head_ref_ready
            && marker.before_head.as_ref().map_or_else(
                || previous.is_none() || previous.is_some_and(|sync| current.head == sync.head),
                |before_head| current.head == *before_head,
            );
        if can_replay {
            head_update = Some(HeadUpdate {
                new: planned.head.clone(),
                old: current.head.clone(),
            });
        }
    } else {
        let head_was_planned = marker.before_head.as_ref().map_or_else(
            || previous.is_none() || previous.is_some_and(|sync| sync.head != planned.head),
            |before_head| *before_head != planned.head,
        );
        if head_was_planned {
            barrier_head = true;
        }
    }
    refs::flush_barriers(cfg, git, &barrier_refs, barrier_head)?;
    apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    Ok(interference)
}

fn operation_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    if let Some(cursor) = marker.operation_cursor {
        return idx
            .ops()
            .iter()
            .skip(cursor)
            .filter(|op| op.op_type == op_type::GIT_EXPORT)
            .find_map(|op| export_operation_sync(idx, op.position));
    }
    if marker.before_refs.is_some() {
        return None;
    }
    match (idx.git_syncs().last(), &marker.from) {
        (None, _) => None,
        (Some(latest), None) => Some(latest.clone()),
        (Some(latest), Some(from)) if latest != from => Some(latest.clone()),
        _ => None,
    }
}

/// The sync record of the marker's export Operation when it is in the log, so
/// its refs and `HEAD` are done. Markers without `exported` fall back to the
/// log check.
fn export_recorded_sync(idx: &OpIndex, marker: &Marker) -> Option<ObjectId> {
    marker
        .exported
        .clone()
        .or_else(|| operation_recorded_sync(idx, marker))
}

struct RecoveryBaseline {
    sync: Option<GitSyncRecord>,
    reconciled: bool,
}

/// The baseline for interference not yet reconciled with the View. While only
/// the index is pending, every sync after `exported` is a recovery import;
/// using its published state keeps later Git edits from being compared with
/// the export's original pre-transaction state again.
fn recovery_interference_baseline(
    repo: &Repo,
    idx: &OpIndex,
    marker: &Marker,
    previous: Option<&GitSyncRecord>,
) -> Result<RecoveryBaseline, CliError> {
    if let Some(exported) = &marker.exported {
        if let Some(latest) = idx.git_syncs().last() {
            if latest != exported {
                return load(repo, latest).map(|sync| RecoveryBaseline {
                    sync: Some(sync),
                    reconciled: true,
                });
            }
        }
    }
    Ok(RecoveryBaseline {
        sync: previous.cloned(),
        reconciled: false,
    })
}

/// Imports Git-side changes after export recovery and before the Snapshot,
/// populating `ctx` with any Git state read during import.
pub(crate) fn import_before_snapshot_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    ctx: &mut crate::commands::BridgeContext,
) -> Result<super::import::ImportSummary, CliError> {
    super::import::import_with_context(repo, idx, signer, ctx)
}

/// Resumes an interrupted export or pending Git index update before import.
pub fn resume_export(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    if !marker_exists(repo) {
        return Ok(());
    }
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_git_unavailable(unavailable.0);
            return Ok(());
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_git_ownership_refused(&message);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let mut marker = parse_marker(repo, cfg.object_format)?;
    let planned: GitSyncRecord = load(repo, &marker.sync)?;
    let previous = marker
        .from
        .as_ref()
        .map(|id| load::<GitSyncRecord>(repo, id))
        .transpose()?;
    // Replaying the mapping validates that every commit record the marker's
    // operation will name is still decodable before refs are touched.
    let _mapping = super::mapping::load(repo, idx)?;
    let recorded_sync = export_recorded_sync(idx, &marker);
    let recorded = recorded_sync.is_some();
    if marker.exported.is_none() {
        if let Some(sync) = recorded_sync {
            marker.exported = Some(sync);
            write_marker(repo, &marker)?;
        }
    }
    let interference_previous =
        recovery_interference_baseline(repo, idx, &marker, previous.as_ref())?;
    let interference = if !recorded {
        if let Some(operation) = index::in_progress(git.git_dir())? {
            print_warning(&format!(
                "left the interrupted Git export unfinished while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
            ));
            return Ok(());
        }
        for warning in super::export::rehydrate_commits(repo, &git, &cfg, &planned.commits)? {
            print_warning(&warning);
        }
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        finish_interrupted_refs(&cfg, &git, &current, previous.as_ref(), &marker, &planned)?
    } else {
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        detect_interference(
            &current,
            interference_previous.sync.as_ref(),
            &marker,
            &planned,
        )
    };

    let old_commit = if let Some(commit) = &marker.before_head_commit {
        commit.clone()
    } else {
        previous
            .as_ref()
            .and_then(|sync| head_commit(&sync.head, &sync_ref_map(sync)))
    };
    let pending = perform_index_update(
        repo,
        idx,
        signer,
        &git,
        &cfg,
        old_commit.as_ref(),
        &_mapping,
        &planned,
        &mut marker,
    )?;

    if !recorded {
        let actual_state = refs::read_state(git.git_dir(), &cfg, &git)?;
        marker.exported = Some(record_export_operation(
            repo,
            idx,
            signer,
            cfg.object_format,
            copy_state(&actual_state),
            &planned.commits,
            marker.operation_cursor,
        )?);
    }
    if interference.any() {
        idx.note_git_recovery_interference();
        let current = refs::read_state(git.git_dir(), &cfg, &git)?;
        let source = if interference_previous.reconciled {
            interference_previous.sync.as_ref().map(state_from_sync)
        } else {
            marker_observed_state(&marker)
                .or_else(|| interference_previous.sync.as_ref().map(state_from_sync))
        };
        import_interference_if_needed(
            repo,
            idx,
            signer,
            &cfg,
            source.as_ref(),
            &current,
            &interference,
        )?;
    }
    if pending {
        write_marker(repo, &marker)?;
    } else {
        remove_marker(repo)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
