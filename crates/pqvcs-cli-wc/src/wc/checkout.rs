//! Checkout, rescues and resuming (Requirements 3.4, 3.6, 9, 10.1 to 10.3,
//! 10.5; design.md, "CLI: checkout", "Crash safety" and "Windows").
//!
//! A command that rewrites the Working_Copy calls [`begin`] (the
//! `.ord/checkout-pending` marker, flushed), appends its Operation, and then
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
//! 4. Per path: parents must be real directories (a regular file or true
//!    symlink in the way is removed after rescue, never written through;
//!    unsupported entries such as Windows junctions stay intact and block
//!    descendants); the disk is looked at
//!    again just before the rename or removal, and anything new is rescued in
//!    its own Operation; files go through a temporary file, `sync_all` and
//!    `rename`; read-only files and files held by other programs become
//!    Pending_Paths.
//! 5. Updates WC_State and removes the marker.
//!
//! The invariant: no byte that isn't in the Object_Store is replaced or
//! removed, and nothing is written outside the Working_Copy root.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::Metadata;
#[cfg(test)]
use std::fs::{self, File};
#[cfg(all(test, unix))]
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;
#[cfg(any(test, not(feature = "fault-injection")))]
use std::time::Duration;

use pqvcs_cli_core::error::CliError;
#[cfg(test)]
use pqvcs_cli_core::helpers::os_bytes;
use pqvcs_cli_core::helpers::FsEntryKind;
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::chunk::ChunkerParams;
#[cfg(test)]
use pqvcs_kernel::chunk::{read_file, store_file};
#[cfg(test)]
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
#[cfg(test)]
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::history::{ChangeId, EntryKind};
#[cfg(test)]
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
#[cfg(any(unix, windows))]
use pqvcs_kernel_store::PackIndexSnapshot;

use crate::wc::portable::{NameFolding, Problem};
#[cfg(any(unix, windows))]
use crate::wc::state::WcFingerprint;
#[cfg(test)]
use crate::wc::state::WcRecords;
use crate::wc::state::{self, mtime_ns, Entry, PathState, WcRecord, WcState};
#[cfg(test)]
use crate::wc::tree::build_tree;
use crate::wc::tree::{EmptyDirs, TreeCache};

mod ctx_commit;
mod ctx_records;
mod ctx_state;
mod marker;
mod path_helpers;
#[cfg(test)]
mod test_probes;

use self::ctx_commit::run_with_coalesced;
#[cfg(any(target_os = "linux", test))]
use self::marker::format_marker;
#[cfg(test)]
use self::marker::parse_marker;
#[cfg(all(test, target_os = "linux"))]
use self::marker::read_marker;
pub use self::marker::{
    begin, checkout, checkout_with_state, marker_path, resume, resume_report, retry_pending,
    retry_pending_report, retry_pending_with_state, validate_marker,
};
use self::marker::{remove_marker, write_marker, Marker, MarkerDirty};
#[cfg(any(unix, test))]
use self::path_helpers::dirs_of;
#[cfg(not(target_os = "linux"))]
use self::path_helpers::is_dir_link;
#[cfg(any(unix, test))]
pub(crate) use self::path_helpers::os_name;
#[cfg(all(test, unix))]
use self::path_helpers::os_name_for_unix;
#[cfg(target_os = "linux")]
use self::path_helpers::temp_path_with;
pub(crate) use self::path_helpers::{abs_path, ancestors, clash_losers, split_last};
use self::path_helpers::{
    depth, descendant_bounds, is_busy, is_real_dir, random_hex, reason_of, remove_entry, set_exec,
};
#[cfg(test)]
use self::path_helpers::{
    is_below, listing_has_folded_name, note_key_probe, note_key_scan, same_entry,
};
#[cfg(any(target_os = "linux", test))]
use self::staging::Staged;
#[cfg(windows)]
use self::staging::WindowsRecordMetadata;
use self::staging::{BatchGuard, PreparedWrite};
#[cfg(test)]
use self::test_probes::{
    conflict_render_probe, drop_probe, drop_records, drop_records_keeping, legacy_drop, load_flat,
    put_path, temp_path,
};

/// The marker's file name in `.ord` (Requirement 9.7).
pub const MARKER: &str = "checkout-pending";

/// The description of every Rescue_Revision (Requirement 9.4).
pub use pqvcs_cli_core::wc::RESCUE_DESCRIPTION;

/// The waits between tries of a rename or removal that fails with access
/// denied or a sharing violation (Requirement 9.5).
pub(crate) const BACKOFF_MS: [u64; 5] = pqvcs_kernel::atomic_rename::BUSY_BACKOFF_MS;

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

pub(in crate::wc) use self::sync::stage_pool::run_scoped_stage;
#[cfg(test)]
use self::sync::SYNC_WORKERS;
use self::sync::{PendingSync, SyncPool};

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
pub mod fault;

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(test, feature = "fault-injection")))]
mod fault;

use fault::Point;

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
    fn of(m: &Metadata, kind: FsEntryKind) -> Self {
        let kind = match kind {
            FsEntryKind::RealFile => 1,
            FsEntryKind::Symlink => 2,
            FsEntryKind::RealDir => 3,
            FsEntryKind::ReparsePoint | FsEntryKind::Other => 4,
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
    /// A true symbolic link; `content` is its stored target text.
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

/// Result of staging a symlink: `(temp_path, is_dir_link, fallback_pending_sync)`.
type StagedLink = (PathBuf, bool, PendingSync);

/// Cached rendered conflict payload: `Some((stored_id, bytes))` or `None` when
/// the conflict renders to no file on disk.
type RenderedConflict = Option<(ObjectId, Rc<[u8]>)>;

/// One Checkout's working state.
struct Ctx<'a> {
    repo: &'a Repo,
    idx: &'a mut OpIndex,
    signer: &'a Signer,
    params: ChunkerParams,
    /// WC_State as loaded: what is stored for each path.
    old: WcState,
    /// Delta overlay applied to `old` before saving the updated `WcState`.
    /// `Some(record)` inserts/replaces a record; `None` removes it.
    next_delta: BTreeMap<Vec<u8>, Option<WcRecord>>,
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
    listings: HashMap<Vec<u8>, Option<Listing>>,
    /// For disks that fold names: each recorded disk content by the fold key
    /// of its path, lazily populated on the first folded lookup miss in
    /// `is_stored`.
    folded: Option<HashMap<Vec<u8>, Vec<ObjectId>>>,
    /// Per-checkout cache of rendered conflict payloads keyed by conflict
    /// `ObjectId`, so each conflict renders at most once across pre-pass,
    /// record creation, and Step 4 staging.
    conflict_renders: HashMap<ObjectId, RenderedConflict>,
    /// Per-checkout token embedded in staged temp names.
    temp_nonce: String,
    /// Monotonic counter for temp names within this checkout.
    temp_seq: u64,
    /// Working-copy directories whose entries this checkout changed. They are
    /// flushed before WC_State and marker removal may commit the checkout.
    #[cfg_attr(all(not(unix), not(test)), allow(dead_code))]
    dirty_dirs: BTreeSet<PathBuf>,
    /// Active `.ord/checkout-pending` marker while Step 4 runs, so a directory
    /// recreated after planning persists its parent before `create_dir`.
    #[cfg_attr(all(not(unix), not(test)), allow(dead_code))]
    marker: Option<Marker>,
    #[cfg(test)]
    listing_reads: usize,
    #[cfg(all(test, unix))]
    other_alias_checks: usize,
    #[cfg(test)]
    force_link_fallback: bool,
    /// Handle to the lazily initialized process-wide bounded worker pool for
    /// fallback/non-Linux file and directory syncs.
    sync_pool: SyncPool,
    /// On Linux, whether `syncfs(2)` batch barriers are still enabled for this
    /// checkout. Flipped to `false` if the kernel/sandbox returns `ENOSYS` or
    /// `EPERM`.
    #[cfg(target_os = "linux")]
    syncfs_enabled: bool,
    /// Bounded cache of verified parent directory FDs (Unix) or verified
    /// ancestor paths (non-Unix).
    #[cfg(unix)]
    dir_cache: dir_cache::DirFdCache,
    #[cfg(not(unix))]
    dir_cache: dir_cache::DirCache,
    /// Step 3 file fingerprints for regular files read during this checkout.
    #[cfg(any(unix, windows))]
    prepass_files: HashMap<Vec<u8>, dir_cache::PrepassFile>,
    /// Write targets observed as absent in Step 3 (`Action::Proceed`, no
    /// differently-cased sibling) that can attempt an atomic no-replace rename
    /// in Step 4 before falling back to `recheck_attempt`.
    prepass_absent: HashSet<Vec<u8>>,
    /// Shared pack-index snapshot captured once before Step 3 prepass so
    /// settled packed files avoid per-file loose `statx` and packs-dir probes.
    #[cfg(any(unix, windows))]
    prepass_pack_snapshot: Option<PackIndexSnapshot>,
    /// Wall-clock timestamp captured before Step 3 begins, used as the
    /// conservative racy-clean reference for single-read Step 4 rechecks.
    #[cfg(any(unix, windows))]
    observed_ns: u64,
    /// Remaining Step 4 staging uses per target `ObjectId` so cached blobs can
    /// serve duplicate paths and be freed immediately after their last use.
    remaining_blob_uses: HashMap<ObjectId, usize>,
}

pub(crate) mod dir_cache;
mod fs_ops;
mod lazy_batch;
mod no_replace;
mod parents;
pub(crate) mod plan;
mod prepass;
mod staging;
mod sync;
mod transaction;
#[cfg(test)]
use self::plan::{name_problem_for_platform, plan_and_diff_trees, rescue_parent, Plan};
#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub use self::sync::syncfs_hook as checkout_syncfs_hook;
pub use self::transaction::{
    execute_transaction, execute_transaction_with_hooks, CheckoutTx, CheckoutTxHooks,
    ExtraPendingOp,
};
#[cfg(test)]
mod dir_cache_tests;
#[cfg(test)]
mod journal_tests;
#[cfg(test)]
mod no_replace_tests;
#[cfg(test)]
mod plan_reuse_tests;
#[cfg(test)]
mod plan_tests;
#[cfg(test)]
mod prefetch_tests;
#[cfg(test)]
mod retry_pending_tests;
#[cfg(test)]
mod step5_prune_tests;
#[cfg(all(test, target_os = "linux"))]
mod syncfs_tests;
#[cfg(test)]
mod tests;
