//! Crash and deferred-index marker for colocated Git exports.
//!
//! Each workspace stores its own marker at
//! `<workspace_dir>/git/export-pending` so recovery and deferred index updates
//! remain isolated across linked workspaces.

use std::collections::BTreeMap;
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::PathBuf;

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

#[cfg(target_os = "linux")]
use super::super::atomic_write::rename_for_atomic_write;
use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::super::index::ResetTarget;
use super::super::MAX_EXPORT_MARKER_BYTES;
use super::{render_head, PendingIndex, PendingStage};
use pqvcs_cli_core::repo::{flush_dir, Repo};
#[cfg(target_os = "linux")]
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

/// The marker's file name in `<workspace_dir>/git` (Requirement 13.2).
pub const MARKER: &str = "export-pending";

/// A Rescue_Revision the marker names, with the staged Git tree it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MarkerRescue {
    #[doc(hidden)]
    pub revision: ObjectId,
    /// Missing only in a marker written before `rescue-tree` was recorded.
    #[doc(hidden)]
    pub staged_tree: Option<GitId>,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct Marker {
    /// Owning workspace name recorded when the marker was written. Missing
    /// only in legacy markers written before per-workspace markers existed.
    #[doc(hidden)]
    pub workspace: Option<String>,
    #[doc(hidden)]
    pub sync: ObjectId,
    #[doc(hidden)]
    pub from: Option<ObjectId>,
    /// `HEAD` as the export read it before its transaction. Missing only in
    /// a marker written before the observed values were recorded.
    #[doc(hidden)]
    pub before_head: Option<HeadState>,
    /// The commit `before_head` resolved to before the export transaction
    /// (`Some(None)` when unborn). Missing only in legacy markers.
    #[doc(hidden)]
    pub before_head_commit: Option<Option<GitId>>,
    /// Each managed ref observed before the export's transaction, plus every
    /// transaction ref absent then as `None`. The map itself is missing only
    /// in a marker written before the observed values were recorded.
    #[doc(hidden)]
    pub before_refs: Option<BTreeMap<Vec<u8>, Option<GitId>>>,
    /// Raw Git tag object OIDs observed before the export's transaction,
    /// recorded only for annotated tags. Missing in legacy markers or when no
    /// annotated tags existed before the export.
    #[doc(hidden)]
    pub before_raw_tags: Option<BTreeMap<Vec<u8>, GitId>>,
    /// Raw Git tag object OIDs planned after the export's transaction,
    /// recorded only for annotated tags. Missing in legacy markers or when no
    /// annotated tags are planned.
    #[doc(hidden)]
    pub planned_raw_tags: Option<BTreeMap<Vec<u8>, GitId>>,
    #[doc(hidden)]
    pub index: Option<PendingIndex>,
    #[doc(hidden)]
    pub rescue: Option<MarkerRescue>,
    /// The Git_Sync_Record of the recorded export Operation: refs and `HEAD`
    /// are done and only index work remains.
    #[doc(hidden)]
    pub exported: Option<ObjectId>,
    /// The next Operation_Log position when the marker was written. The
    /// export Operation for this marker cannot appear before it.
    #[doc(hidden)]
    pub operation_cursor: Option<usize>,
}

#[doc(hidden)]
pub fn marker_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join("git").join(MARKER)
}

#[doc(hidden)]
pub fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    write_marker_with_durability(repo, marker, WriteDurability::FULL)
}

fn format_marker(repo: &Repo, marker: &Marker) -> String {
    let workspace = marker.workspace.as_deref().unwrap_or(repo.workspace_name());
    let mut text = format!("workspace = {workspace}\n");
    text.push_str(&format!("sync = {}\n", marker.sync.render()));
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
    if let Some(before_raw_tags) = &marker.before_raw_tags {
        for (name, value) in before_raw_tags {
            text.push_str(&format!(
                "before-raw-tag = {} {}\n",
                hex::encode(name),
                hex::encode(value.bytes())
            ));
        }
    }
    if let Some(planned_raw_tags) = &marker.planned_raw_tags {
        for (name, value) in planned_raw_tags {
            text.push_str(&format!(
                "planned-raw-tag = {} {}\n",
                hex::encode(name),
                hex::encode(value.bytes())
            ));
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
    text
}

pub(super) fn write_marker_with_durability(
    repo: &Repo,
    marker: &Marker,
    durability: WriteDurability,
) -> Result<(), CliError> {
    let path = marker_path(repo);
    let text = format_marker(repo, marker);
    atomic_write_with_retry(&path, text.as_bytes(), durability)
}

/// RAII guard for a staged `.ord/git/export-pending` temporary file on Linux.
///
/// Writes the marker payload to a unique sibling temporary file in `.ord/git`
/// before Barrier 1 `syncfs(2)` so the payload is durable prior to rename. If
/// dropped before publication (for example, on Barrier 1 error or `ENOSYS`/
/// `EPERM` fallback), removes the temporary file.
#[cfg(target_os = "linux")]
pub(super) struct StagedExportMarker {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
}

#[cfg(target_os = "linux")]
impl StagedExportMarker {
    pub(super) fn stage(repo: &Repo, marker: &Marker) -> Result<Self, CliError> {
        let target = marker_path(repo);
        let parent = target.parent().ok_or_else(|| {
            CliError::io(
                target.as_path(),
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "export marker target has no parent directory",
                ),
            )
        })?;
        fs::create_dir_all(parent).map_err(|e| CliError::io(parent, e))?;
        let text = format_marker(repo, marker);
        let (temp, mut file) =
            temp_name::create_temp_file(parent, |suffix| format!("{MARKER}.tmp-{suffix}"))
                .map_err(|(err_path, source)| CliError::io(err_path, source))?;
        let write_res = file.write_all(text.as_bytes());
        drop(file);
        if let Err(source) = write_res {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), source));
        }
        Ok(Self {
            temp,
            target,
            published: false,
        })
    }

    pub(super) fn publish_and_flush_dir(mut self) -> Result<(), CliError> {
        if let Err(source) = rename_for_atomic_write(&self.temp, &self.target) {
            let _ = fs::remove_file(&self.temp);
            self.published = true;
            return Err(CliError::io(self.target.as_path(), source));
        }
        self.published = true;
        if let Some(parent) = self.target.parent() {
            flush_dir(parent)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for StagedExportMarker {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

pub(super) fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    remove_marker_coalesced(repo, false)
}

pub(super) fn remove_marker_coalesced(repo: &Repo, defer_dir_sync: bool) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    }
    if defer_dir_sync {
        return Ok(());
    }
    path.parent().map_or(Ok(()), flush_dir)
}

fn parse_object_id(value: &str) -> Result<ObjectId, CliError> {
    ObjectId::parse(value).map_err(|_| CliError::GitData("malformed export marker object ID"))
}

fn parse_git_id(format: ObjectFormat, value: &str) -> Result<GitId, CliError> {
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

fn parse_head(format: ObjectFormat, value: &str) -> Result<HeadState, CliError> {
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

#[doc(hidden)]
pub fn parse_marker(repo: &Repo, format: ObjectFormat) -> Result<Marker, CliError> {
    let path = marker_path(repo);
    let bytes = match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::io(
                path.as_path(),
                io::Error::from(io::ErrorKind::NotFound),
            ));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData(
                ".ord/git/export-pending is not a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData(
                ".ord/git/export-pending exceeds size limit",
            ));
        }
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| CliError::GitData("export marker is not UTF-8"))?;
    let mut workspace = None;
    let mut sync = None;
    let mut from = None;
    let mut before_head = None;
    let mut before_head_commit = None;
    let mut before_refs = BTreeMap::new();
    let mut before_refs_seen = false;
    let mut before_raw_tags = BTreeMap::new();
    let mut before_raw_tags_seen = false;
    let mut planned_raw_tags = BTreeMap::new();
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
            "workspace" if workspace.is_none() => {
                if value.is_empty() {
                    return Err(CliError::GitData("malformed export marker workspace"));
                }
                if value != repo.workspace_name() {
                    return Err(CliError::GitData(
                        "export marker belongs to a different workspace",
                    ));
                }
                workspace = Some(value.to_owned());
            }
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
            "before-raw-tag" => {
                before_raw_tags_seen = true;
                let (name, id) = value
                    .split_once(' ')
                    .ok_or(CliError::GitData("malformed export marker raw tag"))?;
                let id = parse_git_id(format, id)?;
                if before_raw_tags.insert(parse_ref_name(name)?, id).is_some() {
                    return Err(CliError::GitData("repeated export marker raw tag"));
                }
            }
            "planned-raw-tag" => {
                let (name, id) = value
                    .split_once(' ')
                    .ok_or(CliError::GitData("malformed export marker raw tag"))?;
                let id = parse_git_id(format, id)?;
                if planned_raw_tags.insert(parse_ref_name(name)?, id).is_some() {
                    return Err(CliError::GitData("repeated export marker raw tag"));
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
    let err = CliError::GitData;
    let sync = sync.ok_or(err("export marker has no sync record"))?;
    let from = from.ok_or(err("export marker has no from record"))?;
    if before_head.is_none() && before_refs_seen {
        return Err(err("export marker has before-ref without before-head"));
    }
    if before_head.is_none() && before_raw_tags_seen {
        return Err(err("export marker has before-raw-tag without before-head"));
    }
    if rescue.is_none() && rescue_tree.is_some() {
        return Err(err("export marker has rescue-tree without rescue"));
    }
    let before_refs = before_head.as_ref().map(|_| before_refs);
    let before_raw_tags = (!before_raw_tags.is_empty()).then_some(before_raw_tags);
    let planned_raw_tags = (!planned_raw_tags.is_empty()).then_some(planned_raw_tags);
    let rescue = rescue.map(|revision| MarkerRescue {
        revision,
        staged_tree: rescue_tree,
    });
    let index = if index {
        let stage = stage.ok_or(err("pending index has no stage"))?;
        if matches!(stage, PendingStage::Capture | PendingStage::Reset) && head.is_none() {
            return Err(err("pending index reset has no head"));
        }
        Some(PendingIndex {
            stage,
            target: head,
            sparse,
            staged,
        })
    } else {
        if stage.is_some() || head.is_some() || staged.is_some() || !sparse.is_empty() {
            return Err(err("export marker has index state without pending"));
        }
        None
    };
    Ok(Marker {
        workspace,
        sync,
        from,
        before_head,
        before_head_commit,
        before_refs,
        before_raw_tags,
        planned_raw_tags,
        index,
        rescue,
        exported,
        operation_cursor,
    })
}
