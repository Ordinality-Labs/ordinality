//! JSON envelope output helpers for `ord resolve`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;

use super::{
    conflict_entries, is_conflict_modified_on_disk, load_conflict, load_target_revision,
    paths_for_repo, resolve_conflict_path, write_stdout, ResolutionMode,
};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::wc::conflict;
use crate::wc::state::WcState;

pub(super) fn emit_conflict_list_json(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::super::open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let conflicts = conflict_entries(&target.flat);
    if conflicts.is_empty() {
        return write_stdout(&json::success(
            "resolve",
            Json::Object(vec![
                ("mode", Json::String("list".to_owned())),
                ("revision", Json::String(target.rev_id.to_string())),
                ("conflicts", Json::Array(Vec::new())),
            ]),
        ));
    }
    let target_paths = if raw_paths.is_empty() {
        conflicts.keys().cloned().collect::<Vec<_>>()
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        let case_insensitive = repo.config().case_insensitive;
        let mut out = Vec::with_capacity(paths.len());
        let mut seen = BTreeSet::new();
        for req in &paths {
            let resolved = resolve_conflict_path(&conflicts, req, case_insensitive)?;
            if seen.insert(resolved.clone()) {
                out.push(resolved);
            }
        }
        out
    };
    let wc_state = if target.is_wc {
        Some(WcState::load(&repo)?)
    } else {
        None
    };
    let mut items = Vec::with_capacity(target_paths.len());
    for path in target_paths {
        let Some(entry) = conflicts.get(&path) else {
            continue;
        };
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let modified = match &wc_state {
            Some(state) => is_conflict_modified_on_disk(&repo, state, &path, &conflict)?,
            None => false,
        };
        items.push(Json::Object(vec![
            (
                "path",
                Json::String(String::from_utf8_lossy(&path).into_owned()),
            ),
            ("kind", Json::String(summary.kind.as_str().to_owned())),
            (
                "origin",
                match conflict::origin_label(summary.origin) {
                    Some(origin) => Json::String(origin.to_owned()),
                    None => Json::Null,
                },
            ),
            (
                "hunk_count",
                match summary.hunk_count {
                    Some(n) => Json::Number(n as u64),
                    None => Json::Null,
                },
            ),
            ("modified_on_disk", Json::Bool(modified)),
            ("sides", Json::Number(summary.adds.len() as u64)),
        ]));
    }
    write_stdout(&json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::String("list".to_owned())),
            ("revision", Json::String(target.rev_id.to_string())),
            ("conflicts", Json::Array(items)),
        ]),
    ))
}

pub(super) fn emit_extract_json(
    rev_id: &ObjectId,
    resolved: &[u8],
    side_label: &str,
    dest: &Path,
) -> Result<(), CliError> {
    write_stdout(&json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::String("extract".to_owned())),
            ("revision", Json::String(rev_id.to_string())),
            (
                "path",
                Json::String(String::from_utf8_lossy(resolved).into_owned()),
            ),
            ("side", Json::String(side_label.to_owned())),
            (
                "destination",
                Json::String(dest.to_string_lossy().into_owned()),
            ),
        ]),
    ))
}

pub(super) fn emit_applied_json(
    mode: ResolutionMode,
    op: &ObjectId,
    resolved_details: &[(Vec<u8>, String)],
) -> Result<(), CliError> {
    let mode_label = match mode {
        ResolutionMode::Take(_) => "take",
        ResolutionMode::MarkResolved { .. } => "mark_resolved",
    };
    write_stdout(&json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::String(mode_label.to_owned())),
            ("op", Json::String(op.to_string())),
            (
                "resolved",
                Json::Array(
                    resolved_details
                        .iter()
                        .map(|(path, how)| {
                            Json::Object(vec![
                                (
                                    "path",
                                    Json::String(String::from_utf8_lossy(path).into_owned()),
                                ),
                                ("action", Json::String(how.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
    ))
}

pub(super) fn emit_tool_json(
    tool: String,
    committed_paths: &[Vec<u8>],
    how: &str,
) -> Result<(), CliError> {
    write_stdout(&json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::String("tool".to_owned())),
            ("tool", Json::String(tool)),
            (
                "resolved",
                Json::Array(
                    committed_paths
                        .iter()
                        .map(|path| {
                            Json::Object(vec![
                                (
                                    "path",
                                    Json::String(String::from_utf8_lossy(path).into_owned()),
                                ),
                                ("action", Json::String(how.to_owned())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]),
    ))
}
