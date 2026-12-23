//! JSON rendering for `ord status --json`.

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::history::View;

use super::{
    git_prefix, kind_name, parked_git_ref, revision_full, revision_prefix, GitObservation,
    LineEndings, PathChange, PathChangeKind, StatusReport,
};
use crate::display::escape;
use crate::json::{self, Json};

#[doc(hidden)]
pub fn render_status_json(status: &StatusReport) -> String {
    let changes = status.changes.iter().map(path_change_json).collect();
    let conflicts = status
        .conflicts
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("kind", Json::text(item.kind)),
                ("origin", Json::opt_text(item.origin)),
                ("current", Json::text(item.current_kind)),
                ("base", Json::text(item.base_kind)),
                ("other", Json::text(item.other_kind)),
            ])
        })
        .collect();
    let unmaterialized_paths = status
        .unmaterialized
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(escape(&item.reason))),
            ])
        })
        .collect();
    let pending_paths = status
        .pending
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(escape(&item.reason))),
            ])
        })
        .collect();
    let too_large = status
        .too_large
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("bytes", Json::Number(item.bytes)),
            ])
        })
        .collect();
    let rescues = status
        .rescues
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("change_id", Json::text(&item.change_id)),
                ("change_id_prefix", Json::text(&item.change_id_prefix)),
                ("files_count", Json::Number(item.files_count)),
                ("summary", Json::text(&item.summary)),
            ])
        })
        .collect();
    let portability_warnings = status
        .portability
        .iter()
        .map(|item| {
            Json::Object(vec![
                ("path", Json::text(escape(&item.path))),
                ("reason", Json::text(item.reason)),
            ])
        })
        .collect();
    let warnings = status.warnings.iter().map(Json::text).collect();
    let git = match &status.git {
        Some((observation, view)) => git_observation_json(observation, view),
        None => Json::Null,
    };

    json::success(
        "status",
        Json::Object(vec![
            ("working_copy", Json::text(&status.working_copy)),
            (
                "working_copy_prefix",
                Json::text(&status.working_copy_prefix),
            ),
            ("parent", Json::opt_text(status.parent.as_deref())),
            (
                "parent_prefix",
                Json::opt_text(status.parent_prefix.as_deref()),
            ),
            ("changes", Json::Array(changes)),
            ("conflicts", Json::Array(conflicts)),
            ("unmaterialized_paths", Json::Array(unmaterialized_paths)),
            ("pending_paths", Json::Array(pending_paths)),
            ("too_large", Json::Array(too_large)),
            ("rescues", Json::Array(rescues)),
            ("portability_warnings", Json::Array(portability_warnings)),
            ("git", git),
            ("warnings", Json::Array(warnings)),
        ]),
    )
}

fn git_observation_json(observation: &GitObservation, view: &View) -> Json {
    match observation {
        GitObservation::Unavailable(reason) => Json::Object(vec![
            ("status", Json::text("unavailable")),
            ("reason", Json::text(*reason)),
        ]),
        GitObservation::OwnershipRefused(message) => Json::Object(vec![
            ("status", Json::text("ownership_refused")),
            ("message", Json::text(escape(message.trim().as_bytes()))),
        ]),
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            let head = match &state.head {
                HeadState::Attached(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    let oid = state.refs.get(name);
                    Json::Object(vec![
                        ("state", Json::text("attached")),
                        ("branch", Json::text(escape(branch))),
                        ("oid", Json::opt_text(oid.map(|id| hex::encode(id.bytes())))),
                        ("oid_prefix", Json::opt_text(oid.map(git_prefix))),
                    ])
                }
                HeadState::Detached(id) => Json::Object(vec![
                    ("state", Json::text("detached")),
                    ("branch", Json::Null),
                    ("oid", Json::text(hex::encode(id.bytes()))),
                    ("oid_prefix", Json::text(git_prefix(id))),
                ]),
                HeadState::Unborn(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    Json::Object(vec![
                        ("state", Json::text("unborn")),
                        ("branch", Json::text(escape(branch))),
                        ("oid", Json::Null),
                        ("oid_prefix", Json::Null),
                    ])
                }
            };
            let parked_branches = view
                .branches()
                .iter()
                .filter(|(name, _)| name.starts_with(b"parked:"))
                .map(|(name, revision)| {
                    let git_ref = parked_git_ref(name);
                    let git_oid = git_ref.as_ref().and_then(|refname| state.refs.get(refname));
                    Json::Object(vec![
                        ("name", Json::text(escape(name))),
                        (
                            "git_ref",
                            Json::opt_text(git_ref.as_ref().map(|r| escape(r))),
                        ),
                        (
                            "git_oid",
                            Json::opt_text(git_oid.map(|id| hex::encode(id.bytes()))),
                        ),
                        ("git_oid_prefix", Json::opt_text(git_oid.map(git_prefix))),
                        ("revision", Json::text(revision_full(revision))),
                        ("revision_prefix", Json::text(revision_prefix(revision))),
                    ])
                })
                .collect();
            let sparse_paths = sparse.iter().map(|path| Json::text(escape(path))).collect();
            Json::Object(vec![
                ("status", Json::text("active")),
                ("head", head),
                ("parked_branches", Json::Array(parked_branches)),
                ("pending_index", Json::Bool(*pending_index)),
                ("operation", Json::opt_text(*operation)),
                ("sparse_paths", Json::Array(sparse_paths)),
            ])
        }
    }
}

fn path_change_json(change: &PathChange) -> Json {
    let path = Json::text(escape(&change.path));
    match change.kind {
        PathChangeKind::Added => Json::Object(vec![("path", path), ("kind", Json::text("added"))]),
        PathChangeKind::Modified { line_endings } => {
            let le = match line_endings {
                LineEndings::No => "none",
                LineEndings::Only => "only",
                LineEndings::GitIgnoresOnly => "git_ignores_only",
            };
            Json::Object(vec![
                ("path", path),
                ("kind", Json::text("modified")),
                ("line_endings", Json::text(le)),
            ])
        }
        PathChangeKind::Deleted => {
            Json::Object(vec![("path", path), ("kind", Json::text("deleted"))])
        }
        PathChangeKind::KindChanged { from, to } => Json::Object(vec![
            ("path", path),
            ("kind", Json::text("kind_changed")),
            ("from", Json::text(kind_name(from))),
            ("to", Json::text(kind_name(to))),
        ]),
    }
}
