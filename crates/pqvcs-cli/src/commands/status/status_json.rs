//! JSON rendering for `ord status --json`.

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::history::View;

use super::{
    git_prefix, kind_name, parked_git_ref, revision_full, revision_prefix, GitObservation,
    LineEndings, PathChange, PathChangeKind, StatusReport,
};
use crate::display::escape;
use crate::json::{self, JsonObject};

pub(super) fn render_status_json(status: &StatusReport) -> String {
    let items_count = status
        .changes
        .len()
        .saturating_add(status.conflicts.len())
        .saturating_add(status.unmaterialized.len())
        .saturating_add(status.pending.len())
        .saturating_add(status.too_large.len())
        .saturating_add(status.rescues.len())
        .saturating_add(status.portability.len())
        .saturating_add(status.warnings.len());
    let capacity = 512usize.saturating_add(items_count.saturating_mul(96));

    json::success_stream("status", capacity, |w| {
        w.object(|data| {
            data.field_str("working_copy", &status.working_copy);
            data.field_str("working_copy_prefix", &status.working_copy_prefix);
            data.field_opt_str("parent", status.parent.as_deref());
            data.field_opt_str("parent_prefix", status.parent_prefix.as_deref());
            data.field_array("changes", |arr| {
                for change in &status.changes {
                    arr.object(|item| write_path_change(item, change));
                }
            });
            data.field_array("conflicts", |arr| {
                for conflict in &status.conflicts {
                    arr.object(|item| {
                        item.field_str("path", &escape(&conflict.path));
                        item.field_str("kind", conflict.kind);
                        item.field_opt_str("origin", conflict.origin);
                        item.field_str("current", conflict.current_kind);
                        item.field_str("base", conflict.base_kind);
                        item.field_str("other", conflict.other_kind);
                    });
                }
            });
            data.field_array("unmaterialized_paths", |arr| {
                for entry in &status.unmaterialized {
                    arr.object(|item| {
                        item.field_str("path", &escape(&entry.path));
                        item.field_str("reason", &escape(&entry.reason));
                    });
                }
            });
            data.field_array("pending_paths", |arr| {
                for entry in &status.pending {
                    arr.object(|item| {
                        item.field_str("path", &escape(&entry.path));
                        item.field_str("reason", &escape(&entry.reason));
                    });
                }
            });
            data.field_array("too_large", |arr| {
                for entry in &status.too_large {
                    arr.object(|item| {
                        item.field_str("path", &escape(&entry.path));
                        item.field_u64("bytes", entry.bytes);
                    });
                }
            });
            data.field_array("rescues", |arr| {
                for entry in &status.rescues {
                    arr.object(|item| {
                        item.field_str("change_id", &entry.change_id);
                        item.field_str("change_id_prefix", &entry.change_id_prefix);
                        item.field_u64("files_count", entry.files_count);
                        item.field_str("summary", &entry.summary);
                    });
                }
            });
            data.field_array("portability_warnings", |arr| {
                for entry in &status.portability {
                    arr.object(|item| {
                        item.field_str("path", &escape(&entry.path));
                        item.field_str("reason", entry.reason);
                    });
                }
            });
            match &status.git {
                Some((observation, view)) => {
                    data.field_object("git", |git| write_git_observation(git, observation, view));
                }
                None => data.field_null("git"),
            }
            data.field_array("warnings", |arr| {
                for warning in &status.warnings {
                    arr.str(warning);
                }
            });
        });
    })
}

fn write_git_observation(obj: &mut JsonObject<'_>, observation: &GitObservation, view: &View) {
    match observation {
        GitObservation::Unavailable(reason) => {
            obj.field_str("status", "unavailable");
            obj.field_str("reason", reason);
        }
        GitObservation::OwnershipRefused(message) => {
            obj.field_str("status", "ownership_refused");
            obj.field_str("message", &escape(message.trim().as_bytes()));
        }
        GitObservation::Active {
            state,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            obj.field_str("status", "active");
            obj.field_object("head", |head| match &state.head {
                HeadState::Attached(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    let oid = state.refs.get(name);
                    let oid_hex = oid.map(|id| hex::encode(id.bytes()));
                    let oid_prefix = oid.map(git_prefix);
                    head.field_str("state", "attached");
                    head.field_str("branch", &escape(branch));
                    head.field_opt_str("oid", oid_hex.as_deref());
                    head.field_opt_str("oid_prefix", oid_prefix.as_deref());
                }
                HeadState::Detached(id) => {
                    head.field_str("state", "detached");
                    head.field_null("branch");
                    head.field_str("oid", &hex::encode(id.bytes()));
                    head.field_str("oid_prefix", &git_prefix(id));
                }
                HeadState::Unborn(name) => {
                    let branch = name
                        .strip_prefix(b"refs/heads/")
                        .map_or(name.as_slice(), |branch| branch);
                    head.field_str("state", "unborn");
                    head.field_str("branch", &escape(branch));
                    head.field_null("oid");
                    head.field_null("oid_prefix");
                }
            });
            obj.field_array("parked_branches", |arr| {
                for (name, revision) in view
                    .branches()
                    .iter()
                    .filter(|(name, _)| name.starts_with(b"parked:"))
                {
                    let git_ref = parked_git_ref(name);
                    let git_oid = git_ref.as_ref().and_then(|refname| state.refs.get(refname));
                    let git_ref_escaped = git_ref.as_ref().map(|r| escape(r));
                    let git_oid_hex = git_oid.map(|id| hex::encode(id.bytes()));
                    let git_oid_prefix = git_oid.map(git_prefix);
                    arr.object(|item| {
                        item.field_str("name", &escape(name));
                        item.field_opt_str("git_ref", git_ref_escaped.as_deref());
                        item.field_opt_str("git_oid", git_oid_hex.as_deref());
                        item.field_opt_str("git_oid_prefix", git_oid_prefix.as_deref());
                        item.field_str("revision", &revision_full(revision));
                        item.field_str("revision_prefix", &revision_prefix(revision));
                    });
                }
            });
            obj.field_bool("pending_index", *pending_index);
            obj.field_opt_str("operation", *operation);
            obj.field_array("sparse_paths", |arr| {
                for path in sparse {
                    arr.str(&escape(path));
                }
            });
        }
    }
}

fn write_path_change(obj: &mut JsonObject<'_>, change: &PathChange) {
    let path = escape(&change.path);
    obj.field_str("path", &path);
    match change.kind {
        PathChangeKind::Added => {
            obj.field_str("kind", "added");
        }
        PathChangeKind::Modified { line_endings } => {
            let le = match line_endings {
                LineEndings::No => "none",
                LineEndings::Only => "only",
                LineEndings::GitIgnoresOnly => "git_ignores_only",
            };
            obj.field_str("kind", "modified");
            obj.field_str("line_endings", le);
        }
        PathChangeKind::Deleted => {
            obj.field_str("kind", "deleted");
        }
        PathChangeKind::KindChanged { from, to } => {
            obj.field_str("kind", "kind_changed");
            obj.field_str("from", kind_name(from));
            obj.field_str("to", kind_name(to));
        }
    }
}
