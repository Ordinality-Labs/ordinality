//! Text and JSON summary formatters for `ord git` commands.

use std::fmt::Write as _;

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::json::Json;

use crate::display::escape;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};

pub(super) fn format_fetch_summary(imported: &ImportSummary) -> String {
    if imported.is_empty() {
        return "Fetched from Git and synced remote-tracking refs.\n".to_owned();
    }
    let mut out = String::new();
    if imported.commits > 0 {
        let _ = writeln!(
            out,
            "Fetched from Git and imported {} {}.",
            imported.commits,
            commit_noun(imported.commits)
        );
    } else {
        let _ = writeln!(out, "Fetched from Git and synced remote-tracking refs.");
    }
    if !imported.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &imported.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    out
}

pub(super) fn format_push_dry_run(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
) -> String {
    let mut out = String::new();
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Would push {} to {}{mode}.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

pub(super) fn format_push_summary(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    export: &ExportSummary,
) -> String {
    let mut out = String::new();
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    let mode = if force_with_lease {
        " (--force-with-lease)"
    } else {
        ""
    };
    let escaped_specs: Vec<String> = specs.iter().map(|s| escape(s.as_bytes())).collect();
    let _ = writeln!(
        out,
        "Pushed {} to {}{mode} and synced remote-tracking refs.",
        escaped_specs.join(", "),
        escape(remote.as_bytes())
    );
    out
}

fn commit_noun(count: usize) -> &'static str {
    if count == 1 {
        "commit"
    } else {
        "commits"
    }
}

pub(super) fn format_sync_summary(import: &ImportSummary, export: &ExportSummary) -> String {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());
    let degraded = combined_import.unavailable || export.unavailable;

    if !degraded
        && combined_import.is_empty()
        && export.commits == 0
        && export.updates.is_empty()
        && export.head.is_none()
        && export.warnings.is_empty()
    {
        return "Git sync: nothing changed.\n".to_owned();
    }

    let mut out = String::new();
    if combined_import.commits > 0 {
        let _ = writeln!(
            out,
            "Imported {} {} from Git.",
            combined_import.commits,
            commit_noun(combined_import.commits)
        );
    }
    if !combined_import.parked_refs.is_empty() {
        let _ = writeln!(out, "Parked refs:");
        for git_ref in &combined_import.parked_refs {
            let _ = writeln!(out, "  {}", escape(git_ref));
        }
    }
    if export.commits > 0 {
        let _ = writeln!(
            out,
            "Exported {} {} to Git.",
            export.commits,
            commit_noun(export.commits)
        );
    }
    if !export.updates.is_empty() {
        let _ = writeln!(out, "Updated refs:");
        for update in &export.updates {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            let _ = writeln!(out, "  {action} {}", escape(&update.name));
        }
    }
    if let Some(head) = &export.head {
        match head {
            HeadState::Attached(name) => {
                let _ = writeln!(out, "Updated HEAD: {}", escape(name));
            }
            HeadState::Detached(id) => {
                let _ = writeln!(out, "Updated HEAD: detached at {}", hex::encode(id.bytes()));
            }
            HeadState::Unborn(name) => {
                let _ = writeln!(out, "Updated HEAD: unborn {}", escape(name));
            }
        }
    }
    if !export.warnings.is_empty() {
        let _ = writeln!(out, "Warnings ({}):", export.warnings.len());
        for warning in &export.warnings {
            let _ = writeln!(out, "  {warning}");
        }
    }
    if degraded {
        if out.is_empty() {
            let _ = writeln!(
                out,
                "Git sync: degraded (Git unavailable; no Git refs were synced)."
            );
        } else {
            let _ = writeln!(
                out,
                "Git sync: degraded (Git became unavailable before sync completed)."
            );
        }
    }
    out
}

pub(super) fn push_summary_json(
    remote: &str,
    specs: &[String],
    force_with_lease: bool,
    dry_run: bool,
    up_to_date: bool,
    export: &ExportSummary,
) -> Json {
    Json::Object(vec![
        ("remote", Json::text(escape(remote.as_bytes()))),
        (
            "refs",
            Json::Array(
                specs
                    .iter()
                    .map(|s| Json::text(escape(s.as_bytes())))
                    .collect(),
            ),
        ),
        ("force_with_lease", Json::Bool(force_with_lease)),
        ("dry_run", Json::Bool(dry_run)),
        ("up_to_date", Json::Bool(up_to_date)),
        (
            "exported_commits",
            Json::Number(u64::try_from(export.commits).unwrap_or(u64::MAX)),
        ),
    ])
}

pub(super) fn sync_summary_json(import: &ImportSummary, export: &ExportSummary) -> Json {
    let mut combined_import = import.clone();
    combined_import.extend(export.reimported.clone());
    let parked_refs = combined_import
        .parked_refs
        .iter()
        .map(|r| Json::text(escape(r)))
        .collect();
    let updated_refs = export
        .updates
        .iter()
        .map(|update| {
            let action = match update.kind {
                RefChangeKind::Created => "created",
                RefChangeKind::Updated => "updated",
                RefChangeKind::Deleted => "deleted",
            };
            Json::Object(vec![
                ("name", Json::text(escape(&update.name))),
                ("action", Json::text(action)),
            ])
        })
        .collect();
    let head = match &export.head {
        Some(HeadState::Attached(name)) => Json::Object(vec![
            ("state", Json::text("attached")),
            ("target", Json::text(escape(name))),
        ]),
        Some(HeadState::Detached(id)) => Json::Object(vec![
            ("state", Json::text("detached")),
            ("target", Json::text(hex::encode(id.bytes()))),
        ]),
        Some(HeadState::Unborn(name)) => Json::Object(vec![
            ("state", Json::text("unborn")),
            ("target", Json::text(escape(name))),
        ]),
        None => Json::Null,
    };
    let warnings = export
        .warnings
        .iter()
        .map(|w| Json::text(w.as_str()))
        .collect();
    Json::Object(vec![
        (
            "imported_commits",
            Json::Number(u64::try_from(combined_import.commits).unwrap_or(u64::MAX)),
        ),
        ("parked_refs", Json::Array(parked_refs)),
        (
            "exported_commits",
            Json::Number(u64::try_from(export.commits).unwrap_or(u64::MAX)),
        ),
        ("updated_refs", Json::Array(updated_refs)),
        ("head", head),
        ("warnings", Json::Array(warnings)),
    ])
}

pub(super) fn delegated_git_summary_json(
    group: &str,
    subcmd: &str,
    mutating: bool,
    output: &[u8],
    sync: Option<(&ImportSummary, &ExportSummary)>,
) -> Json {
    Json::Object(vec![
        ("group", Json::text(group)),
        ("subcommand", Json::text(subcmd)),
        ("mutating", Json::Bool(mutating)),
        ("output", Json::text(escape(output))),
        (
            "sync",
            sync.map_or(Json::Null, |(import, export)| {
                sync_summary_json(import, export)
            }),
        ),
    ])
}
