//! JSON envelope serializers for `ord git sync`, `ord git fetch`, and `ord git push`.

use pqvcs_kernel::git::HeadState;

use super::{FetchArgs, PushArgs};
use crate::display::escape;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportSummary, RefChangeKind};
use crate::json::{self, Json};

pub(super) fn format_sync_json(
    import: &ImportSummary,
    export: &ExportSummary,
    warnings: Vec<String>,
) -> String {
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
                ("action", Json::text(action)),
                ("name", Json::text(escape(&update.name))),
            ])
        })
        .collect();
    let head = match &export.head {
        None => Json::Null,
        Some(HeadState::Attached(name)) => Json::Object(vec![
            ("kind", Json::text("attached")),
            ("ref", Json::text(escape(name))),
        ]),
        Some(HeadState::Detached(id)) => Json::Object(vec![
            ("kind", Json::text("detached")),
            ("commit", Json::text(hex::encode(id.bytes()))),
        ]),
        Some(HeadState::Unborn(name)) => Json::Object(vec![
            ("kind", Json::text("unborn")),
            ("ref", Json::text(escape(name))),
        ]),
    };
    let mut fields = vec![
        (
            "imported_commits",
            Json::Number(combined_import.commits as u64),
        ),
        ("parked_refs", Json::Array(parked_refs)),
        ("exported_commits", Json::Number(export.commits as u64)),
        ("updated_refs", Json::Array(updated_refs)),
        ("head", head),
    ];
    if !warnings.is_empty() {
        fields.push((
            "warnings",
            Json::Array(warnings.into_iter().map(Json::text).collect()),
        ));
    }
    json::success("git sync", Json::Object(fields))
}

pub(super) fn format_fetch_json(args: &FetchArgs, imported: &ImportSummary) -> String {
    let parked_refs = imported
        .parked_refs
        .iter()
        .map(|r| Json::text(escape(r)))
        .collect();
    let refspecs = args.refspecs.iter().cloned().map(Json::text).collect();
    json::success(
        "git fetch",
        Json::Object(vec![
            (
                "remote",
                match &args.remote {
                    Some(remote) => Json::text(remote.clone()),
                    None => Json::Null,
                },
            ),
            ("refspecs", Json::Array(refspecs)),
            ("prune", Json::Bool(args.prune)),
            ("all", Json::Bool(args.all)),
            ("imported_commits", Json::Number(imported.commits as u64)),
            ("parked_refs", Json::Array(parked_refs)),
        ]),
    )
}

pub(super) fn format_push_json(
    remote: &str,
    specs: &[String],
    args: &PushArgs,
    force_with_lease: bool,
    up_to_date: bool,
    export: &ExportSummary,
    warnings: Vec<String>,
) -> String {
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
                ("action", Json::text(action)),
                ("name", Json::text(escape(&update.name))),
            ])
        })
        .collect();
    let mut fields = vec![
        ("remote", Json::text(remote)),
        (
            "refspecs",
            Json::Array(specs.iter().cloned().map(Json::text).collect()),
        ),
        ("dry_run", Json::Bool(args.dry_run)),
        ("force_with_lease", Json::Bool(force_with_lease)),
        ("set_upstream", Json::Bool(args.set_upstream)),
        ("stack", Json::Bool(args.stack)),
        ("up_to_date", Json::Bool(up_to_date)),
        ("exported_commits", Json::Number(export.commits as u64)),
        ("updated_refs", Json::Array(updated_refs)),
    ];
    if !warnings.is_empty() {
        fields.push((
            "warnings",
            Json::Array(warnings.into_iter().map(Json::text).collect()),
        ));
    }
    json::success("git push", Json::Object(fields))
}
