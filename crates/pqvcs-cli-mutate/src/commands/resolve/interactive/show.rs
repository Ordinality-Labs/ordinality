//! Inline conflict preview rendering (`ord resolve --show`).

use std::path::PathBuf;

use crate::term::Style;

use super::super::preview_style::style_preview_for_path;
use super::super::tree_lookup::{
    open_tree_cache, resolve_optional_list_conflicts, resolve_target_conflicts,
};
use super::super::{
    conflict, escape, json, load_conflict, load_target_revision, paths_for_repo, write_stdout,
    CliError, LockMode, RunContext, PREVIEW_CONTEXT_LINES, RESOLVE_JSON_SCHEMA,
};

pub(in super::super) fn show_conflicts(
    ctx: &RunContext,
    rev_expr: Option<&str>,
    all: bool,
    raw_paths: &[PathBuf],
    as_json: bool,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--show requires at least one conflicted path (or pass --all)".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let target = load_target_revision(&repo, &idx, rev_expr)?;
    let mut cache = open_tree_cache(&repo, repo.store());
    let folding = repo.config().name_folding();
    let target_entries = if all {
        let entries =
            resolve_optional_list_conflicts(&repo, ctx, &mut cache, &target.change.tree, &[])?;
        if entries.is_empty() {
            if as_json {
                let out = json::success_stream("resolve", 192, |w| {
                    w.object(|obj| {
                        obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                        obj.field_str("mode", "show");
                        obj.field_str("revision", &target.rev_id.render());
                        obj.field_bool("is_working_copy", target.is_wc);
                        obj.field_array("conflicts", |_| {});
                    });
                });
                return write_stdout(ctx, &out);
            }
            return write_stdout(ctx, "no conflicts\n");
        }
        entries
    } else {
        let paths = paths_for_repo(&repo, ctx.work_dir(), raw_paths)?;
        resolve_target_conflicts(&mut cache, &target.change.tree, false, &paths, folding)?
    };

    if as_json {
        return super::super::hunk::show_conflicts_json(&repo, ctx, &target, &target_entries);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for (idx, (path, entry)) in target_entries.iter().enumerate() {
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize_multi(repo.store(), &conflict)?;
        let kind_desc = match conflict::origin_label(summary.origin) {
            Some(origin) => format!("{}, {origin}", summary.kind.as_str()),
            None => summary.kind.as_str().to_owned(),
        };
        let hunk_desc = match summary.hunk_count {
            Some(1) => ", 1 hunk".to_owned(),
            Some(n) => format!(", {n} hunks"),
            None => String::new(),
        };
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format_show_header(path, &kind_desc, &hunk_desc, style));
        let preview =
            conflict::render_preview_multi(repo.store(), &conflict, PREVIEW_CONTEXT_LINES)?;
        out.push_str(&style_preview_for_path(&preview, path, style));
    }
    write_stdout(ctx, &out)
}

pub(in super::super) fn format_show_header(
    path: &[u8],
    kind_desc: &str,
    hunk_desc: &str,
    style: Style,
) -> String {
    let escaped_path = escape(path);
    let meta = format!("[{kind_desc}{hunk_desc}] ===");
    format!(
        "{} {} {}\n",
        style.header("==="),
        style.path(&escaped_path),
        style.header(&meta),
    )
}
