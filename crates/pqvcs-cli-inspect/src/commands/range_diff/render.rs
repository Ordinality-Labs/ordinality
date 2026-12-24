//! Text and JSON rendering for `ord range-diff`.

use std::fmt::Write as _;

use super::{PairStatus, RangeDiffEntry, RevisionData};
use crate::commands::diff::{diff_files_json, diff_summary_json, render_stat_entries_styled};
use crate::commands::log::{format_time, hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::display::escape;
use crate::json::Json;
use crate::term::Style;

fn revision_json(rev: &RevisionData, include_stat: bool) -> Json {
    let mut fields = vec![
        ("change_id", Json::text(rev.change.id.render())),
        ("revision", Json::text(rev.id.render())),
        (
            "parents",
            Json::Array(
                rev.change
                    .parents
                    .iter()
                    .map(|p| Json::text(p.render()))
                    .collect(),
            ),
        ),
        ("time", Json::Number(rev.change.time)),
        ("timestamp", Json::text(format_time(rev.change.time))),
        ("signer", Json::text(rev.signer.clone())),
        ("has_conflict", Json::Bool(rev.has_conflict)),
        ("description", Json::text(rev.description_escaped.clone())),
    ];
    if include_stat {
        fields.push(("files", diff_files_json(&rev.diffs, false)));
        fields.push(("summary", diff_summary_json(&rev.diffs)));
    }
    Json::Object(fields)
}

pub(super) fn range_diff_json(
    left: &[RevisionData],
    right: &[RevisionData],
    entries: &[RangeDiffEntry],
    include_stat: bool,
) -> Json {
    let mut equal_count = 0u64;
    let mut modified_count = 0u64;
    let mut removed_count = 0u64;
    let mut added_count = 0u64;

    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry.status {
            PairStatus::Equal => equal_count = equal_count.saturating_add(1),
            PairStatus::Modified => modified_count = modified_count.saturating_add(1),
            PairStatus::Removed => removed_count = removed_count.saturating_add(1),
            PairStatus::Added => added_count = added_count.saturating_add(1),
        }
        let old_json = entry
            .old_idx
            .and_then(|i| left.get(i))
            .map_or(Json::Null, |r| revision_json(r, include_stat));
        let new_json = entry
            .new_idx
            .and_then(|i| right.get(i))
            .map_or(Json::Null, |r| revision_json(r, include_stat));
        let delta_json = entry.metadata_delta.as_ref().map_or(Json::Null, |delta| {
            Json::Object(vec![
                ("change_id_changed", Json::Bool(delta.change_id_changed)),
                ("description_changed", Json::Bool(delta.description_changed)),
                ("parents_changed", Json::Bool(delta.parents_changed)),
                ("signer_changed", Json::Bool(delta.signer_changed)),
            ])
        });
        items.push(Json::Object(vec![
            ("status", Json::text(entry.status.as_str())),
            ("symbol", Json::text(entry.status.symbol().to_string())),
            (
                "matched_by",
                Json::opt_text(entry.matched_by.map(|m| m.as_str().to_owned())),
            ),
            (
                "old_index",
                entry.old_idx.map_or(Json::Null, |i| {
                    Json::Number(u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX))
                }),
            ),
            (
                "new_index",
                entry.new_idx.map_or(Json::Null, |i| {
                    Json::Number(u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX))
                }),
            ),
            ("old", old_json),
            ("new", new_json),
            ("metadata_delta", delta_json),
            ("interdiff", Json::opt_text(entry.interdiff.clone())),
        ]));
    }

    Json::Object(vec![
        ("entries", Json::Array(items)),
        (
            "summary",
            Json::Object(vec![
                ("equal", Json::Number(equal_count)),
                ("modified", Json::Number(modified_count)),
                ("removed", Json::Number(removed_count)),
                ("added", Json::Number(added_count)),
            ]),
        ),
    ])
}

pub(super) fn render_range_diff_text(
    left: &[RevisionData],
    right: &[RevisionData],
    entries: &[RangeDiffEntry],
    show_stat: bool,
    include_patch: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    let left_width = left.len().max(1).to_string().len();
    let right_width = right.len().max(1).to_string().len();
    let dashes = "-".repeat(HEX_PREFIX);

    for entry in entries {
        let old_rev = entry.old_idx.and_then(|i| left.get(i));
        let new_rev = entry.new_idx.and_then(|i| right.get(i));

        let left_slot = match (entry.old_idx, old_rev) {
            (Some(i), Some(rev)) => format!(
                "{:>left_width$}:  {}",
                i.saturating_add(1),
                style.revision_id_unique(&hex_prefix(rev.id.digest(), HEX_PREFIX)),
            ),
            _ => format!("{:>left_width$}:  {}", "-", style.dim(&dashes)),
        };

        let right_slot = match (entry.new_idx, new_rev) {
            (Some(i), Some(rev)) => format!(
                "{:>right_width$}:  {}",
                i.saturating_add(1),
                style.revision_id_unique(&hex_prefix(rev.id.digest(), HEX_PREFIX)),
            ),
            _ => format!("{:>right_width$}:  {}", "-", style.dim(&dashes)),
        };

        let sym_str = entry.status.symbol().to_string();
        let styled_sym = match entry.status {
            PairStatus::Equal => style.ok(&sym_str),
            PairStatus::Modified => style.modified(&sym_str),
            PairStatus::Removed => style.deleted(&sym_str),
            PairStatus::Added => style.added(&sym_str),
        };

        let primary = new_rev.or(old_rev);
        let (cid_badge, desc) = match primary {
            Some(rev) => {
                let cid_rendered = rev.change.id.render();
                let cid_short = prefix(&cid_rendered, CHANGE_PREFIX);
                let badge = format!("[{}]", style.change_id_unique(cid_short));
                let desc = if rev.description_escaped.is_empty() {
                    style.dim("(no description)")
                } else {
                    rev.description_escaped.clone()
                };
                (badge, desc)
            }
            None => (String::new(), String::new()),
        };

        let _ = writeln!(
            out,
            "{left_slot} {styled_sym} {right_slot} {cid_badge} {desc}"
        );

        if show_stat {
            if let Some(rev) = primary {
                render_stat_entries_styled(&mut out, &rev.diffs, "    ", style);
            }
        }

        if include_patch && entry.status == PairStatus::Modified {
            if let (Some(old), Some(new)) = (old_rev, new_rev) {
                if old.change.description != new.change.description {
                    let _ = writeln!(out, "    {}", style.branch_badge("@@ description @@"));
                    let _ = writeln!(
                        out,
                        "    {}",
                        style.deleted(&format!("-{}", old.description_escaped))
                    );
                    let _ = writeln!(
                        out,
                        "    {}",
                        style.added(&format!("+{}", new.description_escaped))
                    );
                }
            }
            if let Some(hunks) = &entry.interdiff {
                render_interdiff_styled(&mut out, hunks, style);
            }
        }
    }

    out
}

fn render_interdiff_styled(out: &mut String, hunks: &str, style: Style) {
    for line in hunks.lines() {
        if line.starts_with("@@ ") {
            let _ = writeln!(out, "    {}", style.branch_badge(line));
        } else if line.starts_with("\\ ") {
            let _ = writeln!(out, "    {}", style.dim(line));
        } else if let Some(rest) = line.strip_prefix('+') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "    {}", style.added(&format!("+{escaped}")));
        } else if let Some(rest) = line.strip_prefix('-') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "    {}", style.deleted(&format!("-{escaped}")));
        } else if let Some(rest) = line.strip_prefix(' ') {
            let escaped = escape(rest.as_bytes());
            let _ = writeln!(out, "     {escaped}");
        } else {
            let _ = writeln!(out, "    {}", escape(line.as_bytes()));
        }
    }
}
