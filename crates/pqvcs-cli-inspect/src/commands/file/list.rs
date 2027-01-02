//! Output formatting helpers for `ord file list`.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

use super::super::log::{print, print_paged};
use super::super::RunContext;
use super::bytes_to_json_str;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::wc::state::Entry;

pub(super) fn emit_list_output(
    rev_id: &ObjectId,
    matched_entries: &[(&[u8], &Entry)],
    ctx: &RunContext,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let rev_hex = hex::encode(rev_id.digest());
        let paths_bytes: usize = matched_entries.iter().fold(0usize, |acc, (p, _)| {
            acc.saturating_add(p.len()).saturating_add(3)
        });
        let capacity = 256usize.saturating_add(paths_bytes);
        let out = json::success_stream("file list", capacity, |w| {
            w.object(|data| {
                data.field_str("revision", &rev_hex);
                data.field_array("files", |arr| {
                    for (path, _) in matched_entries {
                        arr.str(&bytes_to_json_str(path));
                    }
                });
                data.field_array("conflicted", |arr| {
                    for (path, entry) in matched_entries {
                        if entry.kind == EntryKind::Conflict {
                            arr.str(&bytes_to_json_str(path));
                        }
                    }
                });
            });
        });
        return print(&out, ctx);
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    for &(path, entry) in matched_entries {
        let escaped = escape(path);
        if entry.kind == EntryKind::Conflict {
            let _ = writeln!(
                out,
                "{} {}",
                style.conflict(&escaped),
                style.conflict("(conflicted)")
            );
        } else {
            let styled_path = match entry.kind {
                EntryKind::Executable => style.added(&escaped),
                EntryKind::Symlink => style.branch_badge(&escaped),
                _ => style.path(&escaped),
            };
            let _ = writeln!(out, "{styled_path}");
        }
    }
    print_paged(&out, ctx)
}
