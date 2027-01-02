//! Terminal safety guards, overwrite confirmation, dry-run rendering, and
//! human/JSON summary output for `ord archive`.

use std::io;
use std::path::Path;

use super::super::log::print;
use super::super::RunContext;
use super::{ArchiveArgs, ArchiveFormat};
use crate::error::CliError;
use crate::json;

/// Summary produced after writing an archive.
#[derive(Debug)]
pub(super) struct ArchiveSummary {
    pub(super) revision_hex: String,
    pub(super) format: ArchiveFormat,
    pub(super) output_display: String,
    pub(super) entry_count: u64,
    pub(super) bytes: u64,
    pub(super) sha256_hex: String,
    pub(super) submodules: Vec<String>,
}

/// Summary produced when `--dry-run` previews an archive without writing files.
#[derive(Debug)]
pub(super) struct ArchiveDryRunSummary {
    pub(super) revision_hex: String,
    pub(super) format: ArchiveFormat,
    pub(super) output_display: String,
    pub(super) is_stdout: bool,
    pub(super) would_overwrite: bool,
    pub(super) entry_count: u64,
    pub(super) submodules: Vec<String>,
}

/// Refuses raw binary archive streaming to an interactive terminal or with `--json`
/// when `-o`/`--output` is omitted (outside `--dry-run`).
pub(super) fn ensure_stdout_allowed(
    args: &ArchiveArgs,
    ctx: &RunContext,
    stdout_is_terminal: bool,
) -> Result<(), CliError> {
    if args.dry_run || args.output.is_some() {
        return Ok(());
    }
    if ctx.is_json() {
        return Err(CliError::InvalidUsage(
            "cannot combine --json with archive output to stdout; pass -o/--output <PATH>"
                .to_owned(),
        ));
    }
    if stdout_is_terminal {
        return Err(CliError::InvalidUsage(
            "refusing to write raw archive bytes to an interactive terminal; pass -o <PATH> or redirect stdout to a file or pipe"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn destination_exists(path: &Path) -> bool {
    path.exists() || path.symlink_metadata().is_ok()
}

pub(super) fn confirm_overwrite(
    ctx: &RunContext,
    allow_overwrite: bool,
    display_path: &str,
    prompt_io: Option<(bool, &mut dyn io::BufRead)>,
) -> Result<bool, CliError> {
    if allow_overwrite {
        return Ok(true);
    }
    let prompt = format!("Overwrite existing archive '{display_path}'? [y/N] ");
    match prompt_io {
        Some((is_terminal, input)) => {
            let mut output = ctx.stdout_writer();
            ctx.confirm_prompt_in(false, is_terminal, &prompt, input, &mut output)
        }
        None => ctx.confirm_prompt(false, &prompt),
    }
}

pub(super) fn emit_submodule_warning(ctx: &RunContext, submodules: &[String]) {
    if submodules.is_empty() || ctx.is_json() || ctx.presentation().is_quiet() {
        return;
    }
    let noun = if submodules.len() == 1 {
        "submodule"
    } else {
        "submodules"
    };
    let verb = if submodules.len() == 1 {
        "is archived as an empty directory"
    } else {
        "are archived as empty directories"
    };
    ctx.write_warning(&format!(
        "omitted {noun} content ({verb}): {}",
        submodules.join(", ")
    ));
}

pub(super) fn emit_dry_run(
    summary: &ArchiveDryRunSummary,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let rendered = encode_archive_dry_run_json(summary);
        return print(&rendered, ctx);
    }
    if !ctx.presentation().is_quiet() {
        let entry_word = if summary.entry_count == 1 {
            "entry"
        } else {
            "entries"
        };
        let rev_short = summary
            .revision_hex
            .get(..12)
            .unwrap_or(&summary.revision_hex);
        let line = if summary.is_stdout {
            format!(
                "Dry-run: would stream to stdout ({}, {} {}, rev {})\n",
                summary.format.as_str(),
                summary.entry_count,
                entry_word,
                rev_short,
            )
        } else if summary.would_overwrite {
            format!(
                "Dry-run: would overwrite {} ({}, {} {}, rev {})\n",
                summary.output_display,
                summary.format.as_str(),
                summary.entry_count,
                entry_word,
                rev_short,
            )
        } else {
            format!(
                "Dry-run: would write {} ({}, {} {}, rev {})\n",
                summary.output_display,
                summary.format.as_str(),
                summary.entry_count,
                entry_word,
                rev_short,
            )
        };
        print(&line, ctx)?;
    }
    emit_submodule_warning(ctx, &summary.submodules);
    Ok(())
}

pub(super) fn emit_written_summary(
    summary: &ArchiveSummary,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let rendered = encode_archive_json(summary);
        return print(&rendered, ctx);
    }
    if !ctx.presentation().is_quiet() {
        let line = format!(
            "Wrote {} ({}, {} {}, {} bytes, sha256:{})\n",
            summary.output_display,
            summary.format.as_str(),
            summary.entry_count,
            if summary.entry_count == 1 {
                "entry"
            } else {
                "entries"
            },
            summary.bytes,
            summary.sha256_hex,
        );
        print(&line, ctx)?;
    }
    emit_submodule_warning(ctx, &summary.submodules);
    Ok(())
}

fn encode_archive_json(summary: &ArchiveSummary) -> String {
    let capacity = 256usize
        .saturating_add(summary.output_display.len())
        .saturating_add(summary.submodules.len().saturating_mul(32));
    json::success_stream("archive", capacity, |w| {
        w.object(|data| {
            data.field_str("revision", &summary.revision_hex);
            data.field_str("format", summary.format.as_str());
            data.field_str("output", &summary.output_display);
            data.field_u64("entry_count", summary.entry_count);
            data.field_u64("bytes", summary.bytes);
            data.field_str("sha256", &summary.sha256_hex);
            data.field_array("submodules", |arr| {
                for path in &summary.submodules {
                    arr.str(path);
                }
            });
        });
    })
}

pub(super) fn encode_archive_dry_run_json(summary: &ArchiveDryRunSummary) -> String {
    let capacity = 256usize
        .saturating_add(summary.output_display.len())
        .saturating_add(summary.submodules.len().saturating_mul(32));
    json::success_stream("archive", capacity, |w| {
        w.object(|data| {
            data.field_bool("dry_run", true);
            data.field_str("revision", &summary.revision_hex);
            data.field_str("format", summary.format.as_str());
            data.field_str("output", &summary.output_display);
            data.field_bool("would_overwrite", summary.would_overwrite);
            data.field_u64("entry_count", summary.entry_count);
            data.field_array("submodules", |arr| {
                for path in &summary.submodules {
                    arr.str(path);
                }
            });
        });
    })
}
