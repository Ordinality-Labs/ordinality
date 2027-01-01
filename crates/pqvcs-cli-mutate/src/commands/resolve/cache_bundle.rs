//! Shareable resolution cache bundle export (`--cache-export`) and import
//! (`--cache-import`) handlers for `ord resolve`.

use std::path::{Path, PathBuf};

use pqvcs_cli_wc::wc::resolution_cache::bundle::{
    export_bundle, import_bundle, write_bundle_file, BundleFilter, BundleImportOptions,
    BundleImportReport, ExportedBundle, BUNDLE_SCHEMA,
};
use pqvcs_cli_wc::wc::resolution_cache::ResolutionCache;
use pqvcs_kernel::clock::{Clock, SystemClock};

use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::LockMode;
use crate::term::Style;

use super::super::save::{paths_for_repo, write_stdout};
use super::super::RunContext;
use super::RESOLVE_JSON_SCHEMA;

fn resolve_external_path(ctx: &RunContext, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        ctx.external_dir().join(path)
    }
}

/// Formats `--cache-export` human-readable output.
pub(super) fn format_cache_export(dest: &Path, exported: &ExportedBundle, style: Style) -> String {
    let dest_display = escape(dest.as_os_str().as_encoded_bytes());
    let skipped_note = if exported.skipped > 0 {
        format!(" ({} dangling skipped)", exported.skipped)
    } else {
        String::new()
    };
    format!(
        "{} {} cached resolution(s) and {} object(s) to {dest_display}{skipped_note} ({})\n",
        style.ok("exported"),
        exported.entries,
        exported.objects,
        exported.digest,
    )
}

/// Formats `--cache-import` human-readable output.
pub(super) fn format_cache_import(
    src: &Path,
    report: &BundleImportReport,
    dry_run: bool,
    style: Style,
) -> String {
    let src_display = escape(src.as_os_str().as_encoded_bytes());
    let verb = if dry_run {
        style.dim("would import")
    } else {
        style.ok("imported")
    };
    let mut details = Vec::new();
    if report.overwritten > 0 {
        details.push(format!("{} overwritten", report.overwritten));
    }
    if report.skipped > 0 {
        details.push(format!("{} skipped", report.skipped));
    }
    if report.expired > 0 {
        details.push(format!("{} expired", report.expired));
    }
    let detail_part = if details.is_empty() {
        String::new()
    } else {
        format!(" ({})", details.join(", "))
    };
    format!(
        "{verb} {} of {} cached resolution(s) and staged {} object(s) from {src_display}{detail_part}\n",
        report.imported, report.entries, report.objects_staged,
    )
}

/// Exports valid, non-expired entries from `.ord/resolution-cache/` and their
/// transitive canonical objects to `dest` under a shared read lock.
pub(super) fn export_cache(
    ctx: &RunContext,
    dest: &Path,
    raw_paths: &[PathBuf],
    cache_keys: &[String],
    as_json: bool,
) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let filter_paths = if raw_paths.is_empty() {
        Vec::new()
    } else {
        paths_for_repo(&repo, ctx.work_dir(), raw_paths)?
    };
    let filter = BundleFilter {
        paths: filter_paths,
        keys: cache_keys.to_vec(),
    };

    let cache = ResolutionCache::open(repo.dir());
    let now = SystemClock.now();
    let exported = export_bundle(&cache, repo.store(), &filter, now)?;

    let abs_dest = resolve_external_path(ctx, dest);
    write_bundle_file(&abs_dest, &exported.json)?;

    if as_json {
        let dest_str = dest.to_string_lossy();
        let out = json::success_stream("resolve", 384, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", "cache_export");
                obj.field_str("path", &dest_str);
                obj.field_str("bundle_schema", BUNDLE_SCHEMA);
                obj.field_str("digest", &exported.digest);
                obj.field_u64(
                    "entries",
                    u64::try_from(exported.entries).unwrap_or(u64::MAX),
                );
                obj.field_u64(
                    "objects",
                    u64::try_from(exported.objects).unwrap_or(u64::MAX),
                );
                obj.field_u64(
                    "skipped",
                    u64::try_from(exported.skipped).unwrap_or(u64::MAX),
                );
            });
        });
        return write_stdout(ctx, &out);
    }

    let style = ctx.presentation().style();
    let text = format_cache_export(dest, &exported, style);
    write_stdout(ctx, &text)
}

/// Verifies and imports a `pqvcs/resolution-cache-bundle/v1` file from `src`
/// into the local object store and `.ord/resolution-cache/`.
pub(super) fn import_cache(
    ctx: &RunContext,
    src: &Path,
    dry_run: bool,
    overwrite: bool,
    as_json: bool,
) -> Result<(), CliError> {
    let lock_mode = if dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock_mode)?;
    let cache = ResolutionCache::open(repo.dir());
    let now = SystemClock.now();
    let abs_src = resolve_external_path(ctx, src);
    let report = import_bundle(
        &cache,
        repo.store(),
        repo.config().hash,
        &abs_src,
        BundleImportOptions { dry_run, overwrite },
        now,
    )?;

    if as_json {
        let src_str = src.to_string_lossy();
        let out = json::success_stream("resolve", 512, |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", "cache_import");
                obj.field_bool("dry_run", dry_run);
                obj.field_bool("overwrite", overwrite);
                obj.field_str("path", &src_str);
                obj.field_str("bundle_schema", BUNDLE_SCHEMA);
                obj.field_str("digest", &report.digest);
                obj.field_u64("entries", u64::try_from(report.entries).unwrap_or(u64::MAX));
                obj.field_u64(
                    "imported",
                    u64::try_from(report.imported).unwrap_or(u64::MAX),
                );
                obj.field_u64(
                    "overwritten",
                    u64::try_from(report.overwritten).unwrap_or(u64::MAX),
                );
                obj.field_u64("skipped", u64::try_from(report.skipped).unwrap_or(u64::MAX));
                obj.field_u64("expired", u64::try_from(report.expired).unwrap_or(u64::MAX));
                obj.field_u64(
                    "objects_staged",
                    u64::try_from(report.objects_staged).unwrap_or(u64::MAX),
                );
            });
        });
        return write_stdout(ctx, &out);
    }

    let style = ctx.presentation().style();
    let text = format_cache_import(src, &report, dry_run, style);
    write_stdout(ctx, &text)
}
