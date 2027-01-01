//! Structured `ordinality.cli.v1` JSON emitters for `ord key` subcommands.
//!
//! Secret key bytes are never serialized into any JSON payload.

use std::fmt::Write as _;
use std::path::Path;

use pqvcs_cli_runtime::trust_manifest::TrustManifest;
use pqvcs_keystore::{RestoredKey, RotatedKey};

use super::manifest::PlannedImportEntry;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;

pub(super) fn print_export_json(
    ctx: &RunContext,
    key_id: &str,
    output_path: Option<&Path>,
    bytes: &[u8],
) -> Result<(), CliError> {
    let bytes_written = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    json::print_success_stream(ctx, "key export", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            match output_path {
                Some(path) => obj.field_str("output_path", &path.to_string_lossy()),
                None => obj.field_null("output_path"),
            }
            obj.field_u64("bytes_written", bytes_written);
            if output_path.is_none() {
                obj.field_str("public_key_hex", &hex::encode(bytes));
            }
        });
    })
}

pub(super) fn print_export_manifest_json(
    ctx: &RunContext,
    manifest: &TrustManifest,
    output_path: Option<&Path>,
    rendered: &str,
) -> Result<(), CliError> {
    let bytes_written = u64::try_from(rendered.len()).unwrap_or(u64::MAX);
    let entry_count = u64::try_from(manifest.entries().len()).unwrap_or(u64::MAX);
    json::print_success_stream(ctx, "key export-manifest", |w| {
        w.object(|obj| {
            match output_path {
                Some(path) => obj.field_str("output_path", &path.to_string_lossy()),
                None => obj.field_null("output_path"),
            }
            obj.field_u64("bytes_written", bytes_written);
            obj.field_u64("entry_count", entry_count);
            obj.field_array("entries", |arr| {
                for entry in manifest.entries().values() {
                    let key_id = hex::encode(entry.key_id.as_bytes());
                    arr.object(|item| {
                        item.field_str("key_id", &key_id);
                        item.field_str("label", &entry.label);
                        item.field_str("status", entry.status.as_str());
                        item.field_opt_str("reason", entry.reason.as_deref());
                        item.field_bool("has_public_key", entry.public_key.is_some());
                    });
                }
            });
            if output_path.is_none() {
                obj.field_str("manifest", rendered);
            }
        });
    })
}

pub(super) struct ImportJsonSummary<'a> {
    pub(super) manifest_path: &'a Path,
    pub(super) scope: &'a str,
    pub(super) dry_run: bool,
    pub(super) applied: bool,
    pub(super) change_count: usize,
    pub(super) installed_count: usize,
    pub(super) plan: &'a [PlannedImportEntry],
}

pub(super) fn print_import_json(
    ctx: &RunContext,
    summary: &ImportJsonSummary<'_>,
) -> Result<(), CliError> {
    let change_count = u64::try_from(summary.change_count).unwrap_or(u64::MAX);
    let installed_count = u64::try_from(summary.installed_count).unwrap_or(u64::MAX);
    json::print_success_stream(ctx, "key import", |w| {
        w.object(|obj| {
            obj.field_str("manifest_path", &summary.manifest_path.to_string_lossy());
            obj.field_str("scope", summary.scope);
            obj.field_bool("dry_run", summary.dry_run);
            obj.field_bool("applied", summary.applied);
            obj.field_u64("change_count", change_count);
            obj.field_u64("installed_count", installed_count);
            obj.field_array("signers", |arr| {
                for item in summary.plan {
                    let key_id = hex::encode(item.entry.key_id.as_bytes());
                    arr.object(|signer| {
                        signer.field_str("key_id", &key_id);
                        signer.field_str("label", &item.entry.label);
                        signer.field_str("status", item.entry.status.as_str());
                        signer.field_opt_str("reason", item.entry.reason.as_deref());
                        signer.field_bool("changed", !item.actions.is_empty());
                        signer.field_bool("updates_trust", item.updates_trust);
                        signer.field_bool("install_signer", item.install_signer);
                        signer.field_array("actions", |actions| {
                            for action in &item.actions {
                                actions.str(action);
                            }
                        });
                    });
                }
            });
        });
    })
}

pub(super) fn print_label_json(
    ctx: &RunContext,
    key_id: &str,
    label: &str,
    scope: &str,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "key label", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            obj.field_str("label", label);
            obj.field_str("scope", scope);
        });
    })
}

pub(super) fn print_trust_json(
    ctx: &RunContext,
    key_id: &str,
    scope: &str,
    label: Option<&str>,
    installed_in_repository: bool,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "key trust", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            obj.field_str("scope", scope);
            obj.field_bool("trusted", true);
            obj.field_opt_str("label", label);
            obj.field_bool("installed_in_repository", installed_in_repository);
        });
    })
}

pub(super) fn print_untrust_json(
    ctx: &RunContext,
    key_id: &str,
    scope: &str,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "key untrust", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            obj.field_str("scope", scope);
            obj.field_bool("trusted", false);
        });
    })
}

pub(super) fn emit_rotate_output(
    ctx: &RunContext,
    new_id_hex: &str,
    rotated: &RotatedKey,
    carried_label: Option<&str>,
    label_scope: Option<&str>,
    installed_in_repository: bool,
    key_store_dir: &Path,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let prev_hex = rotated
            .previous_key_id
            .map(|prev_id| hex::encode(prev_id.as_bytes()));
        return json::print_success_stream(ctx, "key rotate", |w| {
            w.object(|obj| {
                obj.field_str("key_id", new_id_hex);
                obj.field_opt_str("previous_key_id", prev_hex.as_deref());
                obj.field_opt_str("archive_entry", rotated.archive_entry.as_deref());
                obj.field_opt_str("label", carried_label);
                obj.field_opt_str("scope", label_scope);
                obj.field_bool("installed_in_repository", installed_in_repository);
                obj.field_str("key_store_dir", &key_store_dir.to_string_lossy());
            });
        });
    }
    let mut out = String::new();
    if let Some(archive) = &rotated.archive_entry {
        match rotated.previous_key_id {
            Some(prev_id) => {
                let _ = writeln!(
                    out,
                    "archived previous device key {} as {}",
                    hex::encode(prev_id.as_bytes()),
                    escape(archive.as_bytes())
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "archived previous device key entry as {}",
                    escape(archive.as_bytes())
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "created new active device key {new_id_hex} (stored in {})",
        escape(key_store_dir.as_os_str().as_encoded_bytes())
    );
    if let (Some(label), Some(scope)) = (carried_label, label_scope) {
        let _ = writeln!(
            out,
            "labeled {new_id_hex} as {} ({scope})",
            escape(label.as_bytes())
        );
    }
    let _ = writeln!(
        out,
        "next steps: run 'ord key export-manifest -o <manifest>' to share the new key with your team"
    );
    if let Some(prev_id) = rotated.previous_key_id {
        let _ = writeln!(
            out,
            "if the previous key was compromised, run 'ord key revoke {} --reason \"...\"'",
            hex::encode(prev_id.as_bytes())
        );
    }
    ctx.print_human(&out)
}

pub(super) fn print_revoke_json(
    ctx: &RunContext,
    key_id: &str,
    scope: &str,
    reason: Option<&str>,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "key revoke", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            obj.field_str("scope", scope);
            obj.field_bool("revoked", true);
            obj.field_opt_str("reason", reason);
        });
    })
}

pub(super) fn print_backup_json(
    ctx: &RunContext,
    key_id: &str,
    entry: &str,
    output_path: &Path,
    schema: &str,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "key backup", |w| {
        w.object(|obj| {
            obj.field_str("schema", schema);
            obj.field_str("key_id", key_id);
            obj.field_str("entry", entry);
            obj.field_str("output_path", &output_path.to_string_lossy());
        });
    })
}

pub(super) fn print_restore_json(
    ctx: &RunContext,
    key_id: &str,
    backup_path: &Path,
    restored: &RestoredKey,
    key_store_dir: &Path,
) -> Result<(), CliError> {
    let prev_hex = restored
        .previous_key_id
        .map(|prev_id| hex::encode(prev_id.as_bytes()));
    json::print_success_stream(ctx, "key restore", |w| {
        w.object(|obj| {
            obj.field_str("key_id", key_id);
            obj.field_str("entry", &restored.entry);
            obj.field_str("backup_path", &backup_path.to_string_lossy());
            obj.field_opt_str("previous_key_id", prev_hex.as_deref());
            obj.field_opt_str("archive_entry", restored.archive_entry.as_deref());
            obj.field_str("key_store_dir", &key_store_dir.to_string_lossy());
        });
    })
}
