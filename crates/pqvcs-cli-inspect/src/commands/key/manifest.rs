//! `ord key export-manifest` and `ord key import` command handlers.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

use super::json_out;
use super::manifest_format::{ManifestEntry, ManifestPublicKey, ManifestStatus, TrustManifest};
use super::{
    list_repo_signer_ids, load_active_device_public_key, resolve_key_id_with, write_stdout_bytes,
    KeyExportManifestArgs, KeyImportArgs,
};
use crate::commands::log::{hex_prefix, print, HEX_PREFIX};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::{ensure_signer_file, read_signer, signer_path};
use crate::repo::LockMode;
use crate::trust::{global_store_path, local_store_path, validate_label, ScopeStore, TrustStore};

pub(super) fn export_manifest(
    args: &KeyExportManifestArgs,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if let Some(label) = &args.label {
        validate_label(label)?;
    }

    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let key_store = crate::keys::device_key_store().ok();
    let trust_store = TrustStore::load_merged(repo.as_ref(), key_store.as_ref())?;

    let mut manifest = match &args.output {
        Some(path) => {
            let dest = ctx.resolve_external(path);
            if dest.exists() {
                TrustManifest::load(&dest)?
            } else {
                TrustManifest::default()
            }
        }
        None => TrustManifest::default(),
    };

    let mut keys_to_export: Vec<(KeyId, Option<PublicKey>)> = Vec::new();
    if args.all {
        let Some(repo) = &repo else {
            return Err(CliError::NoRepository);
        };
        let mut seen = BTreeMap::new();
        for id in list_repo_signer_ids(repo)? {
            let pk = read_signer(repo, &id)?;
            seen.insert(id, pk);
        }
        if let Ok(active) = load_active_device_public_key(ctx) {
            seen.entry(active.key_id()).or_insert(Some(active));
        }
        if seen.is_empty() {
            return Err(CliError::Key(
                "no repository signers or active device key found to export".to_owned(),
            ));
        }
        keys_to_export.extend(seen);
    } else if let Some(raw_id) = &args.key_id {
        let id = resolve_key_id_with(raw_id, repo.as_ref(), key_store.as_ref(), &trust_store)?;
        let repo = repo.ok_or(CliError::NoRepository)?;
        let pk = read_signer(&repo, &id)?.ok_or_else(|| {
            CliError::Key(format!(
                "signer key {} not found in repository signers",
                hex::encode(id.as_bytes())
            ))
        })?;
        keys_to_export.push((id, Some(pk)));
    } else {
        let pk = load_active_device_public_key(ctx)?;
        keys_to_export.push((pk.key_id(), Some(pk)));
    }

    for (id, pk) in keys_to_export {
        let label = args
            .label
            .clone()
            .or_else(|| trust_store.label(&id).map(str::to_owned))
            .unwrap_or_else(|| format!("device-{}", hex_prefix(id.as_bytes(), HEX_PREFIX)));
        let (status, reason) = if trust_store.is_revoked(&id) {
            (
                ManifestStatus::Revoked,
                trust_store.revocation_reason(&id).map(str::to_owned),
            )
        } else {
            (ManifestStatus::Active, None)
        };
        let public_key = if args.no_public_key {
            None
        } else {
            match pk {
                Some(key) => {
                    let encoded = PublicKeyFile { key }.encode()?;
                    Some(ManifestPublicKey::Inline(encoded))
                }
                None => None,
            }
        };
        manifest.upsert(ManifestEntry {
            key_id: id,
            label,
            status,
            reason,
            public_key,
        })?;
    }

    let rendered = manifest.render();
    match &args.output {
        Some(path) => {
            let dest = ctx.resolve_external(path);
            manifest.save(&dest)?;
            if ctx.is_json() {
                json_out::print_export_manifest_json(ctx, &manifest, Some(&dest), &rendered)
            } else {
                print(
                    &format!(
                        "wrote team signer manifest to {} ({} signer(s))\n",
                        escape(dest.as_os_str().as_encoded_bytes()),
                        manifest.entries().len()
                    ),
                    ctx,
                )
            }
        }
        None => {
            if ctx.is_json() {
                json_out::print_export_manifest_json(ctx, &manifest, None, &rendered)
            } else {
                write_stdout_bytes(ctx, rendered.as_bytes())
            }
        }
    }
}

pub(super) struct PlannedImportEntry {
    pub(super) entry: ManifestEntry,
    pub(super) public_key: Option<PublicKey>,
    pub(super) actions: Vec<String>,
    pub(super) install_signer: bool,
    pub(super) updates_trust: bool,
}

pub(super) fn import_manifest(args: &KeyImportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let manifest_path = ctx.resolve_external(&args.path);
    let manifest = TrustManifest::load(&manifest_path)?;
    let manifest_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Validate all public keys upfront before touching any state.
    let mut resolved_keys: BTreeMap<KeyId, Option<PublicKey>> = BTreeMap::new();
    for (id, entry) in manifest.entries() {
        let pk = TrustManifest::resolve_public_key(entry, manifest_dir)?;
        resolved_keys.insert(*id, pk);
    }

    let lock_mode = if args.dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let has_any_public_key = resolved_keys.values().any(Option::is_some);
    let repo = if args.local {
        Some(ctx.open_repo(lock_mode)?)
    } else if has_any_public_key {
        match ctx.open_repo(lock_mode) {
            Ok(repo) => Some(repo),
            Err(CliError::NoRepository) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    let (store_path, private_dir, scope_name) = if args.local {
        let r = repo.as_ref().ok_or(CliError::NoRepository)?;
        (local_store_path(r), false, "local")
    } else {
        let key_store = crate::keys::device_key_store()?;
        (global_store_path(&key_store), true, "global")
    };
    let mut scope_store = ScopeStore::load(&store_path)?;

    let mut plan = Vec::with_capacity(manifest.entries().len());
    for (id, entry) in manifest.entries() {
        let existing = scope_store.entries().get(id);
        let pk = resolved_keys.remove(id).flatten();
        let mut actions = Vec::new();
        let mut updates_trust = false;

        match entry.status {
            ManifestStatus::Active => match existing {
                None => {
                    actions.push("add (trust)".to_owned());
                    updates_trust = true;
                }
                Some(prev) => {
                    if prev.revoked {
                        actions.push("reactivate (trust)".to_owned());
                        updates_trust = true;
                    } else if prev.trusted != Some(true) {
                        actions.push("trust".to_owned());
                        updates_trust = true;
                    }
                    if prev.label.as_deref() != Some(entry.label.as_str()) {
                        let old = prev.label.as_deref().unwrap_or("<none>");
                        actions.push(format!(
                            "label: {} -> {}",
                            escape(old.as_bytes()),
                            escape(entry.label.as_bytes())
                        ));
                        updates_trust = true;
                    }
                }
            },
            ManifestStatus::Revoked => match existing {
                None => {
                    actions.push("add (revoked)".to_owned());
                    updates_trust = true;
                }
                Some(prev) => {
                    if !prev.revoked || prev.revocation_reason != entry.reason {
                        let suffix = match &entry.reason {
                            Some(reason) => format!(" ({})", escape(reason.as_bytes())),
                            None => String::new(),
                        };
                        actions.push(format!("revoke{suffix}"));
                        updates_trust = true;
                    }
                    if prev.label.as_deref() != Some(entry.label.as_str()) {
                        let old = prev.label.as_deref().unwrap_or("<none>");
                        actions.push(format!(
                            "label: {} -> {}",
                            escape(old.as_bytes()),
                            escape(entry.label.as_bytes())
                        ));
                        updates_trust = true;
                    }
                }
            },
        }

        let install_signer = match (&repo, &pk) {
            (Some(r), Some(_)) => !signer_path(r, id).exists(),
            _ => false,
        };
        if install_signer {
            actions.push("install public key".to_owned());
        }

        plan.push(PlannedImportEntry {
            entry: entry.clone(),
            public_key: pk,
            actions,
            install_signer,
            updates_trust,
        });
    }

    let change_count = plan.iter().filter(|item| !item.actions.is_empty()).count();
    let mut summary = String::new();
    if !ctx.is_json() {
        let _ = writeln!(
            summary,
            "Manifest {} ({} signer(s), target scope: {scope_name}):",
            escape(manifest_path.as_os_str().as_encoded_bytes()),
            plan.len()
        );
        for item in &plan {
            let id_hex = hex::encode(item.entry.key_id.as_bytes());
            let label = escape(item.entry.label.as_bytes());
            if item.actions.is_empty() {
                let _ = writeln!(summary, "  = {id_hex}  {label}  (unchanged)");
            } else {
                let prefix = if item.entry.status == ManifestStatus::Revoked {
                    "!"
                } else {
                    "+"
                };
                let _ = writeln!(
                    summary,
                    "  {prefix} {id_hex}  {label}  [{}]",
                    item.actions.join(", ")
                );
            }
        }
    }

    if args.dry_run {
        if ctx.is_json() {
            return json_out::print_import_json(
                ctx,
                &json_out::ImportJsonSummary {
                    manifest_path: &manifest_path,
                    scope: scope_name,
                    dry_run: true,
                    applied: false,
                    change_count,
                    installed_count: 0,
                    plan: &plan,
                },
            );
        }
        let _ = writeln!(
            summary,
            "dry-run: no changes made ({change_count} signer(s) would change)"
        );
        return print(&summary, ctx);
    }

    if ctx.is_json() && !args.yes {
        return Err(CliError::NeedsYes);
    }

    if change_count == 0 {
        if ctx.is_json() {
            return json_out::print_import_json(
                ctx,
                &json_out::ImportJsonSummary {
                    manifest_path: &manifest_path,
                    scope: scope_name,
                    dry_run: false,
                    applied: false,
                    change_count: 0,
                    installed_count: 0,
                    plan: &plan,
                },
            );
        }
        let _ = writeln!(summary, "no changes needed");
        return print(&summary, ctx);
    }

    if !ctx.is_json() {
        print(&summary, ctx)?;

        if !confirm_key_import(ctx, args.yes, change_count, scope_name)? {
            return print("aborted; no changes made\n", ctx);
        }
    }

    if let Some(r) = &repo {
        let any_install = plan.iter().any(|item| item.public_key.is_some());
        if any_install {
            let signers_dir = r.dir().join("signers");
            fs::create_dir_all(&signers_dir).map_err(|source| CliError::Io {
                path: signers_dir,
                source,
            })?;
            for item in &plan {
                if let Some(pk) = &item.public_key {
                    ensure_signer_file(r, pk)?;
                }
            }
        }
    }

    let mut trust_modified = false;
    for item in &plan {
        if !item.updates_trust {
            continue;
        }
        match item.entry.status {
            ManifestStatus::Active => {
                scope_store.set_trusted(item.entry.key_id, Some(item.entry.label.clone()))?;
            }
            ManifestStatus::Revoked => {
                scope_store.set_revoked(
                    item.entry.key_id,
                    item.entry.reason.clone(),
                    Some(item.entry.label.clone()),
                )?;
            }
        }
        trust_modified = true;
    }
    if trust_modified {
        scope_store.save(&store_path, private_dir)?;
    }

    let installed_count = plan.iter().filter(|item| item.install_signer).count();
    if ctx.is_json() {
        return json_out::print_import_json(
            ctx,
            &json_out::ImportJsonSummary {
                manifest_path: &manifest_path,
                scope: scope_name,
                dry_run: false,
                applied: true,
                change_count,
                installed_count,
                plan: &plan,
            },
        );
    }
    print(
        &format!(
            "imported {} signer(s) into {scope_name} trust store ({installed_count} public key(s) installed)\n",
            plan.len()
        ),
        ctx,
    )
}

fn confirm_key_import(
    ctx: &RunContext,
    yes: bool,
    change_count: usize,
    scope_name: &str,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    let prompt =
        format!("Apply {change_count} trust change(s) to the {scope_name} trust store? [y/N] ");
    ctx.confirm_prompt(yes, &prompt)
}

#[cfg(test)]
fn confirm_key_import_with_terminal(
    ctx: &RunContext,
    yes: bool,
    is_terminal: bool,
    change_count: usize,
    scope_name: &str,
) -> Result<bool, CliError> {
    ctx.require_interactive_confirmation(yes, is_terminal)?;
    if yes {
        return Ok(true);
    }
    let prompt =
        format!("Apply {change_count} trust change(s) to the {scope_name} trust store? [y/N] ");
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    ctx.confirm_prompt_in(yes, is_terminal, &prompt, &mut input, &mut output)
}

#[cfg(test)]
fn confirm_key_import_in(
    ctx: &RunContext,
    yes: bool,
    is_terminal: bool,
    change_count: usize,
    scope_name: &str,
    input: &mut dyn std::io::BufRead,
    output: &mut dyn std::io::Write,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    let prompt =
        format!("Apply {change_count} trust change(s) to the {scope_name} trust store? [y/N] ");
    ctx.confirm_prompt_in(yes, is_terminal, &prompt, input, output)
}

#[cfg(test)]
mod confirm_tests;
#[cfg(test)]
mod tests;
