//! `ord key {export, list, label, trust, untrust}`: local signer key
//! management, human-readable labels, and local trust store.
//!
//! All state is strictly local-first (user-global beside the device key
//! directory, with optional `--local` overrides inside the repository metadata
//! directory). Secret key bytes are never written to output, logs, or error
//! messages.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_keystore::device_entry_name;

use super::log::{device_algorithm, device_key, hex_prefix, print, HEX_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, ensure_signer_file, read_signer, signer_path};
use crate::repo::{LockMode, Repo};
use crate::trust::{
    global_store_path, local_store_path, parse_key_id, validate_label, validate_reason,
    write_atomic, ManifestEntry, ManifestPublicKey, ManifestStatus, ScopeStore, TrustManifest,
    TrustScope, TrustStore,
};

/// Largest public key file accepted (matches `keys.rs`).
const MAX_PUBLIC_KEY_FILE_LEN: u64 = 16 * 1024;

/// Subcommands of `ord key`.
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Export the current device public key (or a repository signer) in pqvcs/publickey/v1 format.
    Export(KeyExportArgs),
    /// Export or update a plain-text team signer manifest for the active device key or repository signers.
    ExportManifest(KeyExportManifestArgs),
    /// Import a team signer manifest into the local or user-global trust store.
    Import(KeyImportArgs),
    /// Archive the current device key and generate a fresh device keypair for the active profile.
    Rotate(KeyRotateArgs),
    /// Mark a signer Key_ID as revoked in the trust store without deleting repository signer files.
    Revoke(KeyRevokeArgs),
    /// List the active device key, repository signers, and local trust store entries.
    List(KeyListArgs),
    /// Assign a human-readable label to a signer Key_ID.
    Label(KeyLabelArgs),
    /// Mark a signer key (by public key file or Key_ID) as locally trusted.
    Trust(KeyTrustArgs),
    /// Clear local trust for a signer Key_ID without deleting repository signer files.
    Untrust(KeyUntrustArgs),
}

/// Arguments of `ord key export`.
#[derive(Debug, Args)]
pub struct KeyExportArgs {
    /// Export this repository signer Key_ID instead of the current device key.
    #[arg(value_name = "KEY_ID")]
    pub key_id: Option<String>,
    /// Write the public key file to <PATH> instead of standard output.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Arguments of `ord key export-manifest`.
#[derive(Debug, Args)]
pub struct KeyExportManifestArgs {
    /// Export this repository signer Key_ID instead of the active device key.
    #[arg(value_name = "KEY_ID")]
    pub key_id: Option<String>,
    /// Export all repository signers (and the active device key if present).
    #[arg(long, conflicts_with = "key_id")]
    pub all: bool,
    /// Human-readable label for the exported signer entry.
    #[arg(
        long,
        value_name = "NAME",
        allow_hyphen_values = true,
        conflicts_with = "all"
    )]
    pub label: Option<String>,
    /// Write or update the manifest file at <PATH> instead of standard output.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Omit inline pqvcs/publickey/v1 bytes from the exported manifest entries.
    #[arg(long = "no-public-key")]
    pub no_public_key: bool,
}

/// Arguments of `ord key import`.
#[derive(Debug, Args)]
pub struct KeyImportArgs {
    /// Path to a plain-text team signer manifest file.
    #[arg(value_name = "MANIFEST")]
    pub path: PathBuf,
    /// Apply trust entries to the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
    /// Preview planned trust and signer changes without modifying the trust store or `.ord/signers/`.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Apply manifest changes without interactive confirmation.
    #[arg(long)]
    pub yes: bool,
}

/// Arguments of `ord key rotate`.
#[derive(Debug, Default, Args)]
pub struct KeyRotateArgs {
    /// Store the carried-over or specified label in the repository-local trust store.
    #[arg(long)]
    pub local: bool,
    /// Optional human-readable label to assign to the newly generated device key.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub label: Option<String>,
}

/// Arguments of `ord key revoke`.
#[derive(Debug, Args)]
pub struct KeyRevokeArgs {
    /// Signer Key_ID (96 hex characters).
    #[arg(value_name = "KEY_ID")]
    pub key_id: String,
    /// Record revocation in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
    /// Optional human-readable revocation reason.
    #[arg(long, value_name = "REASON", allow_hyphen_values = true)]
    pub reason: Option<String>,
}

/// Arguments of `ord key list`.
#[derive(Debug, Default, Args)]
pub struct KeyListArgs {}

/// Arguments of `ord key label`.
#[derive(Debug, Args)]
pub struct KeyLabelArgs {
    /// Signer Key_ID (96 hex characters).
    #[arg(value_name = "KEY_ID")]
    pub key_id: String,
    /// Human-readable label for this signer.
    #[arg(allow_hyphen_values = true)]
    pub label: String,
    /// Store the label in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Arguments of `ord key trust`.
#[derive(Debug, Args)]
pub struct KeyTrustArgs {
    /// Path to a pqvcs/publickey/v1 file or a 96-character hex Key_ID.
    #[arg(value_name = "KEY_FILE_OR_KEY_ID")]
    pub target: String,
    /// Optional human-readable label to assign to this signer.
    #[arg(long, value_name = "NAME", allow_hyphen_values = true)]
    pub label: Option<String>,
    /// Store trust in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Arguments of `ord key untrust`.
#[derive(Debug, Args)]
pub struct KeyUntrustArgs {
    /// Signer Key_ID (96 hex characters).
    #[arg(value_name = "KEY_ID")]
    pub key_id: String,
    /// Clear trust in the repository-local store instead of the user-global store.
    #[arg(long)]
    pub local: bool,
}

/// Dispatches an `ord key` subcommand.
pub fn key(command: &KeyCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        KeyCommand::Export(args) => export(args, ctx),
        KeyCommand::ExportManifest(args) => export_manifest(args, ctx),
        KeyCommand::Import(args) => import_manifest(args, ctx),
        KeyCommand::Rotate(args) => rotate(args, ctx),
        KeyCommand::Revoke(args) => revoke(args, ctx),
        KeyCommand::List(args) => list(args, ctx),
        KeyCommand::Label(args) => label(args, ctx),
        KeyCommand::Trust(args) => trust(args, ctx),
        KeyCommand::Untrust(args) => untrust(args, ctx),
    }
}

fn export(args: &KeyExportArgs, ctx: &RunContext) -> Result<(), CliError> {
    let public_key = match &args.key_id {
        Some(raw_id) => {
            let id = parse_key_id(raw_id)?;
            let repo = ctx.open_repo(LockMode::Read)?;
            read_signer(&repo, &id)?.ok_or_else(|| {
                CliError::Key(format!(
                    "signer key {} not found in repository signers",
                    hex::encode(id.as_bytes())
                ))
            })?
        }
        None => load_active_device_public_key(ctx)?,
    };
    let bytes = PublicKeyFile { key: public_key }.encode()?;
    match &args.output {
        Some(path) => {
            let dest = ctx.resolve_external(path);
            write_atomic(&dest, &bytes, false)?;
            Ok(())
        }
        None => write_stdout_bytes(ctx, &bytes),
    }
}

fn load_active_device_public_key(ctx: &RunContext) -> Result<PublicKey, CliError> {
    let profile = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => repo.config().profile,
        Err(CliError::NoRepository) => Profile::Default,
        Err(err) => return Err(err),
    };
    let store = crate::keys::device_key_store()?;
    let entry = device_entry_name(device_algorithm(profile));
    let pair = store.load_key_pair(entry)?.ok_or_else(|| {
        CliError::Key("no device key found; run 'ord init' or a writing command first".to_owned())
    })?;
    Ok(pair.public().clone())
}

#[derive(Debug, Default)]
struct ListedKey {
    label: Option<String>,
    trusted: bool,
    revoked: bool,
    revocation_reason: Option<String>,
    scope: TrustScope,
    active_device: bool,
    in_repository: bool,
}

fn list(_args: &KeyListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let key_store = crate::keys::device_key_store().ok();
    let trust_store = TrustStore::load_merged(repo.as_ref(), key_store.as_ref())?;

    let mut items: BTreeMap<KeyId, ListedKey> = BTreeMap::new();

    for (id, resolved) in trust_store.entries() {
        items.insert(
            *id,
            ListedKey {
                label: resolved.label.clone(),
                trusted: resolved.trusted,
                revoked: resolved.revoked,
                revocation_reason: resolved.revocation_reason.clone(),
                scope: resolved.scope,
                active_device: false,
                in_repository: false,
            },
        );
    }

    if let Some(store) = &key_store {
        let active_id = match &repo {
            Some(r) => device_key(r, store)?.map(|(id, _)| id),
            None => {
                let entry = device_entry_name(device_algorithm(Profile::Default));
                store.load_metadata(entry)?.map(|(id, _)| id)
            }
        };
        if let Some(id) = active_id {
            items.entry(id).or_default().active_device = true;
        }
    }

    if let Some(repo) = &repo {
        for id in list_repo_signer_ids(repo)? {
            items.entry(id).or_default().in_repository = true;
        }
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "key list", |w| {
            w.object(|obj| {
                obj.field_array("keys", |arr| {
                    for (id, item) in &items {
                        let key_id = hex::encode(id.as_bytes());
                        arr.object(|entry| {
                            entry.field_str("key_id", &key_id);
                            entry.field_opt_str("label", item.label.as_deref());
                            entry.field_bool("trusted", item.trusted);
                            entry.field_str("scope", item.scope.as_str());
                            entry.field_bool("active_device", item.active_device);
                            entry.field_bool("in_repository", item.in_repository);
                            entry.field_bool("revoked", item.revoked);
                            entry.field_opt_str(
                                "revocation_reason",
                                item.revocation_reason.as_deref(),
                            );
                        });
                    }
                });
            });
        });
    }

    if items.is_empty() {
        return print("no keys found\n", ctx);
    }

    let mut out = String::new();
    for (id, item) in &items {
        let id_hex = hex::encode(id.as_bytes());
        let trust_word = if item.revoked {
            "revoked"
        } else if item.trusted {
            "trusted"
        } else {
            "untrusted"
        };
        let scope_word = item.scope.as_str();
        let mut roles = Vec::new();
        if item.active_device {
            roles.push("device");
        }
        if item.in_repository {
            roles.push("repo");
        }
        let roles_str = if roles.is_empty() {
            "-".to_owned()
        } else {
            roles.join(",")
        };
        let _ = write!(
            out,
            "{id_hex}  {trust_word:<9}  {scope_word:<6}  {roles_str}"
        );
        if let Some(label) = &item.label {
            let _ = write!(out, "  {}", escape(label.as_bytes()));
        }
        if item.revoked
            && let Some(reason) = &item.revocation_reason
        {
            let _ = write!(out, "  (reason: {})", escape(reason.as_bytes()));
        }
        out.push('\n');
    }
    print(&out, ctx)
}

fn list_repo_signer_ids(repo: &Repo) -> Result<Vec<KeyId>, CliError> {
    let dir = repo.dir().join("signers");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(CliError::Io { path: dir, source });
        }
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.clone(),
            source,
        })?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Ok(id) = parse_key_id(name_str) {
            ids.push(id);
        }
    }
    ids.sort();
    Ok(ids)
}

fn label(args: &KeyLabelArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = parse_key_id(&args.key_id)?;
    validate_label(&args.label)?;
    let scope_name = if args.local {
        let repo = ctx.open_repo(LockMode::Write)?;
        let path = local_store_path(&repo);
        let mut store = ScopeStore::load(&path)?;
        store.set_label(id, args.label.clone())?;
        store.save(&path, false)?;
        "local"
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        store.set_label(id, args.label.clone())?;
        store.save(&path, true)?;
        "global"
    };
    print(
        &format!(
            "labeled {} as {} ({scope_name})\n",
            hex::encode(id.as_bytes()),
            escape(args.label.as_bytes())
        ),
        ctx,
    )
}

fn trust(args: &KeyTrustArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(label) = &args.label {
        validate_label(label)?;
    }

    let (id, public_key) = resolve_trust_target(&args.target, ctx)?;

    // When given a public key file inside a repository, install it into
    // `.ord/signers/` via `ensure_signer_file`.
    let repo_for_write = if args.local {
        Some(ctx.open_repo(LockMode::Write)?)
    } else if public_key.is_some() {
        match ctx.open_repo(LockMode::Write) {
            Ok(repo) => Some(repo),
            Err(CliError::NoRepository) => None,
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    if let (Some(repo), Some(key)) = (&repo_for_write, &public_key) {
        let signers_dir = repo.dir().join("signers");
        fs::create_dir_all(&signers_dir).map_err(|source| CliError::Io {
            path: signers_dir,
            source,
        })?;
        ensure_signer_file(repo, key)?;
    }

    let scope_name = if let Some(repo) = &repo_for_write {
        if args.local {
            let path = local_store_path(repo);
            let mut store = ScopeStore::load(&path)?;
            store.set_trusted(id, args.label.clone())?;
            store.save(&path, false)?;
            "local"
        } else {
            let key_store = crate::keys::device_key_store()?;
            let path = global_store_path(&key_store);
            let mut store = ScopeStore::load(&path)?;
            store.set_trusted(id, args.label.clone())?;
            store.save(&path, true)?;
            "global"
        }
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        store.set_trusted(id, args.label.clone())?;
        store.save(&path, true)?;
        "global"
    };

    let id_hex = hex::encode(id.as_bytes());
    let msg = match &args.label {
        Some(label) => format!(
            "trusted {id_hex} ({}) ({scope_name})\n",
            escape(label.as_bytes())
        ),
        None => format!("trusted {id_hex} ({scope_name})\n"),
    };
    print(&msg, ctx)
}

fn resolve_trust_target(
    target: &str,
    ctx: &RunContext,
) -> Result<(KeyId, Option<PublicKey>), CliError> {
    let candidate_path = ctx.resolve_external(Path::new(target));
    if let Ok(id) = parse_key_id(target)
        && !candidate_path.is_file()
    {
        return Ok((id, None));
    }
    let bytes = match read_bounded(&candidate_path, MAX_PUBLIC_KEY_FILE_LEN) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(CliError::Key(format!(
                "public key file {} exceeds maximum size ({MAX_PUBLIC_KEY_FILE_LEN} bytes)",
                escape(candidate_path.as_os_str().as_encoded_bytes())
            )));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: candidate_path,
                source,
            });
        }
    };
    let key_file = PublicKeyFile::decode(&bytes)
        .map_err(|error| CliError::Key(format!("invalid public key file: {error}")))?;
    let id = key_file.key.key_id();
    Ok((id, Some(key_file.key)))
}

fn untrust(args: &KeyUntrustArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = parse_key_id(&args.key_id)?;
    let scope_name = if args.local {
        let repo = ctx.open_repo(LockMode::Write)?;
        let path = local_store_path(&repo);
        let mut store = ScopeStore::load(&path)?;
        store.clear_trust(id, true);
        store.save(&path, false)?;
        "local"
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        let changed = store.clear_trust(id, false);
        if changed || path.exists() {
            store.save(&path, true)?;
        }
        "global"
    };
    print(
        &format!("untrusted {} ({scope_name})\n", hex::encode(id.as_bytes())),
        ctx,
    )
}

fn write_stdout_bytes(ctx: &RunContext, bytes: &[u8]) -> Result<(), CliError> {
    let mut out = ctx.stdout_writer();
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(CliError::Io {
            path: PathBuf::from("standard output"),
            source: e,
        }),
        _ => Ok(()),
    }
}

fn export_manifest(args: &KeyExportManifestArgs, ctx: &RunContext) -> Result<(), CliError> {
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
        let id = parse_key_id(raw_id)?;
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

    match &args.output {
        Some(path) => {
            let dest = ctx.resolve_external(path);
            manifest.save(&dest)?;
            print(
                &format!(
                    "wrote team signer manifest to {} ({} signer(s))\n",
                    escape(dest.as_os_str().as_encoded_bytes()),
                    manifest.entries().len()
                ),
                ctx,
            )
        }
        None => {
            let rendered = manifest.render();
            write_stdout_bytes(ctx, rendered.as_bytes())
        }
    }
}

struct PlannedImportEntry {
    entry: ManifestEntry,
    public_key: Option<PublicKey>,
    actions: Vec<String>,
    install_signer: bool,
    updates_trust: bool,
}

fn import_manifest(args: &KeyImportArgs, ctx: &RunContext) -> Result<(), CliError> {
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

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Manifest {} ({} signer(s), target scope: {scope_name}):",
        escape(manifest_path.as_os_str().as_encoded_bytes()),
        plan.len()
    );
    let mut change_count = 0usize;
    for item in &plan {
        let id_hex = hex::encode(item.entry.key_id.as_bytes());
        let label = escape(item.entry.label.as_bytes());
        if item.actions.is_empty() {
            let _ = writeln!(summary, "  = {id_hex}  {label}  (unchanged)");
        } else {
            change_count = change_count.saturating_add(1);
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

    if args.dry_run {
        let _ = writeln!(
            summary,
            "dry-run: no changes made ({change_count} signer(s) would change)"
        );
        return print(&summary, ctx);
    }

    if change_count == 0 {
        let _ = writeln!(summary, "no changes needed");
        return print(&summary, ctx);
    }

    print(&summary, ctx)?;

    if !confirm_key_import(ctx, args.yes, change_count, scope_name)? {
        return print("aborted; no changes made\n", ctx);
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
    if ctx.is_json() || !(io::stdin().is_terminal() && ctx.stdout_is_terminal()) {
        return Err(CliError::NeedsYes);
    }
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    let prompt =
        format!("Apply {change_count} trust change(s) to the {scope_name} trust store? [y/N] ");
    output
        .write_all(prompt.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })?;
    let mut answer = String::new();
    input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    let trimmed = answer.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

fn rotate(args: &KeyRotateArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(label) = &args.label {
        validate_label(label)?;
    }

    let repo = match ctx.open_repo(LockMode::Write) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) if !args.local => None,
        Err(err) => return Err(err),
    };
    let profile = repo
        .as_ref()
        .map_or(Profile::Default, |r| r.config().profile);
    let key_store = crate::keys::device_key_store()?;
    if let Some(r) = &repo {
        ensure_key_store_outside_repo(r.root(), &key_store)?;
    }

    let entry = device_entry_name(device_algorithm(profile));
    let rotated = key_store.rotate(entry, profile)?;
    let new_id = rotated.new_key.key_id();
    let new_id_hex = hex::encode(new_id.as_bytes());

    if let Some(r) = &repo {
        let signers_dir = r.dir().join("signers");
        fs::create_dir_all(&signers_dir).map_err(|source| CliError::Io {
            path: signers_dir,
            source,
        })?;
        ensure_signer_file(r, rotated.new_key.public())?;
    }

    // Carry over previous label (or apply explicit --label).
    let trust_store = TrustStore::load_merged(repo.as_ref(), Some(&key_store))?;
    let carried_label = args.label.clone().or_else(|| {
        rotated
            .previous_key_id
            .and_then(|prev| trust_store.label(&prev).map(str::to_owned))
    });
    let label_scope = if let Some(label) = &carried_label {
        if args.local {
            let r = repo.as_ref().ok_or(CliError::NoRepository)?;
            let path = local_store_path(r);
            let mut store = ScopeStore::load(&path)?;
            store.set_label(new_id, label.clone())?;
            store.save(&path, false)?;
            Some("local")
        } else {
            let path = global_store_path(&key_store);
            let mut store = ScopeStore::load(&path)?;
            store.set_label(new_id, label.clone())?;
            store.save(&path, true)?;
            Some("global")
        }
    } else {
        None
    };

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
        escape(key_store.dir().as_os_str().as_encoded_bytes())
    );
    if let (Some(label), Some(scope)) = (&carried_label, label_scope) {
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
    print(&out, ctx)
}

fn revoke(args: &KeyRevokeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = parse_key_id(&args.key_id)?;
    if let Some(reason) = &args.reason {
        validate_reason(reason)?;
    }
    let scope_name = if args.local {
        let repo = ctx.open_repo(LockMode::Write)?;
        let path = local_store_path(&repo);
        let mut store = ScopeStore::load(&path)?;
        store.set_revoked(id, args.reason.clone(), None)?;
        store.save(&path, false)?;
        "local"
    } else {
        let key_store = crate::keys::device_key_store()?;
        let path = global_store_path(&key_store);
        let mut store = ScopeStore::load(&path)?;
        store.set_revoked(id, args.reason.clone(), None)?;
        store.save(&path, true)?;
        "global"
    };
    let id_hex = hex::encode(id.as_bytes());
    let msg = match &args.reason {
        Some(reason) => format!(
            "revoked {id_hex} ({}) ({scope_name})\n",
            escape(reason.as_bytes())
        ),
        None => format!("revoked {id_hex} ({scope_name})\n"),
    };
    print(&msg, ctx)
}
