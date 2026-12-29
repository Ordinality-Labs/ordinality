//! `ord key {export, list, label, trust, untrust}`: local signer key
//! management, human-readable labels, and local trust store.
//!
//! All state is strictly local-first (user-global beside the device key
//! directory, with optional `--local` overrides inside the repository metadata
//! directory). Secret key bytes are never written to output, logs, or error
//! messages.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_keystore::{device_entry_name, KeyStore, RotatedKey};

mod manifest;
mod manifest_format;

use super::log::{device_algorithm, device_key, prefix, HEX_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::read_bounded;
use crate::json;
use crate::keys::{ensure_key_store_outside_repo, ensure_signer_file, read_signer};
use crate::repo::{LockMode, Repo};
use crate::term::{shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::trust::{
    global_store_path, local_store_path, parse_key_id, validate_label, write_atomic, ScopeStore,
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
    /// Export this repository signer Key_ID (or unique hex prefix) instead of the current device key.
    #[arg(value_name = "KEY_ID")]
    pub key_id: Option<String>,
    /// Write the public key file to <PATH> instead of standard output.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Arguments of `ord key export-manifest`.
#[derive(Debug, Args)]
pub struct KeyExportManifestArgs {
    /// Export this repository signer Key_ID (or unique hex prefix) instead of the active device key.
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
    /// Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters).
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
pub struct KeyListArgs {
    /// Print full 96-character hex Key_IDs instead of 12-character prefixes.
    #[arg(long)]
    pub full: bool,
}

/// Arguments of `ord key label`.
#[derive(Debug, Args)]
pub struct KeyLabelArgs {
    /// Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters).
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
    /// Path to a pqvcs/publickey/v1 file, full 96-character hex Key_ID, or unique hex prefix.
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
    /// Signer Key_ID (full 96-character hex ID or unique hex prefix of at least 4 characters).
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
        KeyCommand::ExportManifest(args) => manifest::export_manifest(args, ctx),
        KeyCommand::Import(args) => manifest::import_manifest(args, ctx),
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
            let id = resolve_key_id(raw_id, ctx)?;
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

fn list(args: &KeyListArgs, ctx: &RunContext) -> Result<(), CliError> {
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

    if let Some(id) = active_device_key_id(repo.as_ref(), key_store.as_ref())? {
        items.entry(id).or_default().active_device = true;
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

    let style = ctx.presentation().style();
    if items.is_empty() {
        return ctx.print_human(&format!("{}\n", style.dim("no keys found")));
    }

    let rows: Vec<(String, &ListedKey)> = items
        .iter()
        .map(|(id, item)| (hex::encode(id.as_bytes()), item))
        .collect();
    let key_unique = shortest_unique_prefixes(
        rows.iter().map(|(id_hex, _)| id_hex.as_str()),
        MIN_UNIQUE_PREFIX,
    );

    let mut out = String::new();
    for (id_hex, item) in &rows {
        let displayed_id = if args.full {
            id_hex.as_str()
        } else {
            prefix(id_hex, HEX_PREFIX)
        };
        let key_u = key_unique.get(id_hex).copied().unwrap_or(MIN_UNIQUE_PREFIX);
        let id_styled = style.format_unique_prefix(displayed_id, key_u, Style::revision_id_unique);
        let trust_styled = if item.revoked {
            format!("{}  ", style.conflict("revoked"))
        } else if item.trusted {
            format!("{}  ", style.ok("trusted"))
        } else {
            style.warning("untrusted")
        };
        let scope_word = item.scope.as_str();
        let scope_pad = " ".repeat(6usize.saturating_sub(scope_word.len()));
        let scope_styled = if scope_word == "none" {
            style.dim(scope_word)
        } else {
            scope_word.to_owned()
        };
        let mut roles = Vec::new();
        if item.active_device {
            roles.push("device");
        }
        if item.in_repository {
            roles.push("repo");
        }
        let roles_styled = if roles.is_empty() {
            style.dim("-")
        } else {
            let joined = roles.join(",");
            if item.active_device {
                style.working_copy(&joined)
            } else {
                joined
            }
        };
        let _ = write!(
            out,
            "{id_styled}  {trust_styled}  {scope_styled}{scope_pad}  {roles_styled}"
        );
        if let Some(label) = &item.label {
            let _ = write!(out, "  {}", style.branch_badge(&escape(label.as_bytes())));
        }
        if item.revoked
            && let Some(reason) = &item.revocation_reason
        {
            let _ = write!(out, "  (reason: {})", escape(reason.as_bytes()));
        }
        out.push('\n');
    }
    ctx.print_paged(&out)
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

fn active_device_key_id(
    repo: Option<&Repo>,
    key_store: Option<&KeyStore>,
) -> Result<Option<KeyId>, CliError> {
    let Some(store) = key_store else {
        return Ok(None);
    };
    match repo {
        Some(r) => Ok(device_key(r, store)?.map(|(id, _)| id)),
        None => {
            let entry = device_entry_name(device_algorithm(Profile::Default));
            Ok(store.load_metadata(entry)?.map(|(id, _)| id))
        }
    }
}

fn collect_known_key_ids(
    repo: Option<&Repo>,
    key_store: Option<&KeyStore>,
    trust_store: &TrustStore,
) -> Result<BTreeSet<KeyId>, CliError> {
    let mut ids: BTreeSet<KeyId> = trust_store.entries().keys().copied().collect();
    if let Some(id) = active_device_key_id(repo, key_store)? {
        ids.insert(id);
    }
    if let Some(repo) = repo {
        for id in list_repo_signer_ids(repo)? {
            ids.insert(id);
        }
    }
    Ok(ids)
}

fn is_hex_key_candidate(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_key_id(raw: &str, ctx: &RunContext) -> Result<KeyId, CliError> {
    let full_len = KeyId::LEN.saturating_mul(2);
    if raw.len() == full_len && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_key_id(raw);
    }
    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => Some(repo),
        Err(CliError::NoRepository) => None,
        Err(err) => return Err(err),
    };
    let key_store = crate::keys::device_key_store().ok();
    let trust_store = TrustStore::load_merged(repo.as_ref(), key_store.as_ref())?;
    resolve_key_id_with(raw, repo.as_ref(), key_store.as_ref(), &trust_store)
}

pub(super) fn resolve_key_id_with(
    raw: &str,
    repo: Option<&Repo>,
    key_store: Option<&KeyStore>,
    trust_store: &TrustStore,
) -> Result<KeyId, CliError> {
    let full_len = KeyId::LEN.saturating_mul(2);
    if raw.len() == full_len && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return parse_key_id(raw);
    }
    if !is_hex_key_candidate(raw) || raw.len() > full_len {
        return Err(CliError::Key(format!(
            "invalid Key_ID '{}': expected a hex prefix of at least {MIN_UNIQUE_PREFIX} characters or a full {full_len}-character hex Key_ID",
            escape(raw.as_bytes())
        )));
    }
    if raw.len() < MIN_UNIQUE_PREFIX {
        return Err(CliError::Key(format!(
            "Key_ID prefix '{}' is too short: expected at least {MIN_UNIQUE_PREFIX} hex characters (or a full {full_len}-character hex Key_ID)",
            escape(raw.as_bytes())
        )));
    }
    let needle = raw.to_ascii_lowercase();
    let known = collect_known_key_ids(repo, key_store, trust_store)?;
    let mut matches: Vec<KeyId> = known
        .into_iter()
        .filter(|id| hex::encode(id.as_bytes()).starts_with(&needle))
        .collect();
    match matches.len() {
        0 => Err(CliError::Key(format!(
            "no known key matches Key_ID prefix '{}'; pass a full {full_len}-character hex Key_ID for an unknown key",
            escape(raw.as_bytes())
        ))),
        1 => matches.pop().ok_or_else(|| {
            CliError::Key(format!(
                "no known key matches Key_ID prefix '{}'",
                escape(raw.as_bytes())
            ))
        }),
        count => Err(CliError::Key(format!(
            "ambiguous Key_ID prefix '{}' matches {count} keys; use more hex characters",
            escape(raw.as_bytes())
        ))),
    }
}

fn label(args: &KeyLabelArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = resolve_key_id(&args.key_id, ctx)?;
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
    let style = ctx.presentation().style();
    let id_hex = hex::encode(id.as_bytes());
    ctx.print_human(&format!(
        "{} {} as {} ({})\n",
        style.ok("labeled"),
        style.format_unique_prefix(&id_hex, MIN_UNIQUE_PREFIX, Style::revision_id_unique),
        style.branch_badge(&escape(args.label.as_bytes())),
        style.dim(scope_name),
    ))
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

    let style = ctx.presentation().style();
    let id_hex = hex::encode(id.as_bytes());
    let id_styled =
        style.format_unique_prefix(&id_hex, MIN_UNIQUE_PREFIX, Style::revision_id_unique);
    let msg = match &args.label {
        Some(label) => format!(
            "{} {id_styled} ({}) ({})\n",
            style.ok("trusted"),
            style.branch_badge(&escape(label.as_bytes())),
            style.dim(scope_name),
        ),
        None => format!(
            "{} {id_styled} ({})\n",
            style.ok("trusted"),
            style.dim(scope_name)
        ),
    };
    ctx.print_human(&msg)
}

fn resolve_trust_target(
    target: &str,
    ctx: &RunContext,
) -> Result<(KeyId, Option<PublicKey>), CliError> {
    let candidate_path = ctx.resolve_external(Path::new(target));
    if !candidate_path.is_file() && is_hex_key_candidate(target) {
        let id = resolve_key_id(target, ctx)?;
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
    let id = resolve_key_id(&args.key_id, ctx)?;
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
    let style = ctx.presentation().style();
    let id_hex = hex::encode(id.as_bytes());
    ctx.print_human(&format!(
        "{} {} ({})\n",
        style.warning("untrusted"),
        style.format_unique_prefix(&id_hex, MIN_UNIQUE_PREFIX, Style::revision_id_unique),
        style.dim(scope_name),
    ))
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
    let rotated: RotatedKey = key_store.rotate(entry, profile)?;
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
    ctx.print_human(&out)
}

fn revoke(args: &KeyRevokeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let id = resolve_key_id(&args.key_id, ctx)?;
    if let Some(reason) = &args.reason {
        manifest_format::validate_reason(reason)?;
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
    ctx.print_human(&msg)
}
