//! Signed key revocation and rotation manifests (`ordinality.revocation.v1`).
//!
//! Replaces silent key destruction with offline-verifiable, post-quantum signed
//! revocation and rotation entries. Each entry is signed over a canonical
//! domain-separated payload by a `pqvcs-kernel` key pair (typically the key
//! being revoked or rotated) and carries its typed public key so any verifier
//! can check the manifest offline before trusting it.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{
    verify_signature, KeyId, KeyPair, ParsedVerifyKey, Profile, PublicKey, SigAlgorithm, Signature,
    VerifyTask, VerifyWorkerPool,
};
use pqvcs_kernel::encoding::DomainTag;
use pqvcs_keystore::SignerBackend;

use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json, Json, JsonValue};
use crate::keys::{
    create_private, create_temp, profile_name, select_signer_with_env_and_mode, sync_dir,
    write_key, ProfileArg, SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP, SIGNING_KEY_VAR,
};
use crate::output::{OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::verify::parse_key_id;

/// Schema identifier for signed revocation and rotation manifests.
pub const REVOCATION_SCHEMA: &str = "ordinality.revocation.v1";
/// Maximum revocation manifest size in bytes (256 KiB).
const MAX_MANIFEST_LEN: usize = 256 * 1024;
/// Read cap for revocation manifests: one byte over [`MAX_MANIFEST_LEN`].
const MANIFEST_READ_CAP: u64 = 262_145;

/// Flags for `pqvcs-sign key revoke`.
#[derive(Debug, Args)]
pub struct KeyRevokeArgs {
    /// Path to write or update the signed revocation manifest.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,
    /// Key_ID to revoke (96 hex chars; defaults to the signing key's own Key_ID).
    #[arg(long, value_name = "KEY_ID", value_parser = parse_key_id)]
    pub target_key: Option<KeyId>,
    /// Optional replacement Key_ID (96 hex chars).
    #[arg(long, value_name = "KEY_ID", value_parser = parse_key_id)]
    pub replacement_key: Option<KeyId>,
    /// Human-readable revocation reason.
    #[arg(long, value_name = "REASON", default_value = "key_compromise")]
    pub reason: String,
    /// Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// The profile the signing key must have.
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Flags for `pqvcs-sign key rotate`.
#[derive(Debug, Args)]
pub struct KeyRotateArgs {
    /// Path to write the newly generated replacement key (must not exist).
    #[arg(long, value_name = "PATH")]
    pub new_key_out: PathBuf,
    /// Path to write or update the signed rotation/revocation manifest.
    #[arg(long, value_name = "PATH")]
    pub manifest_out: PathBuf,
    /// Human-readable rotation reason.
    #[arg(long, value_name = "REASON", default_value = "superseded")]
    pub reason: String,
    /// Existing key file to rotate instead of PQVCS_SIGNING_KEY or the laptop key.
    #[arg(long, value_name = "F")]
    pub key_file: Option<PathBuf>,
    /// Pluggable signer backend selection (see [`SIGNER_BACKEND_HELP`]).
    #[arg(long = "signer-backend", value_enum, value_name = "BACKEND", help = SIGNER_BACKEND_HELP)]
    pub signer_backend: Option<SignerBackendArg>,
    /// Key URI for a pluggable signer backend (see [`KEY_URI_HELP`]).
    #[arg(long = "key-uri", value_name = "URI", help = KEY_URI_HELP)]
    pub key_uri: Option<String>,
    /// Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`).
    #[arg(long = "ca-bundle", value_name = "PATH")]
    pub ca_bundle: Option<PathBuf>,
    /// Profile for the new replacement key (defaults to the existing key's profile).
    #[arg(long, value_enum, value_name = "P")]
    pub profile: Option<ProfileArg>,
}

/// Kind of manifest entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Explicit key revocation.
    Revoke,
    /// Key rotation replacing an old key with a new one.
    Rotate,
}

impl EntryKind {
    /// Wire name of this entry kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoke => "revoke",
            Self::Rotate => "rotate",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "revoke" => Some(Self::Revoke),
            "rotate" => Some(Self::Rotate),
            _ => None,
        }
    }
}

/// One signed revocation or rotation record inside a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    /// Whether this entry is a revocation or rotation.
    pub kind: EntryKind,
    /// The Key_ID being revoked or rotated out.
    pub revoked_key_id: KeyId,
    /// Optional replacement Key_ID.
    pub replacement_key_id: Option<KeyId>,
    /// Reason string (e.g. `key_compromise`, `superseded`).
    pub reason: String,
    /// Effective UTC timestamp in milliseconds since Unix epoch.
    pub effective_at_ms: u64,
    /// Key_ID of the key that signed this entry.
    pub signer_key_id: KeyId,
    /// Algorithm ID of the signer key.
    pub signer_algorithm: SigAlgorithm,
    /// Encoded public key bytes of the signer.
    pub signer_public_key: Vec<u8>,
    /// Signature bytes over the canonical signing payload.
    pub signature: Vec<u8>,
}

/// A verified revocation manifest containing one or more signed entries.
#[derive(Debug, Clone, Default)]
pub struct RevocationManifest {
    /// All verified entries in order.
    pub entries: Vec<RevocationEntry>,
    /// Index of revoked Key_IDs for O(log n) lookup.
    revoked: BTreeMap<KeyId, usize>,
}

impl RevocationManifest {
    /// Checks whether `key_id` is revoked by this manifest.
    pub fn find_revocation(&self, key_id: &KeyId) -> Option<&RevocationEntry> {
        self.revoked
            .get(key_id)
            .and_then(|&idx| self.entries.get(idx))
    }

    /// Returns a [`ToolError::KeyRevoked`] if `key_id` is revoked.
    pub fn check_not_revoked(&self, key_id: &KeyId) -> Result<(), ToolError> {
        if let Some(entry) = self.find_revocation(key_id) {
            return Err(ToolError::KeyRevoked {
                key_id: hex::encode(key_id.as_bytes()),
                reason: entry.reason.clone(),
                replacement: entry
                    .replacement_key_id
                    .map(|id| hex::encode(id.as_bytes())),
            });
        }
        Ok(())
    }

    fn push_verified(&mut self, entry: RevocationEntry) {
        let idx = self.entries.len();
        self.revoked.insert(entry.revoked_key_id, idx);
        self.entries.push(entry);
    }

    #[cfg(test)]
    pub(crate) fn from_entry_for_test(entry: RevocationEntry) -> Self {
        let mut manifest = Self::default();
        manifest.push_verified(entry);
        manifest
    }

    fn to_json(&self) -> Json {
        let items = self
            .entries
            .iter()
            .map(|e| {
                Json::Object(vec![
                    ("kind", Json::text(e.kind.as_str())),
                    (
                        "revoked_key_id",
                        Json::text(hex::encode(e.revoked_key_id.as_bytes())),
                    ),
                    (
                        "replacement_key_id",
                        Json::opt_text(e.replacement_key_id.map(|id| hex::encode(id.as_bytes()))),
                    ),
                    ("reason", Json::text(&e.reason)),
                    ("effective_at_ms", Json::Number(e.effective_at_ms)),
                    (
                        "signer_key_id",
                        Json::text(hex::encode(e.signer_key_id.as_bytes())),
                    ),
                    (
                        "signer_algorithm",
                        Json::text(escape(e.signer_algorithm.id())),
                    ),
                    (
                        "signer_public_key",
                        Json::text(hex::encode(&e.signer_public_key)),
                    ),
                    ("signature", Json::text(hex::encode(&e.signature))),
                ])
            })
            .collect();
        Json::Object(vec![
            ("schema", Json::text(REVOCATION_SCHEMA)),
            ("entries", Json::Array(items)),
        ])
    }
}

fn push_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

/// Computes the canonical payload signed for a key revocation or rotation entry.
pub fn signing_payload(
    kind: EntryKind,
    revoked_key_id: &KeyId,
    replacement_key_id: Option<&KeyId>,
    reason: &str,
    effective_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DomainTag::REVOCATION.name().as_bytes());
    out.push(0);
    push_len_bytes(&mut out, kind.as_str().as_bytes());
    push_len_bytes(&mut out, revoked_key_id.as_bytes());
    match replacement_key_id {
        Some(rep) => push_len_bytes(&mut out, rep.as_bytes()),
        None => push_len_bytes(&mut out, &[]),
    }
    push_len_bytes(&mut out, reason.as_bytes());
    out.extend_from_slice(&effective_at_ms.to_be_bytes());
    out
}

/// Creates a signed revocation or rotation entry using a [`KeyPair`].
#[cfg(test)]
pub fn sign_entry(
    signer: &KeyPair,
    kind: EntryKind,
    revoked_key_id: KeyId,
    replacement_key_id: Option<KeyId>,
    reason: String,
    effective_at_ms: u64,
) -> Result<RevocationEntry, ToolError> {
    sign_entry_with_backend(
        signer,
        kind,
        revoked_key_id,
        replacement_key_id,
        reason,
        effective_at_ms,
    )
}

/// Creates a signed revocation or rotation entry using a pluggable [`SignerBackend`].
pub fn sign_entry_with_backend(
    signer: &dyn SignerBackend,
    kind: EntryKind,
    revoked_key_id: KeyId,
    replacement_key_id: Option<KeyId>,
    reason: String,
    effective_at_ms: u64,
) -> Result<RevocationEntry, ToolError> {
    let payload = signing_payload(
        kind,
        &revoked_key_id,
        replacement_key_id.as_ref(),
        &reason,
        effective_at_ms,
    );
    let sig = signer.sign(&payload)?;
    let pk = signer.public_key();
    Ok(RevocationEntry {
        kind,
        revoked_key_id,
        replacement_key_id,
        reason,
        effective_at_ms,
        signer_key_id: pk.key_id(),
        signer_algorithm: pk.alg(),
        signer_public_key: pk.encode(),
        signature: sig.bytes().to_vec(),
    })
}

fn check_signer_authorized(
    entry: &RevocationEntry,
    trusted_authorities: &[KeyId],
) -> Result<(), String> {
    let is_authorized = entry.signer_key_id == entry.revoked_key_id
        || trusted_authorities.contains(&entry.signer_key_id);
    if !is_authorized {
        return Err(format!(
            "unauthorized revocation signer {}: must match revoked_key_id {} or a pinned --revocation-authority",
            hex::encode(entry.signer_key_id.as_bytes()),
            hex::encode(entry.revoked_key_id.as_bytes()),
        ));
    }
    Ok(())
}

fn verify_entry(entry: &RevocationEntry, trusted_authorities: &[KeyId]) -> Result<(), String> {
    let pk = PublicKey::from_encoded(entry.signer_algorithm, &entry.signer_public_key)
        .map_err(|_| "invalid signer public key in revocation entry".to_owned())?;
    if pk.key_id() != entry.signer_key_id {
        return Err("signer_key_id does not match signer_public_key".to_owned());
    }
    check_signer_authorized(entry, trusted_authorities)?;
    let payload = signing_payload(
        entry.kind,
        &entry.revoked_key_id,
        entry.replacement_key_id.as_ref(),
        &entry.reason,
        entry.effective_at_ms,
    );
    let sig = Signature::new(entry.signer_algorithm, entry.signature.clone());
    verify_signature(&pk, &payload, &sig)
        .map_err(|e| format!("revocation entry signature invalid: {e}"))?;
    Ok(())
}

/// Loads and cryptographically verifies every entry in a revocation manifest file.
pub fn load_revocation_manifest(
    path: &Path,
    trusted_authorities: &[KeyId],
) -> Result<RevocationManifest, ToolError> {
    let err = |reason: String| ToolError::RevocationManifest {
        path: path.to_path_buf(),
        reason,
    };
    let mut file = open_regular_file(path).map_err(|e| match e {
        ToolError::NotRegularFile(_) => err("not a regular file".to_owned()),
        ToolError::Io { source, .. } => err(source.to_string()),
        other => other,
    })?;
    let mut bytes = Vec::new();
    Read::take(&mut file, MANIFEST_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| err(source.to_string()))?;
    if bytes.len() > MAX_MANIFEST_LEN {
        return Err(err("manifest is larger than 256 KiB".to_owned()));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| err("manifest is not valid UTF-8".to_owned()))?;
    parse_and_verify_manifest(text, trusted_authorities).map_err(err)
}

/// Parses and cryptographically verifies a revocation manifest from JSON text.
pub fn parse_and_verify_manifest(
    text: &str,
    trusted_authorities: &[KeyId],
) -> Result<RevocationManifest, String> {
    let root = parse_json(text)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "manifest root must be a JSON object".to_owned())?;
    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "manifest missing schema".to_owned())?;
    if schema != REVOCATION_SCHEMA {
        return Err(format!("unsupported manifest schema '{schema}'"));
    }
    let entries_val = obj
        .get("entries")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "manifest missing entries array".to_owned())?;

    struct PendingEntry {
        entry: RevocationEntry,
        payload: Vec<u8>,
        key_idx: usize,
    }

    let mut key_indices: HashMap<SigAlgorithm, HashMap<Vec<u8>, usize>> = HashMap::new();
    let mut cached_keys: Vec<(KeyId, ParsedVerifyKey)> = Vec::new();
    let mut pending: Vec<PendingEntry> = Vec::with_capacity(entries_val.len());

    for (idx, item) in entries_val.iter().enumerate() {
        let entry_obj = item
            .as_object()
            .ok_or_else(|| format!("entry {idx} must be a JSON object"))?;
        let kind_str = entry_obj
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing kind"))?;
        let kind = EntryKind::parse(kind_str)
            .ok_or_else(|| format!("entry {idx} has unknown kind '{kind_str}'"))?;
        let revoked_str = entry_obj
            .get("revoked_key_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing revoked_key_id"))?;
        let revoked_key_id =
            parse_key_id(revoked_str).map_err(|e| format!("entry {idx} revoked_key_id: {e}"))?;
        let replacement_key_id = match entry_obj.get("replacement_key_id") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("entry {idx} replacement_key_id must be a string"))?;
                Some(parse_key_id(s).map_err(|e| format!("entry {idx} replacement_key_id: {e}"))?)
            }
        };
        let reason = entry_obj
            .get("reason")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing reason"))?
            .to_owned();
        let effective_at_ms = entry_obj
            .get("effective_at_ms")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| format!("entry {idx} missing effective_at_ms"))?;
        let signer_str = entry_obj
            .get("signer_key_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing signer_key_id"))?;
        let signer_key_id =
            parse_key_id(signer_str).map_err(|e| format!("entry {idx} signer_key_id: {e}"))?;
        let alg_str = entry_obj
            .get("signer_algorithm")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing signer_algorithm"))?;
        let signer_algorithm = SigAlgorithm::from_id(alg_str.as_bytes())
            .ok_or_else(|| format!("entry {idx} unsupported signer_algorithm '{alg_str}'"))?;
        let pk_hex = entry_obj
            .get("signer_public_key")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing signer_public_key"))?;
        let signer_public_key = hex::decode(pk_hex)
            .map_err(|_| format!("entry {idx} invalid hex in signer_public_key"))?;
        let sig_hex = entry_obj
            .get("signature")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("entry {idx} missing signature"))?;
        let signature =
            hex::decode(sig_hex).map_err(|_| format!("entry {idx} invalid hex in signature"))?;

        let entry = RevocationEntry {
            kind,
            revoked_key_id,
            replacement_key_id,
            reason,
            effective_at_ms,
            signer_key_id,
            signer_algorithm,
            signer_public_key,
            signature,
        };

        let existing_idx = key_indices
            .get(&entry.signer_algorithm)
            .and_then(|by_pk| by_pk.get(entry.signer_public_key.as_slice()))
            .copied();
        let key_idx = if let Some(cached_idx) = existing_idx {
            let Some((cached_key_id, _)) = cached_keys.get(cached_idx) else {
                return Err(format!(
                    "entry {idx}: internal revocation signer key cache index out of bounds"
                ));
            };
            if *cached_key_id != entry.signer_key_id {
                return Err(format!(
                    "entry {idx}: signer_key_id does not match signer_public_key"
                ));
            }
            cached_idx
        } else {
            let pk = PublicKey::from_encoded(entry.signer_algorithm, &entry.signer_public_key)
                .map_err(|_| {
                    format!("entry {idx}: invalid signer public key in revocation entry")
                })?;
            let key_id = pk.key_id();
            if key_id != entry.signer_key_id {
                return Err(format!(
                    "entry {idx}: signer_key_id does not match signer_public_key"
                ));
            }
            let parsed_key = ParsedVerifyKey::from_public_key(&pk);
            let new_idx = cached_keys.len();
            cached_keys.push((key_id, parsed_key));
            key_indices
                .entry(entry.signer_algorithm)
                .or_default()
                .insert(entry.signer_public_key.clone(), new_idx);
            new_idx
        };

        check_signer_authorized(&entry, trusted_authorities)
            .map_err(|e| format!("entry {idx}: {e}"))?;

        let payload = signing_payload(
            entry.kind,
            &entry.revoked_key_id,
            entry.replacement_key_id.as_ref(),
            &entry.reason,
            entry.effective_at_ms,
        );
        pending.push(PendingEntry {
            entry,
            payload,
            key_idx,
        });
    }

    let mut tasks = Vec::with_capacity(pending.len());
    for (idx, item) in pending.iter().enumerate() {
        let Some((_, key)) = cached_keys.get(item.key_idx) else {
            return Err(format!(
                "entry {idx}: internal revocation signer key cache index out of bounds"
            ));
        };
        tasks.push(VerifyTask::new(
            key,
            &item.payload,
            item.entry.signer_algorithm,
            &item.entry.signature,
        ));
    }

    let results = VerifyWorkerPool::global().verify_batch(&tasks);
    if results.len() != pending.len() {
        return Err("revocation batch verification returned mismatched result count".to_owned());
    }
    for (idx, result) in results.into_iter().enumerate() {
        if let Err(e) = result {
            return Err(format!(
                "entry {idx}: revocation entry signature invalid: {e}"
            ));
        }
    }

    let mut manifest = RevocationManifest::default();
    for item in pending {
        manifest.push_verified(item.entry);
    }
    Ok(manifest)
}

fn write_manifest_atomic(path: &Path, manifest: &RevocationManifest) -> Result<(), ToolError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut rendered = manifest.to_json().render();
    rendered.push('\n');
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Runs `pqvcs-sign key revoke`.
pub fn key_revoke_with_mode(args: &KeyRevokeArgs, mode: OutputMode) -> Result<(), ToolError> {
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        args.profile.map(Profile::from),
        |name| std::env::var_os(name),
        mode,
    )?;
    let signer_id = selected.signer.key_id();
    let trusted_authorities = [signer_id];
    let mut manifest = if args.out.exists() {
        load_revocation_manifest(&args.out, &trusted_authorities)?
    } else {
        RevocationManifest::default()
    };
    let revoked_key_id = args.target_key.unwrap_or(signer_id);
    let now_ms = SystemClock.now();
    let entry = sign_entry_with_backend(
        selected.signer.as_ref(),
        EntryKind::Revoke,
        revoked_key_id,
        args.replacement_key,
        args.reason.clone(),
        now_ms,
    )?;
    verify_entry(&entry, &trusted_authorities).map_err(|reason| ToolError::RevocationManifest {
        path: args.out.clone(),
        reason,
    })?;
    manifest.push_verified(entry);
    write_manifest_atomic(&args.out, &manifest)?;

    let revoked_hex = hex::encode(revoked_key_id.as_bytes());
    let signer_hex = hex::encode(selected.signer.key_id().as_bytes());
    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            outln!("{}  {}", style.err("revoked"), style.key_id(&revoked_hex));
            outln!("{}   {}", style.label("signer"), style.key_id(&signer_hex));
            outln!("{}   {}", style.label("reason"), args.reason);
            if let Some(rep) = args.replacement_key {
                outln!(
                    "{}  {}",
                    style.label("replace"),
                    style.key_id(&hex::encode(rep.as_bytes()))
                );
            }
            outln!("{} {}", style.label("manifest"), args.out.display());
            Ok(())
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let replacement_hex = args.replacement_key.map(|id| hex::encode(id.as_bytes()));
            let manifest = args.out.display().to_string();
            json::write_success_stream("key revoke", |w| {
                w.object(|obj| {
                    obj.field_str("revoked_key_id", &revoked_hex);
                    obj.field_str("signer_key_id", &signer_hex);
                    obj.field_opt_str("replacement_key_id", replacement_hex.as_deref());
                    obj.field_str("reason", &args.reason);
                    obj.field_u64("effective_at_ms", now_ms);
                    obj.field_str("manifest", &manifest);
                });
            })
        }
    }
}

/// Runs `pqvcs-sign key rotate`.
pub fn key_rotate_with_mode(args: &KeyRotateArgs, mode: OutputMode) -> Result<(), ToolError> {
    let selected = select_signer_with_env_and_mode(
        args.signer_backend,
        args.key_uri.as_deref(),
        args.key_file.as_deref(),
        args.ca_bundle.as_deref(),
        None,
        |name| std::env::var_os(name),
        mode,
    )?;
    let new_profile = args
        .profile
        .map_or_else(|| selected.signer.profile(), Profile::from);
    let signer_id = selected.signer.key_id();
    let trusted_authorities = [signer_id];
    let mut manifest = if args.manifest_out.exists() {
        load_revocation_manifest(&args.manifest_out, &trusted_authorities)?
    } else {
        RevocationManifest::default()
    };

    let (new_pair, new_secret) = KeyPair::generate_exportable(new_profile)?;
    let new_text = new_secret.to_text()?;

    let mut key_file = create_private(&args.new_key_out).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            ToolError::KeyStore {
                path: args.new_key_out.clone(),
                reason: "already exists; key rotate never replaces an existing key file",
            }
        } else {
            ToolError::Io {
                path: args.new_key_out.clone(),
                source,
            }
        }
    })?;
    if let Err(source) = write_key(&mut key_file, &new_text) {
        drop(key_file);
        let _ = fs::remove_file(&args.new_key_out);
        return Err(ToolError::Io {
            path: args.new_key_out.clone(),
            source,
        });
    }
    drop(key_file);
    drop(new_text);

    let now_ms = SystemClock.now();
    let entry = sign_entry_with_backend(
        selected.signer.as_ref(),
        EntryKind::Rotate,
        selected.signer.key_id(),
        Some(new_pair.key_id()),
        args.reason.clone(),
        now_ms,
    )?;
    verify_entry(&entry, &trusted_authorities).map_err(|reason| ToolError::RevocationManifest {
        path: args.manifest_out.clone(),
        reason,
    })?;
    manifest.push_verified(entry);
    write_manifest_atomic(&args.manifest_out, &manifest)?;

    let old_hex = hex::encode(selected.signer.key_id().as_bytes());
    let new_hex = hex::encode(new_pair.key_id().as_bytes());
    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            outln!("{}  {}", style.ok("rotated"), style.key_id(&old_hex));
            outln!(
                "{}  {} ({} profile, {})",
                style.label("new_key"),
                style.key_id(&new_hex),
                profile_name(new_pair.profile()),
                escape(new_pair.alg().id())
            );
            outln!(
                "{} {} (pass in {SIGNING_KEY_VAR} or with --key-file)",
                style.label("key_file"),
                args.new_key_out.display()
            );
            outln!(
                "{} {}",
                style.label("manifest"),
                args.manifest_out.display()
            );
            Ok(())
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let algorithm = escape(new_pair.alg().id());
            let new_key_file = args.new_key_out.display().to_string();
            let manifest = args.manifest_out.display().to_string();
            json::write_success_stream("key rotate", |w| {
                w.object(|obj| {
                    obj.field_str("revoked_key_id", &old_hex);
                    obj.field_str("replacement_key_id", &new_hex);
                    obj.field_str("profile", profile_name(new_pair.profile()));
                    obj.field_str("algorithm", &algorithm);
                    obj.field_str("new_key_file", &new_key_file);
                    obj.field_str("reason", &args.reason);
                    obj.field_u64("effective_at_ms", now_ms);
                    obj.field_str("manifest", &manifest);
                });
            })
        }
    }
}

#[cfg(test)]
mod tests;
