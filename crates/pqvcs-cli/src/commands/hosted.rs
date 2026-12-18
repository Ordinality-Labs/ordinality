//! `ord hosted`: explicit local enrollment pins and the client sync gate.
//!
//! These commands never contact a host. `preview` only renders the exact scope,
//! grants, transfer choices, evidence classes and retention terms. `enroll`
//! installs a canonical local pin only after `--approve-digest` repeats the
//! preview digest. `disable-sync` changes only the transfer gate: it does not
//! delete proofs, alter local policy, rewrite the active policy pin or relax
//! offline verification.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use pqvcs_kernel::crypto::keys::{KeyId, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_kernel::regular_file;
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    LocalEnrollmentPin, RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_policy::{
    evaluate_policy_activation, policy_rule_delta_preview, AuthenticatedPolicyRelease,
    HostedPolicyReleaseFacts, PolicyActivationDecision, PolicyActivationPins,
};
use pqvcs_server_core::wire::{PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{flush_dir, LockMode, Repo};

const PIN_FILE: &str = "hosted-enrollment";
const POLICY_DIR: &str = "hosted-policy";
const MAX_PIN_BYTES: u64 = 16_384;
const MAX_SIGNER_BYTES: u64 = 16_384;
const MAX_RELEASE_BYTES: u64 = 1_048_576;

/// `ord hosted` subcommands.
#[derive(Debug, Subcommand)]
pub enum HostedCommand {
    /// Preview the exact enrollment scope and pin digest without writing anything.
    Preview(PreviewArgs),
    /// Install the previewed pin after repeating its digest.
    Enroll(EnrollArgs),
    /// Show the installed enrollment pin and sync state.
    Status(StatusArgs),
    /// Verify and activate a signed policy release from a local file.
    PolicyImport(PolicyImportArgs),
    /// Stop hosted transfers without changing policy or local proofs.
    DisableSync,
    /// Re-enable the transfers selected in the pinned enrollment.
    EnableSync,
}

/// Arguments for `ord hosted preview`.
#[derive(Debug, Args)]
pub struct PreviewArgs {
    /// Exact enrollment parameters.
    #[command(flatten)]
    pub enrollment: EnrollmentArgs,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted enroll`.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// Exact enrollment parameters.
    #[command(flatten)]
    pub enrollment: EnrollmentArgs,
    /// Lowercase hexadecimal digest printed by `ord hosted preview`.
    #[arg(long, value_parser = parse_hex48)]
    pub approve_digest: [u8; 48],
}

/// Arguments for `ord hosted status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ord hosted policy-import`.
#[derive(Debug, Args)]
pub struct PolicyImportArgs {
    /// Path to a `pqvcs/storedrecord/v1` signed hosted policy release.
    pub release: PathBuf,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Complete enrollment input. Repository identity is read from `.sor/config`;
/// every hosted identity and opt-in remains explicit on the command line.
#[derive(Debug, Args)]
pub struct EnrollmentArgs {
    /// Lowercase hexadecimal 16-byte hosted team identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub team: [u8; 16],
    /// Lowercase hexadecimal 16-byte authority journal identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub authority_journal: [u8; 16],
    /// Lowercase hexadecimal 16-byte target log or ref identifier.
    #[arg(long, value_parser = parse_hex16)]
    pub target_log: [u8; 16],
    /// Exact branch or target-log name bytes pinned for policy activation.
    #[arg(long)]
    pub target: String,
    /// Lowercase hexadecimal 48-byte trusted policy publisher key identifier.
    #[arg(long, value_parser = parse_hex48)]
    pub trusted_policy_publisher: [u8; 48],
    /// Lowercase hexadecimal 48-byte policy-pinned witness roster digest.
    #[arg(long, value_parser = parse_hex48)]
    pub witness_roster_digest: [u8; 48],
    /// Independent grant to request; repeat for each grant.
    #[arg(long = "grant", value_parser = parse_grant, required = true)]
    pub grants: Vec<HostedGrant>,
    /// Transfer class to opt in; repeat for each independent choice.
    #[arg(long = "transfer", value_parser = parse_transfer, required = true)]
    pub transfers: Vec<TransferKind>,
    /// Evidence class approved for transfer; repeat for each class.
    #[arg(long = "evidence", value_parser = parse_evidence, required = true)]
    pub evidence: Vec<EvidenceClass>,
    /// Evidence retention term in logical milliseconds.
    #[arg(long)]
    pub retention_ms: u64,
    /// Post-cancellation export window in logical milliseconds.
    #[arg(long)]
    pub cancellation_export_ms: u64,
}

/// Dispatches `ord hosted`.
pub fn hosted(command: &HostedCommand) -> Result<(), CliError> {
    let mode = match command {
        HostedCommand::Preview(_) | HostedCommand::Status(_) => LockMode::Read,
        HostedCommand::Enroll(_)
        | HostedCommand::PolicyImport(_)
        | HostedCommand::DisableSync
        | HostedCommand::EnableSync => LockMode::Write,
    };
    let cwd = std::env::current_dir().map_err(|source| io_error(Path::new("."), source))?;
    let repo = Repo::open(&cwd, mode)?;
    match command {
        HostedCommand::Preview(args) => preview(&repo, args),
        HostedCommand::Enroll(args) => enroll(&repo, args),
        HostedCommand::Status(args) => status(&repo, args),
        HostedCommand::PolicyImport(args) => policy_import(&repo, args),
        HostedCommand::DisableSync => set_sync(&repo, false),
        HostedCommand::EnableSync => set_sync(&repo, true),
    }
}

fn preview(repo: &Repo, args: &PreviewArgs) -> Result<(), CliError> {
    let preview = build_preview(repo, &args.enrollment)?;
    let digest = preview
        .digest()
        .map_err(|error| hosted_error(&format!("cannot canonicalize preview: {error}")))?;
    if args.json {
        print!(
            "{}",
            json::success("hosted preview", preview_json(&preview, digest))
        );
    } else {
        print!("{}", preview_text(&preview, digest));
    }
    Ok(())
}

fn enroll(repo: &Repo, args: &EnrollArgs) -> Result<(), CliError> {
    let preview = build_preview(repo, &args.enrollment)?;
    let pin = LocalEnrollmentPin::approve(preview, args.approve_digest).map_err(|error| {
        hosted_error(&format!("approval does not pin the exact preview: {error}"))
    })?;
    let bytes = pin
        .encode_vec()
        .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
    let path = pin_path(repo);
    if path.exists() {
        let existing = fs::read(&path).map_err(|source| io_error(&path, source))?;
        if existing == bytes {
            println!("hosted enrollment already pinned");
            return Ok(());
        }
        return Err(hosted_error(
            "a different hosted enrollment is already pinned; refusing to replace it",
        ));
    }
    write_atomic(&path, &bytes)?;
    println!("hosted enrollment pinned; sync enabled");
    Ok(())
}

fn status(repo: &Repo, args: &StatusArgs) -> Result<(), CliError> {
    let pin = read_pin(repo)?;
    if args.json {
        print!("{}", json::success("hosted status", status_json(&pin)));
    } else {
        print!("{}", status_text(&pin));
    }
    Ok(())
}

fn set_sync(repo: &Repo, enabled: bool) -> Result<(), CliError> {
    let mut pin = read_pin(repo)?;
    if enabled {
        pin.enable_sync();
    } else {
        pin.disable_sync();
    }
    let bytes = pin
        .encode_vec()
        .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
    write_atomic(&pin_path(repo), &bytes)?;
    if enabled {
        println!("hosted sync enabled");
    } else {
        println!("hosted sync disabled; local policy and proofs unchanged");
    }
    Ok(())
}

fn policy_import(repo: &Repo, args: &PolicyImportArgs) -> Result<(), CliError> {
    let mut pin = read_pin(repo)?;
    if !pin
        .preview
        .transfer_choices
        .permits(TransferKind::PolicyDistribution)
    {
        return Err(hosted_error(
            "policy distribution was not selected by the pinned enrollment",
        ));
    }
    let release_bytes = read_bounded(&args.release, MAX_RELEASE_BYTES)?;
    let key_id = KeyId(pin.preview.trusted_policy_publisher);
    let signer_path = repo
        .dir()
        .join("signers")
        .join(hex::encode(key_id.as_bytes()));
    let key_bytes = read_bounded(&signer_path, MAX_SIGNER_BYTES)?;
    let key_file = PublicKeyFile::decode(&key_bytes).map_err(|error| {
        hosted_error(&format!("invalid trusted publisher signer file: {error}"))
    })?;
    if key_file.key.key_id() != key_id {
        return Err(hosted_error(
            "trusted publisher signer file does not match the pinned key identifier",
        ));
    }
    let stored = StoredRecord::decode(&release_bytes)
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let payload = signed
        .decode_payload()
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let expected_key_ids = key_file
        .key
        .component_key_ids()
        .into_iter()
        .map(|(_, key_id)| key_id)
        .collect::<Vec<_>>();
    if payload.header.component_key_ids != expected_key_ids {
        return Err(hosted_error(
            "policy release refused: ERR_HOSTED_POLICY_WRONG_SIGNER at trusted policy publisher",
        ));
    }
    signed
        .verify(repo.config().profile, &key_file.key)
        .map_err(|error| hosted_error(&format!("invalid signed policy release: {error}")))?;
    let record = payload.record;
    let facts = HostedPolicyReleaseFacts {
        team_id: record.team_id,
        repository: record.repository,
        branch_or_target: record.branch_or_target,
        policy_id: record.policy_id,
        epoch: record.epoch,
        version: record.version,
        policy_digest: record.policy_digest,
        predecessor_policy_digest: record.predecessor_policy_digest,
        policy_bytes: record.policy_bytes,
    };
    let pins = PolicyActivationPins {
        team_id: pin.preview.scope.team_id,
        repository: repo.config().repository,
        branch_or_target: &pin.preview.scope.target,
        trusted_policy_publisher: pin.preview.trusted_policy_publisher,
        active_policy: pin.active_policy,
    };
    let decision = evaluate_policy_activation(
        &pins,
        AuthenticatedPolicyRelease {
            signer_key_id: key_id.as_bytes().to_owned(),
            facts: &facts,
        },
    )
    .map_err(|error| hosted_error(&format!("policy release refused: {error}")))?;
    let candidate_policy = match decision {
        PolicyActivationDecision::AlreadyActive(policy)
        | PolicyActivationDecision::Activate(policy) => policy,
    };
    stage_policy_release(repo, candidate_policy.digest, &release_bytes)?;
    let previous_policy_bytes = match pin.active_policy {
        None => None,
        Some(current) => Some(staged_policy_bytes(repo, current.digest)?.ok_or_else(|| {
            hosted_error(
                "cannot preview the policy change because the active staged release is missing",
            )
        })?),
    };
    let rule_delta = policy_rule_delta_preview(previous_policy_bytes.as_deref(), &facts.policy_bytes)
        .unwrap_or_else(|| {
            let candidate_rules = policy_rules_preview(&facts.policy_bytes);
            match &previous_policy_bytes {
                None => format!("canonical rule preview unavailable; candidate_rules = {candidate_rules}"),
                Some(previous) => format!(
                    "canonical rule preview unavailable; previous_rules = {}; candidate_rules = {candidate_rules}",
                    policy_rules_preview(previous)
                ),
            }
        });
    let preview_line = format!(
        "hosted policy preview: epoch {} -> {}; digest {} -> {}; rule_delta = {}",
        pin.active_policy
            .map_or_else(|| "none".to_owned(), |policy| policy.epoch.to_string()),
        candidate_policy.epoch,
        pin.active_policy
            .map_or_else(|| "none".to_owned(), |policy| hex::encode(policy.digest)),
        hex::encode(candidate_policy.digest),
        rule_delta,
    );
    let (activated, policy) = match decision {
        PolicyActivationDecision::AlreadyActive(policy) => (false, policy),
        PolicyActivationDecision::Activate(policy) => {
            pin.activate_policy(policy)
                .map_err(|error| hosted_error(&format!("policy activation refused: {error}")))?;
            let encoded = pin
                .encode_vec()
                .map_err(|error| hosted_error(&format!("cannot encode enrollment pin: {error}")))?;
            write_atomic(&pin_path(repo), &encoded)?;
            (true, policy)
        }
    };
    if args.json {
        print!(
            "{}",
            json::success(
                "hosted policy-import",
                policy_import_json(policy, activated, &rule_delta)
            )
        );
    } else {
        println!("{preview_line}");
        if activated {
            println!(
                "hosted policy activated: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            );
        } else {
            println!(
                "hosted policy already active: epoch {} digest {}",
                policy.epoch,
                hex::encode(policy.digest)
            );
        }
    }
    Ok(())
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    let file = regular_file::open_read_only(path).map_err(|source| io_error(path, source))?;
    if file
        .metadata()
        .map_err(|source| io_error(path, source))?
        .len()
        > max
    {
        return Err(hosted_error("bounded input exceeds the size limit"));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    if bytes.len() as u64 > max {
        return Err(hosted_error("bounded input exceeds the size limit"));
    }
    Ok(bytes)
}

fn staged_policy_bytes(repo: &Repo, digest: [u8; 48]) -> Result<Option<Vec<u8>>, CliError> {
    let path = repo.dir().join(POLICY_DIR).join(hex::encode(digest));
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(io_error(&path, source)),
    };
    let stored = StoredRecord::decode(&bytes)
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    let record = signed
        .decode_record()
        .map_err(|error| hosted_error(&format!("invalid staged policy release: {error}")))?;
    if pqvcs_server_core::change_proof::canonical_policy_digest(&record.policy_bytes) != digest {
        return Err(hosted_error(
            "staged policy release does not match the active policy digest",
        ));
    }
    Ok(Some(record.policy_bytes))
}

fn policy_rules_preview(bytes: &[u8]) -> String {
    if bytes.len() <= 512 {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return format!("\"{}\"", text.escape_default());
        }
    }
    format!("<{} canonical policy bytes>", bytes.len())
}

fn stage_policy_release(repo: &Repo, digest: [u8; 48], bytes: &[u8]) -> Result<PathBuf, CliError> {
    let dir = repo.dir().join(POLICY_DIR);
    fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
    let path = dir.join(hex::encode(digest));
    if path.exists() {
        let existing = fs::read(&path).map_err(|source| io_error(&path, source))?;
        if existing != bytes {
            return Err(hosted_error(
                "a different signed release already occupies the staged policy digest",
            ));
        }
    } else {
        write_atomic(&path, bytes)?;
    }
    flush_dir(&dir)?;
    let reread = fs::read(&path).map_err(|source| io_error(&path, source))?;
    if reread != bytes {
        return Err(hosted_error(
            "staged policy release did not survive sync and reread",
        ));
    }
    Ok(path)
}

fn policy_import_json(
    policy: pqvcs_server_core::hosted_enrollment::HostedPolicyPin,
    activated: bool,
    rule_preview: &str,
) -> Json {
    Json::Object(vec![
        ("schema", Json::text("ordinality.hosted-policy-import.v1")),
        ("activated", Json::Bool(activated)),
        ("policy_id", Json::text(hex::encode(policy.policy_id))),
        ("epoch", Json::Number(policy.epoch)),
        ("digest", Json::text(hex::encode(policy.digest))),
        ("rule_preview", Json::text(rule_preview)),
    ])
}

fn build_preview(repo: &Repo, args: &EnrollmentArgs) -> Result<EnrollmentPreview, CliError> {
    let config = repo.config();
    let profile = match config.profile {
        Profile::Default => PROFILE_DEFAULT_ID.to_vec(),
        Profile::Strict => PROFILE_STRICT_ID.to_vec(),
    };
    let identity = HostedRepositoryIdentity::new(
        config.repository,
        config.format,
        config.hash.name().as_bytes().to_vec(),
        profile,
    )
    .map_err(|error| hosted_error(&error.to_string()))?;
    let scope = HostedScope::new(
        args.team,
        identity,
        args.authority_journal,
        args.target_log,
        args.target.as_bytes().to_vec(),
    )
    .map_err(|error| hosted_error(&error.to_string()))?;
    let mut transfers = TransferChoices::none();
    for transfer in &args.transfers {
        transfers = transfers.with(*transfer);
    }
    EnrollmentPreview::new(
        scope,
        args.trusted_policy_publisher,
        BTreeSet::from_iter(args.grants.iter().copied()),
        transfers,
        BTreeSet::from_iter(args.evidence.iter().copied()),
        RetentionTerms {
            retention_ms: args.retention_ms,
            cancellation_export_ms: args.cancellation_export_ms,
        },
        args.witness_roster_digest,
    )
    .map_err(|error| hosted_error(&error.to_string()))
}

fn read_pin(repo: &Repo) -> Result<LocalEnrollmentPin, CliError> {
    let path = pin_path(repo);
    let file = regular_file::open_read_only(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            hosted_error("no hosted enrollment is pinned for this repository")
        } else {
            io_error(&path, source)
        }
    })?;
    if file
        .metadata()
        .map_err(|source| io_error(&path, source))?
        .len()
        > MAX_PIN_BYTES
    {
        return Err(hosted_error("enrollment pin exceeds the size limit"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_PIN_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(&path, source))?;
    if bytes.len() as u64 > MAX_PIN_BYTES {
        return Err(hosted_error("enrollment pin exceeds the size limit"));
    }
    LocalEnrollmentPin::decode(&bytes)
        .map_err(|error| hosted_error(&format!("invalid enrollment pin: {error}")))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let random = hex::encode(ChangeId::random()?.0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(PIN_FILE);
    let temp = path.with_file_name(format!("{file_name}.tmp-{}-{random}", std::process::id()));
    let written = File::create_new(&temp)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temp, path));
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_error(path, source));
    }
    flush_dir(path.parent().unwrap_or(path))
}

fn pin_path(repo: &Repo) -> PathBuf {
    repo.dir().join(PIN_FILE)
}

fn names<T: Copy>(items: impl IntoIterator<Item = T>, name: impl Fn(T) -> &'static str) -> String {
    items.into_iter().map(name).collect::<Vec<_>>().join(",")
}

fn preview_json(preview: &EnrollmentPreview, digest: [u8; 48]) -> Json {
    Json::Object(vec![
        (
            "schema",
            Json::text("ordinality.hosted-enrollment-preview.v1"),
        ),
        ("preview_digest", Json::text(hex::encode(digest))),
        ("team", Json::text(hex::encode(preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(preview.scope.repository.repository_id)),
        ),
        (
            "repository_format",
            Json::Number(preview.scope.repository.format),
        ),
        (
            "hash_algorithm",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.hash_algorithm,
            )),
        ),
        (
            "signature_profile",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.signature_profile,
            )),
        ),
        (
            "authority_journal",
            Json::text(hex::encode(preview.scope.authority_journal_id)),
        ),
        (
            "target_log",
            Json::text(hex::encode(preview.scope.target_log_id)),
        ),
        (
            "target",
            Json::text(String::from_utf8_lossy(&preview.scope.target)),
        ),
        (
            "trusted_policy_publisher",
            Json::text(hex::encode(preview.trusted_policy_publisher)),
        ),
        (
            "requested_grants",
            Json::Array(
                preview
                    .requested_grants
                    .iter()
                    .map(|grant| Json::text(grant.name()))
                    .collect(),
            ),
        ),
        (
            "transfer_choices",
            Json::Array(
                transfer_names(preview)
                    .into_iter()
                    .map(Json::text)
                    .collect(),
            ),
        ),
        (
            "evidence_classes",
            Json::Array(
                preview
                    .selected_evidence
                    .iter()
                    .map(|class| Json::text(class.name()))
                    .collect(),
            ),
        ),
        (
            "retention",
            Json::Object(vec![
                (
                    "retention_ms",
                    Json::Number(preview.retention_terms.retention_ms),
                ),
                (
                    "cancellation_export_ms",
                    Json::Number(preview.retention_terms.cancellation_export_ms),
                ),
            ]),
        ),
        (
            "witness_roster_digest",
            Json::text(hex::encode(preview.witness_roster_digest)),
        ),
    ])
}

fn preview_text(preview: &EnrollmentPreview, digest: [u8; 48]) -> String {
    format!(
        "hosted enrollment preview\npreview_digest = {}\nteam = {}\nrepository = {}\nrepository_format = {}\nhash_algorithm = {}\nsignature_profile = {}\nauthority_journal = {}\ntarget_log = {}\ntarget = {}\ntrusted_policy_publisher = {}\nrequested_grants = {}\ntransfer_choices = {}\nevidence_classes = {}\nretention_ms = {}\ncancellation_export_ms = {}\nwitness_roster_digest = {}\n",
        hex::encode(digest),
        hex::encode(preview.scope.team_id),
        hex::encode(preview.scope.repository.repository_id),
        preview.scope.repository.format,
        String::from_utf8_lossy(&preview.scope.repository.hash_algorithm),
        String::from_utf8_lossy(&preview.scope.repository.signature_profile),
        hex::encode(preview.scope.authority_journal_id),
        hex::encode(preview.scope.target_log_id),
        String::from_utf8_lossy(&preview.scope.target),
        hex::encode(preview.trusted_policy_publisher),
        names(&preview.requested_grants, |grant| grant.name()),
        transfer_names(preview).join(","),
        names(&preview.selected_evidence, |class| class.name()),
        preview.retention_terms.retention_ms,
        preview.retention_terms.cancellation_export_ms,
        hex::encode(preview.witness_roster_digest),
    )
}

fn status_json(pin: &LocalEnrollmentPin) -> Json {
    Json::Object(vec![
        (
            "preview_digest",
            Json::text(hex::encode(pin.preview_digest)),
        ),
        ("team", Json::text(hex::encode(pin.preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(pin.preview.scope.repository.repository_id)),
        ),
        ("sync_enabled", Json::Bool(pin.sync_enabled)),
        (
            "active_policy",
            pin.active_policy.map_or(Json::Null, |policy| {
                Json::Object(vec![
                    ("policy_id", Json::text(hex::encode(policy.policy_id))),
                    ("epoch", Json::Number(policy.epoch)),
                    ("digest", Json::text(hex::encode(policy.digest))),
                ])
            }),
        ),
        ("last_sync", Json::text(pin.last_sync.name())),
    ])
}

fn status_text(pin: &LocalEnrollmentPin) -> String {
    let policy = pin.active_policy.map_or("none".to_owned(), |policy| {
        format!(
            "policy_id {} epoch {} digest {}",
            hex::encode(policy.policy_id),
            policy.epoch,
            hex::encode(policy.digest)
        )
    });
    format!(
        "hosted enrollment\npreview_digest = {}\nteam = {}\nrepository = {}\nsync_enabled = {}\nactive_policy = {}\nlast_sync = {}\n",
        hex::encode(pin.preview_digest),
        hex::encode(pin.preview.scope.team_id),
        hex::encode(pin.preview.scope.repository.repository_id),
        pin.sync_enabled,
        policy,
        pin.last_sync.name(),
    )
}

fn transfer_names(preview: &EnrollmentPreview) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (enabled, name) in [
        (
            preview.transfer_choices.policy_distribution,
            TransferKind::PolicyDistribution.name(),
        ),
        (
            preview.transfer_choices.witness_operations,
            TransferKind::WitnessOperations.name(),
        ),
        (
            preview.transfer_choices.evidence_retention,
            TransferKind::EvidenceRetention.name(),
        ),
        (
            preview.transfer_choices.review_sharing,
            TransferKind::ReviewSharing.name(),
        ),
    ] {
        if enabled {
            out.push(name);
        }
    }
    out
}

fn parse_grant(text: &str) -> Result<HostedGrant, String> {
    HostedGrant::parse(text).ok_or_else(|| format!("unknown hosted grant {text}"))
}

fn parse_transfer(text: &str) -> Result<TransferKind, String> {
    TransferKind::parse(text).ok_or_else(|| format!("unknown transfer choice {text}"))
}

fn parse_evidence(text: &str) -> Result<EvidenceClass, String> {
    EvidenceClass::parse(text).ok_or_else(|| format!("unknown evidence class {text}"))
}

fn parse_hex16(text: &str) -> Result<[u8; 16], String> {
    parse_hex(text)
}

fn parse_hex48(text: &str) -> Result<[u8; 48], String> {
    parse_hex(text)
}

fn parse_hex<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let lowercase = text
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let mut out = [0u8; N];
    if !lowercase || hex::decode_to_slice(text, &mut out).is_err() {
        return Err(format!("expected {} lowercase hexadecimal bytes", N));
    }
    Ok(out)
}

fn hosted_error(message: &str) -> CliError {
    CliError::HostedEnrollment(message.to_owned())
}

fn io_error(path: &Path, source: std::io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}
