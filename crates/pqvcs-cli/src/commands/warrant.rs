//! `ord warrant issue`: device-mode issuance of a human-signed Agent Change
//! Warrant (`AgentChangeWarrant`) for an active agent run.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::identity::verify_delegation;
use pqvcs_kernel::record::{
    compute_use_key, op_type, sign_warrant, ActionType, AgentChangeWarrant, StoredRecord,
};
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;
use pqvcs_server_core::change_proof::canonical_policy_digest;

use crate::commands::save::{paths_for_repo, write_stdout};
use crate::error::CliError;
use crate::keys::{
    device_signer, has_agent_env, parse_run_hex, read_delegation, Signer, LOCAL_WORKLOAD_PREFIX,
};
use crate::ops::OpIndex;
use crate::proof::{self, AuthorityScope, LOCAL_AGENT_POLICY_BYTES};
use crate::repo::{LockMode, Repo};

/// Subcommands for managing Agent Change Warrants.
#[derive(Debug, Subcommand)]
pub enum WarrantCommand {
    /// Inspect a pending working-copy change and sign an Agent Change Warrant
    /// using this device's key (device mode only).
    Issue(WarrantIssueArgs),
}

/// Arguments of `ord warrant issue`.
#[derive(Debug, Args)]
pub struct WarrantIssueArgs {
    /// The agent run ID (32-digit hex or unambiguous prefix).
    #[arg(long, value_name = "RUN_ID")]
    pub run: String,
    /// The save message (`ord save -m`) this warrant authorizes.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Large files included via `ord save --include`.
    #[arg(long, num_args = 1..)]
    pub include: Vec<PathBuf>,
    /// One-use validity window in seconds (1 to 300, default 300).
    #[arg(long, default_value_t = 300)]
    pub window_secs: u64,
    /// Path to write the signed warrant file (`.acw`).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: PathBuf,
}

/// Dispatches `ord warrant ...`.
pub fn warrant(command: &WarrantCommand) -> Result<(), CliError> {
    match command {
        WarrantCommand::Issue(args) => issue(args),
    }
}

/// Inspects the pending working-copy change for `--run` and signs an exact
/// `AgentChangeWarrant` using only `Signer::Device`.
pub fn issue(args: &WarrantIssueArgs) -> Result<(), CliError> {
    if has_agent_env() {
        return Err(CliError::BadAgentArgs(
            "ord warrant issue cannot run inside an agent run; run it in human device mode",
        ));
    }
    if !(1..=300).contains(&args.window_secs) {
        return Err(CliError::BadAgentArgs(
            "--window-secs must be from 1 to 300",
        ));
    }
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let mut notice = io::stderr();
    let device = device_signer(&repo, &key_store, &mut notice)?;
    let Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };

    let run = resolve_run_id(&idx, &args.run)?;
    let delegation = read_delegation(&repo, &run)?;
    let delegation_record =
        verify_delegation(&delegation, repo.config().profile, device_key.public())?;
    if delegation_record.delegator != device_key.key_id() {
        return Err(CliError::Proof(
            "this device key is not the delegator of the target agent run".to_owned(),
        ));
    }
    if delegation_record.agent_run != run {
        return Err(CliError::AgentEnv(
            "the delegation is for another agent run",
        ));
    }
    if !delegation_record
        .workload
        .starts_with(LOCAL_WORKLOAD_PREFIX)
    {
        return Err(CliError::AgentEnv(
            "the delegation is not for a local workload",
        ));
    }
    if !delegation_record
        .scopes
        .iter()
        .any(|s| s.repository == repo.config().repository)
    {
        return Err(CliError::AgentEnv(
            "the delegation is for another repository",
        ));
    }

    let now = SystemClock.now();
    if now < delegation_record.not_before || now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }

    let include = paths_for_repo(&repo, &cwd, &args.include)?;
    let delegation_id = delegation.entry_id(repo.config().hash);
    let intent = args.message.as_deref().unwrap_or("").as_bytes();
    let (captured, _overlay) = proof::capture_working_copy_ephemeral_for_agent(
        &repo,
        &idx,
        &include,
        AuthorityScope {
            authority_domain: repo.config().repository,
            authority_journal_id: repo.config().repository,
            target_log_id: repo.config().repository,
        },
        run,
        &delegation_id,
        intent,
        repo.store(),
        now,
    )
    .map_err(|error| match error {
        proof::ProofSnapshotError::UnchangedScan => CliError::NothingToSave,
        proof::ProofSnapshotError::Cli(error) => error,
        error => CliError::Proof(error.to_string()),
    })?;
    let snapshot = &captured.snapshot;

    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let id = |digest: &[u8]| ObjectId::from_digest(HashAlgorithm::Sha384, digest);
    let policy_digest = canonical_policy_digest(LOCAL_AGENT_POLICY_BYTES);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id(&snapshot.proposal.proposal_digest)?;
    let window_ms = args.window_secs.saturating_mul(1_000);
    let expiry = delegation_record.expiry.min(now.saturating_add(window_ms));
    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repo.config().repository.to_vec(),
        branch_or_target: target,
        run: run.to_vec(),
        delegation: delegation_id,
        agent_key: delegation_record.agent_public_key.key_id(),
        delegator_key: device_key.key_id(),
        action: ActionType::Land,
        paths: snapshot.proposal.paths.clone(),
        previous_revision: id(&snapshot.repository.previous_revision)?,
        previous_tree: id(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id(&policy_digest)?,
        policy_epoch: 0,
        not_before: now,
        expiry,
        maximum_one_use_window: window_ms,
        use_key: compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )?,
    };
    let signed_warrant = sign_warrant(&warrant_record, &device_key, repo.config().profile)?;

    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    let policy = proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: LOCAL_AGENT_POLICY_BYTES,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))?;
    let warrant_snapshot = proof::capture_warrant(&signed_warrant)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    proof::validate_warrant_binding(
        &warrant_snapshot,
        &snapshot.repository,
        &snapshot.proposal,
        &policy,
        &delegation_record,
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;

    let encoded = StoredRecord::from_signed(&signed_warrant).encode()?;
    write_atomic(&args.output, &encoded)?;
    write_stdout(&format!(
        "issued warrant {} for run {} ({} path(s)) -> {}\n",
        hex::encode(&warrant_id),
        hex::encode(run),
        snapshot.proposal.paths.len(),
        args.output.display(),
    ))
}

fn resolve_run_id(idx: &OpIndex, input: &str) -> Result<[u8; 16], CliError> {
    if let Some(exact) = parse_run_hex(input) {
        return Ok(exact);
    }
    let valid =
        !input.is_empty() && input.len() <= 32 && input.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(CliError::UnknownRun(input.to_owned()));
    }
    let needle = input.to_ascii_lowercase();
    let mut matches = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
    {
        let Some(run_bytes) = op.run.as_deref() else {
            continue;
        };
        if let Ok(run) = <[u8; 16]>::try_from(run_bytes) {
            if hex::encode(run).starts_with(&needle) {
                matches.insert(run);
            }
        }
    }
    match matches.len() {
        1 => matches
            .into_iter()
            .next()
            .ok_or_else(|| CliError::UnknownRun(input.to_owned())),
        0 => Err(CliError::UnknownRun(input.to_owned())),
        _ => Err(CliError::BadAgentArgs(
            "run ID prefix is ambiguous; pass the full 32-digit hex run ID",
        )),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| CliError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("warrant.acw");
    let nonce = hex::encode(ChangeId::random()?.0);
    let temp = path.with_file_name(format!(".{file_name}.{nonce}.tmp"));
    let mut file = fs::File::create(&temp).map_err(|source| CliError::Io {
        path: temp.clone(),
        source,
    })?;
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io { path: temp, source });
    }
    drop(file);
    fs::rename(&temp, path).map_err(|source| {
        let _ = fs::remove_file(&temp);
        CliError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}
