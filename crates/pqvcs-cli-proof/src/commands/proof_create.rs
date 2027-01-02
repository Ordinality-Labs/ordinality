//! `ord proof create`: proof-producing save flow with pre-mutation ACW refusal.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::identity::verify_delegation;
use pqvcs_kernel::record::{
    sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType, AgentChangeWarrant,
    SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{sync_policy::sync_file_all, KernelError};
use pqvcs_wire::capsule;
use pqvcs_wire::merge::{MERGE_ENGINE_ID, MERGE_ENGINE_VERSION};
use pqvcs_wire::rec_codec::{put_b, put_id, put_id_list, put_n, put_u64, TypedId};
use pqvcs_wire_proofs::change_proof::{self, PccRefusal, ProofRecord, RecordKind, RefusalCode};

use super::proof_output;
use super::RunContext;
use crate::error::CliError;
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::proof::{self, AuthorityScope, CaptureInput};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::temp_name;

mod bundle;
mod persist;
mod saved;

use bundle::{build_and_write_proof_bundle, standalone_publication, BuildBundleInput};

/// Arguments of `ord proof create`.
#[derive(Debug)]
pub struct ProofCreateArgs {
    /// The description of the saved change.
    pub message: Option<String>,
    /// Export a proof bundle read-only for an already-saved revision (for example `@-`).
    pub revision: Option<String>,
    /// Export a proof bundle read-only for the saved change from an agent run ID or prefix.
    pub run: Option<String>,
    /// Use an existing signed agent change warrant.
    pub warrant: Option<PathBuf>,
    /// Write the proof bundle here instead of the default digest path.
    pub output: Option<PathBuf>,
}

/// Arguments of `ord proof warrant`.
#[derive(Debug)]
pub struct ProofWarrantArgs {
    /// Agent run ID or unambiguous hex prefix to authorize.
    pub run: Option<String>,
    /// Authorize the newest open agent run.
    pub latest: bool,
    /// Write the signed `.acw` warrant to this path.
    pub output: PathBuf,
}
const POLICY_BYTES: &[u8] = b"pqvcs/local-agent-policy/v1\nallow=Land\n";

pub(super) fn id48(digest: &[u8]) -> Result<ObjectId, CliError> {
    Ok(ObjectId::from_digest(HashAlgorithm::Sha384, digest)?)
}

fn load_warrant(path: &PathBuf) -> Result<SignedRecord<AgentChangeWarrant>, CliError> {
    let bytes = fs::read(path).map_err(|source| CliError::Io {
        path: path.clone(),
        source,
    })?;
    let stored = StoredRecord::decode(&bytes).map_err(KernelError::from)?;
    Ok(stored
        .to_signed::<AgentChangeWarrant>()
        .map_err(KernelError::from)?)
}

pub(super) fn policy_snapshot(repo: &Repo) -> Result<proof::PolicySnapshot, CliError> {
    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: POLICY_BYTES,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))
}

pub(super) fn extract_run_id(op: &crate::ops::IndexedOp) -> Result<[u8; 16], CliError> {
    op.run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
        .ok_or_else(|| {
            KernelError::Corrupt {
                index: u64::try_from(op.position).unwrap_or(u64::MAX),
            }
            .into()
        })
}

fn resolve_warrant_run(idx: &OpIndex, args: &ProofWarrantArgs) -> Result<[u8; 16], CliError> {
    if let Some(prefix) = args.run.as_deref() {
        let start = crate::ops::resolve_run(idx, prefix)?;
        return extract_run_id(start);
    }
    if args.latest {
        let newest = idx
            .ops()
            .iter()
            .rev()
            .find(|op| {
                op.op_type == pqvcs_kernel::record::op_type::RUN_START && idx.run_is_open(&op.op_id)
            })
            .ok_or_else(|| {
                CliError::Proof(
                    "no open agent run found; run 'ord agent list' to inspect runs or pass --run <RUN_ID>"
                        .to_owned(),
                )
            })?;
        return extract_run_id(newest);
    }
    let mut open_runs = std::collections::BTreeSet::new();
    for op in idx.ops().iter().filter(|op| {
        op.op_type == pqvcs_kernel::record::op_type::RUN_START && idx.run_is_open(&op.op_id)
    }) {
        open_runs.insert(extract_run_id(op)?);
    }
    match open_runs.len() {
        0 => Err(CliError::Proof(
            "no open agent run found; run 'ord agent list' to inspect runs or pass --run <RUN_ID>"
                .to_owned(),
        )),
        1 => open_runs.into_iter().next().ok_or_else(|| {
            CliError::Proof(
                "no open agent run found; run 'ord agent list' to inspect runs or pass --run <RUN_ID>"
                    .to_owned(),
            )
        }),
        _ => Err(CliError::Proof(
            "multiple open agent runs found; run 'ord agent list' to choose one, then pass --run <RUN_ID> or --latest"
                .to_owned(),
        )),
    }
}

/// Issues a device-signed `AgentChangeWarrant` for an active agent run from
/// outside the agent environment using the existing delegating device key.
pub fn warrant(args: &ProofWarrantArgs, ctx: &RunContext) -> Result<(), CliError> {
    let in_agent = env::var_os(crate::keys::AGENT_RUN_VAR)
        .filter(|v| !v.is_empty())
        .is_some()
        || env::var_os(crate::keys::AGENT_KEY_VAR)
            .filter(|v| !v.is_empty())
            .is_some();
    if in_agent {
        return Err(CliError::Proof(
            "proof warrant must be run outside an active agent run".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let run = resolve_warrant_run(&idx, args)?;
    let delegation = crate::keys::read_delegation(&repo, &run)?;
    let delegation_id = delegation.entry_id(repo.config().hash);
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let key_store = crate::keys::device_key_store()?;
    let Some(Signer::Device(device_key)) = crate::keys::existing_device_signer(&repo, &key_store)?
    else {
        return Err(CliError::Proof(
            "proof warrant requires the existing delegating device key".to_owned(),
        ));
    };
    if device_key.key_id() != delegation_record.delegator {
        return Err(CliError::Proof(
            "device key does not match the run delegation delegator".to_owned(),
        ));
    }
    verify_delegation(&delegation, repo.config().profile, device_key.public())?;
    let now = SystemClock.now();
    if now < delegation_record.not_before || now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    let authority = AuthorityScope {
        authority_domain: repo.config().repository,
        authority_journal_id: repo.config().repository,
        target_log_id: repo.config().repository,
    };
    let snapshot = proof::capture_working_copy_ephemeral_for_run(
        &repo,
        &idx,
        &[],
        authority,
        b"ord proof create",
        run,
        &delegation_id,
        repo.store(),
        Some(now),
    )
    .map_err(|error| match error {
        proof::ProofSnapshotError::Cli(error) => error,
        error => CliError::Proof(error.to_string()),
    })?;
    let policy = policy_snapshot(&repo)?;
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id48(&snapshot.proposal.proposal_digest)?;
    let record = AgentChangeWarrant {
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
        previous_revision: id48(&snapshot.repository.previous_revision)?,
        previous_tree: id48(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id48(&policy.fields.policy_digest)?,
        policy_epoch: 0,
        not_before: now,
        expiry: delegation_record.expiry.min(now.saturating_add(300_000)),
        maximum_one_use_window: 300_000,
        use_key: pqvcs_kernel::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )?,
    };
    let signed_warrant = sign_warrant(&record, &device_key, repo.config().profile)?;
    let output_path = ctx.resolve_external(&args.output);
    let stored_warrant = StoredRecord::from_signed(&signed_warrant).encode()?;
    write_atomic(&output_path, &stored_warrant, false)?;
    if ctx.is_json() {
        let path_str = args.output.to_string_lossy();
        ctx.print_stdout(&proof_output::format_warrant_created(
            &warrant_id,
            &path_str,
        ))?;
    } else {
        ctx.print_human(&format!("warrant {}\n", args.output.display()))?;
    }
    Ok(())
}

fn bytes_field(id: u64, bytes: Vec<u8>) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Bytes(bytes),
    }
}

fn uint_field(id: u64, value: u64) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Uint(value),
    }
}

fn bool_field(id: u64, value: bool) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::Bool(value),
    }
}

fn list_field(id: u64, value: Vec<Vec<u8>>) -> change_proof::PccField {
    change_proof::PccField {
        id,
        value: change_proof::PccValue::BytesList(value),
    }
}

type CapsuleParts = (Vec<u8>, Vec<u8>, [u8; 48]);

fn capsule_bytes(
    domain: &[u8; 16],
    repo: &[u8; 16],
    subject: &[u8; 48],
    result: &[u8; 48],
) -> Result<CapsuleParts, CliError> {
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1);
    put_b(&mut manifest, domain).map_err(|e| CliError::Proof(e.to_string()))?;
    put_b(&mut manifest, repo).map_err(|e| CliError::Proof(e.to_string()))?;
    put_id(&mut manifest, &TypedId::sha384(subject.to_vec()))
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_id(&mut manifest, &TypedId::sha384(result.to_vec()))
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_u64(&mut manifest, 1);
    put_u64(&mut manifest, 0);
    put_id_list(&mut manifest, &[TypedId::sha384(subject.to_vec())])
        .map_err(|e| CliError::Proof(e.to_string()))?;
    put_id_list(&mut manifest, &[TypedId::sha384(result.to_vec())])
        .map_err(|e| CliError::Proof(e.to_string()))?;
    let manifest_hash = change_proof::sha384(&manifest);
    let mut out = Vec::new();
    out.extend_from_slice(capsule::TAG);
    put_u64(&mut out, capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut out, &manifest).map_err(|e| CliError::Proof(e.to_string()))?;
    put_b(&mut out, &manifest_hash).map_err(|e| CliError::Proof(e.to_string()))?;
    put_n(&mut out, capsule::SECTION_COUNT).map_err(|e| CliError::Proof(e.to_string()))?;
    for section in 1..=capsule::SECTION_COUNT {
        put_u64(&mut out, section as u64);
        let mut body = Vec::new();
        put_n(&mut body, 1).map_err(|e| CliError::Proof(e.to_string()))?;
        put_b(&mut body, &[section as u8]).map_err(|e| CliError::Proof(e.to_string()))?;
        put_b(&mut out, &body).map_err(|e| CliError::Proof(e.to_string()))?;
    }
    Ok((out, manifest, manifest_hash))
}

fn digest_record(kind: RecordKind, record: &ProofRecord) -> Result<[u8; 48], CliError> {
    match kind {
        RecordKind::Proposal => change_proof::proposal_digest(record),
        RecordKind::Warrant => change_proof::warrant_digest(record),
        RecordKind::Authorization => change_proof::authorization_digest(record),
        RecordKind::Integration => change_proof::integration_digest(record),
        RecordKind::Durability => change_proof::durability_digest(record),
        RecordKind::Publication => change_proof::publication_digest(record),
        _ => return Err(CliError::Proof("unexpected digest record kind".to_owned())),
    }
    .map_err(|error| CliError::Proof(error.to_string()))
}

fn with_digest(
    kind: RecordKind,
    digest_field: u64,
    mut record: ProofRecord,
) -> Result<(ProofRecord, [u8; 48]), CliError> {
    let digest = digest_record(kind, &record)?;
    if let Some(field) = record
        .fields
        .iter_mut()
        .find(|field| field.id == digest_field)
    {
        field.value = change_proof::PccValue::Bytes(digest.to_vec());
    }
    Ok((record, digest))
}

pub(super) fn validate_output_target(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        ))),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    allow_identical: bool,
) -> Result<(), CliError> {
    if allow_identical && fs::symlink_metadata(path).is_ok() {
        if let Ok(existing) = fs::read(path)
            && existing == bytes
        {
            return Ok(());
        }
        return Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        )));
    }
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|source| CliError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("proof");
    let (temp, mut file) =
        temp_name::create_temp_file(parent, |suffix| format!("{file_name}.tmp-{suffix}"))
            .map_err(|(path, source)| CliError::Io { path, source })?;
    let result = file.write_all(bytes).and_then(|()| sync_file_all(&file));
    drop(file);
    if let Err(source) = result {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io { path: temp, source });
    }
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(&temp);
        if allow_identical
            && let Ok(existing) = fs::read(path)
            && existing == bytes
        {
            return Ok(());
        }
        return Err(CliError::Proof(format!(
            "proof artifact already exists at {}",
            path.display()
        )));
    }
    if let Err(source) = rename_with_retry(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    flush_dir(parent)
}

fn capture_working_copy_for_proof<'a>(
    repo: &Repo,
    idx: &OpIndex,
    message: Option<&str>,
    input: CaptureInput<'_>,
    backing: &'a dyn ObjectStore,
    change_time: Option<u64>,
    bridge: Option<&mut super::BridgeContext>,
) -> Result<(proof::CapturedSnapshot, proof::ScanOverlayStore<'a>), proof::ProofSnapshotError> {
    let overlay = proof::ScanOverlayStore::new(backing, repo.config().hash);
    let mut scan = proof::git_bridge::scan_strict(repo, idx, &[], &overlay, change_time)?;
    if let Some(message) = message.filter(|message| !message.is_empty())
        && let Some((scan_view, scan_revision)) = scan.changed.take()
    {
        let mut change =
            Change::decode(&overlay.get(&scan_revision)?).map_err(KernelError::from)?;
        change.description = message.as_bytes().to_vec();
        let described_revision = overlay.put(&change.encode()?)?;
        let described_view = scan_view.with_workspace_revision(
            repo.workspace_name().as_bytes(),
            described_revision.clone(),
        )?;
        overlay.put(&described_view.encode()?)?;
        scan.changed = Some((described_view, described_revision));
    }
    let snapshot = proof::capture_scan_with_store(repo, idx, &scan, input, &overlay, bridge)?;
    Ok((proof::CapturedSnapshot { scan, snapshot }, overlay))
}

/// Runs proof creation. The warrant scope predicate is evaluated while every
/// newly scanned object is still memory-only, so a refusal cannot mutate the log,
/// object store or Git publication state.
pub fn create(args: &ProofCreateArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.revision.is_some() || args.run.is_some() {
        return saved::create_from_saved(args, ctx);
    }
    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    let repo = ctx.open_repo(LockMode::Write)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = crate::keys::current_signer(&repo, &key_store, SystemClock.now())?;
    let human = matches!(signer, Signer::Device(_));
    if human && args.warrant.is_some() {
        return Err(CliError::Proof(
            "proof create --warrant applies only inside an active agent run".to_owned(),
        ));
    }
    let preloaded_agent_warrant = match &signer {
        Signer::Device(_) => None,
        Signer::Agent {
            key: agent_key,
            delegation,
            run,
            ..
        } => {
            let run_prefix = super::log::hex_prefix(run, crate::term::RUN_PREFIX);
            let path = args.warrant.as_ref().ok_or_else(|| {
                CliError::Proof(format!(
                    "proof create in an active agent run requires --warrant <PATH> signed by the delegation delegator; issue one outside the agent run with 'ord proof warrant --run {run_prefix} --output <path>'"
                ))
            })?;
            let signed_warrant = load_warrant(path)?;
            let warrant = proof::capture_warrant(&signed_warrant)
                .map_err(|error| CliError::Proof(error.to_string()))?;
            let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
            let delegator_key = crate::keys::read_signer(&repo, &delegation_record.delegator)?
                .ok_or_else(|| {
                    CliError::Proof(
                        "the run's delegation names a delegator key with no signer file".to_owned(),
                    )
                })?;
            if let Err(error) = proof::verify_warrant_authority(
                &signed_warrant,
                &warrant,
                &delegator_key,
                &agent_key.key_id(),
                repo.config().profile,
            ) {
                if ctx.is_json() {
                    return Err(proof_output::create_refused(
                        proof_output::format_create_refusal_styled(
                            &error,
                            &warrant.fields.paths,
                            ctx.is_json(),
                            ctx.presentation().style(),
                        ),
                        ctx.is_json(),
                    ));
                }
                return Err(CliError::Proof(error.to_string()));
            }
            Some((signed_warrant, warrant, delegation_record))
        }
    };
    let authority = AuthorityScope {
        authority_domain: repo.config().repository,
        authority_journal_id: repo.config().repository,
        target_log_id: repo.config().repository,
    };
    let intent = args
        .message
        .as_deref()
        .map_or(b"ord proof create".as_slice(), str::as_bytes);
    let input = CaptureInput {
        authority,
        signer: &signer,
        intent,
    };
    let change_time = preloaded_agent_warrant
        .as_ref()
        .map(|(_, warrant, _)| warrant.fields.not_before);
    progress.phase("scanning working copy...");
    let mut bridge = super::BridgeContext::default();
    let (mut captured, overlay) = capture_working_copy_for_proof(
        &repo,
        &super::open_index_read_only(&repo)?,
        args.message.as_deref(),
        input,
        repo.store(),
        change_time,
        Some(&mut bridge),
    )
    .map_err(|error| match error {
        proof::ProofSnapshotError::Cli(error) => error,
        proof::ProofSnapshotError::UnchangedScan => CliError::ProofNothingToCapture,
        error => CliError::Proof(error.to_string()),
    })?;
    let snapshot = &captured.snapshot;
    progress.phase("verifying warrant and policy...");
    let policy = policy_snapshot(&repo)?;
    let (signed_warrant, warrant) = match preloaded_agent_warrant {
        None => {
            let warrant = proof::capture_human_warrant()
                .map_err(|error| CliError::Proof(error.to_string()))?;
            (None, warrant)
        }
        Some((signed_warrant, warrant, delegation_record)) => {
            let emit_refusal = |refusal: PccRefusal| {
                if refusal.code == RefusalCode::AcwScope || ctx.is_json() {
                    proof_output::create_refused(
                        proof_output::format_create_refusal_styled(
                            &refusal,
                            &warrant.fields.paths,
                            ctx.is_json(),
                            ctx.presentation().style(),
                        ),
                        ctx.is_json(),
                    )
                } else {
                    CliError::Proof(refusal.to_string())
                }
            };
            if let Err(error) = proof::validate_warrant_binding(
                &warrant,
                &snapshot.repository,
                &snapshot.proposal,
                &policy,
            ) {
                return Err(emit_refusal(error));
            }
            let now = SystemClock.now();
            if now < warrant.fields.not_before {
                return Err(emit_refusal(PccRefusal::new(
                    RefusalCode::AcwNotYetValid,
                    "warrant.notBefore",
                )));
            }
            if now > warrant.fields.expiry {
                return Err(emit_refusal(PccRefusal::new(
                    RefusalCode::AcwExpired,
                    "warrant.expiry",
                )));
            }
            if warrant.fields.not_before < delegation_record.not_before
                || warrant.fields.expiry > delegation_record.expiry
            {
                return Err(emit_refusal(PccRefusal::new(
                    RefusalCode::AcwDelegationRejected,
                    "warrant.expiry",
                )));
            }
            (Some(signed_warrant), warrant)
        }
    };

    let object_ids = |digests: &[[u8; 48]]| -> Result<Vec<ObjectId>, CliError> {
        digests
            .iter()
            .map(|digest| id48(digest))
            .collect::<Result<Vec<_>, _>>()
    };
    let inputs = object_ids(&snapshot.proposal.input_object_ids)?;
    let outputs = object_ids(&snapshot.proposal.output_object_ids)?;
    let scope = ActionScope {
        repository: repo.config().repository.to_vec(),
        paths: snapshot.proposal.paths.clone(),
    };
    let client_time = SystemClock.now();
    let (action, warrant_object) = match &signer {
        Signer::Device(key) => (
            ActionRecord {
                action_type: ActionType::Land,
                actor: key.key_id(),
                device: b"local:device".to_vec(),
                delegation: None,
                agent_run: None,
                scope,
                base: None,
                inputs,
                outputs,
                intent: None,
                client_time,
            },
            None,
        ),
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        } => {
            let signed_warrant = signed_warrant.as_ref().ok_or(KernelError::InvalidParams(
                "agent proof is missing its warrant",
            ))?;
            let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
            let warrant_object = warrant_object_id(signed_warrant, HashAlgorithm::Sha384);
            (
                ActionRecord {
                    action_type: ActionType::Land,
                    actor: key.key_id(),
                    device: delegation_record.workload.clone(),
                    delegation: Some(delegation_id.clone()),
                    agent_run: Some(run.to_vec()),
                    scope,
                    base: None,
                    inputs,
                    outputs,
                    intent: Some(warrant_object.clone()),
                    client_time,
                },
                Some(warrant_object),
            )
        }
    };
    let signed_action = SignedRecord::sign(&action, signer.key(), repo.config().profile)?;
    let reason = if human {
        proof::AuthorizationReason {
            code: b"HUMAN_DEVICE_SIGNATURE".to_vec(),
            path: None,
            rule: b"local-human-proof/v1".to_vec(),
        }
    } else {
        proof::AuthorizationReason {
            code: b"ACW_EXACT_MATCH".to_vec(),
            path: None,
            rule: b"local-agent-policy/v1".to_vec(),
        }
    };
    let authorization = proof::capture_authorization(
        &snapshot.proposal,
        proof::AuthorizationEvidenceInput {
            action: &signed_action,
            signer: &signer,
            profile: repo.config().profile,
            decision: proof::AuthorizationDecision::Allow,
            reasons: &[reason],
        },
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;

    let Some((_scan_view, scan_revision)) = captured.scan.changed.clone() else {
        return Err(CliError::ProofNothingToCapture);
    };
    let resolved_output = args
        .output
        .as_deref()
        .map(|path| ctx.resolve_external(path));
    if let Some(output_path) = &resolved_output {
        validate_output_target(output_path)?;
    }
    progress.phase("recording operation and objects...");
    let mut idx = super::open_index_write(&repo)?;
    let scan_change = Change::decode(&overlay.get(&scan_revision)?).map_err(KernelError::from)?;
    let persisted = persist::stage_and_record_proof_save(
        &repo,
        &mut idx,
        &signer,
        overlay,
        signed_warrant.as_ref(),
        &scan_revision,
        &scan_change,
        &mut captured.scan,
        &mut bridge,
    )?;
    let save_op = persisted.save_op.clone();
    let save_position = persisted.save_position;
    let now = persisted.now;

    progress.phase("assembling proof bundle...");
    let rendered = (|| -> Result<String, CliError> {
        persist::finish_persisted_proof_export(
            &repo,
            &mut idx,
            &signer,
            captured.scan,
            persisted,
            &mut bridge,
        )?;

        let operation_digest = save_op.digest().to_vec();
        let publication = if snapshot.repository.git.present {
            let publication_snapshot = proof::capture_git_publication(
                &repo,
                &idx,
                proof::GitPublicationInput {
                    before: &snapshot.repository.git,
                    ordinal_head: snapshot.proposal.change_id,
                },
                Some(&mut bridge),
            )
            .map_err(|error| CliError::Proof(error.to_string()))?;
            match publication_snapshot.facts.outcome {
                change_proof::PccPublicationOutcome::Published => {}
                change_proof::PccPublicationOutcome::Race => {
                    return Err(CliError::Proof(
                        PccRefusal::new(RefusalCode::PccPublicationRace, "publication.targetRef")
                            .to_string(),
                    ));
                }
                change_proof::PccPublicationOutcome::Indeterminate => {
                    return Err(CliError::Proof(
                        PccRefusal::new(
                            RefusalCode::PccPublicationIndeterminate,
                            "publication.afterGitCommit",
                        )
                        .to_string(),
                    ));
                }
            }
            publication_snapshot
                .record()
                .map_err(|error| CliError::Proof(error.to_string()))?
        } else {
            standalone_publication(&snapshot.proposal.change_id, &operation_digest)?
        };
        build_and_write_proof_bundle(BuildBundleInput {
            repo: &repo,
            args,
            ctx,
            resolved_output: resolved_output.as_deref(),
            snapshot,
            policy: &policy,
            warrant: &warrant,
            signed_warrant: signed_warrant.as_ref(),
            warrant_object: warrant_object.as_ref(),
            authorization: &authorization,
            integrated_tree: scan_change.tree.digest(),
            operation_digest: &operation_digest,
            save_position,
            writer_key_id: signer.key().key_id().as_bytes(),
            now,
            human,
            publication,
            write_warrant_file: true,
        })
    })()
    .map_err(|source| CliError::RecordedThenFailed {
        op: super::save::id_prefix(&save_op),
        source: Box::new(source),
    })?;
    progress.finish();
    if ctx.is_json() {
        ctx.print_stdout(&rendered)
    } else {
        ctx.print_human(&rendered)
    }
}

#[cfg(test)]
mod tests {
    use super::{fs, validate_output_target, write_atomic, ChangeId, PathBuf};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = crate::test_tmp::temp_root().join(format!(
            "pqvcs-proof-create-{label}-{}",
            hex::encode(ChangeId::random().unwrap().0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_atomic_reuses_identical_warrant_and_rejects_mismatched_bytes() {
        let dir = unique_temp_dir("warrant-reuse");
        let warrant_path = dir.join("warrant.acw");
        let bytes = b"canonical-warrant-bytes";

        write_atomic(&warrant_path, bytes, true).unwrap();
        // Reusing an existing matching warrant file succeeds without error.
        write_atomic(&warrant_path, bytes, true).unwrap();
        assert_eq!(fs::read(&warrant_path).unwrap(), bytes);

        // Existing file with differing bytes is still rejected.
        let err = write_atomic(&warrant_path, b"different-warrant-bytes", true).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        // Non-idempotent writes (proof bundles) reject even identical bytes.
        let err = write_atomic(&warrant_path, bytes, false).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_output_target_rejects_existing_file_and_allows_missing() {
        let dir = unique_temp_dir("output-target");
        let missing = dir.join("nested").join("proof.ocp");
        validate_output_target(&missing).unwrap();

        let existing = dir.join("existing.ocp");
        fs::write(&existing, b"existing").unwrap();
        let err = validate_output_target(&existing).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }
}

mod cli_args;
