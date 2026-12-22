//! `ord verify` (Requirement 16): checks the whole repository offline.
//!
//! The design's seven steps (design.md, "CLI: verify"):
//!
//! 1. Open the Operation_Log with the Requirement 4 tail rules; a recovered
//!    tail is a warning, not a failure.
//! 2. Load every `.sor/signers/*` file; its Key_ID must equal its name.
//! 3. Device signers: M1's `verify_local_ops` over each signer's Operations.
//! 4. Agent signers: the run's Delegation verifies under a device key from
//!    step 2 and lasts at most 7 days, and each Operation names it, its run
//!    and its agent key, inside its window; then `verify_local_ops` with the
//!    agent key.
//! 5. The View chain, undo references and agent run structure.
//! 6. Every object reachable from any Operation's outputs is stored, hashes
//!    to its ID and decodes as its kind; unknown kinds are checked for their
//!    hash only and counted.
//! 7. The summary.
//!
//! Each step records the earliest Operation it finds failing; later steps
//! only look at Operations before that one. The result is the first failing
//! Operation in log order, with the reason of the first step that failed it
//! (Requirement 16.6). Positions count from 0, like the Operation_Log's frames.
//!
//! What this proves: the repository is internally consistent and every
//! Operation is signed by the listed keys. It doesn't prove that a listed
//! device key is yours; compare it with `ord who`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitLink, GitSyncRecord};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::identity::verify_delegation;
use pqvcs_kernel::log::{OpLogFile, ReadReport};
use pqvcs_kernel::object::{inspect_object, InspectedObject, ObjectKind};
use pqvcs_kernel::record::{
    op_id, op_type, DelegationRecord, LocalOperationRecord, PublicKeyFile, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::store::{FsStore, ObjectStore};
use pqvcs_kernel::verify::Verifier;
use pqvcs_kernel::{DecodeError, KernelError};

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::colocate;
use crate::git::mapping::Mapping;
use crate::git::validate;
use crate::helpers::read_bounded;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};

/// Largest signer file read. A composite public key file is about 2.7 KB.
const MAX_SIGNER_FILE_LEN: u64 = 16 * 1024;
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// What kind of key a listed signer is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerKind {
    /// A Device_Key, from `.sor/signers/`.
    Device,
    /// An Agent_Key, from the Delegation of this Run_ID.
    Agent {
        /// The Run_ID.
        run: Vec<u8>,
    },
}

/// One signer of the verified Operation_Log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigner {
    /// Its Key_ID.
    pub key_id: KeyId,
    /// Device or agent run.
    pub kind: SignerKind,
}

/// What a passing `ord verify` checked (Requirement 16.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Operations checked.
    pub operations: u64,
    /// Each signer, in the order of its first Operation.
    pub signers: Vec<VerifiedSigner>,
    /// Distinct objects checked.
    pub objects: u64,
    /// Of those, objects of a kind this build can't read, checked for their
    /// hash only (E11).
    pub not_decoded: u64,
    /// What scanning the Operation_Log found at its end.
    pub report: ReadReport,
}

/// Arguments of `ord verify`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Checks the repository around the resolved context directory under the read
/// lock, without a Snapshot, and prints the summary (Requirement 16).
pub fn verify(args: &VerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let summary = verify_repo(&repo)?;
    if let Some(warning) = tail_warning(&summary.report) {
        eprintln!("ord: warning: {warning}");
    }
    if args.json {
        print!("{}", json::success("verify", summary_json(&summary)));
    } else {
        print!("{}", render(&summary));
    }
    Ok(())
}

/// The stable JSON representation of a successful verification.
pub fn summary_json(summary: &Summary) -> Json {
    let signers = summary
        .signers
        .iter()
        .map(|signer| {
            let key_id = hex::encode(signer.key_id.as_bytes());
            match &signer.kind {
                SignerKind::Device => Json::Object(vec![
                    ("key_id", Json::text(key_id)),
                    ("kind", Json::text("device")),
                ]),
                SignerKind::Agent { run } => Json::Object(vec![
                    ("key_id", Json::text(key_id)),
                    ("kind", Json::text("agent")),
                    ("run", Json::text(hex::encode(run))),
                ]),
            }
        })
        .collect();
    Json::Object(vec![
        ("operations", Json::Number(summary.operations)),
        ("signers", Json::Array(signers)),
        ("objects", Json::Number(summary.objects)),
        ("unknown_kind_objects", Json::Number(summary.not_decoded)),
        (
            "operation_log",
            Json::Object(vec![
                (
                    "unrecovered_tail_bytes",
                    Json::Number(summary.report.unrecovered_tail_bytes),
                ),
                (
                    "unrecovered_tail_offset",
                    Json::Number(summary.report.unrecovered_tail_offset),
                ),
            ]),
        ),
    ])
}

/// The warning for an unrecovered Operation_Log tail, if there was one.
pub fn tail_warning(report: &ReadReport) -> Option<String> {
    (report.unrecovered_tail_bytes > 0).then(|| {
        format!(
            "the operation log ends in an unfinished operation of {} bytes at offset {}; it was not verified and is left for the next writing command to recover",
            report.unrecovered_tail_bytes, report.unrecovered_tail_offset
        )
    })
}

/// The success output: the counts line, then one line per signer.
pub fn render(summary: &Summary) -> String {
    let mut out = format!(
        "verified {} operations by {} signers; {} objects\n",
        summary.operations,
        summary.signers.len(),
        summary.objects
    );
    if summary.not_decoded > 0 {
        out.push_str(&format!(
            "{} objects of unknown kinds checked for their hash only\n",
            summary.not_decoded
        ));
    }
    for s in &summary.signers {
        let id = hex::encode(s.key_id.as_bytes());
        match &s.kind {
            SignerKind::Device => out.push_str(&format!("  {id} device\n")),
            SignerKind::Agent { run } => {
                out.push_str(&format!("  {id} agent run {}\n", hex::encode(run)));
            }
        }
    }
    out
}

/// Runs the seven checks on `repo`. [`CliError::Verify`] names the first
/// failing Operation and the reason; other errors are I/O failures that
/// stopped the check.
pub fn verify_repo(repo: &Repo) -> Result<Summary, CliError> {
    let mut v = Verify::new(repo);
    // Step 1.
    let (ops, report, corrupted) = v.open_log()?;
    // Step 2.
    let keys = v.load_signers(&ops, corrupted)?;
    // Steps 3 and 4.
    let signers = v.check_signatures(&ops, &keys)?;
    // Step 5.
    v.check_chain(&ops);
    // Step 6.
    let walk = v.check_objects(&ops)?;
    // The M3 bridge checks, after M2's object checks.
    v.check_bridge(&ops, &walk)?;
    // Step 7.
    if let Some((position, reason)) = v.first {
        return Err(CliError::Verify {
            position: to_u64(position),
            reason,
        });
    }
    Ok(Summary {
        operations: to_u64(ops.len()),
        signers,
        objects: to_u64(walk.seen.len()),
        not_decoded: walk.not_decoded,
        report,
    })
}

/// One decoded Operation.
struct Op {
    signed: SignedRecord<LocalOperationRecord>,
    rec: LocalOperationRecord,
    id: ObjectId,
}

impl Op {
    fn is_agent(&self) -> bool {
        self.rec.delegation.is_some() || self.rec.agent_run.is_some()
    }
}

/// The signer files' keys by Key_ID, and why each Key_ID-named file that
/// gave no key was rejected.
#[derive(Default)]
struct SignerKeys {
    keys: HashMap<KeyId, PublicKey>,
    rejected: HashMap<KeyId, String>,
}

/// The state of one run of checks.
struct Verify<'a> {
    repo: &'a Repo,
    /// The first failing Operation found so far, and why.
    first: Option<(usize, String)>,
}

impl<'a> Verify<'a> {
    fn new(repo: &'a Repo) -> Self {
        Self { repo, first: None }
    }

    /// Notes a failure at `position` if it is earlier than any so far.
    fn fail(&mut self, position: usize, reason: impl Into<String>) {
        if self.first.as_ref().is_none_or(|(p, _)| position < *p) {
            self.first = Some((position, reason.into()));
        }
    }

    /// The positions later steps still need to check: those before the first failure.
    fn limit(&self, n: usize) -> usize {
        self.first.as_ref().map_or(n, |(p, _)| (*p).min(n))
    }

    /// Step 1: every Operation in the log's good prefix, decoded, with any
    /// corruption boundary registered without hiding earlier failures. The
    /// boolean is whether such a boundary is known.
    fn open_log(&mut self) -> Result<(Vec<Op>, ReadReport, bool), CliError> {
        let path = self.repo.dir().join("oplog");
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(verify_err(0, "the operation log is not a file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(verify_err(0, "the operation log is missing"))
            }
            Err(e) => return Err(io_err(&path, e)),
        }
        let scan = OpLogFile::scan_read_only_prefix(&path)?;
        let alg = self.repo.config().hash;
        let mut ops = Vec::with_capacity(scan.records().len());
        for (position, stored) in scan.records().iter().enumerate() {
            let decoded = stored
                .to_signed::<LocalOperationRecord>()
                .and_then(|signed| Ok((signed.decode_record()?, signed)));
            match decoded {
                Ok((rec, signed)) => {
                    let id = op_id(&signed, alg);
                    ops.push(Op { signed, rec, id });
                }
                Err(e) => {
                    return Err(verify_err(
                        position,
                        format!("the operation doesn't decode: {e}"),
                    ))
                }
            }
        }
        let corrupted = scan.corruption().is_some();
        if let Some(index) = scan.corruption() {
            self.fail(
                usize::try_from(index).unwrap_or(usize::MAX),
                "the operation log frame is damaged or holds no operation",
            );
        } else if scan.records().is_empty() {
            self.fail(0, "the operation log has no init operation");
        }
        Ok((ops, scan.report().clone(), corrupted))
    }

    /// Step 2: each signer file's key, by Key_ID (Requirement 16.2). A bad
    /// file fails at the first Operation its name's Key_ID signed, or after
    /// the last Operation if none did. When log corruption already bounds the
    /// checked prefix, files no Operation before that boundary can use are not
    /// opened; a clean scan still validates every file.
    fn load_signers(&mut self, ops: &[Op], corrupted: bool) -> Result<SignerKeys, CliError> {
        let mut first_op: HashMap<KeyId, usize> = HashMap::new();
        for (position, op) in ops.iter().enumerate() {
            first_op.entry(op.rec.signer).or_insert(position);
        }
        let needed = corrupted.then(|| self.signer_keys_needed(ops));
        let dir = self.repo.dir().join("signers");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SignerKeys::default()),
            Err(e) => return Err(io_err(&dir, e)),
        };
        let mut signers = SignerKeys::default();
        for entry in entries {
            let entry = entry.map_err(|e| io_err(&dir, e))?;
            let name = entry.file_name();
            let shown = escape(name.as_encoded_bytes());
            let id = name
                .to_str()
                .filter(|s| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| KeyId::from_slice(&b));
            let at = id
                .and_then(|id| first_op.get(&id).copied())
                .unwrap_or(ops.len());
            let Some(id) = id else {
                self.fail(at, format!("signer file {shown}: its name is not a Key_ID"));
                continue;
            };
            if needed.as_ref().is_some_and(|needed| !needed.contains(&id)) {
                continue;
            }
            let path = entry.path();
            let reason = match read_bounded(&path, MAX_SIGNER_FILE_LEN) {
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    format!("signer file {shown} is too long")
                }
                Err(e) => format!("signer file {shown} can't be read: {e}"),
                Ok(bytes) => match PublicKeyFile::decode(&bytes) {
                    Ok(file) if file.key.key_id() == id => {
                        signers.keys.insert(id, file.key);
                        continue;
                    }
                    Ok(_) => format!("signer file {shown} holds a key with another Key_ID"),
                    Err(e) => format!("signer file {shown} doesn't decode: {e}"),
                },
            };
            self.fail(at, reason.clone());
            signers.rejected.insert(id, reason);
        }
        Ok(signers)
    }

    /// The signer files that can affect Operations in the readable prefix:
    /// each Operation signer's file, and the file of each key a run's
    /// Delegation names as its delegator.
    fn signer_keys_needed(&self, ops: &[Op]) -> HashSet<KeyId> {
        let mut needed = HashSet::new();
        let mut delegators: HashMap<Vec<u8>, Option<KeyId>> = HashMap::new();
        for op in ops {
            needed.insert(op.rec.signer);
            let Some(run) = op.rec.agent_run.as_ref() else {
                continue;
            };
            let delegator = delegators
                .entry(run.clone())
                .or_insert_with(|| self.delegation_delegator(run));
            if let Some(delegator) = *delegator {
                needed.insert(delegator);
            }
        }
        needed
    }

    /// The delegator named by `run`'s Delegation file when it decodes. Any
    /// problem is reported by the agent-delegation check instead.
    fn delegation_delegator(&self, run: &[u8]) -> Option<KeyId> {
        let run16 = <[u8; 16]>::try_from(run).ok()?;
        let path = self
            .repo
            .dir()
            .join("runs")
            .join(hex::encode(run16))
            .join("delegation");
        let bytes = read_bounded(&path, MAX_DELEGATION_FILE_LEN).ok()?;
        let stored = StoredRecord::decode(&bytes).ok()?;
        let signed = stored.to_signed::<DelegationRecord>().ok()?;
        signed.decode_record().ok().map(|record| record.delegator)
    }

    /// Steps 3 and 4: each signer's chain and signatures, and each agent
    /// signer's Delegation (Requirements 16.1 to 16.3).
    fn check_signatures(
        &mut self,
        ops: &[Op],
        keys: &SignerKeys,
    ) -> Result<Vec<VerifiedSigner>, CliError> {
        let mut order: Vec<KeyId> = Vec::new();
        let mut groups: HashMap<KeyId, Vec<usize>> = HashMap::new();
        for (position, op) in ops.iter().enumerate() {
            let group = groups.entry(op.rec.signer).or_insert_with(|| {
                order.push(op.rec.signer);
                Vec::new()
            });
            group.push(position);
        }
        // Each key's role is fixed by its first Operation, the same rule as
        // below, so a later (possibly forged) Operation that claims agent
        // fields for a device key can't make that key an agent key; that
        // Operation fails at its own position instead.
        let agent_signers: HashSet<KeyId> = groups
            .iter()
            .filter(|(_, g)| {
                g.first()
                    .and_then(|&p| ops.get(p))
                    .is_some_and(Op::is_agent)
            })
            .map(|(k, _)| *k)
            .collect();
        let mut signers = Vec::with_capacity(order.len());
        for signer in order {
            let Some(group) = groups.get(&signer) else {
                continue;
            };
            let Some((first, first_op)) = group.first().and_then(|&p| ops.get(p).map(|op| (p, op)))
            else {
                continue;
            };
            let shown = hex::encode(signer.as_bytes());
            let (key, kind) = if first_op.is_agent() {
                match self.agent_key(ops, group, keys, &agent_signers)? {
                    Some((key, run)) => (key, SignerKind::Agent { run }),
                    None => continue,
                }
            } else {
                for &p in group {
                    if ops.get(p).is_some_and(Op::is_agent) {
                        self.fail(
                            p,
                            format!(
                                "device key {shown} signed an operation that names a delegation"
                            ),
                        );
                    }
                }
                match keys.keys.get(&signer) {
                    Some(key) => (key.clone(), SignerKind::Device),
                    None => {
                        self.fail(first, format!("no signer file for key {shown}"));
                        continue;
                    }
                }
            };
            self.check_chain_of(ops, group, &key);
            signers.push(VerifiedSigner {
                key_id: signer,
                kind,
            });
        }
        Ok(signers)
    }

    /// M1's `verify_local_ops` over one signer's Operations, with any
    /// failure placed at its log position.
    fn check_chain_of(&mut self, ops: &[Op], group: &[usize], key: &PublicKey) {
        let config = self.repo.config();
        let verifier = Verifier::new(config.profile, config.hash);
        let signed: Vec<SignedRecord<LocalOperationRecord>> = group
            .iter()
            .filter_map(|&p| ops.get(p).map(|op| op.signed.clone()))
            .collect();
        let err = match verifier.verify_local_ops(&signed, key) {
            Ok(()) => return,
            Err(e) => e,
        };
        if let KernelError::BrokenChain { position } = err {
            let at = usize::try_from(position)
                .ok()
                .and_then(|i| group.get(i).copied());
            if let Some(at) = at {
                self.fail(
                    at,
                    "the previous-operation hash doesn't match the signer's previous operation",
                );
                return;
            }
        }
        // Every record before the failing one passed, chain included, so the
        // first record whose signer or signature fails is the one.
        let key_id = key.key_id();
        for &p in group {
            let Some(op) = ops.get(p) else { continue };
            if op.rec.signer != key_id {
                self.fail(p, "the operation's signer is not the key that verifies it");
                return;
            }
            if let Err(e) = op.signed.verify(config.profile, key) {
                self.fail(p, format!("the signature doesn't verify: {e}"));
                return;
            }
        }
        if let Some(&p) = group.first() {
            self.fail(p, format!("the signer's operations don't verify: {err}"));
        }
    }

    /// Step 4 for one agent signer: its Delegation, checked, and the checks
    /// of each Operation against it. Returns the agent key and the Run_ID,
    /// or `None` when the signer already failed.
    fn agent_key(
        &mut self,
        ops: &[Op],
        group: &[usize],
        keys: &SignerKeys,
        agent_signers: &HashSet<KeyId>,
    ) -> Result<Option<(PublicKey, Vec<u8>)>, CliError> {
        let Some((first, first_op)) = group.first().and_then(|&p| ops.get(p).map(|op| (p, op)))
        else {
            return Ok(None);
        };
        let config = self.repo.config();
        let Some(run) = first_op.rec.agent_run.clone() else {
            self.fail(first, "an operation names a delegation but no agent run");
            return Ok(None);
        };
        let Ok(run16) = <[u8; 16]>::try_from(run.as_slice()) else {
            self.fail(first, "the agent run ID is not 16 bytes");
            return Ok(None);
        };
        let path = self
            .repo
            .dir()
            .join("runs")
            .join(hex::encode(run16))
            .join("delegation");
        let shown = hex::encode(run16);
        let bytes = match read_bounded(&path, MAX_DELEGATION_FILE_LEN) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.fail(first, format!("agent run {shown} has no delegation file"));
                return Ok(None);
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                self.fail(
                    first,
                    format!("the delegation of agent run {shown} is too long"),
                );
                return Ok(None);
            }
            Err(e) => return Err(io_err(&path, e)),
        };
        let signed = match StoredRecord::decode(&bytes)
            .and_then(|s| s.to_signed::<DelegationRecord>())
            .and_then(|s| Ok((s.decode_record()?, s)))
        {
            Ok((record, signed)) => (record, signed),
            Err(e) => {
                self.fail(
                    first,
                    format!("the delegation of agent run {shown} doesn't decode: {e}"),
                );
                return Ok(None);
            }
        };
        let (record, signed) = signed;
        // A key that signs as an agent is never a device key: otherwise an
        // agent could delegate to a new key and outlive its own window.
        if agent_signers.contains(&record.delegator) {
            self.fail(
                first,
                format!("the delegation of agent run {shown} is from an agent key"),
            );
            return Ok(None);
        }
        let Some(delegator) = keys.keys.get(&record.delegator) else {
            let reason = match keys.rejected.get(&record.delegator) {
                Some(reason) => {
                    format!("the delegation of agent run {shown} is from a key whose {reason}")
                }
                None => {
                    format!("the delegation of agent run {shown} is from a key with no signer file")
                }
            };
            self.fail(first, reason);
            return Ok(None);
        };
        // Signature under the delegator's device key, and at most 7 days.
        if let Err(e) = verify_delegation(&signed, config.profile, delegator) {
            self.fail(
                first,
                format!("the delegation of agent run {shown} doesn't verify: {e}"),
            );
            return Ok(None);
        }
        if record.agent_run != run {
            self.fail(
                first,
                format!("the delegation in agent run {shown} is for another run"),
            );
            return Ok(None);
        }
        if !record
            .scopes
            .iter()
            .any(|s| s.repository == config.repository)
        {
            self.fail(
                first,
                format!("the delegation of agent run {shown} is for another repository"),
            );
            return Ok(None);
        }
        let key = record.agent_public_key.clone();
        let delegation_id = signed.entry_id(config.hash);
        for &p in group {
            let Some(op) = ops.get(p) else { continue };
            let reason = if op.rec.signer != key.key_id() {
                Some("the signer is not the delegation's agent key")
            } else if op.rec.delegation.as_ref() != Some(&delegation_id) {
                Some("the operation doesn't name its run's delegation")
            } else if op.rec.agent_run.as_ref() != Some(&run) {
                Some("the operation doesn't name its agent run")
            } else if op.rec.client_time < record.not_before || op.rec.client_time >= record.expiry
            {
                Some("the operation's time is outside its delegation's window")
            } else {
                None
            };
            if let Some(reason) = reason {
                self.fail(p, reason);
                break;
            }
        }
        Ok(Some((key, run)))
    }

    /// Step 5: the View chain, second inputs and agent runs (Requirement
    /// 16.4), and each Operation's shape (design.md, Data Models).
    fn check_chain(&mut self, ops: &[Op]) {
        let alg = self.repo.config().hash;
        let repository = self.repo.config().repository;
        let mut positions: HashMap<&ObjectId, usize> = HashMap::new();
        // Per Run_ID: started, ended, closed.
        let mut runs: HashMap<Vec<u8>, (bool, bool, bool)> = HashMap::new();
        let mut previous: Option<&Op> = None;
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            if let Err(reason) = shape(op, k) {
                self.fail(k, reason);
                return;
            }
            let rec = &op.rec;
            if rec.repository != repository {
                self.fail(k, "the operation names another repository");
                return;
            }
            if let Some(id) = rec
                .inputs
                .iter()
                .chain(&rec.outputs)
                .find(|id| id.alg() != alg)
            {
                self.fail(
                    k,
                    format!("object {} uses another hash algorithm", id.render()),
                );
                return;
            }
            if let Some(prev) = previous {
                if rec.inputs.first() != prev.rec.outputs.first() {
                    self.fail(
                        k,
                        "the operation's input view is not the previous operation's view",
                    );
                    return;
                }
            }
            let second = rec.inputs.get(1);
            let target = second
                .and_then(|s| positions.get(s))
                .and_then(|&p| ops.get(p));
            if second.is_some() && target.is_none() {
                self.fail(k, "the operation's second input names no earlier operation");
                return;
            }
            let target_run = target.filter(|t| t.rec.operation_type == op_type::RUN_START);
            match rec.operation_type {
                op_type::UNDO_RUN if target_run.is_none() => {
                    self.fail(k, "undo by agent run doesn't name a run start operation");
                    return;
                }
                op_type::RUN_CLOSED => {
                    let state = target_run
                        .and_then(|t| t.rec.agent_run.as_ref())
                        .and_then(|r| runs.get_mut(r));
                    match state {
                        Some(s) if !s.1 && !s.2 => s.2 = true,
                        _ => {
                            self.fail(k, "run closed doesn't name the start of an open agent run");
                            return;
                        }
                    }
                }
                op_type::RUN_START => {
                    let run = rec.agent_run.clone().unwrap_or_default();
                    if runs.insert(run, (true, false, false)).is_some() {
                        self.fail(k, "the agent run started twice");
                        return;
                    }
                }
                op_type::RUN_END => {
                    let state = rec.agent_run.as_ref().and_then(|r| runs.get_mut(r));
                    match state {
                        Some(s) if !s.1 && !s.2 => s.1 = true,
                        _ => {
                            self.fail(k, "run end for an agent run that isn't open");
                            return;
                        }
                    }
                }
                _ => {}
            }
            positions.insert(&op.id, k);
            previous = Some(op);
        }
    }

    /// Step 6: everything reachable from each Operation's outputs, in log
    /// order, so a bad object fails at the first Operation that reaches it
    /// (Requirement 16.5).
    fn check_objects(&mut self, ops: &[Op]) -> Result<Walk<'a>, CliError> {
        let mut walk = Walk::new(self.repo);
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            let secondary = if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) {
                Expect::GitSync
            } else {
                Expect::Change
            };
            let mut outputs = op.rec.outputs.iter();
            let roots = outputs
                .next()
                .map(|v| (v, Expect::View))
                .into_iter()
                .chain(outputs.map(|r| (r, secondary)));
            for (root, expect) in roots {
                if let Err(reason) = walk.walk(root, expect, k)? {
                    self.fail(k, reason);
                    return Ok(walk);
                }
            }
        }
        Ok(walk)
    }

    /// The M3 bridge checks (Requirement 15). The mapping is replayed in
    /// Operation_Log order, with each sync record's commits parents first, so
    /// a commit is checked against exactly the mappings held when it was added.
    fn check_bridge(&mut self, ops: &[Op], walk: &Walk) -> Result<(), CliError> {
        let mut expected_format = match colocate::read_config(self.repo) {
            Ok(Some(bridge)) => Some(bridge.object_format),
            Ok(None) => None,
            Err(CliError::GitData(msg)) => {
                self.fail(0, format!("bridge config is invalid: {msg}"));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let mut mapping = Mapping::empty();
        let mut claims: HashMap<GitId, ObjectId> = HashMap::new();
        let mut reachable_commits: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, commit_id) in &walk.git_commits {
            reachable_commits
                .entry(*position)
                .or_default()
                .push(commit_id);
        }
        let mut reachable_links: HashMap<usize, Vec<&ObjectId>> = HashMap::new();
        for (position, link_id) in &walk.git_links {
            reachable_links.entry(*position).or_default().push(link_id);
        }
        for (k, op) in ops.iter().enumerate().take(self.limit(ops.len())) {
            let mut in_sync: HashSet<&ObjectId> = HashSet::new();
            if matches!(
                op.rec.operation_type,
                op_type::GIT_IMPORT | op_type::GIT_EXPORT
            ) {
                if let Some(sync_id) = op.rec.outputs.get(1) {
                    let Some(sync) = walk.git_syncs.get(sync_id) else {
                        self.fail(k, format!("missing object {}", sync_id.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::check_object_format(
                        &mut expected_format,
                        sync.format,
                        format!("git sync record {}", sync_id.render()),
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
                    let mut decoded_commits = Vec::with_capacity(sync.commits.len());
                    for commit_id in &sync.commits {
                        let Some(commit) = walk.git_commit_records.get(commit_id) else {
                            self.fail(k, format!("missing object {}", commit_id.render()));
                            return Ok(());
                        };
                        sync_git_ids.insert(commit.id.clone());
                        in_sync.insert(commit_id);
                        decoded_commits.push(commit.clone());
                    }
                    if let Err(violation) = validate::validate_sync_revisions(
                        op.rec.operation_type,
                        sync,
                        &decoded_commits,
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    let expected_origin = validate::expected_origin(op.rec.operation_type);
                    for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
                        let Some(change) = walk.changes.get(&commit.revision) else {
                            self.fail(k, format!("missing object {}", commit.revision.render()));
                            return Ok(());
                        };
                        let validated = match validate::validate_commit_record(
                            commit_id,
                            commit,
                            &mut expected_format,
                            expected_origin,
                            change,
                            &mapping,
                            &claims,
                        ) {
                            Ok(validated) => validated,
                            Err(violation) => {
                                self.fail(k, violation.to_string());
                                return Ok(());
                            }
                        };
                        if let Err(violation) = validate::validate_parent_order(
                            &validated.non_boundary_parents,
                            &sync_git_ids,
                            &mapping,
                        ) {
                            self.fail(k, violation.to_string());
                            return Ok(());
                        }
                        claims.insert(commit.id.clone(), commit.revision.clone());
                        mapping.add_commit(commit_id, commit);
                    }
                }
            }
            if let Some(extra) = reachable_commits.get(&k) {
                for commit_id in extra {
                    if in_sync.contains(commit_id) {
                        continue;
                    }
                    let Some(commit) = walk.git_commit_records.get(*commit_id) else {
                        self.fail(k, format!("missing object {}", commit_id.render()));
                        return Ok(());
                    };
                    let Some(change) = walk.changes.get(&commit.revision) else {
                        self.fail(k, format!("missing object {}", commit.revision.render()));
                        return Ok(());
                    };
                    if let Err(violation) = validate::validate_commit_record(
                        commit_id,
                        commit,
                        &mut expected_format,
                        None,
                        change,
                        &mapping,
                        &claims,
                    ) {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                    claims.insert(commit.id.clone(), commit.revision.clone());
                }
            }
            if let Some(links) = reachable_links.get(&k) {
                for link_id in links {
                    let Some(link) = walk.git_link_records.get(*link_id) else {
                        self.fail(k, format!("missing object {}", link_id.render()));
                        return Ok(());
                    };
                    if let Err(violation) =
                        validate::validate_git_link(link_id, link, &mut expected_format)
                    {
                        self.fail(k, violation.to_string());
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
}

/// The type's inputs, outputs and signer kind (design.md, Data Models,
/// "Operation"). Init is first and only first.
fn shape(op: &Op, position: usize) -> Result<(), String> {
    enum CreatedCount {
        Exact(&'static [usize]),
        AtLeast(usize),
    }
    impl CreatedCount {
        fn allows(&self, n: usize) -> bool {
            match self {
                Self::Exact(allowed) => allowed.contains(&n),
                Self::AtLeast(min) => n >= *min,
            }
        }
    }

    let rec = &op.rec;
    let t = rec.operation_type;
    // (inputs, allowed created Revisions, signer: Some(true) agent only, Some(false) device only)
    let (inputs, created, agent): (usize, CreatedCount, Option<bool>) = match t {
        op_type::INIT => (0, CreatedCount::Exact(&[1]), Some(false)),
        op_type::SNAPSHOT | op_type::RESTORE | op_type::RESCUE => {
            (1, CreatedCount::Exact(&[1]), None)
        }
        op_type::SAVE => (1, CreatedCount::Exact(&[2]), None),
        op_type::UNDO => (2, CreatedCount::Exact(&[0]), None),
        op_type::RUN_START | op_type::RUN_END => (1, CreatedCount::Exact(&[0]), Some(true)),
        op_type::UNDO_RUN => (2, CreatedCount::Exact(&[1]), None),
        op_type::RUN_CLOSED => (2, CreatedCount::Exact(&[0, 1]), Some(false)),
        op_type::GIT_IMPORT | op_type::GIT_EXPORT => (1, CreatedCount::Exact(&[1]), None),
        op_type::REBASE | op_type::MERGE | op_type::DUPLICATE => {
            (1, CreatedCount::AtLeast(1), None)
        }
        op_type::TAG => (1, CreatedCount::Exact(&[0]), None),
        _ => return Err(format!("unknown operation type {t}")),
    };
    if (position == 0) != (t == op_type::INIT) {
        return Err("init must be the first operation, and only the first".into());
    }
    if rec.inputs.len() != inputs {
        return Err(format!("operation type {t} has the wrong number of inputs"));
    }
    let n_created = rec.outputs.len().checked_sub(1);
    if !n_created.is_some_and(|n| created.allows(n)) {
        return Err(format!(
            "operation type {t} has the wrong number of outputs"
        ));
    }
    if op.rec.delegation.is_some() != op.rec.agent_run.is_some() {
        return Err("an operation names a delegation or an agent run, but not both".into());
    }
    if agent.is_some_and(|a| a != op.is_agent()) {
        return Err(format!(
            "operation type {t} can't be signed by this kind of key"
        ));
    }
    let same_view = matches!(
        t,
        op_type::RUN_START | op_type::RUN_END | op_type::RESCUE | op_type::GIT_EXPORT
    );
    if same_view && rec.inputs.first() != rec.outputs.first() {
        return Err(format!("operation type {t} must keep the view unchanged"));
    }
    Ok(())
}

/// What a reference must point at. Tree entries and Conflict sides may
/// point at any kind, unknown ones included (Requirement 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    View,
    Change,
    Tree,
    Chunk { len: u64 },
    GitSync,
    GitCommit,
    Any,
}

impl Expect {
    fn allows(self, kind: Option<ObjectKind>) -> bool {
        match self {
            Self::View => kind == Some(ObjectKind::View),
            Self::Change => kind == Some(ObjectKind::Change),
            Self::Tree => kind == Some(ObjectKind::Tree),
            Self::Chunk { .. } => kind == Some(ObjectKind::Chunk),
            Self::GitSync => kind == Some(ObjectKind::GitSync),
            Self::GitCommit => kind == Some(ObjectKind::GitCommit),
            Self::Any => true,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::View => "a view",
            Self::Change => "a revision",
            Self::Tree => "a tree",
            Self::Chunk { .. } => "a chunk",
            Self::GitSync => "a git sync record",
            Self::GitCommit => "a git commit record",
            Self::Any => "an object",
        }
    }

    fn chunk_len(self) -> Option<u64> {
        match self {
            Self::Chunk { len } => Some(len),
            _ => None,
        }
    }
}

/// Minimum number of unseen objects in a frontier batch before spawning
/// scoped worker threads.
const PARALLEL_OBJECT_THRESHOLD: usize = 4;
/// Upper bound on concurrent object-verification workers so simultaneous
/// in-flight reads of large chunks (up to 16 MiB) stay within predictable
/// memory limits.
const MAX_OBJECT_VERIFY_WORKERS: usize = 8;
/// Maximum number of distinct unseen objects verified in one frontier batch.
const OBJECT_VERIFY_BATCH_SIZE: usize = 64;

#[derive(Debug, Clone, Copy)]
struct SeenObject {
    kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
}

enum RetainedObject {
    GitSync(GitSyncRecord),
    GitCommit(GitCommitRecord),
    GitLink(GitLink),
    Change(Change),
}

struct InspectedEntry {
    kind: Option<ObjectKind>,
    chunk_len: Option<u64>,
    children: Result<Vec<(ObjectId, Expect)>, String>,
    retained: Option<RetainedObject>,
}

type FetchOutcome = Result<Result<InspectedEntry, String>, CliError>;

/// The reachability walk's memory: every object checked, with its kind
/// (`None` for an unknown kind), decoded chunk length, and retained bridge
/// records/changes so `check_bridge` needs no extra disk reads.
struct Walk<'a> {
    repo: &'a Repo,
    seen: HashMap<ObjectId, SeenObject>,
    not_decoded: u64,
    git_commits: Vec<(usize, ObjectId)>,
    git_links: Vec<(usize, ObjectId)>,
    git_syncs: HashMap<ObjectId, GitSyncRecord>,
    git_commit_records: HashMap<ObjectId, GitCommitRecord>,
    git_link_records: HashMap<ObjectId, GitLink>,
    changes: HashMap<ObjectId, Change>,
}

impl<'a> Walk<'a> {
    fn new(repo: &'a Repo) -> Self {
        Self {
            repo,
            seen: HashMap::new(),
            not_decoded: 0,
            git_commits: Vec::new(),
            git_links: Vec::new(),
            git_syncs: HashMap::new(),
            git_commit_records: HashMap::new(),
            git_link_records: HashMap::new(),
            changes: HashMap::new(),
        }
    }

    /// Checks `root` and everything it reaches that wasn't checked before.
    /// The inner error is the failure reason; the outer one an I/O failure.
    fn walk(
        &mut self,
        root: &ObjectId,
        expect: Expect,
        position: usize,
    ) -> Result<Result<(), String>, CliError> {
        let alg = self.repo.config().hash;
        let store = self.repo.store();
        // An explicit stack: a hostile repository can nest Trees deeply.
        let mut stack = vec![(root.clone(), expect)];
        let mut pending: Vec<(ObjectId, Expect)> = Vec::new();
        let mut to_fetch: Vec<ObjectId> = Vec::new();
        let mut fetch_index: HashMap<ObjectId, usize> = HashMap::new();

        while !stack.is_empty() {
            pending.clear();
            to_fetch.clear();
            fetch_index.clear();

            while to_fetch.len() < OBJECT_VERIFY_BATCH_SIZE {
                let Some((id, expect)) = stack.pop() else {
                    break;
                };
                if id.alg() != alg {
                    pending.push((id, expect));
                    break;
                }
                if let Some(seen) = self.seen.get(&id).copied() {
                    if check_seen(&id, expect, seen).is_err() {
                        pending.push((id, expect));
                        break;
                    }
                    continue;
                }
                if !fetch_index.contains_key(&id) {
                    let idx = to_fetch.len();
                    fetch_index.insert(id.clone(), idx);
                    to_fetch.push(id.clone());
                }
                pending.push((id, expect));
            }

            if pending.is_empty() {
                continue;
            }

            let mut fetched = fetch_and_inspect_batch(store, &to_fetch);

            for (id, expect) in pending.drain(..) {
                if id.alg() != alg {
                    return Ok(Err(format!(
                        "object {} uses another hash algorithm",
                        id.render()
                    )));
                }
                if let Some(seen) = self.seen.get(&id).copied() {
                    if let Err(reason) = check_seen(&id, expect, seen) {
                        return Ok(Err(reason));
                    }
                    continue;
                }
                let outcome = fetch_index
                    .get(&id)
                    .copied()
                    .and_then(|idx| fetched.get_mut(idx))
                    .and_then(Option::take);
                let Some(outcome) = outcome else {
                    return Ok(Err(format!("missing object {}", id.render())));
                };
                let entry = match outcome? {
                    Ok(entry) => entry,
                    Err(reason) => return Ok(Err(reason)),
                };
                let seen = SeenObject {
                    kind: entry.kind,
                    chunk_len: entry.chunk_len,
                };
                if let Err(reason) = check_seen(&id, expect, seen) {
                    return Ok(Err(reason));
                }
                let children = match entry.children {
                    Ok(children) => children,
                    Err(reason) => return Ok(Err(format!("object {} {reason}", id.render()))),
                };
                if entry.kind.is_none() {
                    self.not_decoded = self.not_decoded.saturating_add(1);
                }
                if entry.kind == Some(ObjectKind::GitCommit) {
                    self.git_commits.push((position, id.clone()));
                }
                if entry.kind == Some(ObjectKind::GitLink) {
                    self.git_links.push((position, id.clone()));
                }
                if let Some(retained) = entry.retained {
                    match retained {
                        RetainedObject::GitSync(sync) => {
                            self.git_syncs.insert(id.clone(), sync);
                        }
                        RetainedObject::GitCommit(commit) => {
                            self.git_commit_records.insert(id.clone(), commit);
                        }
                        RetainedObject::GitLink(link) => {
                            self.git_link_records.insert(id.clone(), link);
                        }
                        RetainedObject::Change(change) => {
                            self.changes.insert(id.clone(), change);
                        }
                    }
                }
                self.seen.insert(id, seen);
                // Every reference is pushed, so each one's expected kind is
                // compared; an object is read and expanded only once.
                stack.extend(children);
            }
        }
        Ok(Ok(()))
    }
}

fn check_seen(id: &ObjectId, expect: Expect, seen: SeenObject) -> Result<(), String> {
    if !expect.allows(seen.kind) {
        return Err(format!("object {} is not {}", id.render(), expect.name()));
    }
    if expect
        .chunk_len()
        .is_some_and(|len| seen.chunk_len != Some(len))
    {
        return Err(format!(
            "object {} does not have the chunk length its manifest entry declares",
            id.render()
        ));
    }
    Ok(())
}

fn inspect_stored_object(store: &FsStore, id: &ObjectId) -> FetchOutcome {
    let shown = id.render();
    let bytes = match store.get(id) {
        Ok(bytes) => bytes,
        Err(KernelError::NotFound(_)) => return Ok(Err(format!("missing object {shown}"))),
        Err(KernelError::Integrity(_)) => {
            return Ok(Err(format!("object {shown} doesn't hash to its ID")))
        }
        Err(KernelError::Io(e)) => {
            return Err(io_err(&store.object_path(id), e));
        }
        Err(e) => return Err(e.into()),
    };
    let entry = match inspect_object(&bytes) {
        Ok(inspected) => extract_inspected(inspected),
        Err(DecodeError::UnknownRecord { .. }) => InspectedEntry {
            kind: None,
            chunk_len: None,
            children: Ok(Vec::new()),
            retained: None,
        },
        Err(e) => return Ok(Err(format!("object {shown} doesn't decode: {e}"))),
    };
    Ok(Ok(entry))
}

fn inspect_slice(store: &FsStore, ids: &[ObjectId], out: &mut [Option<FetchOutcome>]) {
    for (id, slot) in ids.iter().zip(out.iter_mut()) {
        *slot = Some(inspect_stored_object(store, id));
    }
}

fn fetch_and_inspect_batch(store: &FsStore, ids: &[ObjectId]) -> Vec<Option<FetchOutcome>> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<FetchOutcome>> = (0..ids.len()).map(|_| None).collect();
    let workers = if ids.len() < PARALLEL_OBJECT_THRESHOLD {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(MAX_OBJECT_VERIFY_WORKERS)
            .min(ids.len())
    };
    if workers <= 1 {
        inspect_slice(store, ids, &mut results);
        return results;
    }
    let chunk_size = ids.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let mut in_chunks = ids.chunks(chunk_size);
        let mut out_chunks = results.chunks_mut(chunk_size);
        let last_in = in_chunks.next_back();
        let last_out = out_chunks.next_back();
        for (in_chunk, out_chunk) in in_chunks.zip(out_chunks) {
            scope.spawn(move || inspect_slice(store, in_chunk, out_chunk));
        }
        if let (Some(in_chunk), Some(out_chunk)) = (last_in, last_out) {
            inspect_slice(store, in_chunk, out_chunk);
        }
    });
    results
}

/// Extracts child references, chunk length, and retained bridge metadata from
/// one already-inspected object without re-decoding.
fn extract_inspected(inspected: InspectedObject) -> InspectedEntry {
    let kind = Some(inspected.kind());
    match inspected {
        InspectedObject::Chunk { len } => InspectedEntry {
            kind,
            chunk_len: Some(len),
            children: Ok(Vec::new()),
            retained: None,
        },
        InspectedObject::Blob { .. } | InspectedObject::AgentChangeWarrant(_) => InspectedEntry {
            kind,
            chunk_len: None,
            children: Ok(Vec::new()),
            retained: None,
        },
        InspectedObject::GitLink(link) => InspectedEntry {
            kind,
            chunk_len: None,
            children: Ok(Vec::new()),
            retained: Some(RetainedObject::GitLink(link)),
        },
        InspectedObject::View(view) => {
            let children = std::iter::once(view.working_copy.clone())
                .chain(view.branches().iter().map(|(_, id)| id.clone()))
                .chain(view.tags().iter().map(|(_, id)| id.clone()))
                .map(|id| (id, Expect::Change))
                .collect();
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: None,
            }
        }
        InspectedObject::Change(change) => {
            let children = change
                .parents
                .iter()
                .cloned()
                .chain(change.predecessors.iter().cloned())
                .map(|id| (id, Expect::Change))
                .chain(std::iter::once((change.tree.clone(), Expect::Tree)))
                .collect();
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: Some(RetainedObject::Change(change)),
            }
        }
        InspectedObject::Tree(tree) => {
            let children = tree
                .entries()
                .iter()
                .map(|e| (e.target.clone(), Expect::Any))
                .collect();
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: None,
            }
        }
        InspectedObject::Conflict(c) => {
            let children = [c.base, c.current, c.other]
                .into_iter()
                .filter_map(|side| side.target)
                .map(|id| (id, Expect::Any))
                .collect();
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: None,
            }
        }
        InspectedObject::FileManifest(manifest) => {
            let total = manifest
                .chunks
                .iter()
                .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len));
            let children = if total != Some(manifest.total_length) {
                Err("has a manifest whose chunk lengths don't add up to its total length".into())
            } else {
                Ok(manifest
                    .chunks
                    .into_iter()
                    .map(|(id, len)| (id, Expect::Chunk { len }))
                    .collect())
            };
            InspectedEntry {
                kind,
                chunk_len: None,
                children,
                retained: None,
            }
        }
        InspectedObject::GitSync(sync) => {
            let children = sync
                .commits
                .iter()
                .cloned()
                .map(|id| (id, Expect::GitCommit))
                .chain(
                    sync.revisions
                        .iter()
                        .cloned()
                        .map(|id| (id, Expect::Change)),
                )
                .collect();
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: Some(RetainedObject::GitSync(sync)),
            }
        }
        InspectedObject::GitCommit(commit) => {
            let children = vec![(commit.revision.clone(), Expect::Change)];
            InspectedEntry {
                kind,
                chunk_len: None,
                children: Ok(children),
                retained: Some(RetainedObject::GitCommit(commit)),
            }
        }
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn verify_err(position: usize, reason: impl Into<String>) -> CliError {
    CliError::Verify {
        position: to_u64(position),
        reason: reason.into(),
    }
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: PathBuf::from(path),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;

    fn object(n: u8) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
    }

    fn operation(
        operation_type: u64,
        inputs: Vec<ObjectId>,
        outputs: Vec<ObjectId>,
        delegation: Option<Vec<u8>>,
        agent_run: Option<Vec<u8>>,
    ) -> Op {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let rec = LocalOperationRecord {
            operation_type,
            repository: vec![1; 16],
            signer: key.key_id(),
            delegation,
            agent_run,
            previous: vec![],
            inputs,
            outputs,
            client_time: 0,
        };
        let signed = if rec.delegation.is_some() == rec.agent_run.is_some() {
            SignedRecord::sign(&rec, &key, Profile::Default).unwrap()
        } else {
            // Half-present agent fields are now refused at encode time; sign a
            // placeholder so `shape` can still be tested directly on `rec`.
            let valid = LocalOperationRecord {
                delegation: None,
                agent_run: None,
                ..rec.clone()
            };
            SignedRecord::sign(&valid, &key, Profile::Default).unwrap()
        };
        let id = op_id(&signed, HashAlgorithm::Sha384);
        Op { signed, rec, id }
    }

    fn ids(range: std::ops::RangeInclusive<u8>) -> Vec<ObjectId> {
        range.map(object).collect()
    }

    #[test]
    fn operation_shape_rejects_each_malformed_operation_class() {
        let agent = || (Some(vec![2; 48]), Some(vec![3; 16]));
        let cases: Vec<(Op, usize, &str)> = vec![
            (
                operation(op_type::INIT, vec![], ids(1..=2), None, None),
                1,
                "init must be the first operation, and only the first",
            ),
            (
                operation(op_type::SNAPSHOT, ids(1..=1), ids(2..=3), None, None),
                0,
                "init must be the first operation, and only the first",
            ),
            (
                operation(op_type::SNAPSHOT, vec![], ids(2..=3), None, None),
                1,
                "wrong number of inputs",
            ),
            (
                operation(op_type::SNAPSHOT, ids(1..=2), ids(3..=4), None, None),
                1,
                "wrong number of inputs",
            ),
            (
                operation(op_type::UNDO, ids(1..=1), ids(2..=2), None, None),
                1,
                "wrong number of inputs",
            ),
            (
                operation(
                    op_type::SNAPSHOT,
                    ids(1..=1),
                    ids(2..=3),
                    Some(vec![2; 48]),
                    None,
                ),
                1,
                "but not both",
            ),
            (
                operation(
                    op_type::SNAPSHOT,
                    ids(1..=1),
                    ids(2..=3),
                    None,
                    Some(vec![3; 16]),
                ),
                1,
                "but not both",
            ),
            (
                operation(op_type::RUN_START, ids(1..=1), ids(1..=1), None, None),
                1,
                "can't be signed by this kind of key",
            ),
            (
                {
                    let (delegation, agent_run) = agent();
                    operation(op_type::INIT, vec![], ids(1..=2), delegation, agent_run)
                },
                0,
                "can't be signed by this kind of key",
            ),
            (
                {
                    let (delegation, agent_run) = agent();
                    operation(
                        op_type::RUN_CLOSED,
                        ids(1..=2),
                        ids(3..=3),
                        delegation,
                        agent_run,
                    )
                },
                2,
                "can't be signed by this kind of key",
            ),
        ];
        for (op, position, expected) in cases {
            let err = shape(&op, position).unwrap_err();
            assert!(err.contains(expected), "{err}");
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ord-verify-unit-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn init_test_repo(label: &str) -> (TempDir, Repo) {
        let dir = TempDir::new(label);
        let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
        (dir, repo)
    }

    fn store_raw_object(store: &FsStore, bytes: &[u8]) -> ObjectId {
        let id = ObjectId::of_encoded(store.alg(), bytes);
        let path = store.object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        id
    }

    #[test]
    fn parallel_batch_reports_deterministic_first_failure_in_frontier_order() {
        use pqvcs_kernel::chunk::ChunkerParams;
        use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
        use pqvcs_kernel::object::{Blob, Chunk, FileManifest};

        let (_dir, repo) = init_test_repo("parallel-first-failure");
        let store = repo.store();

        // Build a tree with 12 blobs (> PARALLEL_OBJECT_THRESHOLD).
        // `Walk::walk` pops children LIFO, so entry 11 is popped first, then 10, ..., 0.
        let mut blob_ids = Vec::new();
        let mut entries = Vec::new();
        for i in 0u8..12 {
            let encoded = Blob {
                content: vec![i; 64],
            }
            .encode()
            .unwrap();
            let id = store.put(&encoded).unwrap();
            blob_ids.push((id.clone(), encoded));
            entries.push(TreeEntry {
                name: format!("file-{i:02}").into_bytes(),
                kind: EntryKind::File,
                target: id,
            });
        }
        let tree_id = store
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap();

        // Make multiple objects in the same parallel batch fail simultaneously:
        // index 9 missing, index 7 corrupted, index 5 missing.
        let path9 = store.object_path(&blob_ids[9].0);
        let path7 = store.object_path(&blob_ids[7].0);
        let path5 = store.object_path(&blob_ids[5].0);
        fs::remove_file(&path9).unwrap();
        fs::write(&path7, b"corrupted payload").unwrap();
        fs::remove_file(&path5).unwrap();

        let expected9 = format!("missing object {}", blob_ids[9].0.render());
        for _ in 0..8 {
            let mut walk = Walk::new(&repo);
            let err = walk.walk(&tree_id, Expect::Tree, 0).unwrap().unwrap_err();
            assert_eq!(err, expected9);
        }

        // Restore index 9; index 7 (corrupted) must now win over index 5 (missing).
        fs::write(&path9, &blob_ids[9].1).unwrap();
        let expected7 = format!("object {} doesn't hash to its ID", blob_ids[7].0.render());
        for _ in 0..8 {
            let mut walk = Walk::new(&repo);
            let err = walk.walk(&tree_id, Expect::Tree, 0).unwrap().unwrap_err();
            assert_eq!(err, expected7);
        }

        // Now test a FileManifest with 10 entries (> PARALLEL_OBJECT_THRESHOLD)
        // mixing wrong kind (index 8), wrong chunk length (index 6), and missing (index 4).
        let mut chunks = Vec::new();
        let mut manifest_chunks = Vec::new();
        for i in 0u8..10 {
            let encoded = Chunk {
                content: vec![i; 16],
            }
            .encode()
            .unwrap();
            let id = store.put(&encoded).unwrap();
            chunks.push((id.clone(), encoded));
            manifest_chunks.push((id, 16u64));
        }
        let wrong_kind_blob = store
            .put(
                &Blob {
                    content: vec![0xAA; 16],
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        // Index 8: wrong kind (Blob instead of Chunk).
        manifest_chunks[8].0 = wrong_kind_blob.clone();
        // Index 6: declared length 17, actual chunk length 16.
        manifest_chunks[6].1 = 17;
        // Index 4: missing chunk file.
        fs::remove_file(store.object_path(&chunks[4].0)).unwrap();

        let total_length: u64 = manifest_chunks.iter().map(|(_, len)| *len).sum();
        let manifest = FileManifest {
            chunker_id: "fastcdc-2020".into(),
            params: ChunkerParams {
                min: 1,
                avg: 2,
                max: 3,
                normalization: 1,
            },
            total_length,
            chunks: manifest_chunks.clone(),
        };
        let manifest_id = store.put(&manifest.encode().unwrap()).unwrap();

        let expected_kind = format!("object {} is not a chunk", wrong_kind_blob.render());
        for _ in 0..8 {
            let mut walk = Walk::new(&repo);
            let err = walk
                .walk(&manifest_id, Expect::Any, 0)
                .unwrap()
                .unwrap_err();
            assert_eq!(err, expected_kind);
        }

        // Fix index 8; index 6 (chunk length mismatch) must now win over index 4 (missing).
        manifest_chunks[8].0 = chunks[8].0.clone();
        let manifest2 = FileManifest {
            chunks: manifest_chunks,
            ..manifest
        };
        let manifest2_id = store.put(&manifest2.encode().unwrap()).unwrap();
        let expected_len = format!(
            "object {} does not have the chunk length its manifest entry declares",
            chunks[6].0.render()
        );
        for _ in 0..8 {
            let mut walk = Walk::new(&repo);
            let err = walk
                .walk(&manifest2_id, Expect::Any, 0)
                .unwrap()
                .unwrap_err();
            assert_eq!(err, expected_len);
        }
    }

    #[test]
    fn check_bridge_uses_cached_walk_records_without_reading_store() {
        use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
        use pqvcs_kernel::history::{Change, ChangeId, Tree, View};

        let (_dir, repo) = init_test_repo("bridge-cache");
        let store = repo.store();

        let empty_tree = store
            .put(&Tree::new(vec![]).unwrap().encode().unwrap())
            .unwrap();
        let change1 = Change {
            id: ChangeId([1; 16]),
            parents: vec![],
            predecessors: vec![],
            tree: empty_tree.clone(),
            description: b"root".to_vec(),
            time: 1,
        };
        let change1_id = store.put(&change1.encode().unwrap()).unwrap();
        let change2 = Change {
            id: ChangeId([2; 16]),
            parents: vec![change1_id.clone()],
            predecessors: vec![],
            tree: empty_tree,
            description: b"child".to_vec(),
            time: 2,
        };
        let change2_id = store.put(&change2.encode().unwrap()).unwrap();

        let view1_id = store
            .put(
                &View::new(change1_id.clone(), vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        let view2_id = store
            .put(
                &View::new(change2_id.clone(), vec![])
                    .unwrap()
                    .encode()
                    .unwrap(),
            )
            .unwrap();

        let body1 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author Test <test@example.invalid> 1 +0000\n\
committer Test <test@example.invalid> 1 +0000\n\
\n\
root\n"
            .to_vec();
        let git_id1 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body1);
        let body2 = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
parent {}\n\
author Test <test@example.invalid> 2 +0000\n\
committer Test <test@example.invalid> 2 +0000\n\
\n\
child\n",
            hex::encode(git_id1.bytes())
        )
        .into_bytes();
        let git_id2 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body2);

        let commit1 =
            GitCommitRecord::new(git_id1, body1, change1_id.clone(), Origin::Observed, vec![])
                .unwrap();
        let commit1_id = store.put(&commit1.encode().unwrap()).unwrap();
        let commit2 =
            GitCommitRecord::new(git_id2, body2, change2_id.clone(), Origin::Observed, vec![])
                .unwrap();
        let commit2_id = store.put(&commit2.encode().unwrap()).unwrap();

        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![commit1_id.clone(), commit2_id.clone()],
            vec![change1_id.clone(), change2_id.clone()],
        )
        .unwrap();
        let sync_id = store.put(&sync.encode().unwrap()).unwrap();

        let ops = vec![
            operation(
                op_type::INIT,
                vec![],
                vec![view1_id.clone(), change1_id.clone()],
                None,
                None,
            ),
            operation(
                op_type::GIT_IMPORT,
                vec![view1_id],
                vec![view2_id, sync_id.clone()],
                None,
                None,
            ),
        ];

        let mut verify = Verify::new(&repo);
        let walk = verify.check_objects(&ops).unwrap();
        assert!(verify.first.is_none(), "{:?}", verify.first);
        assert!(walk.git_syncs.contains_key(&sync_id));
        assert!(walk.git_commit_records.contains_key(&commit1_id));
        assert!(walk.git_commit_records.contains_key(&commit2_id));
        assert_eq!(
            walk.changes.get(&change2_id).map(|c| &c.parents),
            Some(&vec![commit1.revision])
        );

        // Delete the entire on-disk object store before running check_bridge so any
        // extra FsStore::get read would fail.
        fs::remove_dir_all(repo.dir().join("objects")).unwrap();

        verify.check_bridge(&ops, &walk).unwrap();
        assert!(verify.first.is_none(), "{:?}", verify.first);

        // Also verify negative bridge checks still fire from cached walk data
        // with the on-disk object store deleted.
        let mut bad_walk = walk;
        let bad_sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![commit2_id.clone(), commit1_id],
            vec![change2_id.clone(), change1_id],
        )
        .unwrap();
        bad_walk.git_syncs.insert(sync_id, bad_sync);
        let mut verify_bad = Verify::new(&repo);
        verify_bad.check_bridge(&ops, &bad_walk).unwrap();
        assert_eq!(
            verify_bad.first,
            Some((
                1,
                format!(
                    "git commit record {} has mapped parents that aren't the revision's parents in order",
                    commit2_id.render()
                )
            ))
        );

        // When the child revision claims no parents, validate_commit_record passes and
        // the sync-order check catches child-before-parent from cache.
        bad_walk
            .changes
            .get_mut(&change2_id)
            .unwrap()
            .parents
            .clear();
        let mut verify_order = Verify::new(&repo);
        verify_order.check_bridge(&ops, &bad_walk).unwrap();
        assert_eq!(
            verify_order.first,
            Some((
                1,
                "git sync record lists a child before its parent".to_string()
            ))
        );
    }

    #[test]
    fn deeply_nested_tree_and_unknown_kinds_walk_without_panicking() {
        use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
        use pqvcs_kernel::object::Blob;

        let (_dir, repo) = init_test_repo("deep-tree");
        let store = repo.store();

        // Leaf tree with 8 blobs and 2 unknown-kind objects (> PARALLEL_OBJECT_THRESHOLD).
        let mut leaf_entries = Vec::new();
        for i in 0u8..8 {
            let id = store
                .put(
                    &Blob {
                        content: vec![i; 8],
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap();
            leaf_entries.push(TreeEntry {
                name: format!("b{i}").into_bytes(),
                kind: EntryKind::File,
                target: id,
            });
        }
        for i in 0u8..2 {
            let raw = format!("pqvcs/future/v99\0payload-{i}").into_bytes();
            let id = store_raw_object(store, &raw);
            leaf_entries.push(TreeEntry {
                name: format!("u{i}").into_bytes(),
                kind: EntryKind::File,
                target: id,
            });
        }
        let mut current = store
            .put(&Tree::new(leaf_entries).unwrap().encode().unwrap())
            .unwrap();

        // Wrap in 400 nested trees to ensure the explicit stack never overflows.
        for _ in 0..400 {
            let tree = Tree::new(vec![TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: current,
            }])
            .unwrap();
            current = store.put(&tree.encode().unwrap()).unwrap();
        }

        let mut walk = Walk::new(&repo);
        walk.walk(&current, Expect::Tree, 0).unwrap().unwrap();
        assert_eq!(walk.not_decoded, 2);
        assert_eq!(walk.seen.len(), 401 + 10);
    }
}
