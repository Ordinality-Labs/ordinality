//! Helper methods for batched signature and delegation verification in `ord verify`.

use std::collections::{HashMap, HashSet};
use std::io;

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::{DelegationRecord, SignedRecord, StoredRecord};
use pqvcs_kernel::tag::Tag;
use pqvcs_kernel::KernelError;

use super::{read_bounded, Op, SignerKeys, VerifiedSigner, Verify, Walk, MAX_DELEGATION_FILE_LEN};
use crate::error::CliError;

/// Minimum number of operations before `run_overlapped_checks` spawns a scoped
/// thread to overlap signature verification with chain and object checks.
const OVERLAP_OP_THRESHOLD: usize = 16;

impl<'a> Verify<'a> {
    /// Runs signature/delegation verification with view-chain and
    /// object-reachability checks, overlapping them on a scoped thread when
    /// worker budget and operation count warrant it, while preserving exact
    /// step precedence order (signatures before chain/objects).
    #[allow(clippy::type_complexity)]
    pub(super) fn run_overlapped_checks(
        &mut self,
        ops: &[Op],
        keys: &SignerKeys,
    ) -> Result<
        (
            Vec<VerifiedSigner>,
            HashMap<KeyId, DelegationRecord>,
            Walk<'a>,
        ),
        CliError,
    > {
        if ops.len() < OVERLAP_OP_THRESHOLD || pqvcs_kernel::store::worker_budget(2) <= 1 {
            self.run_checks_sequential(ops, keys)
        } else {
            self.run_checks_overlapped(ops, keys)
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn run_checks_sequential(
        &mut self,
        ops: &[Op],
        keys: &SignerKeys,
    ) -> Result<
        (
            Vec<VerifiedSigner>,
            HashMap<KeyId, DelegationRecord>,
            Walk<'a>,
        ),
        CliError,
    > {
        let (signers, agent_delegations) = self.check_signatures(ops, keys)?;
        self.check_chain(ops);
        let walk = self.check_objects(ops)?;
        self.check_tags(&walk, keys);
        Ok((signers, agent_delegations, walk))
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn run_checks_overlapped(
        &mut self,
        ops: &[Op],
        keys: &SignerKeys,
    ) -> Result<
        (
            Vec<VerifiedSigner>,
            HashMap<KeyId, DelegationRecord>,
            Walk<'a>,
        ),
        CliError,
    > {
        let repo = self.repo;
        let sig_first = self.first.clone();
        let obj_first = self.first.clone();
        let (sig_out, obj_out) = std::thread::scope(|scope| {
            let sig_handle = scope.spawn(move || {
                let mut sig_v = Verify::with_first(repo, sig_first);
                let res = sig_v.check_signatures(ops, keys);
                (res, sig_v.first)
            });
            let mut obj_v = Verify::with_first(repo, obj_first);
            obj_v.check_chain(ops);
            let obj_res = obj_v.check_objects(ops);
            let sig_out = match sig_handle.join() {
                Ok(out) => out,
                Err(payload) => std::panic::resume_unwind(payload),
            };
            (sig_out, (obj_res, obj_v.first))
        });
        let (signers, agent_delegations) = sig_out.0?;
        let walk = obj_out.0?;
        if let Some((pos, reason)) = sig_out.1 {
            self.fail(pos, reason);
        }
        if let Some((pos, reason)) = obj_out.1 {
            self.fail(pos, reason);
        }
        self.check_tags(&walk, keys);
        Ok((signers, agent_delegations, walk))
    }

    /// Maps a failing result from [`pqvcs_kernel::verify::Verifier::verify_local_ops_batches`]
    /// back to its log position with the exact error wording used by `ord verify`.
    pub(super) fn report_chain_failure(
        &mut self,
        ops: &[Op],
        group: &[usize],
        key: &PublicKey,
        position: u64,
        err: KernelError,
    ) {
        let at = usize::try_from(position)
            .ok()
            .and_then(|i| group.get(i).copied());
        if let KernelError::BrokenChain { .. } = err
            && let Some(at) = at
        {
            self.fail(
                at,
                "the previous-operation hash doesn't match the signer's previous operation",
            );
            return;
        }
        if let Some(p) = at
            && let Some(op) = ops.get(p)
        {
            if op.rec.signer != key.key_id() {
                self.fail(p, "the operation's signer is not the key that verifies it");
                return;
            }
            self.fail(p, format!("the signature doesn't verify: {err}"));
            return;
        }
        if let Some(&p) = group.first() {
            self.fail(p, format!("the signer's operations don't verify: {err}"));
        }
    }

    /// Step 4 (Pass 1a) for one agent signer: validates its Run_ID, reads and
    /// decodes its Delegation file, and resolves its delegator key.
    #[allow(clippy::type_complexity)]
    pub(super) fn load_agent_delegation_candidate<'k>(
        &mut self,
        first: usize,
        first_op: &Op,
        keys: &'k SignerKeys,
        agent_signers: &HashSet<KeyId>,
    ) -> Result<
        Option<(
            Vec<u8>,
            String,
            SignedRecord<DelegationRecord>,
            &'k PublicKey,
        )>,
        CliError,
    > {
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
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        };
        let (record, signed) = match StoredRecord::decode(&bytes)
            .and_then(|s| s.to_signed::<DelegationRecord>())
            .and_then(|s| Ok((s.decode_record()?, s)))
        {
            Ok(pair) => pair,
            Err(e) => {
                self.fail(
                    first,
                    format!("the delegation of agent run {shown} doesn't decode: {e}"),
                );
                return Ok(None);
            }
        };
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
        Ok(Some((run, shown, signed, delegator)))
    }

    /// Step 4 (Pass 1c) for one agent signer whose Delegation signature has
    /// verified: checks run ID, repository scope, and each Operation's signer,
    /// delegation ID, run ID, and time window.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_verified_agent_delegation(
        &mut self,
        ops: &[Op],
        group: &[usize],
        first: usize,
        run: &[u8],
        shown: &str,
        signed: &SignedRecord<DelegationRecord>,
        record: &DelegationRecord,
    ) -> Option<PublicKey> {
        let config = self.repo.config();
        if record.agent_run != run {
            self.fail(
                first,
                format!("the delegation in agent run {shown} is for another run"),
            );
            return None;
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
            return None;
        }
        let key = record.agent_public_key.clone();
        let delegation_id = signed.entry_id(config.hash);
        for &p in group {
            let Some(op) = ops.get(p) else { continue };
            let reason = if op.rec.signer != key.key_id() {
                Some("the signer is not the delegation's agent key")
            } else if op.rec.delegation.as_ref() != Some(&delegation_id) {
                Some("the operation doesn't name its run's delegation")
            } else if op.rec.agent_run.as_deref() != Some(run) {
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
        Some(key)
    }

    pub(super) fn check_tag_signatures(
        &mut self,
        walk: &Walk<'_>,
        keys: &SignerKeys,
        limit: usize,
    ) {
        enum TagCheck<'b> {
            PreFail(usize, String),
            Verify(usize, &'b ObjectId),
        }

        let mut entries = Vec::new();
        let mut batch = Vec::new();
        for &(pos, ref tag_id) in &walk.tags {
            if pos >= limit {
                continue;
            }
            let Some(tag) = walk.tag_records.get(tag_id) else {
                continue;
            };
            let Some(sig) = &tag.signature else {
                continue;
            };
            if let Some(reason) = keys.rejected.get(&sig.signer) {
                entries.push(TagCheck::PreFail(
                    pos,
                    format!(
                        "tag {} signed by rejected key {}: {reason}",
                        tag_id.render(),
                        hex::encode(sig.signer.as_bytes())
                    ),
                ));
            } else if let Some(pk) = keys.keys.get(&sig.signer) {
                entries.push(TagCheck::Verify(pos, tag_id));
                batch.push((tag, pk));
            } else {
                entries.push(TagCheck::PreFail(
                    pos,
                    format!(
                        "tag {} signed by unknown key {}",
                        tag_id.render(),
                        hex::encode(sig.signer.as_bytes())
                    ),
                ));
            }
        }

        let mut results = Tag::verify_signatures_batch(&batch).into_iter();
        for entry in entries {
            match entry {
                TagCheck::PreFail(pos, reason) => self.fail(pos, reason),
                TagCheck::Verify(pos, tag_id) => {
                    if let Some(Err(err)) = results.next() {
                        self.fail(
                            pos,
                            format!("tag {} has invalid signature: {err}", tag_id.render()),
                        );
                    }
                }
            }
        }
    }
}

pub(super) fn enforce_trust_policy(
    summary: &super::Summary,
    require_trusted: bool,
    fail_on_revoked: bool,
) -> Result<(), super::CliError> {
    let policy = crate::commands::provenance_trust::TrustPolicy {
        require_trusted,
        fail_on_revoked,
    };
    if !policy.is_active() {
        return Ok(());
    }
    let mut seen_revoked = std::collections::HashSet::new();
    let mut revoked = Vec::new();
    let mut seen_untrusted = std::collections::HashSet::new();
    let mut untrusted = Vec::new();
    for signer in &summary.signers {
        let id = match signer.kind {
            super::SignerKind::Device => signer.key_id,
            super::SignerKind::Agent { .. } => signer.delegator.unwrap_or(signer.key_id),
        };
        if signer.revoked {
            if seen_revoked.insert(id) {
                let id_hex = hex::encode(id.as_bytes());
                let entry = match &signer.revocation_reason {
                    Some(reason) => {
                        format!("{id_hex} ({})", crate::display::escape(reason.as_bytes()))
                    }
                    None => id_hex,
                };
                revoked.push(entry);
            }
            continue;
        }
        if !policy.require_trusted || signer.trusted {
            continue;
        }
        if seen_untrusted.insert(id) {
            untrusted.push(hex::encode(id.as_bytes()));
        }
    }
    if !revoked.is_empty() {
        return Err(super::CliError::RevokedSigner { entries: revoked });
    }
    if !untrusted.is_empty() {
        return Err(super::CliError::UntrustedSigner { key_ids: untrusted });
    }
    Ok(())
}

/// Arguments of `ord verify`.
#[derive(Debug)]
pub struct VerifyArgs {
    /// Fail with exit code 1 if any verified device signer or agent delegator is not locally trusted.
    pub trusted_only: bool,
    /// Fail with exit code 1 if any verified device signer or agent delegator is revoked.
    pub fail_on_revoked: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    pub local_trust_only: bool,
    /// Salvage a verified operation-log prefix when a mid-file oplog frame is corrupt.
    pub repair: bool,
    /// Preview what `ord verify --repair` would do without modifying `.ord/` or the working copy.
    pub dry_run: bool,
    /// Apply `ord verify --repair` without asking for interactive confirmation.
    pub yes: bool,
}

impl clap::Args for VerifyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("trusted_only").long("trusted-only").help("Fail with exit code 1 if any verified device signer or agent delegator is not locally trusted"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("fail_on_revoked").long("fail-on-revoked").help("Fail with exit code 1 if any verified device signer or agent delegator is revoked"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("repair")
                .long("repair")
                .help(
                "Salvage a verified operation-log prefix when a mid-file oplog frame is corrupt",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").requires("repair").help("Preview what `ord verify --repair` would do without modifying `.ord/` or the working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .long("yes")
                .requires("repair")
                .help("Apply `ord verify --repair` without asking for interactive confirmation"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for VerifyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            trusted_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "trusted_only"),
            fail_on_revoked: pqvcs_cli_runtime::cli_args::take_flag(matches, "fail_on_revoked"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
            repair: pqvcs_cli_runtime::cli_args::take_flag(matches, "repair"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
