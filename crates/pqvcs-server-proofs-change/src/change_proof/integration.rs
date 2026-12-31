use pqvcs_server_ops_core::merge::is_supported_merge_engine_version as ok_ver;
use pqvcs_wire_proofs::change_proof::{
    integration_digest, integration_record, refusal, sha384, IntegrationRecordFields, PccRefusal,
    ProofRecord, RefusalCode,
};
use std::fmt;

use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_identity::hard_authorization::PolicyDecision;
use pqvcs_server_ops_core::merge::{
    merge_base_set, MergeError, MergeErrorKind, MergeInput, MergeOutcome, MergedTree, TreeSnapshot,
    MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use pqvcs_server_ops_core::merge_conflict::MergeConflict as MergeConflictObject;

/// Typed policy evidence and its replayed land decision.
#[derive(Debug, Clone, Copy)]
pub struct PccPolicyEvaluation<'a> {
    /// Exact decoded policy being replayed.
    pub policy: &'a pqvcs_wire::policy::Policy,
    /// Decision produced from that exact policy and proposed delta.
    pub decision: &'a PolicyDecision,
    /// Whether that policy requires an ACW for this actor and change.
    pub warrant_required: bool,
}

/// Canonical tree object hashing boundary used while capturing integration evidence.
///
/// Implementations must canonicalize the exact logical tree through the
/// repository's pinned object layer and return its raw SHA-384 object digest.
/// Input snapshots and merged output snapshots contain exact bytes already;
/// implementations must not normalize paths, line endings, Unicode, case,
/// modes, symlink targets or binary payloads while hashing. Merged-entry
/// provenance is merge evidence, not tree payload, and therefore is not part
/// of the logical result tree being hashed.
pub trait IntegrationTreeHash {
    /// Returns the raw object digest of an exact input tree snapshot.
    fn input_tree_digest(&self, tree: &TreeSnapshot) -> Vec<u8>;

    /// Returns the raw object digest of an exact merged result tree.
    fn merged_tree_digest(&self, tree: &MergedTree) -> Vec<u8>;
}

/// Repository and object context needed to canonicalize `merge-conflict/v1` evidence.
///
/// `main_entry` and `source_entry` are the revision/entry object digests whose
/// exact trees are the merge inputs. They are distinct from the root-tree
/// digests carried by the integration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationConflictContext {
    /// Repository-scoped policy context for the conflict object.
    pub ctx: Ctx,
    /// Actual-main revision/entry object digest before integration.
    pub main_entry: Vec<u8>,
    /// Source revision/entry object digest being integrated.
    pub source_entry: Vec<u8>,
}

/// Inputs needed to capture one deterministic integration result.
///
/// `recomputed_bases` must come from an independent maximal-base calculation
/// over the authenticated DAG, not from the producer's proof bytes or from the
/// base snapshots selected by the producer. Capture compares that list with
/// the snapshots actually supplied to the merge before running the engine. In
/// the canonical M5-1.2 integration record, `baseTree` names one exact tree;
/// zero or multiple maximal bases are therefore ambiguous evidence and are
/// refused rather than silently collapsed into a virtual base.
#[derive(Clone)]
pub struct IntegrationCaptureInput<'a> {
    /// Exact deterministic merge input, including decoded signed policy and limits.
    pub merge: MergeInput<'a>,
    /// Independently recomputed maximal base entry identifiers in canonical order.
    pub recomputed_bases: &'a [Vec<u8>],
    /// Integrated change/result object digest assigned outside the merge engine.
    pub integrated_result_id: &'a [u8],
    /// Canonical object hashing implementation for input and result trees.
    pub tree_hash: &'a dyn IntegrationTreeHash,
    /// Context used to canonicalize conflict evidence when the merge conflicts.
    pub conflict_context: IntegrationConflictContext,
}

impl fmt::Debug for IntegrationCaptureInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegrationCaptureInput")
            .field("merge", &self.merge)
            .field("recomputed_bases", &self.recomputed_bases)
            .field("integrated_result_id", &self.integrated_result_id)
            .field("tree_hash", &"dyn IntegrationTreeHash")
            .field("conflict_context", &self.conflict_context)
            .finish()
    }
}

/// Deterministic integration evidence captured by replaying the merge engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedIntegration {
    /// Canonical integration record with its domain-separated digest populated.
    pub record: ProofRecord,
    /// Exact merged outcome produced by the deterministic engine.
    pub outcome: MergeOutcome,
    /// Independently recomputed maximal base identifiers bound into the record.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Recomputed object digest of the sole maximal-base tree.
    pub base_tree: Vec<u8>,
    /// Recomputed object digest of the main input tree.
    pub main_tree: Vec<u8>,
    /// Recomputed object digest of the source input tree.
    pub source_tree: Vec<u8>,
    /// Recomputed object digest of the complete integrated tree.
    pub integrated_tree: Vec<u8>,
    /// Integrated change/result object digest bound into the record.
    pub integrated_result_id: Vec<u8>,
}

impl CapturedIntegration {
    /// Projects the captured evidence into the typed facts consumed by PCC composition.
    pub fn evaluation(&self) -> PccIntegrationEvaluation<'_> {
        PccIntegrationEvaluation {
            engine_id: MERGE_ENGINE_ID.to_vec(),
            engine_version: self.record.uint(2).unwrap_or(MERGE_ENGINE_VERSION.into()),
            maximal_bases: self.maximal_bases.clone(),
            base_tree: self.base_tree.clone(),
            main_tree: self.main_tree.clone(),
            source_tree: self.source_tree.clone(),
            conflict_set: Vec::new(),
            integrated_tree: self.integrated_tree.clone(),
            integrated_result_id: self.integrated_result_id.clone(),
            outcome: &self.outcome,
        }
    }
}

fn integration_capture_refusal(error: MergeError) -> PccRefusal {
    let (code, field) = match error.kind() {
        MergeErrorKind::UnsupportedEngineVersion => (
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineVersion",
        ),
        MergeErrorKind::InvalidBaseOrdering => (
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        ),
        MergeErrorKind::PathBudgetExceeded
        | MergeErrorKind::ByteBudgetExceeded
        | MergeErrorKind::DiffBudgetExceeded
        | MergeErrorKind::WorkBudgetExceeded
        | MergeErrorKind::ConflictBudgetExceeded => {
            (RefusalCode::PccResourceLimit, "integration.baseTree")
        }
        MergeErrorKind::InvalidLimits
        | MergeErrorKind::InvalidPath
        | MergeErrorKind::InvalidEntry
        | MergeErrorKind::InvalidTreeShape
        | MergeErrorKind::MissingMergeMode
        | MergeErrorKind::AmbiguousMergeMode
        | MergeErrorKind::InvalidMergeMode
        | MergeErrorKind::Internal => (RefusalCode::PccIntegrationMismatch, "integration.baseTree"),
    };
    if let Some(path) = error.path() {
        PccRefusal::at_path(code, field, path)
    } else {
        refusal(code, field)
    }
}

fn captured_tree_digest(bytes: Vec<u8>, field: &'static str) -> Result<Vec<u8>, PccRefusal> {
    if bytes.len() != 48 {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, field));
    }
    Ok(bytes)
}

/// A deterministic-integration capture refusal.
///
/// `conflict_set` contains canonical `merge-conflict/v1` byte strings when the
/// deterministic outcome was a conflict. It is empty for every other refusal.
/// The presence of this evidence never makes the conflict an accepted result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationCaptureRefusal {
    /// Primary stable PCC refusal.
    pub refusal: PccRefusal,
    /// Canonical conflict evidence replayed from the structured merge outcome.
    pub conflict_set: Vec<Vec<u8>>,
}

impl fmt::Display for IntegrationCaptureRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal.fmt(f)
    }
}

impl std::error::Error for IntegrationCaptureRefusal {}

impl From<PccRefusal> for IntegrationCaptureRefusal {
    fn from(refusal: PccRefusal) -> Self {
        Self {
            refusal,
            conflict_set: Vec::new(),
        }
    }
}

fn conflict_typed_id(bytes: &[u8], field: &'static str) -> Result<TypedId, PccRefusal> {
    if bytes.len() != 48 {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, field));
    }
    Ok(TypedId {
        alg: HashAlg::Sha384,
        digest: bytes.to_vec(),
    })
}

fn encode_integration_conflicts(
    input: &IntegrationCaptureInput<'_>,
    conflicts: &pqvcs_server_ops_core::merge::MergeConflictSet,
) -> Result<Vec<Vec<u8>>, PccRefusal> {
    if input.conflict_context.ctx.domain != input.merge.policy.domain
        || input.conflict_context.ctx.repo != input.merge.policy.repo
        || input.conflict_context.ctx.policy_epoch != input.merge.policy.epoch
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    let policy_bytes = input.merge.policy.encode().map_err(|_| {
        refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        )
    })?;
    let policy = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(&policy_bytes).to_vec(),
    };
    let main = conflict_typed_id(&input.conflict_context.main_entry, "integration.mainTree")?;
    let source = conflict_typed_id(
        &input.conflict_context.source_entry,
        "integration.sourceTree",
    )?;
    let bases = input
        .recomputed_bases
        .iter()
        .map(|base| conflict_typed_id(base, "integration.maximalBases"))
        .collect::<Result<Vec<_>, _>>()?;

    let mut records = Vec::with_capacity(conflicts.len());
    for conflict in conflicts.conflicts() {
        let record = MergeConflictObject {
            ctx: input.conflict_context.ctx.clone(),
            main: main.clone(),
            source: source.clone(),
            bases: bases.clone(),
            path: conflict.path.clone(),
            terms: conflict.terms.clone(),
            policy: policy.clone(),
        };
        records.push(record.encode().map_err(|_| {
            refusal(
                RefusalCode::PccIntegrationMismatch,
                "integration.conflictSet",
            )
        })?);
    }
    records.sort();
    if records
        .iter()
        .zip(records.iter().skip(1))
        .any(|(left, right)| left == right)
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    Ok(records)
}

/// Captures deterministic integration evidence by independently executing the merge.
///
/// A conflict, unsupported engine version, stale/non-maximal base selection,
/// malformed input, missing or ambiguous merge policy, or resource refusal is
/// returned before any accepted integration record exists. On success the
/// returned record binds the exact engine ID/version, maximal bases, before
/// trees, empty conflict set, integrated tree, integrated result identifier,
/// and integration digest in the canonical schema.
pub fn capture_integration(
    input: IntegrationCaptureInput<'_>,
) -> Result<CapturedIntegration, IntegrationCaptureRefusal> {
    if !ok_ver(input.merge.engine_version) {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineVersion",
        )
        .into());
    }
    if input.recomputed_bases.len() != 1
        || input.recomputed_bases.iter().any(|base| base.len() != 48)
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }
    let bases_match = input.merge.bases.len() == input.recomputed_bases.len()
        && input
            .merge
            .bases
            .iter()
            .zip(input.recomputed_bases)
            .all(|(snapshot, recomputed)| snapshot.entry_id == *recomputed);
    if !bases_match {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }

    let Some(base_snapshot) = input.merge.bases.first() else {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    };
    let base_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(&base_snapshot.tree),
        "integration.baseTree",
    )?;
    let main_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(input.merge.main),
        "integration.mainTree",
    )?;
    let source_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(input.merge.source),
        "integration.sourceTree",
    )?;

    let outcome = merge_base_set(input.merge).map_err(integration_capture_refusal)?;
    let tree = match outcome {
        MergeOutcome::Merged(tree) => tree,
        MergeOutcome::Conflict(conflicts) => {
            let conflict_set = encode_integration_conflicts(&input, &conflicts)?;
            return Err(IntegrationCaptureRefusal {
                refusal: refusal(RefusalCode::PccMergeConflict, "integration.conflictSet"),
                conflict_set,
            });
        }
    };
    let integrated_tree = captured_tree_digest(
        input.tree_hash.merged_tree_digest(&tree),
        "integration.integratedTree",
    )?;
    if input.integrated_result_id.len() != 48 {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedResultId",
        )
        .into());
    }

    let maximal_bases = input.recomputed_bases.to_vec();
    let integrated_result_id = input.integrated_result_id.to_vec();
    let mut fields = IntegrationRecordFields {
        merge_engine_id: MERGE_ENGINE_ID.to_vec(),
        merge_engine_version: u64::from(input.merge.engine_version),
        maximal_bases: maximal_bases.clone(),
        base_tree: base_tree.clone(),
        main_tree: main_tree.clone(),
        source_tree: source_tree.clone(),
        conflict_set: Vec::new(),
        integrated_tree: integrated_tree.clone(),
        integrated_result_id: integrated_result_id.clone(),
        integration_digest: vec![0; 48],
    };
    let unsigned = integration_record(fields.clone())?;
    let digest = integration_digest(&unsigned)?;
    fields.integration_digest = digest.to_vec();
    let record = integration_record(fields)?;

    Ok(CapturedIntegration {
        record,
        outcome: MergeOutcome::Merged(tree),
        maximal_bases,
        base_tree,
        main_tree,
        source_tree,
        integrated_tree,
        integrated_result_id,
    })
}

/// Typed deterministic-integration facts supplied by the merge owner.
#[derive(Debug, Clone)]
pub struct PccIntegrationEvaluation<'a> {
    /// Merge engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge engine version.
    pub engine_version: u64,
    /// Exact maximal base identifiers used by the merge.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Base tree used by deterministic integration.
    pub base_tree: Vec<u8>,
    /// Main input tree.
    pub main_tree: Vec<u8>,
    /// Source input tree.
    pub source_tree: Vec<u8>,
    /// Canonical conflict evidence replayed by the merge owner.
    pub conflict_set: Vec<Vec<u8>>,
    /// Object/tree identifier of the complete integrated tree when merged.
    pub integrated_tree: Vec<u8>,
    /// Change/result identifier of the integrated result when merged.
    pub integrated_result_id: Vec<u8>,
    /// Typed merge outcome replayed by the merge owner.
    pub outcome: &'a MergeOutcome,
}
