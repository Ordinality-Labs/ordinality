//! Bounded proof harness for canonical codecs, allocator evidence and Merkle paths (task 1.50).
//!
//! The harness is deliberately sans-I/O. It supplies executable oracles and a
//! typed publication boundary; it does not claim universal correctness from a
//! finite run. Canonical-injectivity checks compare caller-supplied production
//! and independent reference encoders. Allocation evidence is an externally
//! measured observation checked against the required `8 × input_len` ceiling.
//! Merkle oracles implement the RFC 9162 reference recursion for bounded leaf
//! inventories and independently verify inclusion and consistency paths.
//!
//! Publication is closed and explicit: tool identities and finite limits,
//! deterministic oracle cases, minimized counterexample witnesses, and
//! randomized-run summaries are separate collections. A randomized summary has
//! no place to embed a counterexample or a tool limit; a failing run must name
//! a separately published witness. Compilation checks those references but is
//! not itself evidence that any external tool actually ran.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::proof_preimage::NativeHasher;
use crate::rec_codec::HashAlg;

/// Schema/version identifier for this harness boundary.
pub const HARNESS_SCHEMA_VERSION: &str = "m4-bounded-proof-harness/v1";
/// Required allocator ceiling ratio for decoder evidence.
pub const ALLOCATOR_RATIO: u64 = 8;
/// Number of hashes in one immutable native Merkle tile.
pub const MERKLE_TILE_HASHES: usize = 256;
/// Byte width of a full SHA-384 native Merkle tile (`256 × 48`).
pub const SHA384_FULL_TILE_BYTES: usize = 12_288;
/// RFC 9162 paths are bounded to 64 nodes in the M4 harness.
pub const MAX_RFC9162_PROOF_NODES: usize = 64;
/// Maximum bytes in a publication identifier.
pub const MAX_PUBLICATION_ID_BYTES: usize = 128;
/// Maximum bytes in an artifact path or locator.
pub const MAX_ARTIFACT_REF_BYTES: usize = 512;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Oracle families encoded by this harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    /// Canonical production/reference encode plus decode/re-encode injectivity.
    CanonicalInjectivity,
    /// Bounded allocation and no-panic oracle for decoder inputs.
    BoundedAllocation,
    /// RFC 9162 inclusion path oracle.
    MerkleInclusionPath,
    /// RFC 9162 consistency path oracle.
    MerkleConsistencyPath,
}

impl OracleKind {
    /// Stable machine-readable oracle code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::CanonicalInjectivity => "canonical-injectivity/v1",
            Self::BoundedAllocation => "bounded-allocation/v1",
            Self::MerkleInclusionPath => "merkle-inclusion-path/v1",
            Self::MerkleConsistencyPath => "merkle-consistency-path/v1",
        }
    }
}

/// Why harness validation or publication failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HarnessErrorKind {
    /// A required capability or hash implementation is not enabled.
    NotEnabled,
    /// A count, width, identifier or artifact reference is malformed.
    Malformed,
    /// A value is outside its closed set or canonical form.
    InvalidValue,
    /// Two exact commitments or scope bindings differ.
    ScopeMismatch,
    /// A size or ordering relation moves backward.
    MonotonicityViolation,
    /// Required evidence or a required reference is absent.
    Incomplete,
    /// A closed inventory is missing a row or contains a duplicate/orphan.
    RegistryIncomplete,
    /// Input or output is not consumed by the applicable oracle/publication.
    UnusedInput,
    /// A caller-declared finite tool bound was exceeded.
    ToolLimitExceeded,
    /// Production and independent reference encodings differ.
    ProductionReferenceMismatch,
    /// Decode of canonically produced or accepted bytes failed.
    DecodeFailed,
    /// A production or reference encoder refused its input.
    EncoderFailed,
    /// The decoded value differs from the source value.
    DecodeRecordMismatch,
    /// Re-encoding the decoded value is not byte-identical.
    ReencodeMismatch,
    /// Observed peak allocation exceeds `8 × input_len`.
    AllocationLimitExceeded,
    /// The measured decode invocation panicked.
    PanicObserved,
    /// A Merkle leaf index is outside the tree size.
    IndexOutOfRange,
    /// A digest has the wrong width for the selected native hash.
    HashLength,
    /// A proof has too many or too few nodes for its endpoint sizes.
    WrongProofLength,
    /// Recomputed and supplied Merkle roots differ.
    RootMismatch,
    /// Candidate and independently generated oracle paths differ.
    PathMismatch,
}

impl HarnessErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotEnabled => "ERR_PROOF_HARNESS_NOT_ENABLED",
            Self::Malformed => "ERR_PROOF_HARNESS_MALFORMED",
            Self::InvalidValue => "ERR_PROOF_HARNESS_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_PROOF_HARNESS_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_PROOF_HARNESS_MONOTONICITY",
            Self::Incomplete => "ERR_PROOF_HARNESS_INCOMPLETE",
            Self::RegistryIncomplete => "ERR_PROOF_HARNESS_REGISTRY_INCOMPLETE",
            Self::UnusedInput => "ERR_PROOF_HARNESS_UNUSED_INPUT",
            Self::ToolLimitExceeded => "ERR_PROOF_HARNESS_TOOL_LIMIT",
            Self::ProductionReferenceMismatch => "ERR_PROOF_HARNESS_PRODUCTION_REFERENCE_MISMATCH",
            Self::DecodeFailed => "ERR_PROOF_HARNESS_DECODE_FAILED",
            Self::EncoderFailed => "ERR_PROOF_HARNESS_ENCODER_FAILED",
            Self::DecodeRecordMismatch => "ERR_PROOF_HARNESS_DECODE_RECORD_MISMATCH",
            Self::ReencodeMismatch => "ERR_PROOF_HARNESS_REENCODE_MISMATCH",
            Self::AllocationLimitExceeded => "ERR_PROOF_HARNESS_ALLOCATION_LIMIT",
            Self::PanicObserved => "ERR_PROOF_HARNESS_PANIC",
            Self::IndexOutOfRange => "ERR_PROOF_HARNESS_INDEX_OUT_OF_RANGE",
            Self::HashLength => "ERR_PROOF_HARNESS_HASH_LENGTH",
            Self::WrongProofLength => "ERR_PROOF_HARNESS_WRONG_PROOF_LENGTH",
            Self::RootMismatch => "ERR_PROOF_HARNESS_ROOT_MISMATCH",
            Self::PathMismatch => "ERR_PROOF_HARNESS_PATH_MISMATCH",
        }
    }
}

/// A harness failure. `field` is stable diagnostic text, not localized output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessError {
    /// Failure classification.
    pub kind: HarnessErrorKind,
    /// Oracle family when one applies; publication errors use `None`.
    pub oracle: Option<OracleKind>,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl HarnessError {
    fn new(kind: HarnessErrorKind, oracle: Option<OracleKind>, field: &'static str) -> Self {
        Self {
            kind,
            oracle,
            field,
        }
    }

    fn at(kind: HarnessErrorKind, oracle: OracleKind, field: &'static str) -> Self {
        Self::new(kind, Some(oracle), field)
    }

    fn publication(kind: HarnessErrorKind, field: &'static str) -> Self {
        Self::new(kind, None, field)
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.oracle {
            Some(oracle) => write!(
                f,
                "{} in {}:{}",
                self.kind.code(),
                oracle.code(),
                self.field
            ),
            None => write!(f, "{} in publication:{}", self.kind.code(), self.field),
        }
    }
}

impl std::error::Error for HarnessError {}

fn err(kind: HarnessErrorKind, oracle: OracleKind, field: &'static str) -> HarnessError {
    HarnessError::at(kind, oracle, field)
}

fn puberr(kind: HarnessErrorKind, field: &'static str) -> HarnessError {
    HarnessError::publication(kind, field)
}

/// Finite bounds declared for one tool/oracle pair.
///
/// These are publication limits, not universal entitlements. Every dimension
/// must be nonzero, and Merkle proof nodes may not exceed the RFC/harness
/// maximum of 64. The harness uses the same limit object for deterministic
/// cases and randomized summaries so neither can silently widen the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HarnessLimits {
    /// Maximum input or leaf byte string length accepted by the harness.
    pub max_input_bytes: u64,
    /// Maximum leaves in a bounded Merkle inventory.
    pub max_tree_leaves: u64,
    /// Maximum nodes in one Merkle proof, at most 64.
    pub max_proof_nodes: usize,
    /// Maximum deterministic or randomized cases attributed to one tool pair.
    pub max_cases: u64,
    /// Maximum byte size of one published counterexample artifact.
    pub max_artifact_bytes: u64,
}

impl HarnessLimits {
    /// Validate that every declared bound is explicit and internally consistent.
    pub fn validate(&self) -> Result<(), HarnessError> {
        if self.max_input_bytes == 0
            || self.max_tree_leaves == 0
            || self.max_proof_nodes == 0
            || self.max_cases == 0
            || self.max_artifact_bytes == 0
        {
            return Err(puberr(HarnessErrorKind::InvalidValue, "limits.zero"));
        }
        if self.max_proof_nodes > MAX_RFC9162_PROOF_NODES {
            return Err(puberr(HarnessErrorKind::InvalidValue, "limits.proofNodes"));
        }
        Ok(())
    }

    fn input(
        &self,
        len: usize,
        oracle: OracleKind,
        field: &'static str,
    ) -> Result<(), HarnessError> {
        if len_u64(len) <= self.max_input_bytes {
            Ok(())
        } else {
            Err(err(HarnessErrorKind::ToolLimitExceeded, oracle, field))
        }
    }

    fn leaves(&self, leaves: usize, oracle: OracleKind) -> Result<(), HarnessError> {
        if len_u64(leaves) <= self.max_tree_leaves {
            Ok(())
        } else {
            Err(err(HarnessErrorKind::ToolLimitExceeded, oracle, "leaves"))
        }
    }

    fn proof(&self, nodes: usize, oracle: OracleKind) -> Result<(), HarnessError> {
        if nodes <= self.max_proof_nodes {
            Ok(())
        } else {
            Err(err(
                HarnessErrorKind::ToolLimitExceeded,
                oracle,
                "proof.length",
            ))
        }
    }
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Lengths observed by a canonical-injectivity oracle run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalOracleReport {
    /// Input bytes accepted by the decoder (or canonically produced bytes).
    pub input_bytes: usize,
    /// Production encoder output length.
    pub production_bytes: usize,
    /// Independent reference encoder output length.
    pub reference_bytes: usize,
}

/// Check Property 1 for one generated record value.
///
/// The oracle requires all of: production bytes exactly equal independent
/// reference bytes, decoding production bytes returns the source value, and
/// production re-encoding of that decoded value is byte-identical. The caller
/// owns codec selection and error mapping; panics belong to the separate
/// allocator/fuzz oracle and are not swallowed here.
pub fn try_check_generated_canonical<T, E, EP, ER>(
    value: &T,
    limits: &HarnessLimits,
    production_encode: impl Fn(&T) -> Result<Vec<u8>, EP>,
    reference_encode: impl Fn(&T) -> Result<Vec<u8>, ER>,
    decode: impl Fn(&[u8]) -> Result<T, E>,
) -> Result<CanonicalOracleReport, HarnessError>
where
    T: Eq,
{
    limits.validate()?;
    let oracle = OracleKind::CanonicalInjectivity;
    let production = production_encode(value)
        .map_err(|_| err(HarnessErrorKind::EncoderFailed, oracle, "production.encode"))?;
    limits.input(production.len(), oracle, "production.encode")?;
    let reference = reference_encode(value)
        .map_err(|_| err(HarnessErrorKind::EncoderFailed, oracle, "reference.encode"))?;
    limits.input(reference.len(), oracle, "reference.encode")?;
    if production != reference {
        return Err(err(
            HarnessErrorKind::ProductionReferenceMismatch,
            oracle,
            "production.encode",
        ));
    }
    let decoded =
        decode(&production).map_err(|_| err(HarnessErrorKind::DecodeFailed, oracle, "decode"))?;
    if decoded != *value {
        return Err(err(
            HarnessErrorKind::DecodeRecordMismatch,
            oracle,
            "decode.value",
        ));
    }
    let reencoded = production_encode(&decoded)
        .map_err(|_| err(HarnessErrorKind::EncoderFailed, oracle, "encode(decode)"))?;
    if reencoded != production {
        return Err(err(
            HarnessErrorKind::ReencodeMismatch,
            oracle,
            "encode(decode)",
        ));
    }
    Ok(CanonicalOracleReport {
        input_bytes: production.len(),
        production_bytes: production.len(),
        reference_bytes: reference.len(),
    })
}

/// Check canonical injectivity for one accepted byte string.
///
/// For accepted bytes `b`, both the production and independent reference
/// re-encodings of `decode(b)` must be exactly `b` and exactly equal to each
/// other. Rejected bytes are not evidence for this oracle; their exact-error
/// evidence belongs to the owning codec's mutation corpus.
pub fn try_check_accepted_canonical<T, E, EP, ER>(
    input: &[u8],
    limits: &HarnessLimits,
    decode: impl Fn(&[u8]) -> Result<T, E>,
    production_encode: impl Fn(&T) -> Result<Vec<u8>, EP>,
    reference_encode: impl Fn(&T) -> Result<Vec<u8>, ER>,
) -> Result<CanonicalOracleReport, HarnessError> {
    limits.validate()?;
    let oracle = OracleKind::CanonicalInjectivity;
    limits.input(input.len(), oracle, "input")?;
    let decoded =
        decode(input).map_err(|_| err(HarnessErrorKind::DecodeFailed, oracle, "decode"))?;
    let production = production_encode(&decoded)
        .map_err(|_| err(HarnessErrorKind::EncoderFailed, oracle, "production.encode"))?;
    limits.input(production.len(), oracle, "production.encode")?;
    let reference = reference_encode(&decoded)
        .map_err(|_| err(HarnessErrorKind::EncoderFailed, oracle, "reference.encode"))?;
    limits.input(reference.len(), oracle, "reference.encode")?;
    if production != reference {
        return Err(err(
            HarnessErrorKind::ProductionReferenceMismatch,
            oracle,
            "reference.encode",
        ));
    }
    if production != input {
        return Err(err(
            HarnessErrorKind::ReencodeMismatch,
            oracle,
            "encode(decode(b))",
        ));
    }
    Ok(CanonicalOracleReport {
        input_bytes: input.len(),
        production_bytes: production.len(),
        reference_bytes: reference.len(),
    })
}

/// Check a generated record using infallible production and reference encoders.
pub fn check_generated_canonical<T, E>(
    value: &T,
    limits: &HarnessLimits,
    production_encode: impl Fn(&T) -> Vec<u8>,
    reference_encode: impl Fn(&T) -> Vec<u8>,
    decode: impl Fn(&[u8]) -> Result<T, E>,
) -> Result<CanonicalOracleReport, HarnessError>
where
    T: Eq,
{
    try_check_generated_canonical(
        value,
        limits,
        |value| Ok::<_, std::convert::Infallible>(production_encode(value)),
        |value| Ok::<_, std::convert::Infallible>(reference_encode(value)),
        decode,
    )
}

/// Check accepted bytes using infallible production and reference encoders.
pub fn check_accepted_canonical<T, E>(
    input: &[u8],
    limits: &HarnessLimits,
    decode: impl Fn(&[u8]) -> Result<T, E>,
    production_encode: impl Fn(&T) -> Vec<u8>,
    reference_encode: impl Fn(&T) -> Vec<u8>,
) -> Result<CanonicalOracleReport, HarnessError> {
    try_check_accepted_canonical(
        input,
        limits,
        decode,
        |value| Ok::<_, std::convert::Infallible>(production_encode(value)),
        |value| Ok::<_, std::convert::Infallible>(reference_encode(value)),
    )
}

/// An externally measured allocation outcome for one decoder input.
///
/// `peak_allocated_bytes` is incremental heap attributed to the decode under
/// the measuring tool, excluding fixed process or harness overhead. The harness
/// checks the arithmetic oracle; it does not claim that a particular allocator
/// or platform measurement is universal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocatorObservation {
    /// Input length in bytes.
    pub input_bytes: u64,
    /// Observed peak incremental heap bytes.
    pub peak_allocated_bytes: u64,
    /// Whether the invocation panicked or otherwise unwound through the harness.
    pub panicked: bool,
}

/// The largest representable `8 × input_len` ceiling, or `None` when the
/// mathematical ceiling is above `u64::MAX` and cannot be exceeded by a `u64`
/// measurement.
pub fn allocation_ceiling(input_bytes: u64) -> Option<u64> {
    input_bytes.checked_mul(ALLOCATOR_RATIO)
}

/// Validate one bounded-allocation observation.
pub fn check_allocator_observation(
    observation: &AllocatorObservation,
    limits: &HarnessLimits,
) -> Result<(), HarnessError> {
    limits.validate()?;
    let oracle = OracleKind::BoundedAllocation;
    if observation.input_bytes > limits.max_input_bytes {
        return Err(err(HarnessErrorKind::ToolLimitExceeded, oracle, "input"));
    }
    if observation.panicked {
        return Err(err(HarnessErrorKind::PanicObserved, oracle, "panic"));
    }
    if let Some(ceiling) = allocation_ceiling(observation.input_bytes) {
        if observation.peak_allocated_bytes > ceiling {
            return Err(err(
                HarnessErrorKind::AllocationLimitExceeded,
                oracle,
                "peakAllocatedBytes",
            ));
        }
    }
    Ok(())
}

fn oracle_hash(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    oracle: OracleKind,
) -> Result<Vec<u8>, HarnessError> {
    let digest = hasher
        .hash(alg, bytes)
        .ok_or_else(|| err(HarnessErrorKind::NotEnabled, oracle, "hash"))?;
    if digest.len() == alg.width() {
        Ok(digest)
    } else {
        Err(err(HarnessErrorKind::HashLength, oracle, "hash"))
    }
}

fn leaf_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaf: &[u8],
    oracle: OracleKind,
) -> Result<Vec<u8>, HarnessError> {
    oracle_hash(hasher, alg, &[&[LEAF_PREFIX][..], leaf].concat(), oracle)
}

fn node_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    left: &[u8],
    right: &[u8],
    oracle: OracleKind,
) -> Result<Vec<u8>, HarnessError> {
    oracle_hash(
        hasher,
        alg,
        &[&[NODE_PREFIX][..], left, right].concat(),
        oracle,
    )
}

fn split_point(n: usize) -> usize {
    let mut k: usize = 1;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

fn split_point_u64(n: u64) -> u64 {
    let mut k: u64 = 1;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

fn prepare_leaf_hashes(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    prefix: usize,
    limits: &HarnessLimits,
    oracle: OracleKind,
) -> Result<Vec<Vec<u8>>, HarnessError> {
    limits.leaves(leaves.len(), oracle)?;
    let mut out = Vec::with_capacity(prefix);
    for leaf in leaves {
        limits.input(leaf.len(), oracle, "leaf")?;
    }
    for leaf in leaves.iter().take(prefix) {
        out.push(leaf_digest(hasher, alg, leaf, oracle)?);
    }
    Ok(out)
}

fn prefix_len(size: u64, total: usize, oracle: OracleKind) -> Result<usize, HarnessError> {
    let size_usize =
        usize::try_from(size).map_err(|_| err(HarnessErrorKind::InvalidValue, oracle, "size"))?;
    if size_usize <= total {
        Ok(size_usize)
    } else {
        Err(err(HarnessErrorKind::InvalidValue, oracle, "size"))
    }
}

fn mth(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    oracle: OracleKind,
) -> Result<Vec<u8>, HarnessError> {
    match leaves.len() {
        0 => oracle_hash(hasher, alg, &[], oracle),
        1 => leaves
            .first()
            .cloned()
            .ok_or_else(|| err(HarnessErrorKind::InvalidValue, oracle, "leaf")),
        n => {
            let k = split_point(n);
            let (left, right) = leaves.split_at(k);
            let left_hash = mth(hasher, alg, left, oracle)?;
            let right_hash = mth(hasher, alg, right, oracle)?;
            node_digest(hasher, alg, &left_hash, &right_hash, oracle)
        }
    }
}

fn inclusion_path_reference(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    index: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), HarnessError> {
    let oracle = OracleKind::MerkleInclusionPath;
    if leaves.len() <= 1 {
        return Ok(());
    }
    let k = split_point(leaves.len());
    let (left, right) = leaves.split_at(k);
    if index < k {
        inclusion_path_reference(hasher, alg, left, index, out)?;
        out.push(mth(hasher, alg, right, oracle)?);
    } else {
        inclusion_path_reference(hasher, alg, right, index.saturating_sub(k), out)?;
        out.push(mth(hasher, alg, left, oracle)?);
    }
    Ok(())
}

fn consistency_path_reference(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    old_size: usize,
    complete: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), HarnessError> {
    let oracle = OracleKind::MerkleConsistencyPath;
    let n = leaves.len();
    if old_size == n {
        if !complete {
            out.push(mth(hasher, alg, leaves, oracle)?);
        }
        return Ok(());
    }
    if old_size == 0 || old_size > n || n <= 1 {
        return Ok(());
    }
    let k = split_point(n);
    let (left, right) = leaves.split_at(k);
    if old_size <= k {
        consistency_path_reference(hasher, alg, left, old_size, complete, out)?;
        out.push(mth(hasher, alg, right, oracle)?);
    } else {
        consistency_path_reference(hasher, alg, right, old_size.saturating_sub(k), false, out)?;
        out.push(mth(hasher, alg, left, oracle)?);
    }
    Ok(())
}

fn validate_digest_widths(
    alg: HashAlg,
    proof: &[Vec<u8>],
    oracle: OracleKind,
) -> Result<(), HarnessError> {
    if proof.iter().any(|digest| digest.len() != alg.width()) {
        Err(err(HarnessErrorKind::HashLength, oracle, "proof.digest"))
    } else {
        Ok(())
    }
}

/// Generated inclusion-path oracle output for one leaf and tree size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionOracle {
    /// Root of the first `size` leaves.
    pub root: Vec<u8>,
    /// RFC 9162 audit path in leaf-to-root order.
    pub proof: Vec<Vec<u8>>,
}

/// Generated consistency-path oracle output for two tree sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyOracle {
    /// Root of the old prefix.
    pub old_root: Vec<u8>,
    /// Root of the new prefix.
    pub new_root: Vec<u8>,
    /// RFC 9162 consistency proof.
    pub proof: Vec<Vec<u8>>,
}

fn merkle_prefix(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    size: u64,
    limits: &HarnessLimits,
    oracle: OracleKind,
) -> Result<Vec<Vec<u8>>, HarnessError> {
    limits.validate()?;
    let n = prefix_len(size, leaves.len(), oracle)?;
    prepare_leaf_hashes(hasher, alg, leaves, n, limits, oracle)
}

/// Compute the RFC 9162 root of the first `size` leaves. Size zero is the
/// hash of the empty byte string.
pub fn merkle_root_oracle(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    size: u64,
    limits: &HarnessLimits,
) -> Result<Vec<u8>, HarnessError> {
    let oracle = OracleKind::MerkleInclusionPath;
    let leaf_hashes = merkle_prefix(hasher, alg, leaves, size, limits, oracle)?;
    mth(hasher, alg, &leaf_hashes, oracle)
}

/// Generate the bounded RFC 9162 inclusion-path oracle for `index` in `size`.
pub fn inclusion_oracle(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    index: u64,
    size: u64,
    limits: &HarnessLimits,
) -> Result<InclusionOracle, HarnessError> {
    let oracle = OracleKind::MerkleInclusionPath;
    if index >= size {
        return Err(err(HarnessErrorKind::IndexOutOfRange, oracle, "index"));
    }
    let leaf_hashes = merkle_prefix(hasher, alg, leaves, size, limits, oracle)?;
    let root = mth(hasher, alg, &leaf_hashes, oracle)?;
    let index_usize = usize::try_from(index)
        .map_err(|_| err(HarnessErrorKind::IndexOutOfRange, oracle, "index"))?;
    let mut proof = Vec::new();
    inclusion_path_reference(hasher, alg, &leaf_hashes, index_usize, &mut proof)?;
    limits.proof(proof.len(), oracle)?;
    validate_digest_widths(alg, &proof, oracle)?;
    Ok(InclusionOracle { root, proof })
}

/// Generate the bounded RFC 9162 consistency-path oracle from `old_size` to `new_size`.
pub fn consistency_oracle(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    old_size: u64,
    new_size: u64,
    limits: &HarnessLimits,
) -> Result<ConsistencyOracle, HarnessError> {
    let oracle = OracleKind::MerkleConsistencyPath;
    if old_size == 0 {
        return Err(err(HarnessErrorKind::InvalidValue, oracle, "oldSize"));
    }
    if old_size > new_size {
        return Err(err(HarnessErrorKind::MonotonicityViolation, oracle, "size"));
    }
    let leaf_hashes = merkle_prefix(hasher, alg, leaves, new_size, limits, oracle)?;
    let old_n = prefix_len(old_size, leaf_hashes.len(), oracle)?;
    let old_root = mth(hasher, alg, leaf_hashes.get(..old_n).unwrap_or(&[]), oracle)?;
    let new_root = mth(hasher, alg, &leaf_hashes, oracle)?;
    let mut proof = Vec::new();
    if old_n < leaf_hashes.len() {
        consistency_path_reference(hasher, alg, &leaf_hashes, old_n, true, &mut proof)?;
    }
    limits.proof(proof.len(), oracle)?;
    validate_digest_widths(alg, &proof, oracle)?;
    Ok(ConsistencyOracle {
        old_root,
        new_root,
        proof,
    })
}

/// Input to standalone inclusion-path verification.
#[derive(Debug, Clone, Copy)]
pub struct InclusionProofInput<'a> {
    /// Leaf hash `H(0x00 || leaf)`.
    pub leaf_hash: &'a [u8],
    /// Leaf index.
    pub index: u64,
    /// Tree size.
    pub size: u64,
    /// Audit path in leaf-to-root order.
    pub proof: &'a [Vec<u8>],
    /// Expected root.
    pub root: &'a [u8],
}

fn fold_inclusion(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaf_hash: &[u8],
    index: u64,
    size: u64,
    proof: &[Vec<u8>],
) -> Result<Vec<u8>, HarnessError> {
    let oracle = OracleKind::MerkleInclusionPath;
    if size == 1 {
        return if proof.is_empty() {
            Ok(leaf_hash.to_vec())
        } else {
            Err(err(
                HarnessErrorKind::WrongProofLength,
                oracle,
                "path.length",
            ))
        };
    }
    let (sibling, subproof) = proof
        .split_last()
        .ok_or_else(|| err(HarnessErrorKind::WrongProofLength, oracle, "path.length"))?;
    let k = split_point_u64(size);
    if index < k {
        let left = fold_inclusion(hasher, alg, leaf_hash, index, k, subproof)?;
        node_digest(hasher, alg, &left, sibling, oracle)
    } else {
        let right = fold_inclusion(
            hasher,
            alg,
            leaf_hash,
            index.saturating_sub(k),
            size.saturating_sub(k),
            subproof,
        )?;
        node_digest(hasher, alg, sibling, &right, oracle)
    }
}

/// Verify an inclusion path using the recursive inverse of the RFC 9162
/// generation oracle. This is intentionally a different control flow from the
/// iterative production verifier used by proof consumers.
pub fn verify_inclusion_oracle(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    input: InclusionProofInput<'_>,
    limits: &HarnessLimits,
) -> Result<(), HarnessError> {
    limits.validate()?;
    let oracle = OracleKind::MerkleInclusionPath;
    if input.index >= input.size {
        return Err(err(HarnessErrorKind::IndexOutOfRange, oracle, "index"));
    }
    if input.size > limits.max_tree_leaves {
        return Err(err(HarnessErrorKind::ToolLimitExceeded, oracle, "size"));
    }
    limits.proof(input.proof.len(), oracle)?;
    validate_digest_widths(alg, input.proof, oracle)?;
    if input.leaf_hash.len() != alg.width() || input.root.len() != alg.width() {
        return Err(err(HarnessErrorKind::HashLength, oracle, "digest"));
    }
    let recomputed = fold_inclusion(
        hasher,
        alg,
        input.leaf_hash,
        input.index,
        input.size,
        input.proof,
    )?;
    if recomputed == input.root {
        Ok(())
    } else {
        Err(err(HarnessErrorKind::RootMismatch, oracle, "root"))
    }
}

/// Input to standalone consistency-path verification.
#[derive(Debug, Clone, Copy)]
pub struct ConsistencyProofInput<'a> {
    /// Old tree size.
    pub old_size: u64,
    /// New tree size.
    pub new_size: u64,
    /// Expected old root.
    pub old_root: &'a [u8],
    /// Expected new root.
    pub new_root: &'a [u8],
    /// RFC 9162 consistency proof.
    pub proof: &'a [Vec<u8>],
}

/// Verify a consistency path using the RFC 9162 endpoint algebra.
pub fn verify_consistency_oracle(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    input: ConsistencyProofInput<'_>,
    limits: &HarnessLimits,
) -> Result<(), HarnessError> {
    limits.validate()?;
    let oracle = OracleKind::MerkleConsistencyPath;
    if input.old_size == 0 {
        return Err(err(HarnessErrorKind::InvalidValue, oracle, "oldSize"));
    }
    if input.old_size > input.new_size {
        return Err(err(HarnessErrorKind::MonotonicityViolation, oracle, "size"));
    }
    if input.new_size > limits.max_tree_leaves {
        return Err(err(HarnessErrorKind::ToolLimitExceeded, oracle, "size"));
    }
    limits.proof(input.proof.len(), oracle)?;
    validate_digest_widths(alg, input.proof, oracle)?;
    if input.old_root.len() != alg.width() || input.new_root.len() != alg.width() {
        return Err(err(HarnessErrorKind::HashLength, oracle, "digest"));
    }
    if input.old_size == input.new_size {
        if !input.proof.is_empty() {
            return Err(err(
                HarnessErrorKind::WrongProofLength,
                oracle,
                "path.length",
            ));
        }
        return if input.old_root == input.new_root {
            Ok(())
        } else {
            Err(err(HarnessErrorKind::RootMismatch, oracle, "root"))
        };
    }

    let mut path: Vec<&[u8]> = Vec::with_capacity(input.proof.len().saturating_add(1));
    if input.old_size.is_power_of_two() {
        path.push(input.old_root);
    }
    path.extend(input.proof.iter().map(Vec::as_slice));
    let mut f = input.old_size.saturating_sub(1);
    let mut s = input.new_size.saturating_sub(1);
    while !f.is_multiple_of(2) {
        f >>= 1;
        s >>= 1;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(err(
            HarnessErrorKind::WrongProofLength,
            oracle,
            "path.length",
        ));
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for node in rest {
        if s == 0 {
            return Err(err(
                HarnessErrorKind::WrongProofLength,
                oracle,
                "path.length",
            ));
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_digest(hasher, alg, node, &fr, oracle)?;
            sr = node_digest(hasher, alg, node, &sr, oracle)?;
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_digest(hasher, alg, &sr, node, oracle)?;
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(err(
            HarnessErrorKind::WrongProofLength,
            oracle,
            "path.length",
        ));
    }
    if fr == input.old_root && sr == input.new_root {
        Ok(())
    } else {
        Err(err(HarnessErrorKind::RootMismatch, oracle, "root"))
    }
}

/// Candidate inclusion proof/root supplied by a production implementation.
#[derive(Debug, Clone, Copy)]
pub struct InclusionCandidate<'a> {
    /// Candidate audit path.
    pub proof: &'a [Vec<u8>],
    /// Candidate root.
    pub root: &'a [u8],
}

/// Candidate consistency proof/roots supplied by a production implementation.
#[derive(Debug, Clone, Copy)]
pub struct ConsistencyCandidate<'a> {
    /// Candidate consistency proof.
    pub proof: &'a [Vec<u8>],
    /// Candidate old root.
    pub old_root: &'a [u8],
    /// Candidate new root.
    pub new_root: &'a [u8],
}

/// Compare production inclusion output with the independently generated oracle,
/// then verify the candidate path against the candidate root.
pub fn check_inclusion_candidate(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    index: u64,
    size: u64,
    candidate: InclusionCandidate<'_>,
    limits: &HarnessLimits,
) -> Result<(), HarnessError> {
    let expected = inclusion_oracle(hasher, alg, leaves, index, size, limits)?;
    let oracle = OracleKind::MerkleInclusionPath;
    if candidate.root != expected.root {
        return Err(err(HarnessErrorKind::RootMismatch, oracle, "root"));
    }
    if candidate.proof != expected.proof {
        return Err(err(HarnessErrorKind::PathMismatch, oracle, "path"));
    }
    let index_usize = usize::try_from(index)
        .map_err(|_| err(HarnessErrorKind::IndexOutOfRange, oracle, "index"))?;
    let leaf = leaves
        .get(index_usize)
        .ok_or_else(|| err(HarnessErrorKind::IndexOutOfRange, oracle, "index"))?;
    let leaf_hash = leaf_digest(hasher, alg, leaf, oracle)?;
    verify_inclusion_oracle(
        hasher,
        alg,
        InclusionProofInput {
            leaf_hash: &leaf_hash,
            index,
            size,
            proof: candidate.proof,
            root: candidate.root,
        },
        limits,
    )
}

/// Compare production consistency output with the independently generated
/// oracle, then verify the candidate path against the candidate roots.
pub fn check_consistency_candidate(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaves: &[Vec<u8>],
    old_size: u64,
    new_size: u64,
    candidate: ConsistencyCandidate<'_>,
    limits: &HarnessLimits,
) -> Result<(), HarnessError> {
    let expected = consistency_oracle(hasher, alg, leaves, old_size, new_size, limits)?;
    let oracle = OracleKind::MerkleConsistencyPath;
    if candidate.old_root != expected.old_root || candidate.new_root != expected.new_root {
        return Err(err(HarnessErrorKind::RootMismatch, oracle, "root"));
    }
    if candidate.proof != expected.proof {
        return Err(err(HarnessErrorKind::PathMismatch, oracle, "path"));
    }
    verify_consistency_oracle(
        hasher,
        alg,
        ConsistencyProofInput {
            old_size,
            new_size,
            old_root: candidate.old_root,
            new_root: candidate.new_root,
            proof: candidate.proof,
        },
        limits,
    )
}

/// Byte length of a full immutable 256-hash tile for `alg`.
pub fn full_tile_bytes(alg: HashAlg) -> usize {
    MERKLE_TILE_HASHES.saturating_mul(alg.width())
}

/// Validate the geometry of one full native Merkle tile. The SHA-384 case is
/// the requirement-9.4 pinned value of 12,288 bytes.
pub fn validate_full_tile(alg: HashAlg, hashes: usize, bytes: usize) -> Result<(), HarnessError> {
    let oracle = OracleKind::MerkleInclusionPath;
    if hashes != MERKLE_TILE_HASHES {
        return Err(err(HarnessErrorKind::InvalidValue, oracle, "tile.hashes"));
    }
    if bytes == full_tile_bytes(alg) {
        Ok(())
    } else {
        Err(err(HarnessErrorKind::Malformed, oracle, "tile.bytes"))
    }
}

fn valid_text(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && b != b'\x7f')
}

fn valid_hex(text: &str, exact_len: usize) -> bool {
    text.len() == exact_len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_pin(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && valid_hex(text, text.len())
}

/// Exact independent tool identity and implementation pin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ToolPin {
    /// Stable tool identifier used by limit and run rows.
    pub id: String,
    /// Implementation identity (for example source package or harness binary).
    pub implementation: String,
    /// Exact tool version.
    pub version: String,
    /// Lowercase hexadecimal implementation pin: 40-byte Git or 64-byte SHA-256 hex.
    pub implementation_pin: String,
}

fn validate_tool(tool: &ToolPin) -> Result<(), HarnessError> {
    if !valid_text(&tool.id, MAX_PUBLICATION_ID_BYTES)
        || !valid_text(&tool.implementation, MAX_ARTIFACT_REF_BYTES)
        || !valid_text(&tool.version, MAX_PUBLICATION_ID_BYTES)
    {
        return Err(puberr(HarnessErrorKind::Malformed, "tool.text"));
    }
    if !valid_pin(&tool.implementation_pin) {
        return Err(puberr(HarnessErrorKind::Malformed, "tool.pin"));
    }
    Ok(())
}

/// Declared finite limits for one `(tool, oracle)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolLimit {
    /// Tool identifier in the tool-pin inventory.
    pub tool_id: String,
    /// Oracle family limited by this row.
    pub oracle: OracleKind,
    /// Exact finite limits.
    pub limits: HarnessLimits,
}

/// Hash-pinned artifact reference. Artifact bytes are not embedded in the
/// publication; the byte length is carried only so tool limits are checkable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArtifactRef {
    /// Stable artifact path or locator.
    pub artifact: String,
    /// Lowercase SHA-256 hexadecimal of the artifact.
    pub sha256: String,
    /// Exact artifact byte length.
    pub bytes: u64,
}

fn validate_artifact(artifact: &ArtifactRef) -> Result<(), HarnessError> {
    if !valid_text(&artifact.artifact, MAX_ARTIFACT_REF_BYTES) {
        return Err(puberr(HarnessErrorKind::Malformed, "artifact.path"));
    }
    if !valid_hex(&artifact.sha256, 64) {
        return Err(puberr(HarnessErrorKind::Malformed, "artifact.sha256"));
    }
    Ok(())
}

/// Outcome of one deterministic oracle case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleOutcome {
    /// Positive oracle pass.
    PositivePass,
    /// Intended mutant or negative case failed with the expected refusal.
    ExpectedRefusal,
}

/// One deterministic positive or intended-negative oracle case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleCaseResult {
    /// Stable case identifier.
    pub case_id: String,
    /// Tool that produced the case evidence.
    pub tool_id: String,
    /// Oracle family.
    pub oracle: OracleKind,
    /// Positive or intended-negative outcome.
    pub outcome: OracleOutcome,
    /// Expected refusal kind for a negative case; absent for a positive pass.
    pub expected_error: Option<HarnessErrorKind>,
}

/// A separately published counterexample witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterexampleWitness {
    /// Stable witness identifier.
    pub witness_id: String,
    /// Oracle family contradicted by the witness.
    pub oracle: OracleKind,
    /// Hash-pinned minimized or explicitly unminimized input artifact.
    pub artifact: ArtifactRef,
    /// Whether minimization completed under the declared tool limits.
    pub minimized: bool,
    /// Failure class the witness is expected to reproduce.
    pub expected_error: HarnessErrorKind,
}

/// Terminal state of one randomized run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RandomizedRunOutcome {
    /// Every declared case completed without a counterexample.
    CompletedPass,
    /// A counterexample was found and is published separately.
    CounterexampleFound,
    /// The tool stopped at its declared limit before completing the declared cases.
    Inconclusive,
}

/// Randomized-run metadata. This type deliberately has no counterexample byte
/// or tool-limit fields: those are separate publication collections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RandomizedRunSummary {
    /// Stable run identifier.
    pub run_id: String,
    /// Tool identifier in the tool-pin inventory.
    pub tool_id: String,
    /// Oracle family exercised.
    pub oracle: OracleKind,
    /// Exact seed or driver initialization value.
    pub seed: u64,
    /// Declared case budget.
    pub cases: u64,
    /// Cases actually completed before pass, failure, or the tool limit.
    pub completed_cases: u64,
    /// Terminal outcome.
    pub outcome: RandomizedRunOutcome,
    /// Identifier of the separately published witness for `CounterexampleFound`.
    pub counterexample: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LimitKey {
    tool_id: String,
    oracle: OracleKind,
}

/// A compiled closed harness publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessPublication {
    schema_version: String,
    tools: BTreeMap<String, ToolPin>,
    limits: BTreeMap<LimitKey, HarnessLimits>,
    oracle_results: BTreeMap<String, OracleCaseResult>,
    counterexamples: BTreeMap<String, CounterexampleWitness>,
    randomized_runs: BTreeMap<String, RandomizedRunSummary>,
}

impl HarnessPublication {
    /// Published schema version.
    pub fn schema_version(&self) -> &str {
        &self.schema_version
    }

    /// Number of pinned tools.
    pub fn tool_count(&self) -> usize {
        self.tools.len()
    }

    /// Exact pinned-tool lookup.
    pub fn tool(&self, tool_id: &str) -> Option<&ToolPin> {
        self.tools.get(tool_id)
    }

    /// Stable iteration over pinned tools, ordered by tool ID.
    pub fn tools(&self) -> impl Iterator<Item = &ToolPin> {
        self.tools.values()
    }

    /// Exact tool/oracle finite-limit lookup.
    pub fn limit(&self, tool_id: &str, oracle: OracleKind) -> Option<&HarnessLimits> {
        self.limits.get(&limit_key(tool_id, oracle))
    }

    /// Stable iteration over limits, ordered by tool ID and oracle.
    pub fn limits(&self) -> impl Iterator<Item = (&str, OracleKind, &HarnessLimits)> {
        self.limits
            .iter()
            .map(|(key, limits)| (key.tool_id.as_str(), key.oracle, limits))
    }

    /// Number of tool/oracle limit rows.
    pub fn limit_count(&self) -> usize {
        self.limits.len()
    }

    /// Number of deterministic oracle cases.
    pub fn oracle_case_count(&self) -> usize {
        self.oracle_results.len()
    }

    /// Number of separately published counterexample witnesses.
    pub fn counterexample_count(&self) -> usize {
        self.counterexamples.len()
    }

    /// Number of randomized-run summaries.
    pub fn randomized_run_count(&self) -> usize {
        self.randomized_runs.len()
    }

    /// Exact deterministic-case lookup.
    pub fn oracle_case(&self, case_id: &str) -> Option<&OracleCaseResult> {
        self.oracle_results.get(case_id)
    }

    /// Exact counterexample lookup.
    pub fn counterexample(&self, witness_id: &str) -> Option<&CounterexampleWitness> {
        self.counterexamples.get(witness_id)
    }

    /// Exact randomized-run lookup.
    pub fn randomized_run(&self, run_id: &str) -> Option<&RandomizedRunSummary> {
        self.randomized_runs.get(run_id)
    }

    /// Stable iteration over deterministic results, ordered by case ID.
    pub fn oracle_cases(&self) -> impl Iterator<Item = &OracleCaseResult> {
        self.oracle_results.values()
    }

    /// Stable iteration over counterexamples, ordered by witness ID.
    pub fn counterexamples(&self) -> impl Iterator<Item = &CounterexampleWitness> {
        self.counterexamples.values()
    }

    /// Stable iteration over randomized runs, ordered by run ID.
    pub fn randomized_runs(&self) -> impl Iterator<Item = &RandomizedRunSummary> {
        self.randomized_runs.values()
    }
}

fn error_allowed(oracle: OracleKind, error: HarnessErrorKind) -> bool {
    use HarnessErrorKind as E;
    match oracle {
        OracleKind::CanonicalInjectivity => matches!(
            error,
            E::ToolLimitExceeded
                | E::InvalidValue
                | E::ProductionReferenceMismatch
                | E::DecodeFailed
                | E::EncoderFailed
                | E::DecodeRecordMismatch
                | E::ReencodeMismatch
        ),
        OracleKind::BoundedAllocation => matches!(
            error,
            E::InvalidValue | E::ToolLimitExceeded | E::AllocationLimitExceeded | E::PanicObserved
        ),
        OracleKind::MerkleInclusionPath => matches!(
            error,
            E::NotEnabled
                | E::ToolLimitExceeded
                | E::InvalidValue
                | E::IndexOutOfRange
                | E::HashLength
                | E::WrongProofLength
                | E::RootMismatch
                | E::PathMismatch
        ),
        OracleKind::MerkleConsistencyPath => matches!(
            error,
            E::NotEnabled
                | E::ToolLimitExceeded
                | E::InvalidValue
                | E::MonotonicityViolation
                | E::HashLength
                | E::WrongProofLength
                | E::RootMismatch
                | E::PathMismatch
        ),
    }
}

// A property counterexample must contradict the oracle, rather than merely
// exhaust a configured bound, supply invalid endpoints, or disable a hasher.
fn counterexample_error_allowed(oracle: OracleKind, error: HarnessErrorKind) -> bool {
    error_allowed(oracle, error)
        && !matches!(
            error,
            HarnessErrorKind::InvalidValue
                | HarnessErrorKind::ToolLimitExceeded
                | HarnessErrorKind::NotEnabled
                | HarnessErrorKind::IndexOutOfRange
                | HarnessErrorKind::MonotonicityViolation
        )
}

fn valid_id(id: &str, field: &'static str) -> Result<(), HarnessError> {
    if valid_text(id, MAX_PUBLICATION_ID_BYTES) {
        Ok(())
    } else {
        Err(puberr(HarnessErrorKind::Malformed, field))
    }
}

fn limit_key(tool_id: &str, oracle: OracleKind) -> LimitKey {
    LimitKey {
        tool_id: tool_id.to_string(),
        oracle,
    }
}

fn duplicate(field: &'static str) -> HarnessError {
    puberr(HarnessErrorKind::RegistryIncomplete, field)
}

/// Compile a closed harness publication. Compilation proves internal closure
/// and separation only; it does not upgrade finite runs to universal proof.
pub fn compile_harness_publication(
    schema_version: &str,
    tools: &[ToolPin],
    tool_limits: &[ToolLimit],
    oracle_results: &[OracleCaseResult],
    counterexamples: &[CounterexampleWitness],
    randomized_runs: &[RandomizedRunSummary],
) -> Result<HarnessPublication, HarnessError> {
    if schema_version != HARNESS_SCHEMA_VERSION {
        return Err(puberr(
            HarnessErrorKind::RegistryIncomplete,
            "schemaVersion",
        ));
    }
    if oracle_results.is_empty() {
        return Err(puberr(HarnessErrorKind::Incomplete, "oracleResults"));
    }
    if !oracle_results
        .iter()
        .any(|case| case.outcome == OracleOutcome::PositivePass)
    {
        return Err(puberr(
            HarnessErrorKind::Incomplete,
            "oracleResults.positive",
        ));
    }

    let mut tools_map = BTreeMap::new();
    for tool in tools {
        validate_tool(tool)?;
        if tools_map.insert(tool.id.clone(), tool.clone()).is_some() {
            return Err(duplicate("tool.duplicate"));
        }
    }

    let mut limits_map = BTreeMap::new();
    for row in tool_limits {
        valid_id(&row.tool_id, "toolLimit.tool")?;
        row.limits.validate()?;
        if !tools_map.contains_key(&row.tool_id) {
            return Err(puberr(
                HarnessErrorKind::RegistryIncomplete,
                "toolLimit.orphanTool",
            ));
        }
        let key = limit_key(&row.tool_id, row.oracle);
        if limits_map.insert(key, row.limits).is_some() {
            return Err(duplicate("toolLimit.duplicate"));
        }
    }

    let mut results_map = BTreeMap::new();
    let mut case_counts: BTreeMap<LimitKey, u64> = BTreeMap::new();
    for case in oracle_results {
        valid_id(&case.case_id, "case.id")?;
        valid_id(&case.tool_id, "case.tool")?;
        let key = limit_key(&case.tool_id, case.oracle);
        let Some(limits) = limits_map.get(&key) else {
            return Err(puberr(HarnessErrorKind::Incomplete, "case.toolLimit"));
        };
        let count = case_counts.entry(key).or_insert(0);
        *count = count
            .checked_add(1)
            .ok_or_else(|| puberr(HarnessErrorKind::ToolLimitExceeded, "case.count"))?;
        if *count > limits.max_cases {
            return Err(puberr(HarnessErrorKind::ToolLimitExceeded, "case.count"));
        }
        match case.outcome {
            OracleOutcome::PositivePass if case.expected_error.is_some() => {
                return Err(puberr(HarnessErrorKind::InvalidValue, "case.passError"));
            }
            OracleOutcome::ExpectedRefusal if case.expected_error.is_none() => {
                return Err(puberr(HarnessErrorKind::Incomplete, "case.expectedError"));
            }
            _ => {}
        }
        if let Some(error) = case.expected_error {
            if !error_allowed(case.oracle, error) {
                return Err(puberr(
                    HarnessErrorKind::InvalidValue,
                    "case.expectedErrorOracle",
                ));
            }
        }
        if results_map
            .insert(case.case_id.clone(), case.clone())
            .is_some()
        {
            return Err(duplicate("case.duplicate"));
        }
    }

    let mut witnesses_map = BTreeMap::new();
    for witness in counterexamples {
        valid_id(&witness.witness_id, "witness.id")?;
        validate_artifact(&witness.artifact)?;
        if !counterexample_error_allowed(witness.oracle, witness.expected_error) {
            return Err(puberr(
                HarnessErrorKind::InvalidValue,
                "witness.expectedErrorOracle",
            ));
        }
        if witnesses_map
            .insert(witness.witness_id.clone(), witness.clone())
            .is_some()
        {
            return Err(duplicate("witness.duplicate"));
        }
    }

    let mut runs_map = BTreeMap::new();
    let mut referenced_witnesses = BTreeSet::new();
    for run in randomized_runs {
        valid_id(&run.run_id, "run.id")?;
        valid_id(&run.tool_id, "run.tool")?;
        if run.cases == 0 {
            return Err(puberr(HarnessErrorKind::InvalidValue, "run.cases"));
        }
        if run.completed_cases > run.cases {
            return Err(puberr(HarnessErrorKind::InvalidValue, "run.completedCases"));
        }
        let key = limit_key(&run.tool_id, run.oracle);
        let Some(limits) = limits_map.get(&key) else {
            return Err(puberr(HarnessErrorKind::Incomplete, "run.toolLimit"));
        };
        let count = case_counts.entry(key).or_insert(0);
        *count = count
            .checked_add(run.cases)
            .ok_or_else(|| puberr(HarnessErrorKind::ToolLimitExceeded, "run.cases"))?;
        if *count > limits.max_cases {
            return Err(puberr(HarnessErrorKind::ToolLimitExceeded, "run.cases"));
        }
        match run.outcome {
            RandomizedRunOutcome::CompletedPass => {
                if run.completed_cases != run.cases || run.counterexample.is_some() {
                    return Err(puberr(HarnessErrorKind::InvalidValue, "run.pass"));
                }
            }
            RandomizedRunOutcome::Inconclusive => {
                if run.completed_cases >= run.cases || run.counterexample.is_some() {
                    return Err(puberr(HarnessErrorKind::InvalidValue, "run.inconclusive"));
                }
            }
            RandomizedRunOutcome::CounterexampleFound => {
                let Some(witness_id) = run.counterexample.as_deref() else {
                    return Err(puberr(HarnessErrorKind::Incomplete, "run.counterexample"));
                };
                let Some(witness) = witnesses_map.get(witness_id) else {
                    return Err(puberr(
                        HarnessErrorKind::Incomplete,
                        "run.counterexampleMissing",
                    ));
                };
                if witness.oracle != run.oracle {
                    return Err(puberr(
                        HarnessErrorKind::ScopeMismatch,
                        "run.counterexampleOracle",
                    ));
                }
                if witness.artifact.bytes > limits.max_artifact_bytes {
                    return Err(puberr(
                        HarnessErrorKind::ToolLimitExceeded,
                        "witness.artifactBytes",
                    ));
                }
                if !referenced_witnesses.insert(witness_id.to_string()) {
                    return Err(puberr(HarnessErrorKind::InvalidValue, "witness.reused"));
                }
            }
        }
        if runs_map.insert(run.run_id.clone(), run.clone()).is_some() {
            return Err(duplicate("run.duplicate"));
        }
    }

    if referenced_witnesses.len() != witnesses_map.len() {
        return Err(puberr(
            HarnessErrorKind::UnusedInput,
            "witness.unreferenced",
        ));
    }

    Ok(HarnessPublication {
        schema_version: schema_version.to_string(),
        tools: tools_map,
        limits: limits_map,
        oracle_results: results_map,
        counterexamples: witnesses_map,
        randomized_runs: runs_map,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::digest;
    use std::cell::Cell;

    // Feature: m4-server-core, Property AT-13: bounded canonical/allocator and Merkle proof oracles

    #[derive(Debug)]
    struct TestHasher;

    impl NativeHasher for TestHasher {
        fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
            let algorithm = match alg {
                HashAlg::Sha384 => &digest::SHA384,
                HashAlg::Sha512 => &digest::SHA512,
            };
            Some(digest::digest(algorithm, bytes).as_ref().to_vec())
        }
    }

    fn limits() -> HarnessLimits {
        HarnessLimits {
            max_input_bytes: 4096,
            max_tree_leaves: 1024,
            max_proof_nodes: MAX_RFC9162_PROOF_NODES,
            max_cases: 128,
            max_artifact_bytes: 8192,
        }
    }

    fn toy_encode(value: &(u8, u8)) -> Vec<u8> {
        vec![value.0, value.1]
    }

    fn toy_decode(bytes: &[u8]) -> Result<(u8, u8), ()> {
        if bytes.len() == 2 && bytes[1] == bytes[0].wrapping_add(1) {
            Ok((bytes[0], bytes[1]))
        } else {
            Err(())
        }
    }

    #[test]
    fn at13_canonical_injectivity_oracle_accepts_generated_and_accepted_positive_cases() {
        let report =
            check_generated_canonical(&(7, 8), &limits(), toy_encode, toy_encode, toy_decode)
                .unwrap();
        assert_eq!(report.input_bytes, 2);
        let accepted =
            check_accepted_canonical(&[7, 8], &limits(), toy_decode, toy_encode, toy_encode)
                .unwrap();
        assert_eq!(accepted.input_bytes, 2);
    }

    #[test]
    fn at13_canonical_injectivity_oracle_rejects_production_reference_mismatch() {
        let bad_reference = |value: &(u8, u8)| {
            let mut out = toy_encode(value);
            out.push(0);
            out
        };
        let error =
            check_generated_canonical(&(7, 8), &limits(), toy_encode, bad_reference, toy_decode)
                .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ProductionReferenceMismatch);
        assert_eq!(error.oracle, Some(OracleKind::CanonicalInjectivity));
    }

    #[test]
    fn at13_fallible_canonical_encoders_report_each_failure_stage() {
        let production_error = try_check_generated_canonical(
            &(7, 8),
            &limits(),
            |_value| Err::<Vec<u8>, _>("production"),
            |value| Ok::<_, &str>(toy_encode(value)),
            toy_decode,
        )
        .unwrap_err();
        assert_eq!(production_error.kind, HarnessErrorKind::EncoderFailed);
        assert_eq!(production_error.field, "production.encode");

        let reference_error = try_check_generated_canonical(
            &(7, 8),
            &limits(),
            |value| Ok::<_, &str>(toy_encode(value)),
            |_value| Err::<Vec<u8>, _>("reference"),
            toy_decode,
        )
        .unwrap_err();
        assert_eq!(reference_error.kind, HarnessErrorKind::EncoderFailed);
        assert_eq!(reference_error.field, "reference.encode");

        let calls = Cell::new(0);
        let reencode_error = try_check_generated_canonical(
            &(7, 8),
            &limits(),
            |value| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Ok::<_, &str>(toy_encode(value))
                } else {
                    Err("reencode")
                }
            },
            |value| Ok::<_, &str>(toy_encode(value)),
            toy_decode,
        )
        .unwrap_err();
        assert_eq!(reencode_error.kind, HarnessErrorKind::EncoderFailed);
        assert_eq!(reencode_error.field, "encode(decode)");

        let accepted_error = try_check_accepted_canonical(
            &[7, 8],
            &limits(),
            toy_decode,
            |_value| Err::<Vec<u8>, _>("production"),
            |value| Ok::<_, &str>(toy_encode(value)),
        )
        .unwrap_err();
        assert_eq!(accepted_error.kind, HarnessErrorKind::EncoderFailed);
    }

    #[test]
    fn at13_canonical_injectivity_oracle_rejects_decode_and_reencode_mutants() {
        let wrong_decode = |_bytes: &[u8]| -> Result<(u8, u8), ()> { Ok((8, 9)) };
        let error =
            check_generated_canonical(&(7, 8), &limits(), toy_encode, toy_encode, wrong_decode)
                .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::DecodeRecordMismatch);

        let calls = Cell::new(0);
        let mutating_encode = |value: &(u8, u8)| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                toy_encode(value)
            } else {
                vec![value.0, value.1, 0]
            }
        };
        let error =
            check_generated_canonical(&(7, 8), &limits(), mutating_encode, toy_encode, toy_decode)
                .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ReencodeMismatch);

        let accepted_error =
            check_accepted_canonical(&[7, 7], &limits(), toy_decode, toy_encode, toy_encode)
                .unwrap_err();
        assert_eq!(accepted_error.kind, HarnessErrorKind::DecodeFailed);
    }

    #[test]
    fn at13_accepted_bytes_must_reencode_byte_exactly() {
        let noncanonical_encode = |value: &(u8, u8)| {
            let mut out = toy_encode(value);
            out.push(0);
            out
        };
        let error = check_accepted_canonical(
            &[7, 8],
            &limits(),
            toy_decode,
            noncanonical_encode,
            noncanonical_encode,
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ReencodeMismatch);
    }

    #[test]
    fn at13_allocator_oracle_enforces_eight_times_input_bound() {
        let ok = AllocatorObservation {
            input_bytes: 8,
            peak_allocated_bytes: 64,
            panicked: false,
        };
        check_allocator_observation(&ok, &limits()).unwrap();
        let over = AllocatorObservation {
            peak_allocated_bytes: 65,
            ..ok
        };
        let error = check_allocator_observation(&over, &limits()).unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::AllocationLimitExceeded);
        let zero = AllocatorObservation {
            input_bytes: 0,
            peak_allocated_bytes: 0,
            panicked: false,
        };
        check_allocator_observation(&zero, &limits()).unwrap();
        let zero_over = AllocatorObservation {
            peak_allocated_bytes: 1,
            ..zero
        };
        assert_eq!(
            check_allocator_observation(&zero_over, &limits())
                .unwrap_err()
                .kind,
            HarnessErrorKind::AllocationLimitExceeded
        );
    }

    #[test]
    fn at13_allocator_oracle_reports_panics_and_tool_limits() {
        let panic = AllocatorObservation {
            input_bytes: 8,
            peak_allocated_bytes: 0,
            panicked: true,
        };
        assert_eq!(
            check_allocator_observation(&panic, &limits())
                .unwrap_err()
                .kind,
            HarnessErrorKind::PanicObserved
        );
        let too_large = AllocatorObservation {
            input_bytes: 4097,
            peak_allocated_bytes: 0,
            panicked: false,
        };
        assert_eq!(
            check_allocator_observation(&too_large, &limits())
                .unwrap_err()
                .kind,
            HarnessErrorKind::ToolLimitExceeded
        );
        assert_eq!(allocation_ceiling(u64::MAX), None);
    }

    fn hx(text: &str) -> Vec<u8> {
        fn nib(b: u8) -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("test hex"),
            }
        }
        text.bytes()
            .collect::<Vec<_>>()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| (nib(pair[0]) << 4) | nib(pair[1]))
            .collect()
    }

    fn rfc_leaves() -> Vec<Vec<u8>> {
        [
            "",
            "00",
            "10",
            "2021",
            "3031",
            "40414243",
            "5051525354555657",
            "606162636465666768696a6b6c6d6e6f",
        ]
        .map(hx)
        .to_vec()
    }

    const SHA384_ROOTS: [&str; 9] = [
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        "bec021b4f368e3069134e012c2b4307083d3a9bdd206e24e5f0d86e13d6636655933ec2b413465966817a9c208a11717",
        "5bb2dee9ef43a04695b39c303c106cc141565429a097c1793525825b82cdef9ff4f3cb67da868ddcc20411a85e5525d7",
        "6a69cc480a1d4f96600393b8d3ba0e503cb488435965a32b0133d11c465eec1d5bbad445fd6915b3ac1b8c23fd9e1c33",
        "51f9757afca003d6be8454b50d7d9e44209a0773fa022d7379c7bd798b1e58dae5168ede626e12a83f0b5484e5c746ce",
        "a97ac554f2d839c05566be7d293503dfe1bb12a47c2378b03dfb8495a95425ea437bf38ffe5b42d507c7c40199b34d66",
        "df1b234d4105514bde376a294611508313ef22d666afa6cd9b6bc79f0604044d030f62deabd7b40a0824c9f2398b5436",
        "8c3f9fd7308fd8a7648b5da0dba10b94de407420cfe6ff90f8ac2a59d3c9ee889ae151c658e31d2d1ccc48aadfd2fdc3",
        "1fc2b412be4add13f7de40d0c93669aa599a1175598af58e6b19b176ea1786939216fb5db99df5a084cf2c9ac60c5f5f",
    ];

    #[test]
    fn at13_merkle_oracle_roots_match_independent_sha384_vectors() {
        let leaves = rfc_leaves();
        for (size, root) in SHA384_ROOTS.iter().enumerate() {
            assert_eq!(
                merkle_root_oracle(
                    &TestHasher,
                    HashAlg::Sha384,
                    &leaves,
                    size as u64,
                    &limits()
                )
                .unwrap(),
                hx(root),
                "size {size}"
            );
        }
    }

    #[test]
    fn at13_merkle_inventory_bounds_cover_unused_suffix_leaves() {
        let mut leaves = rfc_leaves();
        leaves.push(vec![0; 4097]);
        let error =
            merkle_root_oracle(&TestHasher, HashAlg::Sha384, &leaves, 1, &limits()).unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
        assert_eq!(error.field, "leaf");
    }

    fn leaf_hash_for_test(leaf: &[u8]) -> Vec<u8> {
        leaf_digest(
            &TestHasher,
            HashAlg::Sha384,
            leaf,
            OracleKind::MerkleInclusionPath,
        )
        .unwrap()
    }

    #[test]
    fn at13_merkle_inclusion_oracle_generates_and_verifies_paths() {
        let leaves = rfc_leaves();
        for size in 1..=8u64 {
            for index in 0..size {
                let oracle = inclusion_oracle(
                    &TestHasher,
                    HashAlg::Sha384,
                    &leaves,
                    index,
                    size,
                    &limits(),
                )
                .unwrap();
                let leaf_index = usize::try_from(index).unwrap();
                let leaf_hash = leaf_hash_for_test(&leaves[leaf_index]);
                verify_inclusion_oracle(
                    &TestHasher,
                    HashAlg::Sha384,
                    InclusionProofInput {
                        leaf_hash: &leaf_hash,
                        index,
                        size,
                        proof: &oracle.proof,
                        root: &oracle.root,
                    },
                    &limits(),
                )
                .unwrap();
                check_inclusion_candidate(
                    &TestHasher,
                    HashAlg::Sha384,
                    &leaves,
                    index,
                    size,
                    InclusionCandidate {
                        proof: &oracle.proof,
                        root: &oracle.root,
                    },
                    &limits(),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn at13_merkle_consistency_oracle_generates_and_verifies_paths() {
        let leaves = rfc_leaves();
        for new_size in 1..=8u64 {
            for old_size in 1..=new_size {
                let oracle = consistency_oracle(
                    &TestHasher,
                    HashAlg::Sha384,
                    &leaves,
                    old_size,
                    new_size,
                    &limits(),
                )
                .unwrap();
                verify_consistency_oracle(
                    &TestHasher,
                    HashAlg::Sha384,
                    ConsistencyProofInput {
                        old_size,
                        new_size,
                        old_root: &oracle.old_root,
                        new_root: &oracle.new_root,
                        proof: &oracle.proof,
                    },
                    &limits(),
                )
                .unwrap();
                if new_size > 1 {
                    let mut narrow = limits();
                    narrow.max_tree_leaves = new_size - 1;
                    assert_eq!(
                        verify_consistency_oracle(
                            &TestHasher,
                            HashAlg::Sha384,
                            ConsistencyProofInput {
                                old_size,
                                new_size,
                                old_root: &oracle.old_root,
                                new_root: &oracle.new_root,
                                proof: &oracle.proof,
                            },
                            &narrow,
                        )
                        .unwrap_err()
                        .kind,
                        HarnessErrorKind::ToolLimitExceeded
                    );
                }
                check_consistency_candidate(
                    &TestHasher,
                    HashAlg::Sha384,
                    &leaves,
                    old_size,
                    new_size,
                    ConsistencyCandidate {
                        proof: &oracle.proof,
                        old_root: &oracle.old_root,
                        new_root: &oracle.new_root,
                    },
                    &limits(),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn at13_merkle_oracle_rejects_wrong_index_root_and_path_length() {
        let leaves = rfc_leaves();
        let oracle =
            inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 3, 7, &limits()).unwrap();
        let leaf_hash = leaf_hash_for_test(&leaves[3]);
        let input = InclusionProofInput {
            leaf_hash: &leaf_hash,
            index: 3,
            size: 7,
            proof: &oracle.proof,
            root: &oracle.root,
        };
        verify_inclusion_oracle(&TestHasher, HashAlg::Sha384, input, &limits()).unwrap();
        let mut narrow = limits();
        narrow.max_tree_leaves = 6;
        assert_eq!(
            verify_inclusion_oracle(&TestHasher, HashAlg::Sha384, input, &narrow)
                .unwrap_err()
                .kind,
            HarnessErrorKind::ToolLimitExceeded
        );
        assert_eq!(
            verify_inclusion_oracle(
                &TestHasher,
                HashAlg::Sha384,
                InclusionProofInput { index: 7, ..input },
                &limits(),
            )
            .unwrap_err()
            .kind,
            HarnessErrorKind::IndexOutOfRange
        );
        assert_eq!(
            verify_inclusion_oracle(
                &TestHasher,
                HashAlg::Sha384,
                InclusionProofInput {
                    proof: &oracle.proof[..1],
                    ..input
                },
                &limits(),
            )
            .unwrap_err()
            .kind,
            HarnessErrorKind::WrongProofLength
        );
        let mut wrong_root = oracle.root.clone();
        wrong_root[0] ^= 1;
        assert_eq!(
            verify_inclusion_oracle(
                &TestHasher,
                HashAlg::Sha384,
                InclusionProofInput {
                    root: &wrong_root,
                    ..input
                },
                &limits(),
            )
            .unwrap_err()
            .kind,
            HarnessErrorKind::RootMismatch
        );
        assert_eq!(
            inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 7, 7, &limits())
                .unwrap_err()
                .kind,
            HarnessErrorKind::IndexOutOfRange
        );
    }

    #[test]
    fn at13_merkle_candidate_mismatch_is_reported_separately() {
        let leaves = rfc_leaves();
        let oracle =
            inclusion_oracle(&TestHasher, HashAlg::Sha384, &leaves, 2, 5, &limits()).unwrap();
        let mut wrong_path = oracle.proof.clone();
        wrong_path.reverse();
        assert_eq!(
            check_inclusion_candidate(
                &TestHasher,
                HashAlg::Sha384,
                &leaves,
                2,
                5,
                InclusionCandidate {
                    proof: &wrong_path,
                    root: &oracle.root,
                },
                &limits(),
            )
            .unwrap_err()
            .kind,
            HarnessErrorKind::PathMismatch
        );
    }

    #[test]
    fn at13_merkle_tile_geometry_binds_256_hash_sha384_tile() {
        assert_eq!(full_tile_bytes(HashAlg::Sha384), SHA384_FULL_TILE_BYTES);
        validate_full_tile(HashAlg::Sha384, MERKLE_TILE_HASHES, SHA384_FULL_TILE_BYTES).unwrap();
        assert_eq!(
            validate_full_tile(
                HashAlg::Sha384,
                MERKLE_TILE_HASHES,
                SHA384_FULL_TILE_BYTES - 48
            )
            .unwrap_err()
            .kind,
            HarnessErrorKind::Malformed
        );
        assert_eq!(
            validate_full_tile(HashAlg::Sha384, 255, SHA384_FULL_TILE_BYTES)
                .unwrap_err()
                .kind,
            HarnessErrorKind::InvalidValue
        );
    }

    fn tool() -> ToolPin {
        ToolPin {
            id: "oracle-tool".to_string(),
            implementation: "pqvcs-server-core/test-harness".to_string(),
            version: "1.0.0".to_string(),
            implementation_pin: "a".repeat(64),
        }
    }

    fn tool_limit() -> ToolLimit {
        ToolLimit {
            tool_id: "oracle-tool".to_string(),
            oracle: OracleKind::CanonicalInjectivity,
            limits: limits(),
        }
    }

    fn positive_case() -> OracleCaseResult {
        OracleCaseResult {
            case_id: "canonical-positive".to_string(),
            tool_id: "oracle-tool".to_string(),
            oracle: OracleKind::CanonicalInjectivity,
            outcome: OracleOutcome::PositivePass,
            expected_error: None,
        }
    }

    fn witness() -> CounterexampleWitness {
        CounterexampleWitness {
            witness_id: "cex-1".to_string(),
            oracle: OracleKind::CanonicalInjectivity,
            artifact: ArtifactRef {
                artifact: "witnesses/canonical-cex.bin".to_string(),
                sha256: "b".repeat(64),
                bytes: 32,
            },
            minimized: true,
            expected_error: HarnessErrorKind::ReencodeMismatch,
        }
    }

    fn failed_run() -> RandomizedRunSummary {
        RandomizedRunSummary {
            run_id: "run-1".to_string(),
            tool_id: "oracle-tool".to_string(),
            oracle: OracleKind::CanonicalInjectivity,
            seed: 42,
            cases: 100,
            completed_cases: 17,
            outcome: RandomizedRunOutcome::CounterexampleFound,
            counterexample: Some("cex-1".to_string()),
        }
    }

    #[test]
    fn at13_publication_separates_limits_counterexamples_and_randomized_runs() {
        let publication = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[witness()],
            &[failed_run()],
        )
        .unwrap();
        assert_eq!(publication.schema_version(), HARNESS_SCHEMA_VERSION);
        assert_eq!(publication.tool_count(), 1);
        assert_eq!(publication.limit_count(), 1);
        assert_eq!(publication.oracle_case_count(), 1);
        assert_eq!(publication.counterexample_count(), 1);
        assert_eq!(publication.tool("oracle-tool"), Some(&tool()));
        assert_eq!(
            publication.limit("oracle-tool", OracleKind::CanonicalInjectivity),
            Some(&limits())
        );
        assert_eq!(publication.tools().count(), 1);
        assert_eq!(publication.limits().count(), 1);
        assert_eq!(publication.oracle_cases().count(), 1);
        assert_eq!(publication.counterexamples().count(), 1);
        assert_eq!(publication.randomized_runs().count(), 1);
        assert_eq!(publication.randomized_run_count(), 1);
        assert!(publication.counterexample("cex-1").unwrap().minimized);
        assert_eq!(
            publication
                .randomized_run("run-1")
                .unwrap()
                .counterexample
                .as_deref(),
            Some("cex-1")
        );
    }

    #[test]
    fn at13_publication_requires_matching_tool_limits() {
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[],
            &[positive_case()],
            &[],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::Incomplete);
        assert_eq!(error.field, "case.toolLimit");
    }

    #[test]
    fn at13_publication_validates_expected_refusals_and_counterexample_domains() {
        let allocation_limit = ToolLimit {
            oracle: OracleKind::BoundedAllocation,
            ..tool_limit()
        };
        let mut negative = OracleCaseResult {
            case_id: "allocator-negative".into(),
            oracle: OracleKind::BoundedAllocation,
            outcome: OracleOutcome::ExpectedRefusal,
            expected_error: Some(HarnessErrorKind::PathMismatch),
            ..positive_case()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit(), allocation_limit.clone()],
            &[positive_case(), negative.clone()],
            &[],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.field, "case.expectedErrorOracle");

        negative.expected_error = Some(HarnessErrorKind::ToolLimitExceeded);
        compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit(), allocation_limit],
            &[positive_case(), negative],
            &[],
            &[],
        )
        .unwrap();

        let exhausted = CounterexampleWitness {
            expected_error: HarnessErrorKind::ToolLimitExceeded,
            ..witness()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[exhausted],
            &[failed_run()],
        )
        .unwrap_err();
        assert_eq!(error.field, "witness.expectedErrorOracle");
    }

    #[test]
    fn at13_failed_randomized_run_needs_separate_counterexample() {
        let missing = RandomizedRunSummary {
            counterexample: None,
            ..failed_run()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[witness()],
            &[missing],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::Incomplete);
        assert_eq!(error.field, "run.counterexample");

        let passing_with_witness = RandomizedRunSummary {
            outcome: RandomizedRunOutcome::CompletedPass,
            completed_cases: 100,
            ..failed_run()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[witness()],
            &[passing_with_witness],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::InvalidValue);
    }

    #[test]
    fn at13_publication_rejects_duplicates_or_orphans_and_wrong_schema() {
        assert_eq!(
            compile_harness_publication(
                "m4-bounded-proof-harness/v0",
                &[tool()],
                &[tool_limit()],
                &[positive_case()],
                &[],
                &[],
            )
            .unwrap_err()
            .field,
            "schemaVersion"
        );
        assert_eq!(
            compile_harness_publication(
                HARNESS_SCHEMA_VERSION,
                &[tool(), tool()],
                &[tool_limit()],
                &[positive_case()],
                &[],
                &[],
            )
            .unwrap_err()
            .field,
            "tool.duplicate"
        );
        let orphan_limit = ToolLimit {
            tool_id: "missing-tool".to_string(),
            ..tool_limit()
        };
        assert_eq!(
            compile_harness_publication(
                HARNESS_SCHEMA_VERSION,
                &[tool()],
                &[orphan_limit],
                &[positive_case()],
                &[],
                &[],
            )
            .unwrap_err()
            .field,
            "toolLimit.orphanTool"
        );
    }

    #[test]
    fn at13_publication_enforces_case_and_artifact_limits() {
        let mut narrow = tool_limit();
        narrow.limits.max_cases = 1;
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[narrow],
            &[positive_case(), positive_case()],
            &[],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);

        let mut mixed_limit = tool_limit();
        mixed_limit.limits.max_cases = 100;
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[mixed_limit.clone()],
            &[positive_case()],
            &[witness()],
            &[failed_run()],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
        mixed_limit.limits.max_cases = 101;
        compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[mixed_limit],
            &[positive_case()],
            &[witness()],
            &[failed_run()],
        )
        .unwrap();

        let mut narrow = tool_limit();
        narrow.limits.max_cases = 101;
        let two_runs = [
            RandomizedRunSummary {
                run_id: "run-a".into(),
                outcome: RandomizedRunOutcome::CompletedPass,
                completed_cases: 60,
                cases: 60,
                counterexample: None,
                ..failed_run()
            },
            RandomizedRunSummary {
                run_id: "run-b".into(),
                outcome: RandomizedRunOutcome::CompletedPass,
                completed_cases: 60,
                cases: 60,
                counterexample: None,
                ..failed_run()
            },
        ];
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[narrow],
            &[positive_case()],
            &[],
            &two_runs,
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);

        let orphan = CounterexampleWitness {
            artifact: ArtifactRef {
                artifact: "witnesses/orphan.bin".into(),
                sha256: "c".repeat(64),
                bytes: 9000,
            },
            witness_id: "orphan".into(),
            ..witness()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[orphan],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::UnusedInput);
        assert_eq!(error.field, "witness.unreferenced");

        let impossible = CounterexampleWitness {
            oracle: OracleKind::BoundedAllocation,
            expected_error: HarnessErrorKind::PathMismatch,
            ..witness()
        };
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit()],
            &[positive_case()],
            &[impossible],
            &[],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::InvalidValue);

        let empty_artifact = CounterexampleWitness {
            artifact: ArtifactRef {
                artifact: "witnesses/empty.bin".into(),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                bytes: 0,
            },
            oracle: OracleKind::BoundedAllocation,
            expected_error: HarnessErrorKind::PanicObserved,
            ..witness()
        };
        let allocation_limit = ToolLimit {
            oracle: OracleKind::BoundedAllocation,
            ..tool_limit()
        };
        let alloc_case = OracleCaseResult {
            case_id: "alloc-pass".into(),
            tool_id: "oracle-tool".into(),
            oracle: OracleKind::BoundedAllocation,
            outcome: OracleOutcome::PositivePass,
            expected_error: None,
        };
        let alloc_run = RandomizedRunSummary {
            run_id: "alloc-run".into(),
            tool_id: "oracle-tool".into(),
            oracle: OracleKind::BoundedAllocation,
            cases: 2,
            completed_cases: 1,
            outcome: RandomizedRunOutcome::CounterexampleFound,
            counterexample: Some("empty-cex".into()),
            ..failed_run()
        };
        let empty_witness = CounterexampleWitness {
            witness_id: "empty-cex".into(),
            ..empty_artifact
        };
        compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[tool_limit(), allocation_limit],
            &[positive_case(), alloc_case],
            &[empty_witness],
            &[alloc_run],
        )
        .unwrap();

        let mut small_artifact = tool_limit();
        small_artifact.limits.max_artifact_bytes = 16;
        let error = compile_harness_publication(
            HARNESS_SCHEMA_VERSION,
            &[tool()],
            &[small_artifact],
            &[positive_case()],
            &[witness()],
            &[failed_run()],
        )
        .unwrap_err();
        assert_eq!(error.kind, HarnessErrorKind::ToolLimitExceeded);
    }
}
