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
use pqvcs_server_foundation::rec_codec::HashAlg;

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

#[doc(hidden)]
pub fn leaf_digest(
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
