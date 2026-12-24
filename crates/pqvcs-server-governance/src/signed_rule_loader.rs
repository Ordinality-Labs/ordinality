//! Signed detector-rule loading (task 5.22).
//!
//! This module is sans-I/O and runs no detector. The caller supplies the exact
//! signed policy replayed at the authoritative pre-state, the exact engine
//! digest resolved by the server adapter, the exact candidate
//! `rulemanifest/v1` bytes, and the exact rule bytes retrieved for that
//! manifest. The loader resolves rules only by the policy-authorized
//! `(engine digest, manifest digest)` pair; a mutable "latest" rule version has
//! no representation here.
//!
//! Loading is fail-closed and ordered so authorization happens before rule
//! use: policy scope and epoch are checked when the loader is constructed; the
//! manifest digest is compared with the signed detector binding before the
//! manifest is decoded; and every rule byte string is hashed and compared with
//! the manifest before it is returned. Digest or binding differences are
//! [`RuleLoaderErrorKind::PolicyMismatch`]. A stale policy is rejected before a
//! new ruleset can be considered. Because there is no detector trait, callback
//! or input parameter in this module, rejection cannot invoke a detector even
//! accidentally.
//!
//! Rule bytes may describe secret-detector patterns. They are returned only
//! through [`AuthorizedRule::bytes`] for the pinned engine boundary; errors,
//! `Display` output and `Debug` output contain identifiers, digests, indexes
//! and lengths, never rule content (requirements 10.4 and 10.6).
//!
//! The executable itself is outside this sans-I/O core. The server adapter
//! must resolve and measure it independently and present its exact SHA-384 as
//! [`RuleResolution::engine_digest`]. The returned [`RuleSetVersion`] is the
//! exact version evidence a calibration or scan record must carry forward.

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::digest;

use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::{RuleManifest, RuleTier};
use pqvcs_wire::policy::{Policy, Rule};

#[doc(hidden)]
pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Why signed rule loading was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleLoaderErrorKind {
    /// The supplied policy object is not its own canonical signed form.
    InvalidPolicy,
    /// The policy domain or repository differs from the exact pre-state scope.
    PolicyScopeMismatch,
    /// The policy epoch differs from the exact pre-state epoch.
    StalePolicy,
    /// The active policy contains no detector binding at all.
    MissingDetectorBinding,
    /// The authorized manifest bytes are not a canonical `rulemanifest/v1`.
    InvalidManifest,
    /// The authorized manifest has no rules and therefore cannot be evidence
    /// of a scan outcome, clean or otherwise.
    EmptyRuleSet,
    /// Two input artifacts claim the same rule ID.
    DuplicateRule,
    /// A rule named by the authorized manifest was not supplied.
    MissingRule,
    /// A supplied rule artifact is not named by the authorized manifest.
    SurplusRule,
    /// Engine, manifest or rule bytes differ from the exact signed policy pin.
    PolicyMismatch,
}

impl RuleLoaderErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidPolicy => "ERR_RULE_LOADER_INVALID_POLICY",
            Self::PolicyScopeMismatch => "ERR_RULE_LOADER_POLICY_SCOPE_MISMATCH",
            Self::StalePolicy => "ERR_RULE_LOADER_STALE_POLICY",
            Self::MissingDetectorBinding => "ERR_RULE_LOADER_MISSING_DETECTOR_BINDING",
            Self::InvalidManifest => "ERR_RULE_LOADER_INVALID_MANIFEST",
            Self::EmptyRuleSet => "ERR_RULE_LOADER_EMPTY_RULE_SET",
            Self::DuplicateRule => "ERR_RULE_LOADER_DUPLICATE_RULE",
            Self::MissingRule => "ERR_RULE_LOADER_MISSING_RULE",
            Self::SurplusRule => "ERR_RULE_LOADER_SURPLUS_RULE",
            Self::PolicyMismatch => "ERR_RULE_LOADER_POLICY_MISMATCH",
        }
    }

    /// The broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::InvalidPolicy
            | Self::InvalidManifest
            | Self::EmptyRuleSet
            | Self::DuplicateRule => ErrorClass::InvalidInput,
            Self::PolicyScopeMismatch
            | Self::StalePolicy
            | Self::MissingDetectorBinding
            | Self::MissingRule
            | Self::SurplusRule
            | Self::PolicyMismatch => ErrorClass::Policy,
        }
    }
}

/// Exact signed-rule-loader refusal.
///
/// `position` is a manifest rule index for a missing rule or rule-digest
/// mismatch, an input rule index for duplicate or surplus rules, a byte offset
/// for manifest/policy codec failures, and zero for scope-wide failures. No
/// rule bytes, secret content or key material are exposed in the error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleLoaderError {
    kind: RuleLoaderErrorKind,
    position: usize,
    record_kind: Option<RecordErrorKind>,
}

impl RuleLoaderError {
    const fn new(kind: RuleLoaderErrorKind, position: usize) -> Self {
        Self {
            kind,
            position,
            record_kind: None,
        }
    }

    const fn record(kind: RuleLoaderErrorKind, error: RecordError) -> Self {
        Self {
            kind,
            position: error.offset,
            record_kind: Some(error.kind),
        }
    }

    const fn invalid_policy(error: RecordError) -> Self {
        Self::record(RuleLoaderErrorKind::InvalidPolicy, error)
    }

    const fn invalid_manifest(error: RecordError) -> Self {
        Self::record(RuleLoaderErrorKind::InvalidManifest, error)
    }

    /// Refusal kind.
    pub const fn kind(self) -> RuleLoaderErrorKind {
        self.kind
    }

    /// Position whose meaning is documented on [`RuleLoaderError`].
    pub const fn position(self) -> usize {
        self.position
    }

    /// Nested record-codec kind for manifest/policy decode failures.
    pub const fn record_kind(self) -> Option<RecordErrorKind> {
        self.record_kind
    }

    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for RuleLoaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at position {}", self.code(), self.position)
    }
}

impl std::error::Error for RuleLoaderError {}

/// One exact rule artifact supplied by the server adapter.
///
/// The loader does not parse or execute `bytes`; it only pins their SHA-384
/// to the authorized manifest before making them available to the detector
/// engine boundary.
#[derive(Clone, Copy)]
pub struct RuleBytes<'a> {
    /// Rule identifier exactly as written in the manifest.
    pub rule_id: &'a [u8],
    /// Exact bytes whose SHA-384 must equal the manifest entry.
    pub bytes: &'a [u8],
}

impl fmt::Debug for RuleBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleBytes")
            .field("rule_id", &self.rule_id)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Resolution input for one exact ruleset candidate.
#[derive(Clone, Copy)]
pub struct RuleResolution<'a> {
    /// SHA-384 of the exact engine executable resolved by the server adapter.
    pub engine_digest: [u8; 48],
    /// Exact `rulemanifest/v1` payload bytes.
    pub manifest_bytes: &'a [u8],
    /// Exact rule artifacts available to the adapter.
    pub rules: &'a [RuleBytes<'a>],
}

impl fmt::Debug for RuleResolution<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleResolution")
            .field("engine_digest", &self.engine_digest)
            .field("manifest_len", &self.manifest_bytes.len())
            .field("rules", &self.rules)
            .finish()
    }
}

/// Exact version/hash identity of an authorized ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetVersion {
    /// Exact engine identifier carried by the authorized manifest.
    pub engine_id: Vec<u8>,
    /// SHA-384 of the exact engine executable.
    pub engine_digest: [u8; 48],
    /// SHA-384 of the exact canonical manifest bytes.
    pub manifest_digest: [u8; 48],
    /// Active signed-policy epoch that authorized this ruleset.
    pub policy_epoch: u64,
    /// Zero-based index of the kind-5 detector rule in the signed policy.
    pub policy_rule_index: usize,
}

/// One prevalidated rule pinned to the authorized manifest.
pub struct AuthorizedRule<'a> {
    rule_id: Vec<u8>,
    tier: RuleTier,
    digest: [u8; 48],
    bytes: &'a [u8],
}

impl fmt::Debug for AuthorizedRule<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedRule")
            .field("rule_id", &self.rule_id)
            .field("tier", &self.tier)
            .field("digest", &self.digest)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl<'a> AuthorizedRule<'a> {
    /// Rule identifier exactly as written in the manifest.
    pub fn rule_id(&self) -> &[u8] {
        &self.rule_id
    }

    /// Rule tier carried by the manifest.
    pub const fn tier(&self) -> RuleTier {
        self.tier
    }

    /// SHA-384 of the exact rule bytes.
    pub const fn digest(&self) -> [u8; 48] {
        self.digest
    }

    /// Exact prevalidated rule bytes for the detector engine boundary.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// A complete manifest and exact rule byte set authorized by signed policy.
#[derive(Debug)]
pub struct AuthorizedRuleSet<'a> {
    manifest: RuleManifest,
    version: RuleSetVersion,
    scope: PolicyScope,
    rules: Vec<AuthorizedRule<'a>>,
}

impl<'a> AuthorizedRuleSet<'a> {
    /// Decoded authorized manifest.
    pub const fn manifest(&self) -> &RuleManifest {
        &self.manifest
    }

    /// Exact version/hash evidence for calibration and scan records.
    pub const fn version(&self) -> &RuleSetVersion {
        &self.version
    }

    /// Exact pre-state scope whose signed policy authorized this ruleset.
    pub const fn scope(&self) -> PolicyScope {
        self.scope
    }

    /// Rules in canonical manifest order.
    pub fn rules(&self) -> &[AuthorizedRule<'a>] {
        &self.rules
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DetectorBinding {
    rule_index: usize,
    engine: [u8; 48],
    rule_set: [u8; 48],
}

fn detector_bindings(policy: &Policy) -> Vec<DetectorBinding> {
    let mut out = Vec::new();
    for (rule_index, rule) in policy.rules.iter().enumerate() {
        if let Rule::Detector { engine, rule_set } = rule {
            out.push(DetectorBinding {
                rule_index,
                engine: *engine,
                rule_set: *rule_set,
            });
        }
    }
    out
}

fn check_canonical_policy(policy: &Policy) -> Result<(), RuleLoaderError> {
    let encoded = policy.encode().map_err(RuleLoaderError::invalid_policy)?;
    let decoded = Policy::decode(&encoded).map_err(RuleLoaderError::invalid_policy)?;
    if decoded == *policy {
        Ok(())
    } else {
        Err(RuleLoaderError::new(RuleLoaderErrorKind::InvalidPolicy, 0))
    }
}

/// Loader bound to the exact active signed policy at one replayed pre-state.
pub struct SignedRuleLoader<'a> {
    policy: &'a Policy,
    scope: PolicyScope,
}

impl fmt::Debug for SignedRuleLoader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRuleLoader")
            .field("scope", &self.scope)
            .field("policy_rules", &self.policy.rules.len())
            .finish_non_exhaustive()
    }
}

impl<'a> SignedRuleLoader<'a> {
    /// Binds the loader to `policy` only when it is canonical and exactly
    /// matches the replayed pre-state `scope`. A different epoch is stale even
    /// when the policy is otherwise well formed or signed.
    pub fn new(policy: &'a Policy, scope: PolicyScope) -> Result<Self, RuleLoaderError> {
        if policy.domain != scope.domain || policy.repo != scope.repo {
            return Err(RuleLoaderError::new(
                RuleLoaderErrorKind::PolicyScopeMismatch,
                0,
            ));
        }
        if policy.epoch != scope.epoch {
            return Err(RuleLoaderError::new(RuleLoaderErrorKind::StalePolicy, 0));
        }
        check_canonical_policy(policy)?;
        Ok(Self { policy, scope })
    }

    /// Exact pre-state scope this loader is bound to.
    pub const fn scope(&self) -> PolicyScope {
        self.scope
    }

    /// Loads the exact authorized ruleset named by `resolution`.
    ///
    /// The policy-authorized manifest digest is checked before decoding, so a
    /// mutated manifest is a policy mismatch rather than an input the detector
    /// could see. Every manifest rule must be supplied exactly once, and every
    /// supplied artifact must be named by the manifest. Output order is the
    /// canonical manifest order, not adapter retrieval order.
    pub fn load<'r>(
        &self,
        resolution: RuleResolution<'r>,
    ) -> Result<AuthorizedRuleSet<'r>, RuleLoaderError> {
        let bindings = detector_bindings(self.policy);
        if bindings.is_empty() {
            return Err(RuleLoaderError::new(
                RuleLoaderErrorKind::MissingDetectorBinding,
                0,
            ));
        }
        let manifest_digest = sha384(resolution.manifest_bytes);
        let binding = bindings
            .iter()
            .find(|binding| {
                binding.engine == resolution.engine_digest && binding.rule_set == manifest_digest
            })
            .copied()
            .ok_or_else(|| RuleLoaderError::new(RuleLoaderErrorKind::PolicyMismatch, 0))?;

        let manifest = RuleManifest::decode(resolution.manifest_bytes)
            .map_err(RuleLoaderError::invalid_manifest)?;
        let canonical = manifest
            .encode()
            .map_err(RuleLoaderError::invalid_manifest)?;
        if canonical != resolution.manifest_bytes {
            return Err(RuleLoaderError::new(
                RuleLoaderErrorKind::InvalidManifest,
                0,
            ));
        }
        if manifest.engine_digest != resolution.engine_digest {
            return Err(RuleLoaderError::new(RuleLoaderErrorKind::PolicyMismatch, 0));
        }
        if manifest.rules.is_empty() {
            return Err(RuleLoaderError::new(RuleLoaderErrorKind::EmptyRuleSet, 0));
        }

        let mut by_id: BTreeMap<&'r [u8], (&'r [u8], usize)> = BTreeMap::new();
        for (input_index, rule) in resolution.rules.iter().enumerate() {
            if by_id
                .insert(rule.rule_id, (rule.bytes, input_index))
                .is_some()
            {
                return Err(RuleLoaderError::new(
                    RuleLoaderErrorKind::DuplicateRule,
                    input_index,
                ));
            }
        }

        let mut rules = Vec::with_capacity(manifest.rules.len());
        for (manifest_index, entry) in manifest.rules.iter().enumerate() {
            let Some((bytes, _)) = by_id.remove(entry.rule_id.as_slice()) else {
                return Err(RuleLoaderError::new(
                    RuleLoaderErrorKind::MissingRule,
                    manifest_index,
                ));
            };
            let actual = sha384(bytes);
            if actual != entry.rule_digest {
                return Err(RuleLoaderError::new(
                    RuleLoaderErrorKind::PolicyMismatch,
                    manifest_index,
                ));
            }
            rules.push(AuthorizedRule {
                rule_id: entry.rule_id.clone(),
                tier: entry.tier,
                digest: entry.rule_digest,
                bytes,
            });
        }
        if let Some((_, (_, input_index))) = by_id.iter().next() {
            return Err(RuleLoaderError::new(
                RuleLoaderErrorKind::SurplusRule,
                *input_index,
            ));
        }

        Ok(AuthorizedRuleSet {
            version: RuleSetVersion {
                engine_id: manifest.engine_id.clone(),
                engine_digest: resolution.engine_digest,
                manifest_digest,
                policy_epoch: self.scope.epoch,
                policy_rule_index: binding.rule_index,
            },
            scope: self.scope,
            manifest,
            rules,
        })
    }
}
