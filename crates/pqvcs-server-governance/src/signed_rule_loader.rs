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

fn sha384(bytes: &[u8]) -> [u8; 48] {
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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property 11/AT-C07/AT-C09: signed rule loader
    use super::*;
    use pqvcs_server_foundation::rec_codec::put_b;
    use pqvcs_wire::policy::Voter;

    const ENGINE: [u8; 48] = [0x51; 48];
    const RULE_A: &[u8] = b"tier1-rule-bytes-v1";
    const RULE_B: &[u8] = b"tier2-rule-bytes-v1";

    fn manifest() -> RuleManifest {
        RuleManifest {
            engine_id: b"engine-1.2.3".to_vec(),
            engine_digest: ENGINE,
            overlap_bytes: 4_096,
            rules: vec![
                pqvcs_server_ops::rule_manifest::RuleEntry {
                    rule_id: b"rule-a".to_vec(),
                    tier: RuleTier::Quarantine,
                    rule_digest: sha384(RULE_A),
                },
                pqvcs_server_ops::rule_manifest::RuleEntry {
                    rule_id: b"rule-b".to_vec(),
                    tier: RuleTier::Advisory,
                    rule_digest: sha384(RULE_B),
                },
            ],
        }
    }

    fn manifest_bytes() -> Vec<u8> {
        manifest().encode().unwrap()
    }

    fn strict_pk(fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, b"ML-DSA-87").unwrap();
        put_b(&mut out, &vec![fill; 2_592]).unwrap();
        out
    }

    fn scope() -> PolicyScope {
        PolicyScope {
            domain: [1; 16],
            repo: Some([2; 16]),
            epoch: 7,
        }
    }

    fn policy_with_rules(rules: Vec<Rule>) -> Policy {
        Policy {
            domain: scope().domain,
            repo: scope().repo,
            epoch: scope().epoch,
            previous: vec![3; 48],
            proposer_account: [4; 16],
            proposer_key: [5; 48],
            update_threshold: 1,
            voters: vec![Voter {
                account: [6; 16],
                typed_pk: strict_pk(7),
                role: 1,
            }],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: true,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules,
        }
    }

    fn policy(manifest_digest: [u8; 48]) -> Policy {
        policy_with_rules(vec![
            Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            },
            Rule::Detector {
                engine: ENGINE,
                rule_set: manifest_digest,
            },
        ])
    }

    fn input_rules() -> Vec<RuleBytes<'static>> {
        // Deliberately not manifest order: loading is by exact ID.
        vec![
            RuleBytes {
                rule_id: b"rule-b",
                bytes: RULE_B,
            },
            RuleBytes {
                rule_id: b"rule-a",
                bytes: RULE_A,
            },
        ]
    }

    fn resolution<'a>(manifest_bytes: &'a [u8], rules: &'a [RuleBytes<'a>]) -> RuleResolution<'a> {
        RuleResolution {
            engine_digest: ENGINE,
            manifest_bytes,
            rules,
        }
    }

    #[test]
    fn positive_authorized_ruleset_loads_exact_version_and_hash() {
        let bytes = manifest_bytes();
        let rules = input_rules();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let loaded = loader.load(resolution(&bytes, &rules)).unwrap();

        assert_eq!(loaded.manifest(), &manifest());
        assert_eq!(loaded.version().engine_id, b"engine-1.2.3");
        assert_eq!(loaded.version().engine_digest, ENGINE);
        assert_eq!(loaded.version().manifest_digest, sha384(&bytes));
        assert_eq!(loaded.version().policy_epoch, scope().epoch);
        assert_eq!(loaded.version().policy_rule_index, 1);
        assert_eq!(loaded.rules().len(), 2);
        assert_eq!(loaded.rules()[0].rule_id(), b"rule-a");
        assert_eq!(loaded.rules()[0].tier(), RuleTier::Quarantine);
        assert_eq!(loaded.rules()[0].digest(), sha384(RULE_A));
        assert_eq!(loaded.rules()[0].bytes(), RULE_A);
        assert_eq!(loaded.rules()[1].rule_id(), b"rule-b");
        assert_eq!(loaded.rules()[1].tier(), RuleTier::Advisory);
        assert_eq!(loaded.rules()[1].bytes(), RULE_B);
    }

    #[test]
    fn rule_byte_mutation_is_policy_mismatch() {
        let bytes = manifest_bytes();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        for index in 0..RULE_A.len() {
            let mut mutated = RULE_A.to_vec();
            mutated[index] ^= 1;
            let rules = vec![
                RuleBytes {
                    rule_id: b"rule-a",
                    bytes: &mutated,
                },
                RuleBytes {
                    rule_id: b"rule-b",
                    bytes: RULE_B,
                },
            ];
            let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
            assert_eq!(
                error.kind(),
                RuleLoaderErrorKind::PolicyMismatch,
                "byte {index}"
            );
            assert_eq!(error.position(), 0);
            assert_eq!(error.code(), "ERR_RULE_LOADER_POLICY_MISMATCH");
        }
    }

    #[test]
    fn manifest_mutation_is_policy_mismatch_before_decode() {
        let mut bytes = manifest_bytes();
        let good_digest = sha384(&bytes);
        let policy = policy(good_digest);
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let rules = input_rules();
        let offset = pqvcs_server_ops::rule_manifest::TAG.len() + 4;
        bytes[offset] ^= 1;
        assert_ne!(sha384(&bytes), good_digest);
        let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn stale_policy_is_rejected_before_rule_loading() {
        let bytes = manifest_bytes();
        let stale = Policy {
            epoch: scope().epoch - 1,
            ..policy(sha384(&bytes))
        };
        let error = SignedRuleLoader::new(&stale, scope()).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::StalePolicy);
        assert_eq!(error.code(), "ERR_RULE_LOADER_STALE_POLICY");
        assert_eq!(error.position(), 0);

        // There is intentionally no detector callback or detector input in the
        // loader API, so this construction-time refusal cannot reach one.
    }

    #[test]
    fn exact_hash_resolution_rejects_otherwise_plausible_new_version() {
        let bytes = manifest_bytes();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let mut newer = manifest();
        newer.engine_id = b"engine-1.2.4".to_vec();
        let newer_bytes = newer.encode().unwrap();
        let rules = input_rules();
        let error = loader.load(resolution(&newer_bytes, &rules)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
    }

    #[test]
    fn missing_duplicate_and_surplus_rules_are_refused_exactly() {
        let bytes = manifest_bytes();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();

        let missing = vec![RuleBytes {
            rule_id: b"rule-a",
            bytes: RULE_A,
        }];
        let error = loader.load(resolution(&bytes, &missing)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::MissingRule);
        assert_eq!(error.position(), 1);

        let duplicate = vec![
            RuleBytes {
                rule_id: b"rule-a",
                bytes: RULE_A,
            },
            RuleBytes {
                rule_id: b"rule-b",
                bytes: RULE_B,
            },
            RuleBytes {
                rule_id: b"rule-a",
                bytes: RULE_A,
            },
        ];
        let error = loader.load(resolution(&bytes, &duplicate)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::DuplicateRule);
        assert_eq!(error.position(), 2);

        let surplus = vec![
            RuleBytes {
                rule_id: b"rule-a",
                bytes: RULE_A,
            },
            RuleBytes {
                rule_id: b"rule-b",
                bytes: RULE_B,
            },
            RuleBytes {
                rule_id: b"rule-c",
                bytes: b"surplus",
            },
        ];
        let error = loader.load(resolution(&bytes, &surplus)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::SurplusRule);
        assert_eq!(error.position(), 2);
    }

    #[test]
    fn empty_authorized_ruleset_is_never_vacuously_loadable() {
        let empty = RuleManifest {
            rules: Vec::new(),
            ..manifest()
        };
        let bytes = empty.encode().unwrap();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let error = loader.load(resolution(&bytes, &[])).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::EmptyRuleSet);
    }

    #[test]
    fn malformed_authorized_manifest_preserves_record_error() {
        let mut bytes = manifest_bytes();
        bytes.truncate(bytes.len() - 1);
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let rules = input_rules();
        let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::InvalidManifest);
        assert_eq!(error.record_kind(), Some(RecordErrorKind::Malformed));
    }

    #[test]
    fn no_binding_wrong_scope_and_noncanonical_policy_fail_closed() {
        let bytes = manifest_bytes();
        let digest = sha384(&bytes);
        let no_detector = policy_with_rules(vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }]);
        let loader = SignedRuleLoader::new(&no_detector, scope()).unwrap();
        let rules = input_rules();
        assert_eq!(
            loader.load(resolution(&bytes, &rules)).unwrap_err().kind(),
            RuleLoaderErrorKind::MissingDetectorBinding
        );

        let wrong_scope = PolicyScope {
            domain: [9; 16],
            repo: scope().repo,
            epoch: scope().epoch,
        };
        assert_eq!(
            SignedRuleLoader::new(&policy(digest), wrong_scope)
                .unwrap_err()
                .kind(),
            RuleLoaderErrorKind::PolicyScopeMismatch
        );

        let mut noncanonical = policy(digest);
        noncanonical.rules.reverse();
        assert_eq!(
            SignedRuleLoader::new(&noncanonical, scope())
                .unwrap_err()
                .kind(),
            RuleLoaderErrorKind::InvalidPolicy
        );
    }

    #[test]
    fn manifest_engine_digest_mismatch_is_scope_wide_policy_mismatch() {
        let mut mismatched = manifest();
        mismatched.engine_digest = [0x52; 48];
        let bytes = mismatched.encode().unwrap();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let rules = input_rules();
        let error = loader.load(resolution(&bytes, &rules)).unwrap_err();
        assert_eq!(error.kind(), RuleLoaderErrorKind::PolicyMismatch);
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn engine_digest_must_match_exactly() {
        let bytes = manifest_bytes();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let rules = input_rules();
        let input = RuleResolution {
            engine_digest: [0x52; 48],
            manifest_bytes: &bytes,
            rules: &rules,
        };
        assert_eq!(
            loader.load(input).unwrap_err().kind(),
            RuleLoaderErrorKind::PolicyMismatch
        );
    }

    #[test]
    fn debug_and_error_output_do_not_contain_rule_bytes() {
        let bytes = manifest_bytes();
        let rules = input_rules();
        let policy = policy(sha384(&bytes));
        let loader = SignedRuleLoader::new(&policy, scope()).unwrap();
        let loaded = loader.load(resolution(&bytes, &rules)).unwrap();
        let rendered = format!("{loaded:?}");
        assert!(!rendered.contains("tier1-rule-bytes-v1"));
        assert!(!rendered.contains("tier2-rule-bytes-v1"));
        assert!(rendered.contains("len"));

        let input_debug = format!("{:?}", resolution(&bytes, &rules));
        assert!(!input_debug.contains("tier1-rule-bytes-v1"));
        assert!(!input_debug.contains("tier2-rule-bytes-v1"));

        let mut mutated = RULE_A.to_vec();
        mutated[0] ^= 1;
        let bad_rules = vec![
            RuleBytes {
                rule_id: b"rule-a",
                bytes: &mutated,
            },
            RuleBytes {
                rule_id: b"rule-b",
                bytes: RULE_B,
            },
        ];
        let error = loader.load(resolution(&bytes, &bad_rules)).unwrap_err();
        assert!(!format!("{error}").contains("tier1-rule-bytes-v1"));
    }
}
