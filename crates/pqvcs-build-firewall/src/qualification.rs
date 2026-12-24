//! Locked dependency-graph qualification (M4 Wave 1 Task 1.3).
//!
//! The pure [`qualify_locked_graph`] gate evaluates only the three checked-in
//! or cargo-emitted inputs passed to it. It performs no repository open, key
//! generation or network dispatch itself. A successful report is sealed and is
//! the only way to mint a [`LockedGraphPermit`], so callers can structurally
//! require the permit before those effects.

use std::collections::BTreeSet;
use std::fmt;

use crate::license::license_expression_is_approved;
use crate::lockfile::{parse_cargo_lock, CargoLock, LockedPackage};
use crate::metadata::{parse_metadata, Metadata, Node, Package};
use crate::policy::{
    is_sha256_hex, parse_approved_policy, parse_deny_license_allowlist, validate_advisory_denial,
    ApprovedPackage, ApprovedPolicy, PackageKey, PackageKind,
};
use crate::FirewallError;

/// Whether successful dependency qualification also claims a reproducible build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReproducibilityStatus {
    /// Reproducibility is deliberately not claimed here; it is deferred to
    /// M4 Wave 1 Tasks 1.68 and 1.69.
    NotClaimed,
}

impl ReproducibilityStatus {
    /// The tasks that own the deferred reproducibility decision.
    pub fn deferred_to(self) -> &'static str {
        "M4 Wave 1 Tasks 1.68-1.69"
    }
}

impl fmt::Display for ReproducibilityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotClaimed => write!(
                f,
                "NotClaimed (build reproducibility is deferred to {})",
                self.deferred_to()
            ),
        }
    }
}

/// Proof that the locked graph qualified. Construction is private.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedGraphPermit {
    _private: (),
}

/// A successful locked-graph qualification.
///
/// The public counters are evidence for reviewers. `#[non_exhaustive]` prevents
/// downstream callers from fabricating a report value without running the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QualificationReport {
    /// Packages present in `Cargo.lock`.
    pub locked_packages: usize,
    /// Packages present in the `cargo metadata --locked` resolve graph.
    pub resolved_packages: usize,
    /// Resolved external registry packages qualified by checksum.
    pub registry_packages: usize,
    /// Resolved workspace packages qualified as workspace-local sources.
    pub workspace_packages: usize,
    /// Total enabled feature edges inspected across resolved nodes.
    pub qualified_feature_activations: usize,
    /// Always [`ReproducibilityStatus::NotClaimed`] in this task.
    pub reproducibility: ReproducibilityStatus,
}

impl QualificationReport {
    fn new(
        locked_packages: usize,
        resolved_packages: usize,
        registry_packages: usize,
        workspace_packages: usize,
        qualified_feature_activations: usize,
    ) -> Self {
        Self {
            locked_packages,
            resolved_packages,
            registry_packages,
            workspace_packages,
            qualified_feature_activations,
            reproducibility: ReproducibilityStatus::NotClaimed,
        }
    }

    /// Mints proof that this report came from successful qualification.
    pub fn permit(&self) -> LockedGraphPermit {
        LockedGraphPermit { _private: () }
    }

    /// Runs an effect only after the permit exists. Downstream repository-open,
    /// key-generation and network-dispatch entry points should require the
    /// permit passed to this closure.
    pub fn run_with_permit<T>(&self, operation: impl FnOnce(LockedGraphPermit) -> T) -> T {
        operation(self.permit())
    }
}

/// A typed refusal of the locked dependency candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualificationRefusal {
    /// `Cargo.lock` is not valid under the strict lockfile subset.
    MalformedLock {
        /// One-based line number, or zero when the error is whole-file state.
        line: usize,
        /// Error class.
        kind: &'static str,
    },
    /// The approved graph policy is malformed or internally inconsistent.
    MalformedPolicy {
        /// One-based line number, or zero when the error is whole-file state.
        line: usize,
        /// Error class.
        kind: &'static str,
    },
    /// `deny.toml` lacks a parseable license allowlist.
    MalformedDenyToml {
        /// One-based line number, or zero when the error is whole-file state.
        line: usize,
        /// Error class.
        kind: &'static str,
    },
    /// The metadata JSON is malformed or exceeds the bounded decoder.
    MetadataJson {
        /// Zero-based byte offset.
        offset: usize,
        /// Error class.
        kind: &'static str,
    },
    /// The metadata JSON does not have the shape required for qualification.
    MetadataShape {
        /// Dotted field path.
        path: String,
        /// Expected JSON type or value.
        expected: &'static str,
    },
    /// A metadata input error outside shape decoding occurred.
    MetadataInput {
        /// Error detail.
        detail: String,
    },
    /// The lockfile format version is not the exact approved version.
    LockfileVersion {
        /// Actual version, or zero when missing.
        actual: u64,
    },
    /// The same name/version appears twice in `Cargo.lock`.
    DuplicateLockedPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// The same name/version appears twice in the metadata resolve graph.
    DuplicateResolvedPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A resolved package is absent from `Cargo.lock`.
    MissingLockPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A locked package is absent from the metadata resolve graph.
    UnexpectedLockPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// Lock and metadata disagree about a scalar package fact.
    LockMetadataMismatch {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Mismatched field.
        field: &'static str,
        /// Lockfile value.
        lock: String,
        /// Metadata value.
        metadata: String,
    },
    /// Lock and metadata resolve different package dependency edges.
    LockEdgeMismatch {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Edges present only in `Cargo.lock`.
        lock_only: Vec<String>,
        /// Edges present only in cargo metadata.
        metadata_only: Vec<String>,
    },
    /// `deny.toml` does not enforce the required advisory-denial policy.
    AdvisoryDenial {
        /// One-based line number, or zero for a missing section or key.
        line: usize,
        /// Advisory configuration field.
        field: &'static str,
        /// Actual value or missing marker.
        actual: String,
        /// Required value or constraint.
        expected: &'static str,
    },
    /// No approved pin exists for this package name.
    UnapprovedPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// The package name is approved, but not at the resolved version.
    UnapprovedVersion {
        /// Package name.
        name: String,
        /// Sorted approved versions.
        approved: Vec<String>,
        /// Resolved candidate version.
        actual: String,
    },
    /// A workspace dependency requirement is not an exact `=` pin.
    NonExactDependencyPin {
        /// Workspace package containing the dependency.
        package: String,
        /// Dependency name.
        dependency: String,
        /// Resolved requirement string.
        requirement: String,
    },
    /// A non-workspace package comes from a git or unknown registry source.
    NonRegistrySource {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Offending source.
        offending_source: String,
    },
    /// A non-workspace package has no registry source and is therefore a path override.
    ExternalPathOverride {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A registry package has no checksum in `Cargo.lock`.
    MissingChecksum {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A checksum is present but is not lowercase sha256 hex.
    InvalidChecksum {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// Offending checksum text.
        checksum: String,
    },
    /// A checksum does not equal the approved checksum.
    MutatedChecksum {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A workspace package unexpectedly carries a registry checksum.
    UnexpectedChecksum {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A package has no SPDX license expression in metadata.
    MissingLicense {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
    /// A license expression does not satisfy the approved SPDX allowlist.
    UnapprovedLicense {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// License expression from cargo metadata.
        license: String,
    },
    /// A license is admissible but differs from the exact approved evidence.
    LicenseMismatch {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
        /// License expression from cargo metadata.
        actual: String,
        /// License expression in the approved policy.
        expected: String,
    },
    /// An enabled feature is outside the package's approved feature allowlist.
    DisallowedFeature {
        /// Package name.
        package: String,
        /// Package version.
        version: String,
        /// Enabled but unapproved feature.
        feature: String,
    },
    /// The policy names a feature the resolved package does not declare.
    PolicyFeatureNotDeclared {
        /// Package name.
        package: String,
        /// Undeclared feature.
        feature: String,
    },
    /// The approved crypto provider is absent.
    MissingCryptoProvider {
        /// Provider package name.
        package: String,
        /// Required exact version.
        expected: String,
    },
    /// The approved crypto provider resolved at the wrong version.
    CryptoProviderVersion {
        /// Provider package name.
        package: String,
        /// Required exact version.
        expected: String,
        /// Resolved version.
        actual: String,
    },
    /// More than one instance of an approved crypto provider resolved.
    DuplicateCryptoProvider {
        /// Provider package name.
        package: String,
        /// Resolved instance descriptions.
        instances: Vec<String>,
    },
    /// A banned secondary cryptography crate is present in the resolved graph.
    SecondaryCrypto {
        /// Package name.
        package: String,
        /// Package version.
        version: String,
    },
    /// Policy license IDs do not exactly match `[licenses].allow` in `deny.toml`.
    LicensePolicyMismatch {
        /// Licenses present only in the approved policy.
        policy_only: Vec<String>,
        /// Licenses present only in `deny.toml`.
        deny_only: Vec<String>,
    },
    /// A package pin remains in policy after disappearing from the resolved graph.
    UnconsumedApprovedPackage {
        /// Package name.
        name: String,
        /// Package version.
        version: String,
    },
}

impl fmt::Display for QualificationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLock { line, kind } => write!(f, "Cargo.lock line {line}: {kind}"),
            Self::MalformedPolicy { line, kind } => {
                write!(f, "approved dependency policy line {line}: {kind}")
            }
            Self::MalformedDenyToml { line, kind } => write!(f, "deny.toml line {line}: {kind}"),
            Self::MetadataJson { offset, kind } => {
                write!(f, "cargo metadata JSON error at byte {offset}: {kind}")
            }
            Self::MetadataShape { path, expected } => {
                write!(f, "cargo metadata field {path} is not {expected}")
            }
            Self::MetadataInput { detail } => write!(f, "cargo metadata input error: {detail}"),
            Self::LockfileVersion { actual } => write!(f, "Cargo.lock version {actual} is not 4"),
            Self::DuplicateLockedPackage { name, version } => {
                write!(f, "Cargo.lock contains duplicate package {name} {version}")
            }
            Self::DuplicateResolvedPackage { name, version } => write!(
                f,
                "cargo metadata resolve graph contains duplicate package {name} {version}"
            ),
            Self::MissingLockPackage { name, version } => {
                write!(f, "resolved package {name} {version} is missing from Cargo.lock")
            }
            Self::UnexpectedLockPackage { name, version } => {
                write!(f, "locked package {name} {version} is absent from cargo metadata")
            }
            Self::LockMetadataMismatch {
                name,
                version,
                field,
                lock,
                metadata,
            } => write!(
                f,
                "{name} {version} lock/metadata {field} mismatch: lock={lock}, metadata={metadata}"
            ),
            Self::LockEdgeMismatch {
                name,
                version,
                lock_only,
                metadata_only,
            } => write!(
                f,
                "{name} {version} lock/metadata dependency edge mismatch: lock-only {lock_only:?}, metadata-only {metadata_only:?}"
            ),
            Self::AdvisoryDenial {
                line,
                field,
                actual,
                expected,
            } => write!(
                f,
                "deny.toml line {line}: advisory field {field} is {actual}, required {expected}"
            ),
            Self::UnapprovedPackage { name, version } => {
                write!(f, "package {name} {version} has no approved dependency pin")
            }
            Self::UnapprovedVersion {
                name,
                approved,
                actual,
            } => write!(
                f,
                "package {name} {actual} is not an approved version (approved: {approved:?})"
            ),
            Self::NonExactDependencyPin {
                package,
                dependency,
                requirement,
            } => write!(
                f,
                "workspace package {package} dependency {dependency} uses non-exact requirement {requirement}"
            ),
            Self::NonRegistrySource {
                name,
                version,
                offending_source,
            } => write!(
                f,
                "package {name} {version} uses non-registry source {offending_source}"
            ),
            Self::ExternalPathOverride { name, version } => {
                write!(f, "package {name} {version} is an external path override")
            }
            Self::MissingChecksum { name, version } => {
                write!(f, "registry package {name} {version} has no sha256 checksum")
            }
            Self::InvalidChecksum {
                name,
                version,
                checksum,
            } => write!(
                f,
                "registry package {name} {version} checksum is not sha256 hex: {checksum}"
            ),
            Self::MutatedChecksum { name, version } => write!(
                f,
                "registry package {name} {version} checksum does not match the approved pin"
            ),
            Self::UnexpectedChecksum { name, version } => {
                write!(f, "workspace package {name} {version} unexpectedly has a checksum")
            }
            Self::MissingLicense { name, version } => {
                write!(f, "package {name} {version} has no license expression")
            }
            Self::UnapprovedLicense {
                name,
                version,
                license,
            } => write!(f, "package {name} {version} license is not approved: {license}"),
            Self::LicenseMismatch {
                name,
                version,
                actual,
                expected,
            } => write!(
                f,
                "package {name} {version} license differs from approved policy: actual {actual}, approved {expected}"
            ),
            Self::DisallowedFeature {
                package,
                version,
                feature,
            } => write!(
                f,
                "package {package} {version} enables disallowed feature {feature}"
            ),
            Self::PolicyFeatureNotDeclared { package, feature } => write!(
                f,
                "approved policy names undeclared feature {feature} on {package}"
            ),
            Self::MissingCryptoProvider { package, expected } => {
                write!(f, "approved crypto provider {package} {expected} is missing")
            }
            Self::CryptoProviderVersion {
                package,
                expected,
                actual,
            } => write!(
                f,
                "crypto provider {package} resolved at {actual}, not approved {expected}"
            ),
            Self::DuplicateCryptoProvider { package, instances } => {
                write!(f, "crypto provider {package} is not a singleton: {instances:?}")
            }
            Self::SecondaryCrypto { package, version } => {
                write!(f, "secondary cryptography crate {package} {version} is present")
            }
            Self::LicensePolicyMismatch {
                policy_only,
                deny_only,
            } => write!(
                f,
                "license policy mismatch: policy-only {policy_only:?}, deny-only {deny_only:?}"
            ),
            Self::UnconsumedApprovedPackage { name, version } => {
                write!(f, "approved package {name} {version} is not in the resolved graph")
            }
        }
    }
}

impl std::error::Error for QualificationRefusal {}

impl QualificationRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedLock { .. } => "ERR_LOCK_MALFORMED",
            Self::MalformedPolicy { .. } => "ERR_POLICY_MALFORMED",
            Self::MalformedDenyToml { .. } => "ERR_DENY_TOML_MALFORMED",
            Self::MetadataJson { .. } | Self::MetadataShape { .. } | Self::MetadataInput { .. } => {
                "ERR_METADATA_INPUT"
            }
            Self::LockfileVersion { .. } => "ERR_LOCK_VERSION",
            Self::DuplicateLockedPackage { .. } | Self::DuplicateResolvedPackage { .. } => {
                "ERR_DUPLICATE_PACKAGE"
            }
            Self::MissingLockPackage { .. } | Self::UnexpectedLockPackage { .. } => {
                "ERR_LOCK_METADATA_MISMATCH"
            }
            Self::LockMetadataMismatch { .. } | Self::LockEdgeMismatch { .. } => {
                "ERR_LOCK_METADATA_MISMATCH"
            }
            Self::AdvisoryDenial { .. } => "ERR_ADVISORY_DENIAL",
            Self::UnapprovedPackage { .. } | Self::UnapprovedVersion { .. } => "ERR_UNAPPROVED_PIN",
            Self::NonExactDependencyPin { .. } => "ERR_NON_EXACT_PIN",
            Self::NonRegistrySource { .. } | Self::ExternalPathOverride { .. } => {
                "ERR_NON_REGISTRY_SOURCE"
            }
            Self::MissingChecksum { .. } => "ERR_CHECKSUM_MISSING",
            Self::InvalidChecksum { .. } | Self::MutatedChecksum { .. } => "ERR_CHECKSUM_MISMATCH",
            Self::UnexpectedChecksum { .. } => "ERR_UNEXPECTED_CHECKSUM",
            Self::MissingLicense { .. }
            | Self::UnapprovedLicense { .. }
            | Self::LicenseMismatch { .. }
            | Self::LicensePolicyMismatch { .. } => "ERR_LICENSE_UNAPPROVED",
            Self::DisallowedFeature { .. } | Self::PolicyFeatureNotDeclared { .. } => {
                "ERR_FEATURE_UNAPPROVED"
            }
            Self::MissingCryptoProvider { .. }
            | Self::CryptoProviderVersion { .. }
            | Self::DuplicateCryptoProvider { .. } => "ERR_CRYPTO_PROVIDER",
            Self::SecondaryCrypto { .. } => "ERR_SECONDARY_CRYPTO",
            Self::UnconsumedApprovedPackage { .. } => "ERR_STALE_APPROVED_PIN",
        }
    }
}

fn metadata_error(error: FirewallError) -> QualificationRefusal {
    match error {
        FirewallError::Json { offset, kind } => QualificationRefusal::MetadataJson { offset, kind },
        FirewallError::MetadataShape { path, expected } => {
            QualificationRefusal::MetadataShape { path, expected }
        }
        other => QualificationRefusal::MetadataInput {
            detail: other.to_string(),
        },
    }
}

struct Candidate<'a> {
    key: PackageKey,
    package: &'a Package,
    node: &'a Node,
    workspace: bool,
}

fn candidates(metadata: &Metadata) -> Result<Vec<Candidate<'_>>, QualificationRefusal> {
    let mut out = Vec::new();
    let mut keys = BTreeSet::new();
    for (id, node) in &metadata.nodes {
        let package =
            metadata
                .packages
                .get(id)
                .ok_or_else(|| QualificationRefusal::MetadataShape {
                    path: format!("resolve.nodes[{id}]"),
                    expected: "a package with the same id",
                })?;
        let key = (package.name.clone(), package.version.clone());
        if !keys.insert(key.clone()) {
            return Err(QualificationRefusal::DuplicateResolvedPackage {
                name: key.0,
                version: key.1,
            });
        }
        out.push(Candidate {
            key,
            package,
            node,
            workspace: metadata.workspace_members.contains(id),
        });
    }
    out.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(out)
}

fn lock_entry<'a>(
    lock: &'a CargoLock,
    key: &PackageKey,
) -> Result<&'a LockedPackage, QualificationRefusal> {
    lock.packages
        .get(key)
        .ok_or_else(|| QualificationRefusal::MissingLockPackage {
            name: key.0.clone(),
            version: key.1.clone(),
        })
}

fn validate_key_sets(
    candidates: &[Candidate<'_>],
    lock: &CargoLock,
) -> Result<BTreeSet<PackageKey>, QualificationRefusal> {
    let mut resolved_keys = BTreeSet::new();
    for candidate in candidates {
        lock_entry(lock, &candidate.key)?;
        resolved_keys.insert(candidate.key.clone());
    }
    for key in lock.packages.keys() {
        if !resolved_keys.contains(key) {
            return Err(QualificationRefusal::UnexpectedLockPackage {
                name: key.0.clone(),
                version: key.1.clone(),
            });
        }
    }
    Ok(resolved_keys)
}

fn format_package_keys(keys: &BTreeSet<PackageKey>) -> Vec<String> {
    keys.iter()
        .map(|(name, version)| format!("{name} {version}"))
        .collect()
}

fn validate_lock_edges(
    candidates: &[Candidate<'_>],
    lock: &CargoLock,
    metadata: &Metadata,
) -> Result<(), QualificationRefusal> {
    for candidate in candidates {
        let locked = lock_entry(lock, &candidate.key)?;
        let mut metadata_edges = BTreeSet::new();
        for edge in &candidate.node.deps {
            if !metadata.nodes.contains_key(&edge.pkg) {
                return Err(QualificationRefusal::MetadataShape {
                    path: format!("resolve node dependency {}", edge.pkg),
                    expected: "a resolve node with the same id",
                });
            }
            let dependency = metadata.packages.get(&edge.pkg).ok_or_else(|| {
                QualificationRefusal::MetadataShape {
                    path: format!("resolve node dependency {}", edge.pkg),
                    expected: "a package with the same id",
                }
            })?;
            metadata_edges.insert((dependency.name.clone(), dependency.version.clone()));
        }
        if locked.dependencies != metadata_edges {
            let lock_only = locked
                .dependencies
                .difference(&metadata_edges)
                .cloned()
                .collect();
            let metadata_only = metadata_edges
                .difference(&locked.dependencies)
                .cloned()
                .collect();
            return Err(QualificationRefusal::LockEdgeMismatch {
                name: candidate.key.0.clone(),
                version: candidate.key.1.clone(),
                lock_only: format_package_keys(&lock_only),
                metadata_only: format_package_keys(&metadata_only),
            });
        }
    }
    Ok(())
}

fn validate_exact_dependency_pins(metadata: &Metadata) -> Result<(), QualificationRefusal> {
    for id in &metadata.workspace_members {
        let Some(package) = metadata.packages.get(id) else {
            return Err(QualificationRefusal::MetadataShape {
                path: format!("workspace_members[{id}]"),
                expected: "a package with the same id",
            });
        };
        for dependency in &package.dependencies {
            if dependency.source.is_some() && !dependency.req.starts_with('=') {
                return Err(QualificationRefusal::NonExactDependencyPin {
                    package: package.name.clone(),
                    dependency: dependency.package.clone(),
                    requirement: dependency.req.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_sources(
    candidates: &[Candidate<'_>],
    lock: &CargoLock,
    policy: &ApprovedPolicy,
) -> Result<(), QualificationRefusal> {
    for candidate in candidates {
        let locked = lock_entry(lock, &candidate.key)?;
        let metadata_source = candidate.package.source.as_deref();
        let lock_source = locked.source.as_deref();
        if candidate.workspace {
            if metadata_source.is_some() || lock_source.is_some() {
                return Err(QualificationRefusal::NonRegistrySource {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                    offending_source: metadata_source
                        .or(lock_source)
                        .unwrap_or("<unexpected workspace source>")
                        .to_owned(),
                });
            }
            continue;
        }

        if metadata_source.is_none() || lock_source.is_none() {
            return Err(QualificationRefusal::ExternalPathOverride {
                name: candidate.key.0.clone(),
                version: candidate.key.1.clone(),
            });
        }
        for source in [metadata_source, lock_source].into_iter().flatten() {
            if source != policy.registry {
                return Err(QualificationRefusal::NonRegistrySource {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                    offending_source: source.to_owned(),
                });
            }
        }
        if metadata_source != lock_source {
            return Err(QualificationRefusal::LockMetadataMismatch {
                name: candidate.key.0.clone(),
                version: candidate.key.1.clone(),
                field: "source",
                lock: lock_source.unwrap_or("<missing>").to_owned(),
                metadata: metadata_source.unwrap_or("<missing>").to_owned(),
            });
        }
    }
    Ok(())
}

fn scoped_postgres_crypto_parents(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "hmac" | "sha2" | "md-5" => Some(&["postgres-protocol"]),
        "chacha20" => Some(&["rand"]),
        "openssl" => Some(&["native-tls"]),
        "openssl-sys" => Some(&["native-tls", "openssl"]),
        _ => None,
    }
}

/// Returns true only when every normal/build inbound edge to a banned primitive
/// comes from its exact pinned PostgreSQL/TLS implementation parent. This does
/// not approve the primitive for workspace proof cryptography; it recognizes
/// the protocol implementation inside the deliberately qualified PostgreSQL
/// client stack while preserving refusal for direct or transitive use anywhere
/// outside that stack.
/// Mirrors the firewall reachability exception: cargo metadata cannot prune
/// the feature-disabled optional ring edge of rustls-webpki from the resolve
/// graph. ring is admissible only when every inbound parent in the resolved
/// graph is rustls-webpki; `cargo tree -e normal` confirms it never compiles.
fn is_inert_webpki_ring(candidate: &Candidate<'_>, metadata: &Metadata) -> bool {
    if candidate.package.name != "ring" {
        return false;
    }
    let mut inbound = 0_usize;
    for (parent_id, parent_node) in &metadata.nodes {
        let has_edge = parent_node
            .deps
            .iter()
            .any(|edge| edge.pkg == candidate.package.id);
        if !has_edge {
            continue;
        }
        inbound = inbound.saturating_add(1);
        let Some(parent) = metadata.packages.get(parent_id) else {
            return false;
        };
        if parent.name != "rustls-webpki" {
            return false;
        }
    }
    inbound != 0
}

fn is_scoped_postgres_crypto(candidate: &Candidate<'_>, metadata: &Metadata) -> bool {
    let Some(allowed_parents) = scoped_postgres_crypto_parents(&candidate.package.name) else {
        return false;
    };
    let mut inbound = 0_usize;
    for (parent_id, parent_node) in &metadata.nodes {
        let has_edge = parent_node
            .deps
            .iter()
            .any(|edge| edge.pkg == candidate.package.id);
        if !has_edge {
            continue;
        }
        inbound = inbound.saturating_add(1);
        let Some(parent) = metadata.packages.get(parent_id) else {
            return false;
        };
        if !allowed_parents.contains(&parent.name.as_str()) {
            return false;
        }
    }
    inbound != 0
}

fn validate_crypto_exclusivity(
    candidates: &[Candidate<'_>],
    metadata: &Metadata,
    policy: &ApprovedPolicy,
) -> Result<(), QualificationRefusal> {
    for pin in &policy.crypto_providers {
        let mut instances = Vec::new();
        let mut versions = BTreeSet::new();
        for candidate in candidates
            .iter()
            .filter(|candidate| candidate.package.name == pin.name)
        {
            versions.insert(candidate.package.version.clone());
            instances.push(format!(
                "{}@{} from {}",
                candidate.package.name,
                candidate.package.version,
                candidate
                    .package
                    .source
                    .as_deref()
                    .unwrap_or("<workspace-or-path>")
            ));
        }
        if instances.is_empty() {
            return Err(QualificationRefusal::MissingCryptoProvider {
                package: pin.name.clone(),
                expected: pin.version.clone(),
            });
        }
        if instances.len() > 1 {
            instances.sort();
            return Err(QualificationRefusal::DuplicateCryptoProvider {
                package: pin.name.clone(),
                instances,
            });
        }
        if let Some(actual) = versions.iter().next() {
            if actual != &pin.version {
                return Err(QualificationRefusal::CryptoProviderVersion {
                    package: pin.name.clone(),
                    expected: pin.version.clone(),
                    actual: actual.clone(),
                });
            }
        }
    }

    for candidate in candidates {
        if policy.secondary_crypto.contains(&candidate.package.name)
            && !is_scoped_postgres_crypto(candidate, metadata)
            && !is_inert_webpki_ring(candidate, metadata)
        {
            return Err(QualificationRefusal::SecondaryCrypto {
                package: candidate.package.name.clone(),
                version: candidate.package.version.clone(),
            });
        }
    }
    Ok(())
}

fn unapproved_package(policy: &ApprovedPolicy, key: &PackageKey) -> QualificationRefusal {
    let approved: Vec<String> = policy
        .packages
        .keys()
        .filter(|(name, _)| name == &key.0)
        .map(|(_, version)| version.clone())
        .collect();
    if approved.is_empty() {
        QualificationRefusal::UnapprovedPackage {
            name: key.0.clone(),
            version: key.1.clone(),
        }
    } else {
        QualificationRefusal::UnapprovedVersion {
            name: key.0.clone(),
            approved,
            actual: key.1.clone(),
        }
    }
}

fn validate_policy_package_kind(
    candidate: &Candidate<'_>,
    approved: &ApprovedPackage,
) -> Result<(), QualificationRefusal> {
    let resolved_kind = if candidate.workspace {
        PackageKind::Workspace
    } else {
        PackageKind::Registry
    };
    if approved.kind == resolved_kind {
        Ok(())
    } else {
        Err(QualificationRefusal::MalformedPolicy {
            line: 0,
            kind: "approved package kind does not match the resolved package source",
        })
    }
}

fn validate_license(
    candidate: &Candidate<'_>,
    approved: &ApprovedPackage,
    policy: &ApprovedPolicy,
) -> Result<(), QualificationRefusal> {
    let Some(license) = candidate.package.license.as_deref() else {
        return Err(QualificationRefusal::MissingLicense {
            name: candidate.key.0.clone(),
            version: candidate.key.1.clone(),
        });
    };
    if !license_expression_is_approved(license, &policy.approved_licenses) {
        return Err(QualificationRefusal::UnapprovedLicense {
            name: candidate.key.0.clone(),
            version: candidate.key.1.clone(),
            license: license.to_owned(),
        });
    }
    if license != approved.license {
        return Err(QualificationRefusal::LicenseMismatch {
            name: candidate.key.0.clone(),
            version: candidate.key.1.clone(),
            actual: license.to_owned(),
            expected: approved.license.clone(),
        });
    }
    Ok(())
}

fn validate_features(
    candidate: &Candidate<'_>,
    approved: &ApprovedPackage,
) -> Result<(), QualificationRefusal> {
    for feature in &candidate.node.features {
        if !approved.features.contains(feature) {
            return Err(QualificationRefusal::DisallowedFeature {
                package: candidate.key.0.clone(),
                version: candidate.key.1.clone(),
                feature: feature.clone(),
            });
        }
    }
    for feature in &approved.features {
        if !candidate.package.features.contains_key(feature) {
            return Err(QualificationRefusal::PolicyFeatureNotDeclared {
                package: candidate.key.0.clone(),
                feature: feature.clone(),
            });
        }
    }
    Ok(())
}

fn validate_checksum(
    candidate: &Candidate<'_>,
    locked: &LockedPackage,
    approved: &ApprovedPackage,
) -> Result<(), QualificationRefusal> {
    match approved.kind {
        PackageKind::Workspace => {
            if locked.checksum.is_some() {
                return Err(QualificationRefusal::UnexpectedChecksum {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                });
            }
        }
        PackageKind::Registry => {
            let Some(checksum) = locked.checksum.as_deref() else {
                return Err(QualificationRefusal::MissingChecksum {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                });
            };
            if !is_sha256_hex(checksum) {
                return Err(QualificationRefusal::InvalidChecksum {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                    checksum: checksum.to_owned(),
                });
            }
            let expected = approved.checksum.as_deref().unwrap_or_default();
            if checksum != expected {
                return Err(QualificationRefusal::MutatedChecksum {
                    name: candidate.key.0.clone(),
                    version: candidate.key.1.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_license_alignment(
    policy: &ApprovedPolicy,
    deny_toml: &str,
) -> Result<(), QualificationRefusal> {
    let deny_licenses = parse_deny_license_allowlist(deny_toml)?;
    if policy.approved_licenses == deny_licenses {
        return Ok(());
    }
    let policy_only = policy
        .approved_licenses
        .difference(&deny_licenses)
        .cloned()
        .collect();
    let deny_only = deny_licenses
        .difference(&policy.approved_licenses)
        .cloned()
        .collect();
    Err(QualificationRefusal::LicensePolicyMismatch {
        policy_only,
        deny_only,
    })
}

pub(crate) fn qualify_locked_graph_with_metadata(
    cargo_lock_toml: &str,
    cargo_metadata_json: &str,
    approved_policy_toml: &str,
    cargo_deny_toml: &str,
) -> Result<(QualificationReport, Metadata), QualificationRefusal> {
    let (policy, lock, metadata) = std::thread::scope(|scope| {
        let metadata_handle =
            scope.spawn(|| parse_metadata(cargo_metadata_json).map_err(metadata_error));
        let policy_and_lock = (|| -> Result<(ApprovedPolicy, CargoLock), QualificationRefusal> {
            let policy = parse_approved_policy(approved_policy_toml)?;
            validate_license_alignment(&policy, cargo_deny_toml)?;
            validate_advisory_denial(cargo_deny_toml)?;
            let lock = parse_cargo_lock(cargo_lock_toml)?;
            Ok((policy, lock))
        })();
        let metadata_result = match metadata_handle.join() {
            Ok(result) => result,
            Err(_) => Err(QualificationRefusal::MetadataInput {
                detail: "metadata parser worker thread panicked".to_owned(),
            }),
        };
        let (policy, lock) = policy_and_lock?;
        let metadata = metadata_result?;
        Ok((policy, lock, metadata))
    })?;
    let candidates = candidates(&metadata)?;
    let resolved_keys = validate_key_sets(&candidates, &lock)?;
    validate_lock_edges(&candidates, &lock, &metadata)?;
    validate_exact_dependency_pins(&metadata)?;
    validate_sources(&candidates, &lock, &policy)?;
    validate_crypto_exclusivity(&candidates, &metadata, &policy)?;

    let mut registry_packages = 0_usize;
    let mut workspace_packages = 0_usize;
    let mut qualified_feature_activations = 0_usize;
    for candidate in &candidates {
        let locked = lock_entry(&lock, &candidate.key)?;
        let approved = policy
            .packages
            .get(&candidate.key)
            .ok_or_else(|| unapproved_package(&policy, &candidate.key))?;
        validate_policy_package_kind(candidate, approved)?;
        validate_license(candidate, approved, &policy)?;
        validate_features(candidate, approved)?;
        validate_checksum(candidate, locked, approved)?;
        if candidate.workspace {
            workspace_packages = workspace_packages.saturating_add(1);
        } else {
            registry_packages = registry_packages.saturating_add(1);
        }
        qualified_feature_activations =
            qualified_feature_activations.saturating_add(candidate.node.features.len());
    }

    for key in policy.packages.keys() {
        if !resolved_keys.contains(key) {
            return Err(QualificationRefusal::UnconsumedApprovedPackage {
                name: key.0.clone(),
                version: key.1.clone(),
            });
        }
    }

    Ok((
        QualificationReport::new(
            lock.packages.len(),
            candidates.len(),
            registry_packages,
            workspace_packages,
            qualified_feature_activations,
        ),
        metadata,
    ))
}

/// Qualifies a locked dependency candidate without performing any effect.
///
/// Parameters are the exact text of `Cargo.lock`, the JSON produced by
/// `cargo metadata --format-version 1 --locked` (conservatively also
/// `--all-features` in the workspace checker), the checked-in approved graph
/// policy, and `deny.toml`. Success is proof only of the locked supply-chain
/// candidate. It is **not** a build-reproducibility claim; that ruling remains
/// deferred to Tasks 1.68-1.69 and is recorded as such in the report.
pub fn qualify_locked_graph(
    cargo_lock_toml: &str,
    cargo_metadata_json: &str,
    approved_policy_toml: &str,
    cargo_deny_toml: &str,
) -> Result<QualificationReport, QualificationRefusal> {
    qualify_locked_graph_with_metadata(
        cargo_lock_toml,
        cargo_metadata_json,
        approved_policy_toml,
        cargo_deny_toml,
    )
    .map(|(report, _)| report)
}
