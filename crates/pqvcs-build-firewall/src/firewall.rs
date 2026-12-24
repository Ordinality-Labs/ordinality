//! Build-firewall policy evaluation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::metadata::{
    parse_metadata, Metadata, NodeDep, Package, PackageDep, KIND_BUILD, KIND_NORMAL,
};
use crate::qualification::qualify_locked_graph_with_metadata;
use crate::regular_file;
use crate::toml_input::{
    inline_value, strip_comment as strip_toml_comment, unquote_key, unquote_string,
};
use crate::{FirewallError, QualificationReport};

const TRUST_CRATES: [&str; 3] = ["pqvcs-kernel", "pqvcs-keystore", "pqvcs-sign"];
const DEV_ONLY_SUPPORT_CRATES: [&str; 2] = ["pqvcs-wire-test-support", "pqvcs-dev-feature-unify"];
const TEST_DOUBLE_FEATURES: [&str; 6] = [
    "test-utils",
    "test-hooks",
    "test-signer",
    "simfs",
    "sim-signer",
    "server-sim",
];
const TEST_DOUBLES: [&str; 3] = ["TestRootSigner", "SimFs", "SimSigner"];

/// Which boundary rule rejected a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryRule {
    /// Kernel, key-store or signing on-ramp purity.
    TrustCrate,
    /// The forward-looking sans-I/O server-core boundary.
    ServerCore,
    /// The authoritative server write path, where database engines, HTTP/3 and gRPC are barred.
    AuthoritativePath,
}

/// One typed build-firewall violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A boundary crate reaches a forbidden dependency.
    ForbiddenDependency {
        /// Rule that applies.
        rule: BoundaryRule,
        /// Workspace crate whose normal/build graph was traversed.
        dependent: String,
        /// Forbidden resolved dependency.
        dependency: String,
        /// Forbidden dependency class.
        category: &'static str,
    },
    /// A workspace dependency requirement is not an exact `=` pin.
    NonExactWorkspacePin {
        /// Dependency name.
        dependency: String,
        /// Requirement as written.
        requirement: String,
        /// One-based line in the root manifest.
        line: usize,
    },
    /// A package manifest dependency requirement is not an exact `=` pin.
    NonExactDependencyPin {
        /// Workspace package containing the dependency.
        package: String,
        /// Dependency name.
        dependency: String,
        /// Resolved requirement string.
        requirement: String,
    },
    /// The approved AWS-LC provider is missing.
    MissingCryptoProvider {
        /// Provider package name.
        package: &'static str,
        /// Required exact version.
        expected: &'static str,
    },
    /// The approved AWS-LC provider has the wrong version.
    CryptoProviderVersion {
        /// Provider package name.
        package: &'static str,
        /// Required exact version.
        expected: &'static str,
        /// Resolved version.
        actual: String,
    },
    /// More than one version of an AWS-LC provider resolved.
    DuplicateCryptoProvider {
        /// Provider package name.
        package: &'static str,
        /// Sorted resolved versions.
        versions: Vec<String>,
    },
    /// A secondary cryptography implementation is reachable from production code.
    SecondaryCrypto {
        /// Workspace crate whose graph reaches it.
        dependent: String,
        /// Secondary crypto crate.
        dependency: String,
    },
    /// `pqvcs-server-sim` is reachable through a production normal/build edge.
    ServerSimInProduction {
        /// Workspace crate whose graph reaches the simulator.
        dependent: String,
    },
    /// A dev-only support crate is reachable through a production normal/build edge.
    DevOnlyCrateInProduction {
        /// Workspace crate whose graph reaches the dev-only crate.
        dependent: String,
        /// Dev-only workspace crate reached via normal/build edges.
        dependency: String,
    },
    /// A test-double feature is reachable from a production default/build edge.
    TestDoubleFeatureInRelease {
        /// Package with the offending activation.
        package: String,
        /// Test-double feature.
        feature: String,
        /// Where it was activated.
        evidence: String,
    },
    /// A test-double type or use is not guarded out of release code.
    UngatedTestDouble {
        /// Workspace package containing the source.
        package: String,
        /// Test-double type.
        double: &'static str,
        /// Source path.
        path: PathBuf,
        /// One-based line number.
        line: usize,
    },
    /// A test-double feature lacks its release compile-time refusal.
    MissingReleaseRefusal {
        /// Workspace package containing the feature or simulator.
        package: String,
        /// Test-double feature or crate.
        double: String,
    },
    /// `pqvcs-server-core` does not forbid unsafe at a crate root.
    ServerCoreUnsafe {
        /// Crate-root source path missing `#![forbid(unsafe_code)]`.
        path: PathBuf,
    },
    /// A required trust-boundary crate is absent from the workspace.
    MissingBoundaryCrate {
        /// Missing crate name.
        package: &'static str,
    },
}

impl Violation {
    /// Stable machine-readable class for CLI output and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForbiddenDependency { rule, .. } => match rule {
                BoundaryRule::TrustCrate => "ERR_TRUST_BOUNDARY",
                BoundaryRule::ServerCore => "ERR_SERVER_CORE_BOUNDARY",
                BoundaryRule::AuthoritativePath => "ERR_AUTHORITATIVE_PATH",
            },
            Self::NonExactWorkspacePin { .. } | Self::NonExactDependencyPin { .. } => {
                "ERR_NON_EXACT_PIN"
            }
            Self::MissingCryptoProvider { .. }
            | Self::CryptoProviderVersion { .. }
            | Self::DuplicateCryptoProvider { .. } => "ERR_CRYPTO_PROVIDER",
            Self::SecondaryCrypto { .. } => "ERR_SECONDARY_CRYPTO",
            Self::ServerSimInProduction { .. } => "ERR_SERVER_SIM_IN_PRODUCTION",
            Self::DevOnlyCrateInProduction { .. } => "ERR_DEV_ONLY_CRATE_IN_PRODUCTION",
            Self::TestDoubleFeatureInRelease { .. }
            | Self::UngatedTestDouble { .. }
            | Self::MissingReleaseRefusal { .. } => "ERR_TEST_DOUBLE_IN_RELEASE",
            Self::ServerCoreUnsafe { .. } => "ERR_UNSAFE_NOT_FORBIDDEN",
            Self::MissingBoundaryCrate { .. } => "ERR_BOUNDARY_CRATE_MISSING",
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// One source file supplied to the pure analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Absolute path used in cargo metadata.
    pub path: PathBuf,
    /// UTF-8 source text.
    pub text: String,
}

/// A complete firewall evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    /// Deterministically ordered violations; empty means clean.
    pub violations: Vec<Violation>,
    /// Number of workspace crates inspected.
    pub workspace_crates: usize,
    /// Number of resolved packages in cargo metadata.
    pub resolved_packages: usize,
    /// Locked-graph qualification evidence when the workspace checker ran.
    /// Pure input analysis does not fabricate this field.
    pub qualification: Option<QualificationReport>,
}

/// Evaluates a workspace manifest, cargo-metadata JSON and source files.
pub fn analyze_workspace_inputs(
    workspace_toml: &str,
    metadata_json: &str,
    sources: &[SourceFile],
) -> Result<AnalysisReport, FirewallError> {
    let metadata = parse_metadata(metadata_json)?;
    Ok(analyze_metadata(workspace_toml, &metadata, sources))
}

fn cargo_metadata(root: &Path, all_features: bool, offline: bool) -> Result<String, FirewallError> {
    let mut args = vec!["metadata", "--format-version", "1", "--locked"];
    if all_features {
        args.push("--all-features");
    }
    if offline {
        args.push("--offline");
    }
    let output = Command::new("cargo")
        .args(&args)
        .current_dir(root)
        .output()
        .map_err(|source| FirewallError::Io {
            path: "cargo metadata".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(FirewallError::CargoMetadata {
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    String::from_utf8(output.stdout).map_err(|_| FirewallError::MetadataUtf8)
}

/// Reads and evaluates the workspace at `root` without modifying it.
pub fn check_workspace(root: &Path) -> Result<AnalysisReport, FirewallError> {
    check_workspace_with_options(root, false, None, None)
}

/// Reads and evaluates `root` offline, honoring [`crate::PRECOMPUTED_GRAPH_ENV`] if set.
pub fn check_workspace_offline(root: &Path) -> Result<AnalysisReport, FirewallError> {
    let env_path = std::env::var_os(crate::precomputed::PRECOMPUTED_GRAPH_ENV);
    check_workspace_with_options(root, true, env_path.as_deref().map(Path::new), None)
}

pub(crate) fn check_workspace_with_options(
    root: &Path,
    offline: bool,
    precomputed_bundle: Option<&Path>,
    metadata_path: Option<&Path>,
) -> Result<AnalysisReport, FirewallError> {
    let root = root.canonicalize().map_err(|source| FirewallError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let (workspace_toml, qualification, metadata, preloaded) = std::thread::scope(|scope| {
        let preload_handle = scope.spawn(|| preload_workspace_crates_sources(&root));
        let inputs_and_qual = (|| -> Result<_, FirewallError> {
            let workspace_toml =
                read_string(&root.join("Cargo.toml"), regular_file::MAX_MANIFEST_BYTES)?;
            let cargo_lock =
                read_string(&root.join("Cargo.lock"), regular_file::MAX_MANIFEST_BYTES)?;
            let approved_policy = read_string(
                &root.join("supply-chain").join("approved-graph.toml"),
                regular_file::MAX_MANIFEST_BYTES,
            )?;
            let cargo_deny =
                read_string(&root.join("deny.toml"), regular_file::MAX_MANIFEST_BYTES)?;
            // `--all-features` is the conservative feature universe matching cargo-deny.
            let (metadata_json, bundle_root) = match (precomputed_bundle, metadata_path) {
                (Some(path), _) => {
                    crate::precomputed::load_metadata_for_lock(path, cargo_lock.as_bytes())?
                }
                (None, Some(path)) => (read_string(path, regular_file::MAX_METADATA_BYTES)?, None),
                (None, None) => (cargo_metadata(&root, true, offline)?, None),
            };
            let (qualification, mut metadata) = qualify_locked_graph_with_metadata(
                &cargo_lock,
                &metadata_json,
                &approved_policy,
                &cargo_deny,
            )?;
            if let Some(from_root) = bundle_root.as_deref() {
                crate::precomputed::remap_workspace_manifests(&mut metadata, from_root, &root)?;
            }
            Ok((workspace_toml, qualification, metadata))
        })();
        let preloaded = preload_handle.join().unwrap_or_default();
        let (workspace_toml, qualification, metadata) = inputs_and_qual?;
        Ok::<_, FirewallError>((workspace_toml, qualification, metadata, preloaded))
    })?;
    let sources = load_sources_indexed_with_preload(&metadata, preloaded)?;
    let mut report =
        analyze_metadata_with_sources(&workspace_toml, &metadata, SourceLookup::Indexed(&sources));
    report.qualification = Some(qualification);
    Ok(report)
}

fn read_string(path: &Path, max_bytes: u64) -> Result<String, FirewallError> {
    regular_file::read_to_string_bounded(path, max_bytes).map_err(|source| FirewallError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn is_source_scan_target(name: &str) -> bool {
    is_production_scan_target(name)
        || name == "pqvcs-server-sim"
        || DEV_ONLY_SUPPORT_CRATES.contains(&name)
}

struct LoadedSources {
    files: Vec<SourceFile>,
    scans: Vec<FileDoubleScan>,
    by_package: BTreeMap<String, (PathBuf, Vec<usize>)>,
}

#[derive(Clone, Copy)]
enum SourceLookup<'a> {
    Indexed(&'a LoadedSources),
    Slice(&'a [SourceFile]),
}

const PRODUCTION_SCAN_TARGETS: [&str; 22] = [
    "pqvcs-kernel",
    "pqvcs-keystore",
    "pqvcs-sign",
    "pqvcs-cli-core",
    "pqvcs-cli-git",
    "pqvcs-cli-wc",
    "pqvcs-cli",
    "pqvcs-hosted-client",
    "pqvcs-server-admission",
    "pqvcs-server-concealment",
    "pqvcs-server-error",
    "pqvcs-server-foundation",
    "pqvcs-server-governance",
    "pqvcs-server-hosted",
    "pqvcs-server-identity",
    "pqvcs-server-ops",
    "pqvcs-server-proofs",
    "pqvcs-server-qualification",
    "pqvcs-server",
    "pqvcs-client",
    "pqvcs-witness",
    "pqvcs-wire",
];

type PreloadedCrateSources =
    HashMap<PathBuf, Result<Vec<(SourceFile, FileDoubleScan)>, FirewallError>>;

fn load_and_scan_src_dir(
    src_dir: &Path,
) -> Result<Vec<(SourceFile, FileDoubleScan)>, FirewallError> {
    let mut pkg_paths = Vec::new();
    match fs::metadata(src_dir) {
        Ok(meta) if meta.is_dir() => collect_rs_files(src_dir, &mut pkg_paths)?,
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(FirewallError::Io {
                path: src_dir.display().to_string(),
                source,
            });
        }
    }
    pkg_paths.sort();
    pkg_paths.dedup();
    let mut out = Vec::with_capacity(pkg_paths.len());
    for path in pkg_paths {
        let text = read_string(&path, regular_file::MAX_SOURCE_BYTES)?;
        let file = SourceFile { path, text };
        let scan = scan_source_for_test_doubles(&file);
        out.push((file, scan));
    }
    Ok(out)
}

fn preload_workspace_crates_sources(root: &Path) -> PreloadedCrateSources {
    let crates_dir = root.join("crates");
    if !crates_dir.is_dir() {
        return HashMap::new();
    }
    let mut src_dirs = Vec::with_capacity(
        PRODUCTION_SCAN_TARGETS
            .len()
            .saturating_add(DEV_ONLY_SUPPORT_CRATES.len())
            .saturating_add(1),
    );
    for name in PRODUCTION_SCAN_TARGETS
        .iter()
        .chain(std::iter::once(&"pqvcs-server-sim"))
        .chain(DEV_ONLY_SUPPORT_CRATES.iter())
    {
        let crate_dir = crates_dir.join(name);
        if crate_dir.is_dir() {
            src_dirs.push(canonical_or_original(&crate_dir).join("src"));
        }
    }
    if src_dirs.is_empty() {
        return HashMap::new();
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(2)
        .min(src_dirs.len());
    if workers <= 1 {
        let mut map = HashMap::with_capacity(src_dirs.len());
        for src_dir in src_dirs {
            let res = load_and_scan_src_dir(&src_dir);
            map.insert(src_dir, res);
        }
        return map;
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let src_dirs_ref = &src_dirs;
    let next_idx_ref = &next_idx;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(move || {
                let mut part = Vec::new();
                loop {
                    let idx = next_idx_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(src_dir) = src_dirs_ref.get(idx) else {
                        break;
                    };
                    part.push((src_dir.clone(), load_and_scan_src_dir(src_dir)));
                }
                part
            }));
        }
        let mut map = HashMap::with_capacity(src_dirs.len());
        for handle in handles {
            if let Ok(part) = handle.join() {
                for (dir, res) in part {
                    map.insert(dir, res);
                }
            }
        }
        map
    })
}

fn load_sources_indexed_with_preload(
    metadata: &Metadata,
    mut preloaded: PreloadedCrateSources,
) -> Result<LoadedSources, FirewallError> {
    let mut files: Vec<SourceFile> = Vec::new();
    let mut scans: Vec<FileDoubleScan> = Vec::new();
    let mut path_to_index: HashMap<PathBuf, usize> = HashMap::new();
    let mut by_package = BTreeMap::new();
    let mut missing_packages: Vec<(String, PathBuf)> = Vec::new();

    for package in workspace_packages(metadata) {
        if !is_source_scan_target(&package.name) {
            continue;
        }
        let Some(dir) = Path::new(&package.manifest_path).parent() else {
            continue;
        };
        let src_dir = canonical_or_original(dir).join("src");
        if let Some(preloaded_res) = preloaded.remove(&src_dir) {
            let loaded_entries = preloaded_res?;
            let mut indices = Vec::with_capacity(loaded_entries.len());
            for (file, scan) in loaded_entries {
                let idx = if let Some(&existing) = path_to_index.get(&file.path) {
                    existing
                } else {
                    let idx = files.len();
                    path_to_index.insert(file.path.clone(), idx);
                    files.push(file);
                    scans.push(scan);
                    idx
                };
                indices.push(idx);
            }
            by_package.insert(package.id.clone(), (src_dir, indices));
        } else {
            missing_packages.push((package.id.clone(), src_dir));
        }
    }

    if !missing_packages.is_empty() {
        let mut unique_paths: Vec<PathBuf> = Vec::new();
        let mut pending_by_pkg: Vec<(String, PathBuf, Vec<usize>)> =
            Vec::with_capacity(missing_packages.len());
        let base_idx = files.len();
        for (pkg_id, src_dir) in missing_packages {
            let mut pkg_paths = Vec::new();
            match fs::metadata(&src_dir) {
                Ok(meta) if meta.is_dir() => collect_rs_files(&src_dir, &mut pkg_paths)?,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(FirewallError::Io {
                        path: src_dir.display().to_string(),
                        source,
                    });
                }
            }
            pkg_paths.sort();
            pkg_paths.dedup();
            let mut indices = Vec::with_capacity(pkg_paths.len());
            for path in pkg_paths {
                let idx = if let Some(&existing) = path_to_index.get(&path) {
                    existing
                } else {
                    let idx = base_idx.saturating_add(unique_paths.len());
                    path_to_index.insert(path.clone(), idx);
                    unique_paths.push(path);
                    idx
                };
                indices.push(idx);
            }
            pending_by_pkg.push((pkg_id, src_dir, indices));
        }

        for path in unique_paths {
            let text = read_string(&path, regular_file::MAX_SOURCE_BYTES)?;
            let file = SourceFile { path, text };
            scans.push(scan_source_for_test_doubles(&file));
            files.push(file);
        }
        for (pkg_id, src_dir, indices) in pending_by_pkg {
            by_package.insert(pkg_id, (src_dir, indices));
        }
    }

    Ok(LoadedSources {
        files,
        scans,
        by_package,
    })
}

#[cfg(test)]
fn load_sources(metadata: &Metadata) -> Result<Vec<SourceFile>, FirewallError> {
    let mut loaded = load_sources_indexed_with_preload(metadata, HashMap::new())?.files;
    loaded.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(loaded)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), FirewallError> {
    let entries = fs::read_dir(dir).map_err(|source| FirewallError::Io {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| FirewallError::Io {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|source| FirewallError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if file_type.is_dir() {
            collect_rs_files(&path, out)?;
        } else if file_type.is_file() && path.extension() == Some(std::ffi::OsStr::new("rs")) {
            out.push(path);
        }
    }
    Ok(())
}

fn analyze_metadata(
    workspace_toml: &str,
    metadata: &Metadata,
    sources: &[SourceFile],
) -> AnalysisReport {
    analyze_metadata_with_sources(workspace_toml, metadata, SourceLookup::Slice(sources))
}

fn analyze_metadata_with_sources(
    workspace_toml: &str,
    metadata: &Metadata,
    sources: SourceLookup<'_>,
) -> AnalysisReport {
    let (mut violations, test_double_violations) = std::thread::scope(|scope| {
        let td_handle = scope.spawn(|| check_test_doubles(metadata, sources));
        let reachability = compute_workspace_reachability(metadata);
        let mut violations = Vec::new();
        violations.extend(check_workspace_pins(workspace_toml));
        violations.extend(check_dependency_pins(metadata));
        violations.extend(check_crypto_provider(metadata, &reachability));
        violations.extend(check_hosted_database_boundary(metadata));
        violations.extend(check_trust_boundaries(metadata, &reachability));
        violations.extend(check_server_core(metadata, &reachability, sources));
        violations.extend(check_server_sim(metadata, &reachability, sources));
        violations.extend(check_dev_only_support_crates(
            metadata,
            &reachability,
            sources,
        ));
        let td = td_handle
            .join()
            .unwrap_or_else(|_| check_test_doubles(metadata, sources));
        (violations, td)
    });
    violations.extend(test_double_violations);
    AnalysisReport {
        violations,
        workspace_crates: metadata.workspace_members.len(),
        resolved_packages: metadata.nodes.len(),
        qualification: None,
    }
}

fn workspace_packages(metadata: &Metadata) -> Vec<&Package> {
    metadata
        .workspace_members
        .iter()
        .filter_map(|id| metadata.packages.get(id))
        .collect()
}

fn workspace_package<'a>(metadata: &'a Metadata, name: &str) -> Option<&'a Package> {
    workspace_packages(metadata)
        .into_iter()
        .find(|package| package.name == name)
}

fn forbidden_trust_category(name: &str) -> Option<&'static str> {
    match name {
        "tokio" | "async-std" | "smol" | "hyper" | "reqwest" | "axum" | "tonic" | "h3"
        | "quinn" => Some("networking/async runtime"),
        "serde" | "serde_json" | "serde_core" => Some("general serialization"),
        "rusqlite" | "sqlx" | "sled" | "rocksdb" | "redb" | "diesel" | "libsqlite3-sys"
        | "postgres" => Some("database"),
        _ => None,
    }
}

fn forbidden_server_core_category(name: &str) -> Option<&'static str> {
    if name.starts_with("tokio") {
        return Some("Tokio/async runtime");
    }
    match name {
        "hyper" | "hyper-util" | "reqwest" | "axum" | "tonic" | "h3" | "quinn" | "rustls"
        | "async-std" | "smol" => Some("network"),
        "rusqlite" | "sqlx" | "sled" | "rocksdb" | "redb" | "diesel" | "libsqlite3-sys"
        | "postgres" => Some("database"),
        "rustix" | "cap-std" | "fs-err" | "tempfile" | "async-fs" | "tokio-fs" => {
            Some("filesystem")
        }
        _ => None,
    }
}

fn is_database_or_rpc(name: &str) -> bool {
    matches!(
        name,
        "rusqlite"
            | "sqlx"
            | "sled"
            | "rocksdb"
            | "redb"
            | "diesel"
            | "libsqlite3-sys"
            | "postgres"
            | "h3"
            | "quinn"
            | "tonic"
    )
}

fn is_secondary_crypto(name: &str) -> bool {
    name.starts_with("pqcrypto")
        || name.starts_with("libcrux")
        || matches!(
            name,
            "aes"
                | "aes-gcm"
                | "aes-soft"
                | "argon2"
                | "bcrypt"
                | "blake2"
                | "blake3"
                | "blowfish"
                | "botan"
                | "botan-sys"
                | "boring"
                | "boring-sys"
                | "camellia"
                | "cast5"
                | "cbc"
                | "cfb-mode"
                | "chacha20poly1305"
                | "cmac"
                | "crystals-dilithium"
                | "ctr"
                | "curve25519-dalek"
                | "curve448"
                | "des"
                | "dilithium"
                | "ecb"
                | "ecdsa"
                | "ed25519"
                | "ed25519-dalek"
                | "ed448"
                | "fips203"
                | "fips204"
                | "fips205"
                | "hkdf"
                | "hmac"
                | "idea"
                | "k256"
                | "libsodium-sys"
                | "mbedtls"
                | "md-5"
                | "md5"
                | "ml-dsa"
                | "ml-kem"
                | "ofb"
                | "oqs"
                | "oqs-sys"
                | "openssl"
                | "openssl-sys"
                | "p256"
                | "p384"
                | "p521"
                | "pbkdf2"
                | "pmac"
                | "poly1305"
                | "polyval"
                | "rc2"
                | "ring"
                | "ripemd"
                | "rsa"
                | "scrypt"
                | "secp256k1"
                | "serpent"
                | "sha1"
                | "sha1-checked"
                | "sha2"
                | "sha3"
                | "slh-dsa"
                | "sm3"
                | "sm4"
                | "sodiumoxide"
                | "streebog"
                | "twofish"
                | "whirlpool"
                | "wolfssl"
                | "x25519-dalek"
                | "x448"
        )
}

fn reachable_normal_build<'a>(metadata: &'a Metadata, root: &'a str) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::from([root]);
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if let Some(node) = metadata.nodes.get(id) {
            for dep in &node.deps {
                if dep.kinds & (KIND_NORMAL | KIND_BUILD) != 0 && seen.insert(dep.pkg.as_str()) {
                    stack.push(dep.pkg.as_str());
                }
            }
        }
    }
    seen
}

fn compute_workspace_reachability(metadata: &Metadata) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut map = BTreeMap::new();
    for id in &metadata.workspace_members {
        map.insert(id.as_str(), reachable_normal_build(metadata, id.as_str()));
    }
    map
}

fn reachable_names_from<'a>(
    metadata: &'a Metadata,
    reachable: &BTreeSet<&'a str>,
) -> BTreeMap<&'a str, &'a str> {
    reachable
        .iter()
        .filter_map(|&id| {
            metadata
                .packages
                .get(id)
                .map(|package| (package.name.as_str(), id))
        })
        .collect()
}

fn allowed_trust_workspace_dependency(trust: &str, dependency: &str) -> bool {
    match trust {
        "pqvcs-kernel" => dependency == trust,
        "pqvcs-keystore" => dependency == trust || dependency == "pqvcs-kernel",
        "pqvcs-sign" => {
            dependency == trust || dependency == "pqvcs-kernel" || dependency == "pqvcs-keystore"
        }
        _ => false,
    }
}

fn check_trust_boundaries(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for trust in TRUST_CRATES {
        let Some(root) = workspace_package(metadata, trust) else {
            out.push(Violation::MissingBoundaryCrate { package: trust });
            continue;
        };
        let empty = BTreeSet::new();
        let reachable = reachability.get(root.id.as_str()).unwrap_or(&empty);
        let mut forbidden_workspace = BTreeSet::new();
        for &id in reachable {
            let Some(package) = metadata.packages.get(id) else {
                continue;
            };
            if metadata.workspace_members.contains(id)
                && !allowed_trust_workspace_dependency(trust, &package.name)
            {
                forbidden_workspace.insert(package.name.clone());
            }
        }
        for name in forbidden_workspace {
            out.push(Violation::ForbiddenDependency {
                rule: BoundaryRule::TrustCrate,
                dependent: trust.to_owned(),
                dependency: name,
                category: "workspace layering",
            });
        }
        for (name, _) in reachable_names_from(metadata, reachable) {
            if let Some(category) = forbidden_trust_category(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    dependent: trust.to_owned(),
                    dependency: name.to_owned(),
                    category,
                });
            }
        }
    }
    out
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

/// ring is admitted only as the inert, feature-disabled optional edge of
/// rustls-webpki: cargo metadata's resolve graph cannot prune disabled
/// optional dependency edges, while `cargo tree -e normal` confirms ring is
/// never compiled because neither the `ring` feature of rustls-webpki nor any
/// rustls ring provider is enabled anywhere in the workspace. Any additional
/// production inbound parent, or ring appearing for any other dependent,
/// remains a secondary-cryptography violation.
fn is_inert_webpki_ring(
    metadata: &Metadata,
    production_reachable: &BTreeSet<&str>,
    package_id: &str,
    name: &str,
) -> bool {
    if name != "ring" {
        return false;
    }
    let mut inbound = 0_usize;
    for (parent_id, node) in &metadata.nodes {
        if !production_reachable.contains(parent_id.as_str())
            || !node.deps.iter().any(|edge| edge.pkg == package_id)
        {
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

fn is_scoped_postgres_crypto(
    metadata: &Metadata,
    production_reachable: &BTreeSet<&str>,
    package_id: &str,
    name: &str,
) -> bool {
    let Some(allowed_parents) = scoped_postgres_crypto_parents(name) else {
        return false;
    };
    let mut inbound = 0_usize;
    for (parent_id, node) in &metadata.nodes {
        if !production_reachable.contains(parent_id.as_str())
            || !node.deps.iter().any(|edge| edge.pkg == package_id)
        {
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

fn check_hosted_database_boundary(metadata: &Metadata) -> Vec<Violation> {
    const POSTGRES_IMPLEMENTATION: [&str; 7] = [
        "postgres",
        "postgres-native-tls",
        "native-tls",
        "tokio-native-tls",
        "tokio-postgres",
        "postgres-protocol",
        "postgres-types",
    ];
    const HOSTED_STORE_DIRECT: [&str; 3] = ["postgres", "postgres-native-tls", "native-tls"];

    let mut out = Vec::new();
    for package in workspace_packages(metadata) {
        for dep in package
            .dependencies
            .iter()
            .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
        {
            let Some(resolved) = resolved_dependency_package(metadata, package, dep) else {
                continue;
            };
            if !POSTGRES_IMPLEMENTATION.contains(&resolved.name.as_str()) {
                continue;
            }
            let allowed = package.name == "pqvcs-hosted-store"
                && HOSTED_STORE_DIRECT.contains(&resolved.name.as_str());
            if !allowed {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: package.name.clone(),
                    dependency: resolved.name.clone(),
                    category: "hosted PostgreSQL implementation",
                });
            }
        }
    }
    out
}

fn check_crypto_provider(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for (package, expected) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
        let versions: BTreeSet<&str> = metadata
            .nodes
            .keys()
            .filter_map(|id| metadata.packages.get(id))
            .filter(|p| p.name == package)
            .map(|p| p.version.as_str())
            .collect();
        if versions.is_empty() {
            out.push(Violation::MissingCryptoProvider { package, expected });
        } else if versions.len() > 1 {
            out.push(Violation::DuplicateCryptoProvider {
                package,
                versions: versions.iter().map(|v| (*v).to_owned()).collect(),
            });
        } else if let Some(actual) = versions.iter().next() {
            if *actual != expected {
                out.push(Violation::CryptoProviderVersion {
                    package,
                    expected,
                    actual: (*actual).to_owned(),
                });
            }
        }
    }

    let empty = BTreeSet::new();
    for root in workspace_packages(metadata) {
        if root.name == "pqvcs-server-sim" {
            continue;
        }
        let production_reachable = reachability.get(root.id.as_str()).unwrap_or(&empty);
        for (name, id) in reachable_names_from(metadata, production_reachable) {
            let controlled_crypto = is_secondary_crypto(name) || name == "chacha20";
            let allowed_crypto =
                is_scoped_postgres_crypto(metadata, production_reachable, id, name)
                    || is_inert_webpki_ring(metadata, production_reachable, id, name)
                    || (name == "chacha20" && root.name == "pqvcs-bench");
            if controlled_crypto && !allowed_crypto {
                out.push(Violation::SecondaryCrypto {
                    dependent: root.name.clone(),
                    dependency: name.to_owned(),
                });
            }
        }
    }
    out
}

fn check_dependency_pins(metadata: &Metadata) -> Vec<Violation> {
    let mut out = Vec::new();
    for package in workspace_packages(metadata) {
        for dep in &package.dependencies {
            if dep.source.is_some() && !dep.req.starts_with('=') {
                out.push(Violation::NonExactDependencyPin {
                    package: package.name.clone(),
                    dependency: dep.package.clone(),
                    requirement: dep.req.clone(),
                });
            }
        }
    }
    out
}

fn check_workspace_pins(toml: &str) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut in_dependencies = false;
    for (line_index, raw) in toml.lines().enumerate() {
        let line_number = line_index.saturating_add(1);
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_dependencies = line == "[workspace.dependencies]";
            continue;
        }
        if !in_dependencies {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let dependency = unquote_key(key);
        let value = value.trim();
        let (external, requirement) = if value.starts_with('{') {
            let has_path = inline_value(value, "path").is_some();
            (
                !has_path,
                inline_value(value, "version").and_then(unquote_string),
            )
        } else {
            (true, unquote_string(value))
        };
        if !external {
            continue;
        }
        let requirement = requirement.unwrap_or_else(|| "<missing>".to_owned());
        if !requirement.starts_with('=') {
            out.push(Violation::NonExactWorkspacePin {
                dependency,
                requirement,
                line: line_number,
            });
        }
    }
    out
}

fn is_test_double_feature(name: &str) -> bool {
    TEST_DOUBLE_FEATURES.contains(&name)
}

fn dependency_key(dep: &PackageDep) -> &str {
    dep.rename.as_deref().unwrap_or(&dep.package)
}

#[cfg(test)]
fn release_dependency<'a>(package: &'a Package, key: &str) -> Option<&'a PackageDep> {
    package
        .dependencies
        .iter()
        .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
        .find(|dep| dependency_key(dep) == key)
}

fn resolved_edge<'a>(
    metadata: &'a Metadata,
    package: &Package,
    dep: &PackageDep,
) -> Option<&'a NodeDep> {
    let edge_name = dependency_key(dep).replace('-', "_");
    metadata
        .nodes
        .get(&package.id)?
        .deps
        .iter()
        .filter(|edge| edge.kinds & (KIND_NORMAL | KIND_BUILD) != 0)
        .find(|edge| edge.name == edge_name)
}

fn resolved_dependency_package<'a>(
    metadata: &'a Metadata,
    package: &Package,
    dep: &PackageDep,
) -> Option<&'a Package> {
    metadata
        .packages
        .get(&resolved_edge(metadata, package, dep)?.pkg)
}

#[derive(Debug, Clone, Copy)]
enum FeatureAction {
    ActivateDep(usize),
    ActivateFeature(usize),
    StrongDepFeature { dep_idx: usize, target_feat: usize },
    WeakDepFeature { dep_idx: usize, target_feat: usize },
}

#[derive(Debug)]
struct IndexedDep {
    target_pkg: usize,
    features: Vec<usize>,
    weak_waiters: Vec<(usize, usize)>,
}

#[derive(Debug)]
struct FeatureGraph<'a> {
    pkg_id_to_idx: HashMap<&'a str, usize>,
    pkg_default_feat: Vec<Option<usize>>,
    pkg_non_optional_deps: Vec<Vec<(usize, &'a str)>>,
    deps: Vec<IndexedDep>,
    feat_actions: Vec<Vec<FeatureAction>>,
    test_double_features: Vec<(usize, &'a str)>,
}

impl<'a> FeatureGraph<'a> {
    fn build(metadata: &'a Metadata) -> Self {
        let packages: Vec<&'a Package> = metadata.packages.values().collect();
        let num_pkgs = packages.len();
        let mut pkg_id_to_idx: HashMap<&'a str, usize> = HashMap::with_capacity(num_pkgs);
        for (idx, package) in packages.iter().enumerate() {
            pkg_id_to_idx.insert(package.id.as_str(), idx);
        }

        // Pre-index resolved normal/build dependencies per package (first matching key wins,
        // matching `release_dependency`).
        let mut dep_key_to_idx: Vec<HashMap<&'a str, usize>> =
            (0..num_pkgs).map(|_| HashMap::new()).collect();
        let mut dep_records: Vec<(&'a PackageDep, usize)> = Vec::new();
        let mut pkg_non_optional_deps: Vec<Vec<(usize, &'a str)>> = vec![Vec::new(); num_pkgs];

        for (pkg_idx, package) in packages.iter().enumerate() {
            let mut edge_by_name: HashMap<&'a str, &'a str> = HashMap::new();
            if let Some(node) = metadata.nodes.get(&package.id) {
                edge_by_name.reserve(node.deps.len());
                for edge in &node.deps {
                    if edge.kinds & (KIND_NORMAL | KIND_BUILD) != 0 {
                        edge_by_name
                            .entry(edge.name.as_str())
                            .or_insert(edge.pkg.as_str());
                    }
                }
            }

            for dep in package
                .dependencies
                .iter()
                .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0)
            {
                let key = dependency_key(dep);
                let existing = dep_key_to_idx
                    .get(pkg_idx)
                    .and_then(|map| map.get(key))
                    .copied();
                let resolved_dep_idx = if let Some(idx) = existing {
                    Some(idx)
                } else {
                    let target_pkg = if key.contains('-') {
                        let edge_name = key.replace('-', "_");
                        edge_by_name.get(edge_name.as_str()).copied()
                    } else {
                        edge_by_name.get(key).copied()
                    }
                    .and_then(|target_id| pkg_id_to_idx.get(target_id))
                    .copied();
                    if let Some(target_pkg) = target_pkg {
                        let dep_idx = dep_records.len();
                        dep_records.push((dep, target_pkg));
                        if let Some(map) = dep_key_to_idx.get_mut(pkg_idx) {
                            map.insert(key, dep_idx);
                        }
                        Some(dep_idx)
                    } else {
                        None
                    }
                };

                if !dep.optional {
                    if let Some(dep_idx) = resolved_dep_idx {
                        if let Some(list) = pkg_non_optional_deps.get_mut(pkg_idx) {
                            list.push((dep_idx, dep.package.as_str()));
                        }
                    }
                }
            }
        }

        // Intern all feature names per package into dense global feature indices.
        let mut feat_lookup: Vec<HashMap<&'a str, usize>> =
            (0..num_pkgs).map(|_| HashMap::new()).collect();
        let mut feat_actions: Vec<Vec<FeatureAction>> = Vec::new();
        let mut pkg_default_feat: Vec<Option<usize>> = vec![None; num_pkgs];

        let intern_feature = |feat_lookup: &mut [HashMap<&'a str, usize>],
                              feat_actions: &mut Vec<Vec<FeatureAction>>,
                              pkg_idx: usize,
                              name: &'a str|
         -> usize {
            if let Some(map) = feat_lookup.get_mut(pkg_idx) {
                if let Some(&existing) = map.get(name) {
                    return existing;
                }
                let id = feat_actions.len();
                feat_actions.push(Vec::new());
                map.insert(name, id);
                id
            } else {
                0
            }
        };

        for (pkg_idx, package) in packages.iter().enumerate() {
            for feature in package.features.keys() {
                let id = intern_feature(&mut feat_lookup, &mut feat_actions, pkg_idx, feature);
                if feature == "default" {
                    if let Some(slot) = pkg_default_feat.get_mut(pkg_idx) {
                        *slot = Some(id);
                    }
                }
            }
        }

        let mut deps: Vec<IndexedDep> = Vec::with_capacity(dep_records.len());
        for (dep, target_pkg) in dep_records {
            let mut dep_features = Vec::with_capacity(dep.features.len().saturating_add(1));
            for feature in &dep.features {
                let id = intern_feature(&mut feat_lookup, &mut feat_actions, target_pkg, feature);
                dep_features.push(id);
            }
            if dep.uses_default_features {
                if let Some(default_id) = pkg_default_feat.get(target_pkg).copied().flatten() {
                    dep_features.push(default_id);
                }
            }
            deps.push(IndexedDep {
                target_pkg,
                features: dep_features,
                weak_waiters: Vec::new(),
            });
        }

        for (pkg_idx, package) in packages.iter().enumerate() {
            for (feature, items) in &package.features {
                let Some(feat_idx) = feat_lookup
                    .get(pkg_idx)
                    .and_then(|map| map.get(feature.as_str()))
                    .copied()
                else {
                    continue;
                };
                let mut actions = Vec::with_capacity(items.len());
                for item in items {
                    if let Some((dependency, dep_feature)) = item.split_once('/') {
                        let (key, weak) = dependency
                            .strip_suffix('?')
                            .map_or((dependency, false), |key| (key, true));
                        if let Some(dep_idx) = dep_key_to_idx
                            .get(pkg_idx)
                            .and_then(|map| map.get(key))
                            .copied()
                        {
                            if let Some(target_pkg) = deps.get(dep_idx).map(|d| d.target_pkg) {
                                let target_feat = intern_feature(
                                    &mut feat_lookup,
                                    &mut feat_actions,
                                    target_pkg,
                                    dep_feature,
                                );
                                if weak {
                                    if let Some(dep) = deps.get_mut(dep_idx) {
                                        dep.weak_waiters.push((feat_idx, target_feat));
                                    }
                                    actions.push(FeatureAction::WeakDepFeature {
                                        dep_idx,
                                        target_feat,
                                    });
                                } else {
                                    actions.push(FeatureAction::StrongDepFeature {
                                        dep_idx,
                                        target_feat,
                                    });
                                }
                            }
                        }
                    } else if let Some(key) = item.strip_prefix("dep:") {
                        if let Some(dep_idx) = dep_key_to_idx
                            .get(pkg_idx)
                            .and_then(|map| map.get(key))
                            .copied()
                        {
                            actions.push(FeatureAction::ActivateDep(dep_idx));
                        }
                    } else {
                        let target_feat =
                            intern_feature(&mut feat_lookup, &mut feat_actions, pkg_idx, item);
                        actions.push(FeatureAction::ActivateFeature(target_feat));
                    }
                }
                if let Some(slot) = feat_actions.get_mut(feat_idx) {
                    *slot = actions;
                }
            }
        }

        // Collect all interned test-double features in exact `(package_id, feature)` order.
        let mut test_double_entries: Vec<(usize, &'a str, usize)> = Vec::new();
        for (pkg_idx, map) in feat_lookup.iter().enumerate() {
            for (&feat_name, &feat_idx) in map {
                if is_test_double_feature(feat_name) {
                    test_double_entries.push((pkg_idx, feat_name, feat_idx));
                }
            }
        }
        test_double_entries.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let test_double_features = test_double_entries
            .into_iter()
            .map(|(_, feat_name, feat_idx)| (feat_idx, feat_name))
            .collect();

        Self {
            pkg_id_to_idx,
            pkg_default_feat,
            pkg_non_optional_deps,
            deps,
            feat_actions,
            test_double_features,
        }
    }

    fn feature_test_double_hits(&self, root: &Package) -> BTreeMap<String, String> {
        const INACTIVE: u32 = u32::MAX;
        const ACTIVE_NO_EVIDENCE: u32 = u32::MAX - 1;

        let Some(&root_pkg_idx) = self.pkg_id_to_idx.get(root.id.as_str()) else {
            return BTreeMap::new();
        };

        let mut evidence_strings = Vec::new();
        let root_default = self.pkg_default_feat.get(root_pkg_idx).copied().flatten();
        if root_default.is_some() {
            evidence_strings.push("default feature closure".to_owned());
        }
        if let Some(non_opt) = self.pkg_non_optional_deps.get(root_pkg_idx) {
            for &(_, dep_pkg_name) in non_opt {
                evidence_strings.push(format!("normal/build dependency {dep_pkg_name}"));
            }
        }
        evidence_strings.sort();
        evidence_strings.dedup();

        let evidence_id = |label: &str| -> u32 {
            evidence_strings
                .binary_search_by(|item| item.as_str().cmp(label))
                .ok()
                .and_then(|idx| u32::try_from(idx).ok())
                .unwrap_or(ACTIVE_NO_EVIDENCE)
        };

        let root_non_opt_evidence: Vec<(usize, u32)> = self
            .pkg_non_optional_deps
            .get(root_pkg_idx)
            .map(|non_opt| {
                non_opt
                    .iter()
                    .map(|&(dep_idx, dep_pkg_name)| {
                        let label = format!("normal/build dependency {dep_pkg_name}");
                        (dep_idx, evidence_id(&label))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut pkg_state = vec![INACTIVE; self.pkg_default_feat.len()];
        let mut dep_state = vec![INACTIVE; self.deps.len()];
        let mut feat_state = vec![INACTIVE; self.feat_actions.len()];

        let mut pkg_queue = Vec::new();
        let mut dep_queue = Vec::new();
        let mut feat_queue = Vec::new();

        let update = |states: &mut [u32], queue: &mut Vec<usize>, idx: usize, new_state: u32| {
            if let Some(slot) = states.get_mut(idx) {
                if new_state < *slot {
                    *slot = new_state;
                    queue.push(idx);
                }
            }
        };

        update(
            &mut pkg_state,
            &mut pkg_queue,
            root_pkg_idx,
            ACTIVE_NO_EVIDENCE,
        );
        if let Some(default_feat) = root_default {
            update(
                &mut feat_state,
                &mut feat_queue,
                default_feat,
                evidence_id("default feature closure"),
            );
        }

        while !pkg_queue.is_empty() || !dep_queue.is_empty() || !feat_queue.is_empty() {
            while let Some(pkg_idx) = pkg_queue.pop() {
                let state = pkg_state.get(pkg_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if pkg_idx == root_pkg_idx {
                    for &(dep_idx, ev) in &root_non_opt_evidence {
                        update(&mut dep_state, &mut dep_queue, dep_idx, ev);
                    }
                } else if let Some(non_opt) = self.pkg_non_optional_deps.get(pkg_idx) {
                    for &(dep_idx, _) in non_opt {
                        update(&mut dep_state, &mut dep_queue, dep_idx, state);
                    }
                }
            }

            while let Some(dep_idx) = dep_queue.pop() {
                let state = dep_state.get(dep_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if let Some(dep) = self.deps.get(dep_idx) {
                    update(&mut pkg_state, &mut pkg_queue, dep.target_pkg, state);
                    for &target_feat in &dep.features {
                        update(&mut feat_state, &mut feat_queue, target_feat, state);
                    }
                    for &(waiter_feat, target_feat) in &dep.weak_waiters {
                        let waiter_state = feat_state.get(waiter_feat).copied().unwrap_or(INACTIVE);
                        if waiter_state != INACTIVE {
                            update(&mut feat_state, &mut feat_queue, target_feat, waiter_state);
                        }
                    }
                }
            }

            while let Some(feat_idx) = feat_queue.pop() {
                let state = feat_state.get(feat_idx).copied().unwrap_or(INACTIVE);
                if state == INACTIVE {
                    continue;
                }
                if let Some(actions) = self.feat_actions.get(feat_idx) {
                    for action in actions {
                        match *action {
                            FeatureAction::ActivateDep(dep_idx) => {
                                update(&mut dep_state, &mut dep_queue, dep_idx, state);
                            }
                            FeatureAction::ActivateFeature(target_feat) => {
                                update(&mut feat_state, &mut feat_queue, target_feat, state);
                            }
                            FeatureAction::StrongDepFeature {
                                dep_idx,
                                target_feat,
                            } => {
                                update(&mut dep_state, &mut dep_queue, dep_idx, state);
                                update(&mut feat_state, &mut feat_queue, target_feat, state);
                            }
                            FeatureAction::WeakDepFeature {
                                dep_idx,
                                target_feat,
                            } => {
                                if dep_state.get(dep_idx).copied().unwrap_or(INACTIVE) != INACTIVE {
                                    update(&mut feat_state, &mut feat_queue, target_feat, state);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut hits = BTreeMap::new();
        for &(feat_idx, feat_name) in &self.test_double_features {
            let state = feat_state.get(feat_idx).copied().unwrap_or(INACTIVE);
            if state < ACTIVE_NO_EVIDENCE {
                if let Some(ev) = usize::try_from(state)
                    .ok()
                    .and_then(|idx| evidence_strings.get(idx))
                {
                    hits.entry(feat_name.to_owned())
                        .or_insert_with(|| ev.clone());
                }
            }
        }
        hits
    }
}

fn production_source_slice(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut search_from = 0_usize;
    while let Some(rel) = text.get(search_from..).and_then(|s| s.find("#[cfg(test)]")) {
        let pos = search_from.saturating_add(rel);
        let line_start = bytes
            .get(..pos)
            .and_then(|prefix| prefix.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |nl| nl.saturating_add(1));
        let before = text.get(line_start..pos).unwrap_or("");
        if before.trim_start().is_empty() {
            return text.get(..line_start).unwrap_or(text);
        }
        search_from = pos.saturating_add("#[cfg(test)]".len());
    }
    text
}

fn has_nearby_test_gate(lines: &[(usize, &str)], position: usize) -> bool {
    let start = position.saturating_sub(4);
    lines
        .iter()
        .skip(start)
        .take(5)
        .any(|(_, line)| line.contains("#[cfg(all(debug_assertions") && line.contains("test"))
}

fn canonical_or_original(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn crate_source_files<'a>(package: &Package, sources: SourceLookup<'a>) -> Vec<&'a SourceFile> {
    match sources {
        SourceLookup::Indexed(loaded) => loaded
            .by_package
            .get(&package.id)
            .map(|(_, indices)| {
                indices
                    .iter()
                    .filter_map(|&idx| loaded.files.get(idx))
                    .collect()
            })
            .unwrap_or_default(),
        SourceLookup::Slice(slice) => {
            let Some(dir) = Path::new(&package.manifest_path).parent() else {
                return Vec::new();
            };
            let src_dir = canonical_or_original(dir).join("src");
            slice
                .iter()
                .filter(|source| source.path.starts_with(&src_dir))
                .collect()
        }
    }
}

fn is_production_scan_target(name: &str) -> bool {
    PRODUCTION_SCAN_TARGETS.contains(&name)
}

struct FileDoubleScan {
    found: [bool; TEST_DOUBLES.len()],
    ungated_lines: [Vec<usize>; TEST_DOUBLES.len()],
}

fn contains_any_test_double_candidate(text: &str) -> bool {
    // Every entry in TEST_DOUBLES ("TestRootSigner", "SimFs", "SimSigner") contains "Si".
    // Using str::find('S') delegates to libcore's compiled memchr even in debug builds.
    let bytes = text.as_bytes();
    let mut pos = 0_usize;
    let mut rest = text;
    while let Some(rel) = rest.find('S') {
        let abs = pos.saturating_add(rel);
        let next_pos = abs.saturating_add(1);
        if bytes.get(next_pos) == Some(&b'i') {
            if let Some(tail) = bytes.get(abs..) {
                if tail.starts_with(b"SimFs") || tail.starts_with(b"SimSigner") {
                    return true;
                }
            }
            if abs >= 8
                && bytes
                    .get(abs.saturating_sub(8)..)
                    .is_some_and(|tail| tail.starts_with(b"TestRootSigner"))
            {
                return true;
            }
        }
        pos = next_pos;
        let Some(next_rest) = rest.get(rel.saturating_add(1)..) else {
            break;
        };
        rest = next_rest;
    }
    false
}

fn scan_source_for_test_doubles(source: &SourceFile) -> FileDoubleScan {
    let mut found = [false; TEST_DOUBLES.len()];
    let mut ungated_lines: [Vec<usize>; TEST_DOUBLES.len()] = std::array::from_fn(|_| Vec::new());

    if !contains_any_test_double_candidate(&source.text) {
        return FileDoubleScan {
            found,
            ungated_lines,
        };
    }

    let prod = production_source_slice(&source.text);
    if !contains_any_test_double_candidate(prod) {
        return FileDoubleScan {
            found,
            ungated_lines,
        };
    }

    let has_test_root = prod.contains("TestRootSigner");
    let has_sim_fs = prod.contains("SimFs");
    let has_sim_signer = prod.contains("SimSigner");
    let matched = [has_test_root, has_sim_fs, has_sim_signer];
    let lines: Vec<(usize, &str)> = prod
        .lines()
        .enumerate()
        .map(|(index, line)| (index.saturating_add(1), line))
        .collect();
    for (position, (line_number, line)) in lines.iter().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for (((double, is_matched), found_slot), ungated_slot) in TEST_DOUBLES
            .iter()
            .zip(matched)
            .zip(found.iter_mut())
            .zip(ungated_lines.iter_mut())
        {
            if !is_matched || !line.contains(double) {
                continue;
            }
            *found_slot = true;
            if !has_nearby_test_gate(&lines, position) {
                ungated_slot.push(*line_number);
            }
        }
    }

    FileDoubleScan {
        found,
        ungated_lines,
    }
}

fn check_test_doubles(metadata: &Metadata, sources: SourceLookup<'_>) -> Vec<Violation> {
    let mut out = Vec::new();
    let feature_graph = FeatureGraph::build(metadata);
    let pre_scanned = match sources {
        SourceLookup::Indexed(loaded) => Some(loaded.scans.as_slice()),
        SourceLookup::Slice(_) => None,
    };

    for package in workspace_packages(metadata) {
        if !is_production_scan_target(&package.name) {
            continue;
        }

        for (feature, evidence) in feature_graph.feature_test_double_hits(package) {
            out.push(Violation::TestDoubleFeatureInRelease {
                package: package.name.clone(),
                feature,
                evidence,
            });
        }

        let crate_sources = crate_source_files(package, sources);
        let mut found_doubles = [false; TEST_DOUBLES.len()];
        let mut ungated_by_double: [Vec<Violation>; TEST_DOUBLES.len()] =
            std::array::from_fn(|_| Vec::new());

        match (sources, pre_scanned) {
            (SourceLookup::Indexed(loaded), Some(scans)) => {
                if let Some((_, indices)) = loaded.by_package.get(&package.id) {
                    for &idx in indices {
                        let (Some(source), Some(scan)) = (loaded.files.get(idx), scans.get(idx))
                        else {
                            continue;
                        };
                        for (((double, &found_here), found_slot), (lines, ungated)) in TEST_DOUBLES
                            .iter()
                            .zip(scan.found.iter())
                            .zip(found_doubles.iter_mut())
                            .zip(scan.ungated_lines.iter().zip(ungated_by_double.iter_mut()))
                        {
                            if found_here {
                                *found_slot = true;
                            }
                            for &line_number in lines {
                                ungated.push(Violation::UngatedTestDouble {
                                    package: package.name.clone(),
                                    double,
                                    path: source.path.clone(),
                                    line: line_number,
                                });
                            }
                        }
                    }
                }
            }
            _ => {
                for source in &crate_sources {
                    let scan = scan_source_for_test_doubles(source);
                    for (((double, &found_here), found_slot), (lines, ungated)) in TEST_DOUBLES
                        .iter()
                        .zip(scan.found.iter())
                        .zip(found_doubles.iter_mut())
                        .zip(scan.ungated_lines.iter().zip(ungated_by_double.iter_mut()))
                    {
                        if found_here {
                            *found_slot = true;
                        }
                        for &line_number in lines {
                            ungated.push(Violation::UngatedTestDouble {
                                package: package.name.clone(),
                                double,
                                path: source.path.clone(),
                                line: line_number,
                            });
                        }
                    }
                }
            }
        }

        for ((double, found), ungated) in TEST_DOUBLES
            .iter()
            .zip(found_doubles)
            .zip(ungated_by_double)
        {
            out.extend(ungated);
            if found {
                for feature in package
                    .features
                    .keys()
                    .filter(|f| is_test_double_feature(f))
                {
                    let escaped = format!("feature = \"{feature}\"");
                    let has_refusal = crate_sources.iter().any(|source| {
                        source.text.contains("not(debug_assertions)")
                            && source.text.contains("compile_error!")
                            && source.text.contains(&escaped)
                    });
                    if !has_refusal {
                        out.push(Violation::MissingReleaseRefusal {
                            package: package.name.clone(),
                            double: (*double).to_owned(),
                        });
                    }
                }
            }
        }
    }
    out
}

fn check_server_sim(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let Some(sim) = workspace_package(metadata, "pqvcs-server-sim") else {
        return out;
    };
    for package in workspace_packages(metadata) {
        if package.name == "pqvcs-server-sim" {
            continue;
        }
        if reachability
            .get(package.id.as_str())
            .is_some_and(|set| set.contains(sim.id.as_str()))
        {
            out.push(Violation::ServerSimInProduction {
                dependent: package.name.clone(),
            });
        }
    }
    let has_release_refusal = crate_source_files(sim, sources).iter().any(|source| {
        source.text.contains("not(debug_assertions)") && source.text.contains("compile_error!")
    });
    if !has_release_refusal {
        out.push(Violation::MissingReleaseRefusal {
            package: sim.name.clone(),
            double: "pqvcs-server-sim".to_owned(),
        });
    }
    out
}

fn check_dev_only_support_crates(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    for dev_crate_name in DEV_ONLY_SUPPORT_CRATES {
        let Some(dev_crate) = workspace_package(metadata, dev_crate_name) else {
            continue;
        };
        for package in workspace_packages(metadata) {
            if package.name == dev_crate_name {
                continue;
            }
            if reachability
                .get(package.id.as_str())
                .is_some_and(|set| set.contains(dev_crate.id.as_str()))
            {
                out.push(Violation::DevOnlyCrateInProduction {
                    dependent: package.name.clone(),
                    dependency: dev_crate_name.to_owned(),
                });
            }
        }
        let has_release_refusal = crate_source_files(dev_crate, sources).iter().any(|source| {
            source.text.contains("not(debug_assertions)") && source.text.contains("compile_error!")
        });
        if !has_release_refusal {
            out.push(Violation::MissingReleaseRefusal {
                package: dev_crate.name.clone(),
                double: dev_crate_name.to_owned(),
            });
        }
    }
    out
}

fn check_server_core(
    metadata: &Metadata,
    reachability: &BTreeMap<&str, BTreeSet<&str>>,
    sources: SourceLookup<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let empty = BTreeSet::new();
    for crate_name in [
        "pqvcs-server-admission",
        "pqvcs-server-concealment",
        "pqvcs-server-error",
        "pqvcs-server-foundation",
        "pqvcs-server-governance",
        "pqvcs-server-hosted",
        "pqvcs-server-identity",
        "pqvcs-server-ops",
        "pqvcs-server-proofs",
        "pqvcs-server-qualification",
        "pqvcs-wire",
    ] {
        let Some(core) = workspace_package(metadata, crate_name) else {
            continue;
        };
        let reachable = reachability.get(core.id.as_str()).unwrap_or(&empty);
        for (name, _) in reachable_names_from(metadata, reachable) {
            if is_database_or_rpc(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: core.name.clone(),
                    dependency: name.to_owned(),
                    category: "database/HTTP3/gRPC",
                });
            } else if let Some(category) = forbidden_server_core_category(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::ServerCore,
                    dependent: core.name.clone(),
                    dependency: name.to_owned(),
                    category,
                });
            }
        }

        let mut roots = Vec::new();
        let src_dir = match sources {
            SourceLookup::Indexed(loaded) => loaded
                .by_package
                .get(&core.id)
                .map(|(dir, _)| dir.clone())
                .or_else(|| {
                    Path::new(&core.manifest_path)
                        .parent()
                        .map(|dir| canonical_or_original(dir).join("src"))
                }),
            SourceLookup::Slice(_) => Path::new(&core.manifest_path)
                .parent()
                .map(|dir| canonical_or_original(dir).join("src")),
        };
        let crate_sources = crate_source_files(core, sources);
        if let Some(dir) = &src_dir {
            for name in ["lib.rs", "main.rs"] {
                let path = dir.join(name);
                if let Some(&source) = crate_sources.iter().find(|source| source.path == path) {
                    roots.push((path, source));
                }
            }
        }
        if roots.is_empty() {
            if let Some(dir) = &src_dir {
                out.push(Violation::ServerCoreUnsafe {
                    path: dir.join("lib.rs"),
                });
            }
        }
        for (path, source) in roots {
            if !source.text.contains("#![forbid(unsafe_code)]") {
                let compact: String = source
                    .text
                    .chars()
                    .filter(|ch| !ch.is_whitespace())
                    .collect();
                if !compact.contains("#![forbid(unsafe_code)]") {
                    out.push(Violation::ServerCoreUnsafe { path });
                }
            }
        }
    }
    if let Some(server) = workspace_package(metadata, "pqvcs-server") {
        let reachable = reachability.get(server.id.as_str()).unwrap_or(&empty);
        for (name, _) in reachable_names_from(metadata, reachable) {
            if is_database_or_rpc(name) {
                out.push(Violation::ForbiddenDependency {
                    rule: BoundaryRule::AuthoritativePath,
                    dependent: server.name.clone(),
                    dependency: name.to_owned(),
                    category: "database/HTTP3/gRPC",
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{Node, NodeDep, PackageDep, KIND_DEV};

    fn package(id: String, name: &str, version: &str) -> Package {
        let registry = id.starts_with("registry+");
        Package {
            id,
            name: name.to_owned(),
            version: version.to_owned(),
            manifest_path: format!("/workspace/crates/{name}/Cargo.toml"),
            source: registry
                .then(|| "registry+https://github.com/rust-lang/crates.io-index".to_owned()),
            license: Some("Apache-2.0".to_owned()),
            dependencies: Vec::new(),
            features: BTreeMap::new(),
        }
    }

    fn workspace_package(name: &str) -> Package {
        package(
            format!("path+file:///workspace/crates/{name}#0.1.0"),
            name,
            "0.1.0",
        )
    }

    fn registry_package(name: &str, version: &str) -> Package {
        package(
            format!("registry+https://github.com/rust-lang/crates.io-index#{name}@{version}"),
            name,
            version,
        )
    }

    fn add_workspace(metadata: &mut Metadata, name: &str) -> String {
        let package = workspace_package(name);
        let id = package.id.clone();
        metadata.workspace_members.insert(id.clone());
        metadata.nodes.insert(
            id.clone(),
            Node {
                deps: Vec::new(),
                features: Vec::new(),
            },
        );
        metadata.packages.insert(id.clone(), package);
        id
    }

    fn add_registry(metadata: &mut Metadata, name: &str, version: &str) -> String {
        let package = registry_package(name, version);
        let id = package.id.clone();
        metadata.nodes.insert(
            id.clone(),
            Node {
                deps: Vec::new(),
                features: Vec::new(),
            },
        );
        metadata.packages.insert(id.clone(), package);
        id
    }

    fn fixture() -> Metadata {
        let mut metadata = Metadata {
            packages: BTreeMap::new(),
            workspace_members: BTreeSet::new(),
            nodes: BTreeMap::new(),
        };
        for name in TRUST_CRATES {
            add_workspace(&mut metadata, name);
        }
        for (name, version) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
            add_registry(&mut metadata, name, version);
        }
        metadata
    }

    fn add_edge_named(metadata: &mut Metadata, from: &str, to: &str, kinds: u8, edge_name: &str) {
        let from_id = format!("path+file:///workspace/crates/{from}#0.1.0");
        if let Some(node) = metadata.nodes.get_mut(&from_id) {
            node.deps.push(NodeDep {
                name: edge_name.to_owned(),
                pkg: to.to_owned(),
                kinds,
            });
        }
    }

    fn add_edge(metadata: &mut Metadata, from: &str, to: &str, kinds: u8) {
        let edge_name = metadata
            .packages
            .get(to)
            .map(|package| package.name.replace('-', "_"))
            .unwrap_or_else(|| to.to_owned());
        add_edge_named(metadata, from, to, kinds, &edge_name);
    }

    fn workspace_dep(package: &str, features: &[&str]) -> PackageDep {
        PackageDep {
            package: package.to_owned(),
            rename: None,
            req: "*".to_owned(),
            source: None,
            kind: KIND_NORMAL,
            optional: false,
            uses_default_features: false,
            features: features
                .iter()
                .map(|feature| (*feature).to_owned())
                .collect(),
        }
    }

    fn workspace_id(name: &str) -> String {
        format!("path+file:///workspace/crates/{name}#0.1.0")
    }

    fn analyze(metadata: &Metadata, sources: &[SourceFile]) -> Vec<Violation> {
        analyze_metadata(
            "[workspace]\n[workspace.dependencies]\npqvcs-kernel = { path = \"crates/pqvcs-kernel\" }\n",
            metadata,
            sources,
        )
        .violations
    }

    fn forbidden(
        rule: BoundaryRule,
        dependent: &str,
        dependency: &str,
        category: &'static str,
    ) -> Violation {
        Violation::ForbiddenDependency {
            rule,
            dependent: dependent.to_owned(),
            dependency: dependency.to_owned(),
            category,
        }
    }

    fn assert_has(violations: &[Violation], expected: Violation) {
        assert!(
            violations.contains(&expected),
            "{expected:?} not in {violations:?}"
        );
    }

    fn core_source(text: &str) -> SourceFile {
        SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-server-foundation/src/lib.rs"),
            text: text.to_owned(),
        }
    }

    #[test]
    fn at_c20_mutant_forbidden_dependency_in_every_trust_crate_is_typed() {
        for (dependency, category) in [
            ("tokio", "networking/async runtime"),
            ("serde", "general serialization"),
            ("rusqlite", "database"),
        ] {
            for trust in TRUST_CRATES {
                let mut metadata = fixture();
                let id = add_registry(&mut metadata, dependency, "1.0.0");
                add_edge(&mut metadata, trust, &id, KIND_NORMAL);
                assert_has(
                    &analyze(&metadata, &[]),
                    forbidden(BoundaryRule::TrustCrate, trust, dependency, category),
                );
            }
        }
    }

    #[test]
    fn at_c20_positive_trust_workspace_layering_is_exact() {
        let mut metadata = fixture();
        let kernel = workspace_id("pqvcs-kernel");
        let keystore = workspace_id("pqvcs-keystore");
        add_edge(&mut metadata, "pqvcs-sign", &keystore, KIND_NORMAL);
        add_edge(&mut metadata, "pqvcs-keystore", &kernel, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        assert!(
            !violations.iter().any(|violation| matches!(
                violation,
                Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    category: "workspace layering",
                    ..
                }
            )),
            "allowed on-ramp -> keystore -> kernel layering was refused: {violations:?}"
        );
    }

    #[test]
    fn at_c20_mutant_reversed_trust_workspace_layering_is_typed() {
        for (trust, dependency) in [
            ("pqvcs-kernel", "pqvcs-keystore"),
            ("pqvcs-kernel", "pqvcs-sign"),
            ("pqvcs-keystore", "pqvcs-sign"),
        ] {
            let mut metadata = fixture();
            let dependency_id = workspace_id(dependency);
            add_edge(&mut metadata, trust, &dependency_id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, &[]),
                forbidden(
                    BoundaryRule::TrustCrate,
                    trust,
                    dependency,
                    "workspace layering",
                ),
            );
        }
    }

    #[test]
    fn at_c20_mutant_transitive_workspace_layering_is_typed() {
        let mut metadata = fixture();
        let helper = add_workspace(&mut metadata, "pqvcs-helper");
        let sign = workspace_id("pqvcs-sign");
        add_edge(&mut metadata, "pqvcs-kernel", &helper, KIND_NORMAL);
        add_edge(&mut metadata, "pqvcs-helper", &sign, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        for dependency in ["pqvcs-helper", "pqvcs-sign"] {
            assert_has(
                &violations,
                forbidden(
                    BoundaryRule::TrustCrate,
                    "pqvcs-kernel",
                    dependency,
                    "workspace layering",
                ),
            );
        }
    }

    #[test]
    fn at_c20_dev_only_workspace_layering_edge_is_not_release_evidence() {
        let mut metadata = fixture();
        let sign = workspace_id("pqvcs-sign");
        add_edge(&mut metadata, "pqvcs-kernel", &sign, KIND_DEV);
        let violations = analyze(&metadata, &[]);
        assert!(
            !violations.iter().any(|violation| matches!(
                violation,
                Violation::ForbiddenDependency {
                    rule: BoundaryRule::TrustCrate,
                    category: "workspace layering",
                    ..
                }
            )),
            "dev-only edge must not count as release evidence: {violations:?}"
        );
    }

    #[test]
    fn at_c20_mutant_secondary_crypto_is_typed() {
        for dependency in [
            "sha2",
            "pqcrypto-dilithium",
            "libcrux-ml-dsa",
            "aes",
            "sha1",
            "oqs",
            "hmac",
        ] {
            let mut metadata = fixture();
            let id = add_registry(&mut metadata, dependency, "1.0.0");
            add_edge(&mut metadata, "pqvcs-kernel", &id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, &[]),
                Violation::SecondaryCrypto {
                    dependent: "pqvcs-kernel".to_owned(),
                    dependency: dependency.to_owned(),
                },
            );
        }
    }

    #[test]
    fn at_c20_chacha20_is_scoped_to_the_benchmark_rng_exception() {
        for (root, expect_violation) in [("pqvcs-kernel", true), ("pqvcs-bench", false)] {
            let mut metadata = fixture();
            if root == "pqvcs-bench" {
                add_workspace(&mut metadata, root);
            }
            let id = add_registry(&mut metadata, "chacha20", "0.10.2");
            add_edge(&mut metadata, root, &id, KIND_NORMAL);
            let violations = analyze(&metadata, &[]);
            assert_eq!(
                violations.iter().any(|violation| matches!(
                    violation,
                    Violation::SecondaryCrypto { dependent, dependency }
                        if dependent == root && dependency == "chacha20"
                )),
                expect_violation
            );
        }
    }

    #[test]
    fn at_c20_mutant_nonexact_pins_have_exact_type_and_position() {
        let metadata = fixture();
        let violations = analyze_metadata(
            "[workspace]\n[workspace.dependencies]\nhex = \"0.4.3\"\n",
            &metadata,
            &[],
        )
        .violations;
        assert_eq!(
            violations,
            vec![Violation::NonExactWorkspacePin {
                dependency: "hex".to_owned(),
                requirement: "0.4.3".to_owned(),
                line: 3,
            }]
        );

        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.dependencies.push(PackageDep {
                package: "hex".to_owned(),
                rename: None,
                req: "^0.4.3".to_owned(),
                source: Some("registry+https://github.com/rust-lang/crates.io-index".to_owned()),
                kind: KIND_NORMAL,
                optional: false,
                uses_default_features: true,
                features: Vec::new(),
            });
        }
        assert_has(
            &analyze(&metadata, &[]),
            Violation::NonExactDependencyPin {
                package: "pqvcs-kernel".to_owned(),
                dependency: "hex".to_owned(),
                requirement: "^0.4.3".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_aws_lc_mismatch_or_duplicate_is_typed() {
        for (package, expected) in [("aws-lc-rs", "1.19.0"), ("aws-lc-sys", "0.47.0")] {
            let mut metadata = fixture();
            for resolved in metadata.packages.values_mut() {
                if resolved.name == package {
                    resolved.version = "0.0.0".to_owned();
                }
            }
            assert_has(
                &analyze(&metadata, &[]),
                Violation::CryptoProviderVersion {
                    package,
                    expected,
                    actual: "0.0.0".to_owned(),
                },
            );
        }

        let mut metadata = fixture();
        add_registry(&mut metadata, "aws-lc-rs", "1.18.0");
        assert_has(
            &analyze(&metadata, &[]),
            Violation::DuplicateCryptoProvider {
                package: "aws-lc-rs",
                versions: vec!["1.18.0".to_owned(), "1.19.0".to_owned()],
            },
        );
    }

    #[test]
    fn at_c20_mutant_test_signer_release_activation_is_typed() {
        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.features.insert(
                "default".to_owned(),
                vec!["mldsa-context".to_owned(), "test-utils".to_owned()],
            );
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-kernel".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_transitive_dependency_feature_reaches_test_signer() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel
                .features
                .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let sign_id = workspace_id("pqvcs-sign");
        if let Some(sign) = metadata.packages.get_mut(&sign_id) {
            sign.dependencies
                .push(workspace_dep("pqvcs-kernel", &["interop"]));
        }
        add_edge(&mut metadata, "pqvcs-sign", &kernel_id, KIND_NORMAL);
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-sign".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "normal/build dependency pqvcs-kernel".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_renamed_weak_feature_path_reaches_test_signer() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel
                .features
                .insert("interop".to_owned(), vec!["test-utils".to_owned()]);
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let sign_id = workspace_id("pqvcs-sign");
        if let Some(sign) = metadata.packages.get_mut(&sign_id) {
            let mut dependency = workspace_dep("pqvcs-kernel", &[]);
            dependency.rename = Some("kernel-alias".to_owned());
            sign.dependencies.push(dependency);
            sign.features.insert(
                "default".to_owned(),
                vec!["kernel-alias?/interop".to_owned()],
            );
        }
        add_edge_named(
            &mut metadata,
            "pqvcs-sign",
            &kernel_id,
            KIND_NORMAL,
            "kernel_alias",
        );
        assert_has(
            &analyze(&metadata, &[]),
            Violation::TestDoubleFeatureInRelease {
                package: "pqvcs-sign".to_owned(),
                feature: "test-utils".to_owned(),
                evidence: "default feature closure".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_test_signer_source_is_typed_and_inputs_are_unchanged() {
        let metadata = fixture();
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
            text: "pub struct TestRootSigner;\n".to_owned(),
        };
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&source)),
            Violation::UngatedTestDouble {
                package: "pqvcs-kernel".to_owned(),
                double: "TestRootSigner",
                path: source.path.clone(),
                line: 1,
            },
        );
        assert_eq!(source.text, "pub struct TestRootSigner;\n");
    }

    #[test]
    fn at_c20_missing_compile_time_release_refusal_is_typed() {
        let mut metadata = fixture();
        let kernel_id = "path+file:///workspace/crates/pqvcs-kernel#0.1.0";
        if let Some(kernel) = metadata.packages.get_mut(kernel_id) {
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
            text: "#[cfg(all(debug_assertions, any(test, feature = \"test-utils\")))]\npub struct TestRootSigner;\n".to_owned(),
        };
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&source)),
            Violation::MissingReleaseRefusal {
                package: "pqvcs-kernel".to_owned(),
                double: "TestRootSigner".to_owned(),
            },
        );
    }

    #[test]
    fn at_c20_mutant_server_sim_release_path_is_typed_but_dev_edges_are_allowed() {
        for (kind, expect_violation) in [(KIND_NORMAL, true), (KIND_DEV, false)] {
            let mut metadata = fixture();
            let sim_id = add_workspace(&mut metadata, "pqvcs-server-sim");
            add_edge(&mut metadata, "pqvcs-sign", &sim_id, kind);
            let violations = analyze(&metadata, &[]);
            assert_eq!(
                violations
                    .iter()
                    .any(|v| matches!(v, Violation::ServerSimInProduction { .. })),
                expect_violation
            );
            if expect_violation {
                assert_has(
                    &violations,
                    Violation::ServerSimInProduction {
                        dependent: "pqvcs-sign".to_owned(),
                    },
                );
                assert_has(
                    &violations,
                    Violation::MissingReleaseRefusal {
                        package: "pqvcs-server-sim".to_owned(),
                        double: "pqvcs-server-sim".to_owned(),
                    },
                );
            }
        }
    }

    #[test]
    fn at_c20_dev_only_support_crates_refuse_normal_build_edges_and_allow_dev_edges() {
        for crate_name in DEV_ONLY_SUPPORT_CRATES {
            for (kind, expect_violation) in
                [(KIND_NORMAL, true), (KIND_BUILD, true), (KIND_DEV, false)]
            {
                let mut metadata = fixture();
                let support_id = add_workspace(&mut metadata, crate_name);
                add_edge(&mut metadata, "pqvcs-sign", &support_id, kind);
                let guard_source = SourceFile {
                    path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                    text: "#[cfg(not(debug_assertions))]\ncompile_error!(\"dev-only\");\n"
                        .to_owned(),
                };
                let violations = analyze(&metadata, std::slice::from_ref(&guard_source));
                assert_eq!(
                    violations
                        .iter()
                        .any(|v| matches!(v, Violation::DevOnlyCrateInProduction { .. })),
                    expect_violation
                );
                if expect_violation {
                    assert_has(
                        &violations,
                        Violation::DevOnlyCrateInProduction {
                            dependent: "pqvcs-sign".to_owned(),
                            dependency: crate_name.to_owned(),
                        },
                    );
                } else {
                    assert!(
                        violations.is_empty(),
                        "unexpected violations for dev edge to {crate_name}: {violations:?}"
                    );
                }
                let missing_guard_violations = analyze(&metadata, &[]);
                assert_has(
                    &missing_guard_violations,
                    Violation::MissingReleaseRefusal {
                        package: crate_name.to_owned(),
                        double: crate_name.to_owned(),
                    },
                );
            }
        }
    }

    #[test]
    fn at_c20_forward_server_core_boundary_mutants_are_typed() {
        let safe = core_source("#![forbid(unsafe_code)]\n");
        for (dependency, expected) in [
            (
                "tokio",
                forbidden(
                    BoundaryRule::ServerCore,
                    "pqvcs-server-foundation",
                    "tokio",
                    "Tokio/async runtime",
                ),
            ),
            (
                "rusqlite",
                forbidden(
                    BoundaryRule::AuthoritativePath,
                    "pqvcs-server-foundation",
                    "rusqlite",
                    "database/HTTP3/gRPC",
                ),
            ),
        ] {
            let mut metadata = fixture();
            add_workspace(&mut metadata, "pqvcs-server-foundation");
            let id = add_registry(&mut metadata, dependency, "1.0.0");
            add_edge(&mut metadata, "pqvcs-server-foundation", &id, KIND_NORMAL);
            assert_has(&analyze(&metadata, std::slice::from_ref(&safe)), expected);
        }

        let mut metadata = fixture();
        add_workspace(&mut metadata, "pqvcs-server-foundation");
        let unsafe_root = core_source("pub fn core() {}\n");
        assert_has(
            &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
            Violation::ServerCoreUnsafe {
                path: unsafe_root.path.clone(),
            },
        );

        for crate_name in [
            "pqvcs-server-error",
            "pqvcs-server-qualification",
            "pqvcs-wire",
        ] {
            let safe_root = SourceFile {
                path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                text: "#![forbid(unsafe_code)]\n".to_owned(),
            };
            let mut metadata = fixture();
            add_workspace(&mut metadata, crate_name);
            let tokio_id = add_registry(&mut metadata, "tokio", "1.0.0");
            add_edge(&mut metadata, crate_name, &tokio_id, KIND_NORMAL);
            assert_has(
                &analyze(&metadata, std::slice::from_ref(&safe_root)),
                forbidden(
                    BoundaryRule::ServerCore,
                    crate_name,
                    "tokio",
                    "Tokio/async runtime",
                ),
            );

            let mut metadata = fixture();
            add_workspace(&mut metadata, crate_name);
            let unsafe_root = SourceFile {
                path: PathBuf::from(format!("/workspace/crates/{crate_name}/src/lib.rs")),
                text: "pub fn helper() {}\n".to_owned(),
            };
            assert_has(
                &analyze(&metadata, std::slice::from_ref(&unsafe_root)),
                Violation::ServerCoreUnsafe {
                    path: unsafe_root.path.clone(),
                },
            );
        }
    }

    #[test]
    fn test_double_scan_ignores_comments_and_cfg_test_blocks() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/root.rs"),
            text: concat!(
                "// TestRootSigner and SimFs are only mentioned in comments.\n",
                "pub fn production_fn() {}\n",
                "#[cfg(test)]\n",
                "mod tests {\n",
                "    struct TestRootSigner;\n",
                "    struct SimSigner;\n",
                "}\n",
            )
            .to_owned(),
        };
        let violations = analyze(&metadata, std::slice::from_ref(&source));
        assert!(
            violations.is_empty(),
            "comments and #[cfg(test)] references must not trigger test-double violations: {violations:?}"
        );
    }

    #[test]
    fn test_double_scan_reports_multiple_doubles_in_single_file_deterministically() {
        let mut metadata = fixture();
        let kernel_id = workspace_id("pqvcs-kernel");
        if let Some(kernel) = metadata.packages.get_mut(&kernel_id) {
            kernel.features.insert("test-utils".to_owned(), Vec::new());
        }
        let source = SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-kernel/src/multi.rs"),
            text: concat!(
                "pub struct SimSigner;\n",
                "pub fn spacer_one() {}\n",
                "pub fn spacer_two() {}\n",
                "pub fn spacer_three() {}\n",
                "pub fn spacer_four() {}\n",
                "pub fn spacer_five() {}\n",
                "#[cfg(all(debug_assertions, any(test, feature = \"test-utils\")))]\n",
                "pub struct TestRootSigner;\n",
                "pub fn spacer_six() {}\n",
                "pub fn spacer_seven() {}\n",
                "pub fn spacer_eight() {}\n",
                "pub fn spacer_nine() {}\n",
                "pub fn spacer_ten() {}\n",
                "pub struct SimFs;\n",
            )
            .to_owned(),
        };
        let violations = analyze(&metadata, std::slice::from_ref(&source));
        assert_eq!(
            violations,
            vec![
                Violation::MissingReleaseRefusal {
                    package: "pqvcs-kernel".to_owned(),
                    double: "TestRootSigner".to_owned(),
                },
                Violation::UngatedTestDouble {
                    package: "pqvcs-kernel".to_owned(),
                    double: "SimFs",
                    path: source.path.clone(),
                    line: 14,
                },
                Violation::MissingReleaseRefusal {
                    package: "pqvcs-kernel".to_owned(),
                    double: "SimFs".to_owned(),
                },
                Violation::UngatedTestDouble {
                    package: "pqvcs-kernel".to_owned(),
                    double: "SimSigner",
                    path: source.path.clone(),
                    line: 1,
                },
                Violation::MissingReleaseRefusal {
                    package: "pqvcs-kernel".to_owned(),
                    double: "SimSigner".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn scoped_load_sources_reads_only_target_src_dirs_and_handles_missing_src() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!(
            "pqvcs-build-firewall-scoped-sources-{}-{nonce}",
            std::process::id()
        ));
        let kernel_dir = temp_root.join("crates/pqvcs-kernel");
        let sim_dir = temp_root.join("crates/pqvcs-server-sim");
        let core_dir = temp_root.join("crates/pqvcs-server-foundation");
        let bench_dir = temp_root.join("crates/pqvcs-bench");

        fs::create_dir_all(kernel_dir.join("src")).unwrap();
        fs::create_dir_all(kernel_dir.join("tests")).unwrap();
        fs::create_dir_all(sim_dir.join("src")).unwrap();
        fs::create_dir_all(&core_dir).unwrap();
        fs::create_dir_all(bench_dir.join("src")).unwrap();

        fs::write(kernel_dir.join("src/lib.rs"), "pub fn k() {}\n").unwrap();
        fs::write(
            kernel_dir.join("tests/it.rs"),
            "pub struct TestRootSigner;\n",
        )
        .unwrap();
        fs::write(
            sim_dir.join("src/lib.rs"),
            "#[cfg(not(debug_assertions))] compile_error!(\"sim\");\n",
        )
        .unwrap();
        fs::write(bench_dir.join("src/lib.rs"), "pub struct SimFs;\n").unwrap();

        let mut metadata = fixture();
        add_workspace(&mut metadata, "pqvcs-server-sim");
        add_workspace(&mut metadata, "pqvcs-server-foundation");
        add_workspace(&mut metadata, "pqvcs-bench");

        for (name, dir) in [
            ("pqvcs-kernel", &kernel_dir),
            ("pqvcs-server-sim", &sim_dir),
            ("pqvcs-server-foundation", &core_dir),
            ("pqvcs-bench", &bench_dir),
        ] {
            let id = workspace_id(name);
            if let Some(pkg) = metadata.packages.get_mut(&id) {
                pkg.manifest_path = dir.join("Cargo.toml").display().to_string();
            }
        }

        let loaded = load_sources(&metadata).unwrap();
        let expected_kernel = canonical_or_original(&kernel_dir).join("src/lib.rs");
        let expected_sim = canonical_or_original(&sim_dir).join("src/lib.rs");
        let loaded_paths: Vec<PathBuf> = loaded.iter().map(|s| s.path.clone()).collect();
        assert_eq!(loaded_paths, vec![expected_kernel, expected_sim]);

        let violations = analyze(&metadata, &loaded);
        assert_has(
            &violations,
            Violation::ServerCoreUnsafe {
                path: canonical_or_original(&core_dir).join("src/lib.rs"),
            },
        );

        let _ = fs::remove_dir_all(&temp_root);
    }

    #[derive(Default)]
    struct RefFeatureActivation {
        packages: BTreeMap<String, BTreeSet<String>>,
        dependencies: BTreeMap<(String, String), BTreeSet<String>>,
        features: BTreeMap<(String, String), BTreeSet<String>>,
    }

    fn ref_insert_activation<K: Ord>(
        map: &mut BTreeMap<K, BTreeSet<String>>,
        key: K,
        evidence: &BTreeSet<String>,
    ) -> bool {
        let entry = map.entry(key);
        match entry {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(evidence.clone());
                true
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let before = slot.get().len();
                slot.get_mut().extend(evidence.iter().cloned());
                slot.get().len() != before
            }
        }
    }

    fn ref_feature_test_double_hits(
        metadata: &Metadata,
        root: &Package,
    ) -> BTreeMap<String, String> {
        let mut activation = RefFeatureActivation::default();
        ref_insert_activation(&mut activation.packages, root.id.clone(), &BTreeSet::new());
        if root.features.contains_key("default") {
            ref_insert_activation(
                &mut activation.features,
                (root.id.clone(), "default".to_owned()),
                &BTreeSet::from(["default feature closure".to_owned()]),
            );
        }
        loop {
            let mut changed = false;

            let active_packages = activation.packages.keys().cloned().collect::<Vec<_>>();
            for package_id in active_packages {
                let Some(package) = metadata.packages.get(&package_id) else {
                    continue;
                };
                for dep in package
                    .dependencies
                    .iter()
                    .filter(|dep| dep.kind & (KIND_NORMAL | KIND_BUILD) != 0 && !dep.optional)
                {
                    let evidence = if package.id == root.id {
                        BTreeSet::from([format!("normal/build dependency {}", dep.package)])
                    } else {
                        activation
                            .packages
                            .get(&package.id)
                            .cloned()
                            .unwrap_or_default()
                    };
                    let key = dependency_key(dep);
                    if release_dependency(package, key)
                        .and_then(|d| resolved_dependency_package(metadata, package, d))
                        .is_some()
                    {
                        changed |= ref_insert_activation(
                            &mut activation.dependencies,
                            (package.id.clone(), key.to_owned()),
                            &evidence,
                        );
                    }
                }
            }

            let active_features = activation
                .features
                .iter()
                .map(|(key, evidence)| (key.clone(), evidence.clone()))
                .collect::<Vec<_>>();
            for ((package_id, feature), evidence) in active_features {
                let Some(package) = metadata.packages.get(&package_id) else {
                    continue;
                };
                let Some(items) = package.features.get(&feature) else {
                    continue;
                };
                for item in items {
                    if let Some((dependency, dep_feature)) = item.split_once('/') {
                        let (key, weak) = dependency
                            .strip_suffix('?')
                            .map_or((dependency, false), |key| (key, true));
                        if !weak
                            && release_dependency(package, key)
                                .and_then(|d| resolved_dependency_package(metadata, package, d))
                                .is_some()
                        {
                            changed |= ref_insert_activation(
                                &mut activation.dependencies,
                                (package.id.clone(), key.to_owned()),
                                &evidence,
                            );
                        }
                        let active = activation
                            .dependencies
                            .contains_key(&(package.id.clone(), key.to_owned()));
                        let target = if !weak || active {
                            release_dependency(package, key)
                                .and_then(|dep| resolved_dependency_package(metadata, package, dep))
                        } else {
                            None
                        };
                        if let Some(target) = target {
                            changed |= ref_insert_activation(
                                &mut activation.features,
                                (target.id.clone(), dep_feature.to_owned()),
                                &evidence,
                            );
                        }
                    } else if let Some(key) = item.strip_prefix("dep:") {
                        if release_dependency(package, key)
                            .and_then(|d| resolved_dependency_package(metadata, package, d))
                            .is_some()
                        {
                            changed |= ref_insert_activation(
                                &mut activation.dependencies,
                                (package.id.clone(), key.to_owned()),
                                &evidence,
                            );
                        }
                    } else {
                        changed |= ref_insert_activation(
                            &mut activation.features,
                            (package.id.clone(), item.clone()),
                            &evidence,
                        );
                    }
                }
            }

            let active_dependencies = activation
                .dependencies
                .iter()
                .map(|(key, evidence)| (key.clone(), evidence.clone()))
                .collect::<Vec<_>>();
            for ((package_id, key), evidence) in active_dependencies {
                let Some(package) = metadata.packages.get(&package_id) else {
                    continue;
                };
                let Some(dep) = release_dependency(package, &key) else {
                    continue;
                };
                let Some(target) = resolved_dependency_package(metadata, package, dep) else {
                    continue;
                };
                changed |=
                    ref_insert_activation(&mut activation.packages, target.id.clone(), &evidence);
                for feature in &dep.features {
                    changed |= ref_insert_activation(
                        &mut activation.features,
                        (target.id.clone(), feature.clone()),
                        &evidence,
                    );
                }
                if dep.uses_default_features && target.features.contains_key("default") {
                    changed |= ref_insert_activation(
                        &mut activation.features,
                        (target.id.clone(), "default".to_owned()),
                        &evidence,
                    );
                }
            }

            if !changed {
                break;
            }
        }

        let mut hits = BTreeMap::new();
        for ((_, feature), evidence) in activation.features {
            if is_test_double_feature(&feature) {
                if let Some(evidence) = evidence.iter().next() {
                    hits.entry(feature).or_insert_with(|| evidence.clone());
                }
            }
        }
        hits
    }

    #[allow(clippy::too_many_arguments)]
    fn add_dep_full(
        metadata: &mut Metadata,
        from: &str,
        to: &str,
        rename: Option<&str>,
        kind: u8,
        optional: bool,
        uses_default_features: bool,
        features: &[&str],
    ) {
        let from_id = workspace_id(from);
        let to_id = workspace_id(to);
        let dep_name = rename.unwrap_or(to).replace('-', "_");
        if let Some(pkg) = metadata.packages.get_mut(&from_id) {
            pkg.dependencies.push(PackageDep {
                package: to.to_owned(),
                rename: rename.map(ToOwned::to_owned),
                req: "=0.1.0".to_owned(),
                source: None,
                kind,
                optional,
                uses_default_features,
                features: features.iter().map(|s| (*s).to_owned()).collect(),
            });
        }
        if let Some(node) = metadata.nodes.get_mut(&from_id) {
            if let Some(existing) = node
                .deps
                .iter_mut()
                .find(|d| d.pkg == to_id && d.name == dep_name)
            {
                existing.kinds |= kind;
            } else {
                node.deps.push(NodeDep {
                    name: dep_name,
                    pkg: to_id,
                    kinds: kind,
                });
            }
        }
    }

    #[test]
    fn feature_graph_worklist_matches_reference_fixed_point_solver() {
        let mut metadata = fixture();
        add_workspace(&mut metadata, "pqvcs-app-a");
        add_workspace(&mut metadata, "pqvcs-app-b");
        add_workspace(&mut metadata, "pqvcs-mid-a");
        add_workspace(&mut metadata, "pqvcs-mid-z");
        add_workspace(&mut metadata, "pqvcs-leaf-weak");
        add_workspace(&mut metadata, "pqvcs-leaf-unused");
        add_workspace(&mut metadata, "pqvcs-leaf-renamed");

        // pqvcs-leaf-weak exposes test-doubles and a feature cycle.
        let leaf_weak_id = workspace_id("pqvcs-leaf-weak");
        metadata
            .packages
            .get_mut(&leaf_weak_id)
            .unwrap()
            .features
            .extend([
                ("cycle-a".to_owned(), vec!["cycle-b".to_owned()]),
                (
                    "cycle-b".to_owned(),
                    vec!["cycle-a".to_owned(), "test-signer".to_owned()],
                ),
                ("test-signer".to_owned(), vec![]),
                ("simfs".to_owned(), vec![]),
            ]);

        // pqvcs-leaf-unused is referenced only weakly and never activated.
        let leaf_unused_id = workspace_id("pqvcs-leaf-unused");
        metadata
            .packages
            .get_mut(&leaf_unused_id)
            .unwrap()
            .features
            .insert("test-hooks".to_owned(), vec![]);

        // pqvcs-leaf-renamed exposes default -> sim-signer.
        let leaf_renamed_id = workspace_id("pqvcs-leaf-renamed");
        metadata
            .packages
            .get_mut(&leaf_renamed_id)
            .unwrap()
            .features
            .extend([
                ("default".to_owned(), vec!["sim-signer".to_owned()]),
                ("sim-signer".to_owned(), vec![]),
            ]);

        // pqvcs-mid-a activates leaf_weak via weak dep triggered later by dep:pqvcs-leaf-weak,
        // and also has a dev-only dep that must be ignored.
        add_dep_full(
            &mut metadata,
            "pqvcs-mid-a",
            "pqvcs-leaf-weak",
            None,
            KIND_NORMAL,
            true,
            false,
            &[],
        );
        add_dep_full(
            &mut metadata,
            "pqvcs-mid-a",
            "pqvcs-leaf-unused",
            None,
            KIND_NORMAL,
            true,
            false,
            &[],
        );
        add_dep_full(
            &mut metadata,
            "pqvcs-mid-a",
            "pqvcs-leaf-renamed",
            Some("renamed_alias"),
            KIND_BUILD,
            true,
            true,
            &[],
        );
        add_dep_full(
            &mut metadata,
            "pqvcs-mid-a",
            "pqvcs-leaf-unused",
            None,
            KIND_DEV,
            false,
            true,
            &["test-hooks"],
        );
        let mid_a_id = workspace_id("pqvcs-mid-a");
        metadata
            .packages
            .get_mut(&mid_a_id)
            .unwrap()
            .features
            .extend([
                (
                    "default".to_owned(),
                    vec![
                        "pqvcs-leaf-weak?/cycle-a".to_owned(),
                        "pqvcs-leaf-unused?/test-hooks".to_owned(),
                        "step2".to_owned(),
                    ],
                ),
                (
                    "step2".to_owned(),
                    vec![
                        "dep:pqvcs-leaf-weak".to_owned(),
                        "dep:renamed_alias".to_owned(),
                    ],
                ),
                ("simfs".to_owned(), vec![]),
            ]);

        // pqvcs-mid-z also exposes simfs and pulls leaf_weak via strong dep feature.
        add_dep_full(
            &mut metadata,
            "pqvcs-mid-z",
            "pqvcs-leaf-weak",
            None,
            KIND_NORMAL,
            true,
            false,
            &[],
        );
        let mid_z_id = workspace_id("pqvcs-mid-z");
        metadata
            .packages
            .get_mut(&mid_z_id)
            .unwrap()
            .features
            .extend([
                (
                    "default".to_owned(),
                    vec!["pqvcs-leaf-weak/simfs".to_owned(), "simfs".to_owned()],
                ),
                ("simfs".to_owned(), vec![]),
            ]);

        // pqvcs-app-a pulls both mid-z (lexicographically larger) and mid-a (smaller)
        // plus default feature closure competing with normal/build dependency evidence.
        add_dep_full(
            &mut metadata,
            "pqvcs-app-a",
            "pqvcs-mid-z",
            None,
            KIND_NORMAL,
            false,
            true,
            &[],
        );
        add_dep_full(
            &mut metadata,
            "pqvcs-app-a",
            "pqvcs-mid-a",
            None,
            KIND_NORMAL,
            false,
            true,
            &[],
        );
        let app_a_id = workspace_id("pqvcs-app-a");
        metadata
            .packages
            .get_mut(&app_a_id)
            .unwrap()
            .features
            .insert("default".to_owned(), vec!["pqvcs-mid-a/simfs".to_owned()]);

        // pqvcs-app-b only has an optional weak reference that never activates.
        add_dep_full(
            &mut metadata,
            "pqvcs-app-b",
            "pqvcs-leaf-unused",
            None,
            KIND_NORMAL,
            true,
            false,
            &[],
        );
        let app_b_id = workspace_id("pqvcs-app-b");
        metadata
            .packages
            .get_mut(&app_b_id)
            .unwrap()
            .features
            .insert(
                "default".to_owned(),
                vec!["pqvcs-leaf-unused?/test-hooks".to_owned()],
            );

        let graph = FeatureGraph::build(&metadata);
        for pkg in workspace_packages(&metadata) {
            let expected = ref_feature_test_double_hits(&metadata, pkg);
            let actual = graph.feature_test_double_hits(pkg);
            assert_eq!(
                actual, expected,
                "feature_test_double_hits mismatch for root package {}",
                pkg.name
            );
        }

        // Sanity check that app-a actually detected the expected hits and app-b detected none.
        // Note: `pqvcs-leaf-weak` sorts before `pqvcs-mid-a` by package ID, so `simfs` takes
        // the evidence from `pqvcs-leaf-weak` ("normal/build dependency pqvcs-mid-z"), matching
        // the reference solver's BTreeMap<(pkg_id, feature), _> iteration order.
        let app_a_hits = graph.feature_test_double_hits(metadata.packages.get(&app_a_id).unwrap());
        assert!(app_a_hits.contains_key("test-signer"));
        assert!(app_a_hits.contains_key("sim-signer"));
        assert!(app_a_hits.contains_key("simfs"));
        assert!(!app_a_hits.contains_key("test-hooks"));
        assert_eq!(
            app_a_hits.get("simfs").map(String::as_str),
            Some("normal/build dependency pqvcs-mid-z")
        );
        assert_eq!(
            app_a_hits.get("sim-signer").map(String::as_str),
            Some("default feature closure")
        );

        let app_b_hits = graph.feature_test_double_hits(metadata.packages.get(&app_b_id).unwrap());
        assert!(app_b_hits.is_empty());
    }
}
