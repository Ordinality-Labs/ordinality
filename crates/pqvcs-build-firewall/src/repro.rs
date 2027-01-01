//! Reproducible artifact comparison (M4 Wave 1 Task 1.69).
//!
//! Two separated build environments each emit a [`BuildRecord`] (text,
//! `key=value` per line) with the build inputs and artifact digests. A release
//! is permitted only when [`compare_builds`] finds the records compatible:
//! different environments, identical toolchain/SDK/sysroot/lock inputs, a pinned
//! `SOURCE_DATE_EPOCH`, target-appropriate deterministic linker flags and path
//! remapping in `rustflags`, and byte-identical artifact digests. Any difference
//! refuses the release.
//!
//! Required keys: see [`REQUIRED_INPUT_KEYS`] plus target-specific metadata
//! (`sdk_version` for Windows MSVC and macOS Darwin; `sysroot_version` for
//! Linux GNU). Artifact digests use `artifact.<name>=<sha256 hex>`. `env_id`
//! names the environment and is the only key that must differ.

use std::collections::BTreeMap;
use std::fmt;

use crate::policy::is_sha256_hex;

/// Input keys that must be present and equal in both records across all targets.
pub const REQUIRED_INPUT_KEYS: [&str; 8] = [
    "source_sha256",
    "cargo_lock_sha256",
    "rustc_version",
    "cargo_version",
    "target",
    "linker_version",
    "source_date_epoch",
    "rustflags",
];

/// Optional input keys that must match when present in either record.
const OPTIONAL_INPUT_KEYS: [&str; 2] = ["cflags", "zero_ar_date"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetFamily {
    WindowsMsvc,
    LinuxGnu,
    MacosDarwin,
}

impl TargetFamily {
    fn from_triple(target: &str) -> Option<Self> {
        if target.ends_with("-pc-windows-msvc") {
            Some(Self::WindowsMsvc)
        } else if target.ends_with("-unknown-linux-gnu") {
            Some(Self::LinuxGnu)
        } else if target.ends_with("-apple-darwin") {
            Some(Self::MacosDarwin)
        } else {
            None
        }
    }

    fn required_metadata_key(self) -> &'static str {
        match self {
            Self::WindowsMsvc | Self::MacosDarwin => "sdk_version",
            Self::LinuxGnu => "sysroot_version",
        }
    }
}

/// One environment's recorded build inputs and artifact digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRecord {
    env_id: String,
    inputs: BTreeMap<String, String>,
    artifacts: BTreeMap<String, String>,
}

/// A typed refusal to release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReproRefusal {
    /// A record line is not `key=value`, a key repeats, or a value is invalid.
    Malformed {
        /// One-based line number.
        line: usize,
        /// What is wrong.
        detail: String,
    },
    /// A required key is absent.
    MissingKey {
        /// The absent key.
        key: String,
    },
    /// The record has no artifacts.
    NoArtifacts,
    /// Both records come from the same environment.
    SameEnvironment {
        /// The shared environment id.
        env_id: String,
    },
    /// A build input differs between environments.
    InputMismatch {
        /// The key.
        key: String,
        /// Value in the first record.
        left: String,
        /// Value in the second record.
        right: String,
    },
    /// The flags do not enable `/Brepro` on a Windows MSVC target.
    MissingBrepro,
    /// The flags do not enable the required deterministic linker flag for a non-Windows target.
    MissingDeterministicLinkerFlag {
        /// The target triple.
        target: String,
        /// The required deterministic linker flag.
        flag: &'static str,
    },
    /// The record names a target triple outside the supported native target families.
    UnsupportedTarget {
        /// The unrecognized target triple.
        target: String,
    },
    /// The flags do not remap source paths.
    MissingPathRemap,
    /// `source_date_epoch` is not a decimal integer.
    BadEpoch {
        /// The offending value.
        value: String,
    },
    /// The two records name different artifact sets.
    ArtifactSetMismatch {
        /// The artifact present in only one record.
        name: String,
    },
    /// An artifact digest differs: the build is not reproducible.
    ArtifactMismatch {
        /// The artifact.
        name: String,
        /// Digest in the first record.
        left: String,
        /// Digest in the second record.
        right: String,
    },
}

impl fmt::Display for ReproRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { line, detail } => write!(f, "record line {line}: {detail}"),
            Self::MissingKey { key } => write!(f, "record is missing required key {key}"),
            Self::NoArtifacts => f.write_str("record has no artifact digests"),
            Self::SameEnvironment { env_id } => write!(
                f,
                "both records come from environment {env_id}; separated environments are required"
            ),
            Self::InputMismatch { key, left, right } => {
                write!(f, "input {key} differs: {left} vs {right}")
            }
            Self::MissingBrepro => f.write_str("rustflags do not pass /Brepro to the linker"),
            Self::MissingDeterministicLinkerFlag { target, flag } => write!(
                f,
                "rustflags for target {target} do not pass deterministic linker flag {flag}"
            ),
            Self::UnsupportedTarget { target } => {
                write!(f, "target {target} is not a supported reproducible target")
            }
            Self::MissingPathRemap => f.write_str("rustflags do not contain --remap-path-prefix"),
            Self::BadEpoch { value } => {
                write!(f, "source_date_epoch {value} is not a decimal integer")
            }
            Self::ArtifactSetMismatch { name } => {
                write!(f, "artifact {name} is present in only one record")
            }
            Self::ArtifactMismatch { name, left, right } => {
                write!(f, "artifact {name} is not reproducible: {left} vs {right}")
            }
        }
    }
}

impl std::error::Error for ReproRefusal {}

impl ReproRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed { .. } => "ERR_REPRO_MALFORMED",
            Self::MissingKey { .. } => "ERR_REPRO_MISSING_KEY",
            Self::NoArtifacts => "ERR_REPRO_NO_ARTIFACTS",
            Self::SameEnvironment { .. } => "ERR_REPRO_SAME_ENVIRONMENT",
            Self::InputMismatch { .. } => "ERR_REPRO_INPUT_MISMATCH",
            Self::MissingBrepro => "ERR_REPRO_NO_BREPRO",
            Self::MissingDeterministicLinkerFlag { .. } => "ERR_REPRO_NO_DETERMINISTIC_LINKER_FLAG",
            Self::UnsupportedTarget { .. } => "ERR_REPRO_UNSUPPORTED_TARGET",
            Self::MissingPathRemap => "ERR_REPRO_NO_PATH_REMAP",
            Self::BadEpoch { .. } => "ERR_REPRO_BAD_EPOCH",
            Self::ArtifactSetMismatch { .. } => "ERR_REPRO_ARTIFACT_SET",
            Self::ArtifactMismatch { .. } => "ERR_REPRO_ARTIFACT_MISMATCH",
        }
    }
}

impl BuildRecord {
    /// Parses a record. Blank lines and `#` comments are ignored.
    pub fn parse(text: &str) -> Result<Self, ReproRefusal> {
        let mut env_id = None;
        let mut inputs = BTreeMap::new();
        let mut artifacts = BTreeMap::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index.saturating_add(1);
            let trimmed = raw.trim_end_matches('\r');
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let bad = |detail: &str| ReproRefusal::Malformed {
                line,
                detail: detail.to_owned(),
            };
            let Some((key, value)) = trimmed.split_once('=') else {
                return Err(bad("expected key=value"));
            };
            if key.is_empty() || !key.bytes().all(is_key_byte) {
                return Err(bad("key must be [a-z0-9_.-]+"));
            }
            if value.is_empty() {
                return Err(bad("value is empty"));
            }
            let duplicate = if key == "env_id" {
                env_id.replace(value.to_owned()).is_some()
            } else if let Some(name) = key.strip_prefix("artifact.") {
                if name.is_empty() {
                    return Err(bad("artifact name is empty"));
                }
                if !is_sha256_hex(value) {
                    return Err(bad("artifact digest is not lowercase sha256 hex"));
                }
                artifacts
                    .insert(name.to_owned(), value.to_owned())
                    .is_some()
            } else {
                inputs.insert(key.to_owned(), value.to_owned()).is_some()
            };
            if duplicate {
                return Err(bad("duplicate key"));
            }
        }
        let env_id = env_id.ok_or_else(|| ReproRefusal::MissingKey {
            key: "env_id".to_owned(),
        })?;
        for key in REQUIRED_INPUT_KEYS {
            if !inputs.contains_key(key) {
                return Err(ReproRefusal::MissingKey {
                    key: key.to_owned(),
                });
            }
        }
        let target = inputs.get("target").map_or("", String::as_str);
        let Some(family) = TargetFamily::from_triple(target) else {
            return Err(ReproRefusal::UnsupportedTarget {
                target: target.to_owned(),
            });
        };
        let meta_key = family.required_metadata_key();
        if !inputs.contains_key(meta_key) {
            return Err(ReproRefusal::MissingKey {
                key: meta_key.to_owned(),
            });
        }
        if artifacts.is_empty() {
            return Err(ReproRefusal::NoArtifacts);
        }
        Ok(Self {
            env_id,
            inputs,
            artifacts,
        })
    }

    fn input(&self, key: &str) -> &str {
        self.inputs.get(key).map_or("", String::as_str)
    }
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
}

/// Evidence that two separated environments built identical artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReproducibleRelease {
    /// Artifact name and shared digest, sorted by name.
    pub artifacts: Vec<(String, String)>,
}

impl ReproducibleRelease {
    /// Formats verified artifact digests as canonical `<sha256>  <name>\n` lines
    /// sorted by artifact name.
    #[must_use]
    pub fn to_sha256sums(&self) -> String {
        let mut sorted = self.artifacts.clone();
        sorted.sort_by(|left, right| left.0.cmp(&right.0));
        let mut out = String::new();
        for (name, digest) in sorted {
            out.push_str(&digest);
            out.push_str("  ");
            out.push_str(&name);
            out.push('\n');
        }
        out
    }
}

/// Compares two environments' records. Succeeds only if the release is
/// reproducible; the first failing check is returned.
pub fn compare_builds(
    left: &BuildRecord,
    right: &BuildRecord,
) -> Result<ReproducibleRelease, ReproRefusal> {
    if left.env_id == right.env_id {
        return Err(ReproRefusal::SameEnvironment {
            env_id: left.env_id.clone(),
        });
    }
    for key in REQUIRED_INPUT_KEYS {
        let (a, b) = (left.input(key), right.input(key));
        if a != b {
            return Err(ReproRefusal::InputMismatch {
                key: key.to_owned(),
                left: a.to_owned(),
                right: b.to_owned(),
            });
        }
    }
    let target = left.input("target");
    let Some(family) = TargetFamily::from_triple(target) else {
        return Err(ReproRefusal::UnsupportedTarget {
            target: target.to_owned(),
        });
    };
    let meta_key = family.required_metadata_key();
    let (meta_a, meta_b) = (left.input(meta_key), right.input(meta_key));
    if meta_a != meta_b {
        return Err(ReproRefusal::InputMismatch {
            key: meta_key.to_owned(),
            left: meta_a.to_owned(),
            right: meta_b.to_owned(),
        });
    }
    for key in OPTIONAL_INPUT_KEYS {
        if left.inputs.get(key) != right.inputs.get(key) {
            return Err(ReproRefusal::InputMismatch {
                key: key.to_owned(),
                left: left.input(key).to_owned(),
                right: right.input(key).to_owned(),
            });
        }
    }
    let flags = left.input("rustflags");
    match family {
        TargetFamily::WindowsMsvc => {
            if !flags.contains("/Brepro") {
                return Err(ReproRefusal::MissingBrepro);
            }
        }
        TargetFamily::LinuxGnu => {
            if !flags.contains("--build-id=none") {
                return Err(ReproRefusal::MissingDeterministicLinkerFlag {
                    target: target.to_owned(),
                    flag: "--build-id=none",
                });
            }
        }
        TargetFamily::MacosDarwin => {
            if !flags.contains("-no_uuid") {
                return Err(ReproRefusal::MissingDeterministicLinkerFlag {
                    target: target.to_owned(),
                    flag: "-no_uuid",
                });
            }
        }
    }
    if !flags.contains("--remap-path-prefix") {
        return Err(ReproRefusal::MissingPathRemap);
    }
    let epoch = left.input("source_date_epoch");
    if !epoch.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ReproRefusal::BadEpoch {
            value: epoch.to_owned(),
        });
    }
    for name in left.artifacts.keys().chain(right.artifacts.keys()) {
        if left.artifacts.contains_key(name) != right.artifacts.contains_key(name) {
            return Err(ReproRefusal::ArtifactSetMismatch { name: name.clone() });
        }
    }
    let mut shared = Vec::new();
    for (name, a) in &left.artifacts {
        let b = right.artifacts.get(name).map_or("", String::as_str);
        if a != b {
            return Err(ReproRefusal::ArtifactMismatch {
                name: name.clone(),
                left: a.clone(),
                right: b.to_owned(),
            });
        }
        shared.push((name.clone(), a.clone()));
    }
    Ok(ReproducibleRelease { artifacts: shared })
}

#[cfg(test)]
mod tests {
    use super::{compare_builds, BuildRecord, ReproRefusal};

    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn record(env: &str, artifact: &str) -> String {
        format!(
            "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
             rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
             target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
             source_date_epoch=1700000000\n\
             rustflags=-C link-arg=/Brepro --remap-path-prefix=C:\\w=/src\n\
             artifact.ord.exe={artifact}\n"
        )
    }

    fn parse(text: &str) -> BuildRecord {
        BuildRecord::parse(text).unwrap()
    }

    #[test]
    fn identical_artifacts_from_separate_environments_pass() {
        let release = compare_builds(&parse(&record("a", DIGEST)), &parse(&record("b", DIGEST)));
        assert_eq!(release.unwrap().artifacts.len(), 1);
    }

    #[test]
    fn one_changed_digest_refuses_with_name() {
        let error =
            compare_builds(&parse(&record("a", DIGEST)), &parse(&record("b", OTHER))).unwrap_err();
        assert_eq!(error.code(), "ERR_REPRO_ARTIFACT_MISMATCH");
        assert!(error.to_string().contains("ord.exe"));
    }

    #[test]
    fn same_environment_and_input_drift_refuse() {
        let a = parse(&record("a", DIGEST));
        assert_eq!(
            compare_builds(&a, &a).unwrap_err().code(),
            "ERR_REPRO_SAME_ENVIRONMENT"
        );
        let drift = record("b", DIGEST).replace("10.0.26100.0", "10.0.22621.0");
        let error = compare_builds(&a, &parse(&drift)).unwrap_err();
        assert!(
            matches!(error, ReproRefusal::InputMismatch { ref key, .. } if key == "sdk_version")
        );
    }

    #[test]
    fn missing_brepro_remap_and_bad_epoch_refuse() {
        let no_brepro = record("a", DIGEST).replace("/Brepro", "/other");
        let other = record("b", DIGEST).replace("/Brepro", "/other");
        assert_eq!(
            compare_builds(&parse(&no_brepro), &parse(&other)).unwrap_err(),
            ReproRefusal::MissingBrepro
        );
        let no_remap = record("a", DIGEST).replace("--remap-path-prefix", "--x");
        let other = record("b", DIGEST).replace("--remap-path-prefix", "--x");
        assert_eq!(
            compare_builds(&parse(&no_remap), &parse(&other)).unwrap_err(),
            ReproRefusal::MissingPathRemap
        );
        let epoch = record("a", DIGEST).replace("1700000000", "now");
        let other = record("b", DIGEST).replace("1700000000", "now");
        assert_eq!(
            compare_builds(&parse(&epoch), &parse(&other))
                .unwrap_err()
                .code(),
            "ERR_REPRO_BAD_EPOCH"
        );
    }

    #[test]
    fn artifact_set_and_parse_errors_refuse() {
        let extra = format!("{}artifact.extra.dll={DIGEST}\n", record("b", DIGEST));
        assert_eq!(
            compare_builds(&parse(&record("a", DIGEST)), &parse(&extra))
                .unwrap_err()
                .code(),
            "ERR_REPRO_ARTIFACT_SET"
        );
        assert_eq!(
            BuildRecord::parse("env_id=a\nenv_id=b\n")
                .unwrap_err()
                .code(),
            "ERR_REPRO_MALFORMED"
        );
        assert_eq!(
            BuildRecord::parse(&record("a", DIGEST).replace("sdk_version", "sdk_v"))
                .unwrap_err()
                .code(),
            "ERR_REPRO_MISSING_KEY"
        );
    }

    #[test]
    fn hardened_rustflags_and_optional_cflags_pass() {
        let make = |env: &str| {
            format!(
                "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
                 rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
                 target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
                 source_date_epoch=1700000000\n\
                 rustflags=-C link-arg=/Brepro --remap-path-prefix=<work>=/src --remap-path-prefix=<cargo-home>=/cargo -C codegen-units=1 -C link-arg=/PDBALTPATH:%_PDB%\n\
                 cflags=/experimental:deterministic /pathmap:<work>=/src /pathmap:<cargo-home>=/cargo\n\
                 artifact.ord.exe={DIGEST}\n"
            )
        };
        let release = compare_builds(&parse(&make("a-host1")), &parse(&make("b-host2"))).unwrap();
        assert_eq!(
            release.artifacts,
            vec![("ord.exe".to_owned(), DIGEST.to_owned())]
        );
    }

    #[test]
    fn optional_cflags_mismatch_or_one_sided_refuses() {
        let without = |env: &str| record(env, DIGEST);
        let with = |env: &str, cflags: &str| format!("{}cflags={cflags}\n", record(env, DIGEST));
        let cflags_a = "/experimental:deterministic /pathmap:<work>=/src";
        let cflags_b = "/experimental:deterministic /pathmap:<work>=/other";

        assert!(compare_builds(&parse(&without("a")), &parse(&without("b"))).is_ok());
        assert!(compare_builds(&parse(&with("a", cflags_a)), &parse(&with("b", cflags_a))).is_ok());

        let diff =
            compare_builds(&parse(&with("a", cflags_a)), &parse(&with("b", cflags_b))).unwrap_err();
        assert_eq!(
            diff,
            ReproRefusal::InputMismatch {
                key: "cflags".to_owned(),
                left: cflags_a.to_owned(),
                right: cflags_b.to_owned(),
            }
        );

        let left_only =
            compare_builds(&parse(&with("a", cflags_a)), &parse(&without("b"))).unwrap_err();
        assert_eq!(
            left_only,
            ReproRefusal::InputMismatch {
                key: "cflags".to_owned(),
                left: cflags_a.to_owned(),
                right: String::new(),
            }
        );

        let right_only =
            compare_builds(&parse(&without("a")), &parse(&with("b", cflags_b))).unwrap_err();
        assert_eq!(
            right_only,
            ReproRefusal::InputMismatch {
                key: "cflags".to_owned(),
                left: String::new(),
                right: cflags_b.to_owned(),
            }
        );
    }

    #[test]
    fn to_sha256sums_formats_canonical_sorted_lines() {
        let make = |env: &str| {
            format!(
                "env_id={env}\nsource_sha256={DIGEST}\ncargo_lock_sha256={DIGEST}\n\
                 rustc_version=rustc 1.100.1\ncargo_version=cargo 1.100.1\n\
                 target=x86_64-pc-windows-msvc\nlinker_version=14.44\nsdk_version=10.0.26100.0\n\
                 source_date_epoch=1700000000\n\
                 rustflags=-C link-arg=/Brepro --remap-path-prefix=<work>=/src\n\
                 artifact.pqvcs-sign.exe={OTHER}\n\
                 artifact.ord.exe={DIGEST}\n"
            )
        };
        let release = compare_builds(&parse(&make("a")), &parse(&make("b"))).unwrap();
        assert_eq!(
            release.to_sha256sums(),
            format!("{DIGEST}  ord.exe\n{OTHER}  pqvcs-sign.exe\n")
        );
    }
}
