//! AT-C20 intended-mutant negative tests for locked dependency qualification.

use pqvcs_build_firewall::{qualify_locked_graph, QualificationRefusal, ReproducibilityStatus};

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const AWS_RS: &str = "1.19.0";
const AWS_SYS: &str = "0.47.0";

#[derive(Clone)]
struct TestPackage {
    name: &'static str,
    version: &'static str,
    workspace: bool,
    checksum: Option<String>,
    license: &'static str,
    features: Vec<&'static str>,
}

struct Inputs {
    lock: String,
    metadata: String,
    policy: String,
    deny: String,
}

fn sha(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn base_packages() -> Vec<TestPackage> {
    vec![
        TestPackage {
            name: "pqvcs-root",
            version: "0.1.0",
            workspace: true,
            checksum: None,
            license: "Apache-2.0",
            features: vec![],
        },
        TestPackage {
            name: "aws-lc-rs",
            version: AWS_RS,
            workspace: false,
            checksum: Some(sha('a')),
            license: "Apache-2.0",
            features: vec![],
        },
        TestPackage {
            name: "aws-lc-sys",
            version: AWS_SYS,
            workspace: false,
            checksum: Some(sha('b')),
            license: "Apache-2.0",
            features: vec![],
        },
        TestPackage {
            name: "hex",
            version: "0.4.3",
            workspace: false,
            checksum: Some(sha('c')),
            license: "MIT",
            features: vec!["alloc", "default"],
        },
    ]
}

fn packages(duplicate_aws: bool, secondary_crypto: bool) -> Vec<TestPackage> {
    let mut packages = base_packages();
    if duplicate_aws {
        packages.push(TestPackage {
            name: "aws-lc-rs",
            version: "1.18.0",
            workspace: false,
            checksum: Some(sha('d')),
            license: "Apache-2.0",
            features: vec![],
        });
    }
    if secondary_crypto {
        packages.push(TestPackage {
            name: "sha2",
            version: "0.10.9",
            workspace: false,
            checksum: Some(sha('e')),
            license: "MIT",
            features: vec![],
        });
    }
    packages
}

fn package_id(package: &TestPackage) -> String {
    if package.workspace {
        format!(
            "path+file:///workspace/crates/{}#{}",
            package.name, package.version
        )
    } else {
        format!("{REGISTRY}#{}@{}", package.name, package.version)
    }
}

fn feature_map(features: &[&str]) -> String {
    if features.is_empty() {
        return "{}".to_owned();
    }
    let entries = features
        .iter()
        .map(|feature| format!("\"{feature}\":[]"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{entries}}}")
}

fn feature_array(features: &[&str]) -> String {
    let entries = features
        .iter()
        .map(|feature| format!("\"{feature}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{entries}]")
}

fn metadata_package(package: &TestPackage) -> String {
    let source = if package.workspace {
        "null".to_owned()
    } else {
        format!("\"{REGISTRY}\"")
    };
    let dependencies = if package.name == "pqvcs-root" {
        concat!(
            "[{\"name\":\"hex\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\",",
            "\"req\":\"=0.4.3\",\"kind\":null,\"rename\":null,\"optional\":false,",
            "\"uses_default_features\":true,\"features\":[]}]"
        )
        .to_owned()
    } else {
        "[]".to_owned()
    };
    format!(
        "{{\"name\":\"{}\",\"version\":\"{}\",\"id\":\"{}\",\"license\":\"{}\",\"source\":{},\"dependencies\":{},\"features\":{},\"manifest_path\":\"/workspace/crates/{}/Cargo.toml\"}}",
        package.name,
        package.version,
        package_id(package),
        package.license,
        source,
        dependencies,
        feature_map(&package.features),
        package.name
    )
}

fn metadata(packages: &[TestPackage]) -> String {
    let package_json = packages
        .iter()
        .map(metadata_package)
        .collect::<Vec<_>>()
        .join(",");
    let workspace_json = packages
        .iter()
        .filter(|package| package.workspace)
        .map(|package| format!("\"{}\"", package_id(package)))
        .collect::<Vec<_>>()
        .join(",");
    let nodes_json = packages
        .iter()
        .map(|package| {
            let deps = if package.name == "pqvcs-root" {
                format!(
                    "[{{\"name\":\"hex\",\"pkg\":\"{REGISTRY}#hex@0.4.3\",\"dep_kinds\":[{{\"kind\":null,\"target\":null}}]}}]"
                )
            } else {
                "[]".to_owned()
            };
            format!(
                "{{\"id\":\"{}\",\"deps\":{},\"features\":{}}}",
                package_id(package),
                deps,
                feature_array(&package.features)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"packages\":[{package_json}],\"workspace_members\":[{workspace_json}],\"resolve\":{{\"nodes\":[{nodes_json}]}}}}"
    )
}

fn lockfile(packages: &[TestPackage]) -> String {
    let mut out = "version = 4\n".to_owned();
    for package in packages {
        out.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\n",
            package.name, package.version
        ));
        if !package.workspace {
            out.push_str(&format!("source = \"{REGISTRY}\"\n"));
            if let Some(checksum) = &package.checksum {
                out.push_str(&format!("checksum = \"{checksum}\"\n"));
            }
        }
        if package.name == "pqvcs-root" {
            out.push_str("dependencies = [\n \"hex\",\n]\n");
        }
    }
    out
}

fn policy_package(package: &TestPackage) -> String {
    let kind = if package.workspace {
        "workspace"
    } else {
        "registry"
    };
    let checksum = if package.workspace {
        String::new()
    } else {
        format!(
            "checksum = \"{}\"\n",
            package.checksum.as_deref().unwrap_or_default()
        )
    };
    format!(
        "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nkind = \"{}\"\n{}license = \"{}\"\nfeatures = {}\n",
        package.name,
        package.version,
        kind,
        checksum,
        package.license,
        feature_array(&package.features)
    )
}

fn approved_policy() -> String {
    let mut out = format!(
        "schema_version = 1\nregistry = \"{REGISTRY}\"\napproved_licenses = [\"Apache-2.0\", \"MIT\"]\nsecondary_crypto = [\"sha2\"]\n\n[[crypto_provider]]\nname = \"aws-lc-rs\"\nversion = \"{AWS_RS}\"\n\n[[crypto_provider]]\nname = \"aws-lc-sys\"\nversion = \"{AWS_SYS}\"\n"
    );
    for package in base_packages() {
        out.push_str(&policy_package(&package));
    }
    out
}

fn deny_toml() -> String {
    "[advisories]\nversion = 2\nyanked = \"deny\"\nunmaintained = \"all\"\nunsound = \"all\"\n\n[licenses]\nallow = [\"Apache-2.0\", \"MIT\"]\n\n[graph]\nall-features = true\n".to_owned()
}

fn inputs() -> Inputs {
    inputs_with(false, false)
}

fn inputs_with(duplicate_aws: bool, secondary_crypto: bool) -> Inputs {
    let packages = packages(duplicate_aws, secondary_crypto);
    Inputs {
        lock: lockfile(&packages),
        metadata: metadata(&packages),
        policy: approved_policy(),
        deny: deny_toml(),
    }
}

fn refusal(inputs: &Inputs) -> QualificationRefusal {
    qualify_locked_graph(&inputs.lock, &inputs.metadata, &inputs.policy, &inputs.deny)
        .expect_err("mutant must be refused")
}

fn remove_policy_package(policy: &str, name: &str) -> String {
    let marker = format!("[[package]]\nname = \"{name}\"");
    let start = policy.find(&marker).expect("policy package marker");
    let after_marker = start.saturating_add(marker.len());
    let end = policy
        .get(after_marker..)
        .and_then(|rest| rest.find("\n[[package]]"))
        .map(|offset| after_marker.saturating_add(offset).saturating_add(1))
        .unwrap_or(policy.len());
    let mut mutated = String::new();
    if let Some(prefix) = policy.get(..start) {
        mutated.push_str(prefix);
    }
    if let Some(suffix) = policy.get(end..) {
        mutated.push_str(suffix);
    }
    mutated
}

fn mutate_lock_package(
    lock: &str,
    name: &str,
    version: &str,
    mutation: impl FnOnce(String) -> String,
) -> String {
    let marker = format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"");
    let start = lock.find(&marker).expect("lock package marker");
    let after_marker = start.saturating_add(marker.len());
    let end = lock
        .get(after_marker..)
        .and_then(|rest| rest.find("\n[[package]]"))
        .map(|offset| after_marker.saturating_add(offset).saturating_add(1))
        .unwrap_or(lock.len());
    let block = lock.get(start..end).expect("lock package block").to_owned();
    let mut mutated = String::new();
    if let Some(prefix) = lock.get(..start) {
        mutated.push_str(prefix);
    }
    mutated.push_str(&mutation(block));
    if let Some(suffix) = lock.get(end..) {
        mutated.push_str(suffix);
    }
    mutated
}

#[test]
fn at_c20_lock_fixture_is_valid_and_reproducibility_is_not_claimed() {
    let inputs = inputs();
    let report = qualify_locked_graph(&inputs.lock, &inputs.metadata, &inputs.policy, &inputs.deny)
        .expect("fixture must qualify");
    assert_eq!(report.reproducibility, ReproducibilityStatus::NotClaimed);
    assert!(report.reproducibility.deferred_to().contains("1.68-1.69"));
    assert_eq!(report.locked_packages, 4);
    assert_eq!(report.registry_packages, 3);
    assert_eq!(report.workspace_packages, 1);
}

#[test]
fn at_c20_mutant_missing_approved_pin_is_refused() {
    let mut inputs = inputs();
    inputs.policy = remove_policy_package(&inputs.policy, "hex");
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::UnapprovedPackage {
            name: "hex".to_owned(),
            version: "0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_unapproved_version_pin_is_refused() {
    let mut inputs = inputs();
    inputs.policy = inputs.policy.replace(
        "name = \"hex\"\nversion = \"0.4.3\"",
        "name = \"hex\"\nversion = \"0.4.4\"",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::UnapprovedVersion {
            name: "hex".to_owned(),
            approved: vec!["0.4.4".to_owned()],
            actual: "0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_nonexact_workspace_requirement_is_refused() {
    let mut inputs = inputs();
    inputs.metadata = inputs
        .metadata
        .replace(r#""req":"=0.4.3""#, r#""req":"^0.4.3""#);
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::NonExactDependencyPin {
            package: "pqvcs-root".to_owned(),
            dependency: "hex".to_owned(),
            requirement: "^0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_policy_kind_confusion_is_refused() {
    let mut inputs = inputs();
    inputs.policy = inputs.policy.replace(
        &format!(
            "name = \"hex\"\nversion = \"0.4.3\"\nkind = \"registry\"\nchecksum = \"{}\"",
            sha('c')
        ),
        "name = \"hex\"\nversion = \"0.4.3\"\nkind = \"workspace\"",
    );
    let refusal = refusal(&inputs);
    assert!(matches!(
        refusal,
        QualificationRefusal::MalformedPolicy { kind, .. }
            if kind == "approved package kind does not match the resolved package source"
    ));
}

#[test]
fn at_c20_mutant_missing_checksum_is_refused() {
    let mut inputs = inputs();
    inputs.lock = mutate_lock_package(&inputs.lock, "hex", "0.4.3", |block| {
        block.replace(&format!("checksum = \"{}\"\n", sha('c')), "")
    });
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::MissingChecksum {
            name: "hex".to_owned(),
            version: "0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_mutated_checksum_is_refused() {
    let mut inputs = inputs();
    inputs.lock = mutate_lock_package(&inputs.lock, "hex", "0.4.3", |block| {
        block.replace(&sha('c'), &sha('f'))
    });
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::MutatedChecksum {
            name: "hex".to_owned(),
            version: "0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_nonregistry_git_source_is_refused() {
    let mut inputs = inputs();
    let git = "git+https://example.invalid/hex";
    inputs.lock = mutate_lock_package(&inputs.lock, "hex", "0.4.3", |block| {
        block.replace(REGISTRY, git)
    });
    inputs.metadata = inputs.metadata.replace(
        "\"license\":\"MIT\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\"",
        "\"license\":\"MIT\",\"source\":\"git+https://example.invalid/hex\"",
    );
    let refusal = refusal(&inputs);
    assert!(matches!(
        refusal,
        QualificationRefusal::NonRegistrySource {
            ref name,
            ref version,
            ref offending_source,
        } if name == "hex" && version == "0.4.3" && offending_source == git
    ));
}

#[test]
fn at_c20_mutant_external_path_override_is_refused() {
    let mut inputs = inputs();
    inputs.lock = mutate_lock_package(&inputs.lock, "hex", "0.4.3", |block| {
        block.replace(&format!("source = \"{REGISTRY}\"\n"), "")
    });
    inputs.metadata = inputs.metadata.replace(
        "\"license\":\"MIT\",\"source\":\"registry+https://github.com/rust-lang/crates.io-index\"",
        "\"license\":\"MIT\",\"source\":null",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::ExternalPathOverride {
            name: "hex".to_owned(),
            version: "0.4.3".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_disallowed_feature_is_refused() {
    let mut inputs = inputs();
    inputs.metadata = inputs.metadata.replace(
        "\"features\":[\"alloc\",\"default\"]",
        "\"features\":[\"alloc\",\"default\",\"serde\"]",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::DisallowedFeature {
            package: "hex".to_owned(),
            version: "0.4.3".to_owned(),
            feature: "serde".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_unapproved_license_is_refused() {
    let mut inputs = inputs();
    inputs.metadata = inputs.metadata.replace(
        "\"id\":\"registry+https://github.com/rust-lang/crates.io-index#hex@0.4.3\",\"license\":\"MIT\"",
        "\"id\":\"registry+https://github.com/rust-lang/crates.io-index#hex@0.4.3\",\"license\":\"GPL-3.0-only\"",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::UnapprovedLicense {
            name: "hex".to_owned(),
            version: "0.4.3".to_owned(),
            license: "GPL-3.0-only".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_mismatched_aws_lc_provider_is_refused() {
    let mut inputs = inputs();
    inputs.metadata = inputs.metadata.replace(AWS_RS, "1.18.0");
    inputs.lock = inputs.lock.replace(AWS_RS, "1.18.0");
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::CryptoProviderVersion {
            package: "aws-lc-rs".to_owned(),
            expected: AWS_RS.to_owned(),
            actual: "1.18.0".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_duplicate_aws_lc_provider_is_refused() {
    let inputs = inputs_with(true, false);
    let refusal = refusal(&inputs);
    assert!(matches!(
        refusal,
        QualificationRefusal::DuplicateCryptoProvider {
            ref package,
            ref instances,
        } if package == "aws-lc-rs" && instances.len() == 2
    ));
}

#[test]
fn at_c20_mutant_secondary_crypto_is_refused() {
    let inputs = inputs_with(false, true);
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::SecondaryCrypto {
            package: "sha2".to_owned(),
            version: "0.10.9".to_owned(),
        }
    );
}

#[test]
fn at_c20_mutant_missing_lock_edge_is_refused() {
    let mut inputs = inputs();
    inputs.lock = inputs.lock.replace(" \"hex\",\n", "");
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::LockEdgeMismatch {
            name: "pqvcs-root".to_owned(),
            version: "0.1.0".to_owned(),
            lock_only: Vec::new(),
            metadata_only: vec!["hex 0.4.3".to_owned()],
        }
    );
}

#[test]
fn at_c20_mutant_substituted_lock_edge_is_refused() {
    let mut inputs = inputs();
    inputs.lock = inputs.lock.replace(" \"hex\",\n", " \"aws-lc-rs\",\n");
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::LockEdgeMismatch {
            name: "pqvcs-root".to_owned(),
            version: "0.1.0".to_owned(),
            lock_only: vec!["aws-lc-rs 1.19.0".to_owned()],
            metadata_only: vec!["hex 0.4.3".to_owned()],
        }
    );
}

#[test]
fn at_c20_mutant_edge_without_resolve_node_is_refused() {
    let mut inputs = inputs();
    let original_id = format!("{REGISTRY}#hex@0.4.3");
    let shadow_id = "git+https://example.invalid/hex#hex@0.4.3";
    let shadow = metadata_package(&base_packages().pop().expect("hex fixture"))
        .replace(&original_id, shadow_id)
        .replace(
            &format!("\"source\":\"{REGISTRY}\""),
            "\"source\":\"git+https://example.invalid/hex\"",
        );
    inputs.metadata =
        inputs
            .metadata
            .replacen("\"packages\":[", &format!("\"packages\":[{shadow},"), 1);
    inputs.metadata = inputs.metadata.replace(
        &format!("\"pkg\":\"{original_id}\""),
        &format!("\"pkg\":\"{shadow_id}\""),
    );
    assert!(matches!(
        refusal(&inputs),
        QualificationRefusal::MetadataShape { expected, .. }
            if expected == "a resolve node with the same id"
    ));
}

#[test]
fn at_c20_mutant_yanked_advisories_must_be_denied() {
    let mut inputs = inputs();
    inputs.deny = inputs
        .deny
        .replace("yanked = \"deny\"", "yanked = \"warn\"");
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::AdvisoryDenial {
            line: 3,
            field: "yanked",
            actual: "warn".to_owned(),
            expected: "deny",
        }
    );
    assert_eq!(refusal(&inputs).code(), "ERR_ADVISORY_DENIAL");
}

#[test]
fn at_c20_mutant_advisory_scopes_must_cover_all_crates() {
    for (key, line) in [("unmaintained", 4_usize), ("unsound", 5_usize)] {
        let mut inputs = inputs();
        inputs.deny = inputs.deny.replace(
            &format!("{key} = \"all\""),
            &format!("{key} = \"workspace\""),
        );
        assert_eq!(
            refusal(&inputs),
            QualificationRefusal::AdvisoryDenial {
                line,
                field: key,
                actual: "workspace".to_owned(),
                expected: "all",
            }
        );
    }
}

#[test]
fn at_c20_mutant_ignored_advisory_is_refused() {
    let mut inputs = inputs();
    inputs.deny = inputs.deny.replace(
        "unsound = \"all\"\n",
        "unsound = \"all\"\nignore = [\"RUSTSEC-0000-0000\"]\n",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::AdvisoryDenial {
            line: 6,
            field: "ignore",
            actual: "at least one exception".to_owned(),
            expected: "an empty or absent ignore list",
        }
    );
}

#[test]
fn at_c20_mutant_advisory_ignore_child_tables_are_refused() {
    for exception in [
        "[[advisories.ignore]]\nadvisory = \"RUSTSEC-0000-0000\"\n",
        "[[advisories.ignore]]\nname = \"hex\"\nversion = \"0.4.3\"\n",
        "[[ advisories . ignore ]]\nadvisory = \"RUSTSEC-0000-0000\"\n",
        "[[\"advisories\".ignore]]\nadvisory = \"RUSTSEC-0000-0000\"\n",
        "[advisories.ignore]\nRUSTSEC-0000-0000 = []\n",
    ] {
        let mut inputs = inputs();
        inputs.deny.push_str(exception);
        assert!(
            matches!(
                refusal(&inputs),
                QualificationRefusal::MalformedDenyToml { .. }
            ),
            "{exception}"
        );
    }
}

#[test]
fn at_c20_mutant_graph_narrowing_is_refused() {
    for setting in [
        "all-features = false",
        "exclude = [\"hex\"]",
        "targets = [\"x86_64-unknown-linux-gnu\"]",
        "features = [\"default\"]",
        "no-default-features = true",
        "exclude-dev = true",
        "exclude-unpublished = true",
    ] {
        let mut inputs = inputs();
        inputs.deny.push_str(&format!("{setting}\n"));
        assert!(
            matches!(
                refusal(&inputs),
                QualificationRefusal::MalformedDenyToml { .. }
            ),
            "{setting}"
        );
    }
    let mut disabled = inputs();
    disabled.deny = disabled
        .deny
        .replace("all-features = true", "all-features = false");
    assert!(
        matches!(refusal(&disabled), QualificationRefusal::AdvisoryDenial { field, .. }
        if field == "graph.all-features")
    );
    for prefix in ["exclude = [\"hex\"]\n", "graph.exclude = [\"hex\"]\n"] {
        let mut inputs = inputs();
        inputs.deny.insert_str(0, prefix);
        assert!(matches!(
            refusal(&inputs),
            QualificationRefusal::MalformedDenyToml { .. }
        ));
    }
    let mut inputs = inputs();
    inputs
        .deny
        .push_str("[[graph.targets]]\ntriple = \"x86_64-unknown-linux-gnu\"\n");
    assert!(matches!(
        refusal(&inputs),
        QualificationRefusal::MalformedDenyToml { .. }
    ));
}

#[test]
fn at_c20_mutant_disabled_yank_checking_is_refused() {
    let mut inputs = inputs();
    inputs.deny = inputs.deny.replace(
        "unsound = \"all\"\n",
        "unsound = \"all\"\ndisable-yank-checking = true\n",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::AdvisoryDenial {
            line: 6,
            field: "disable-yank-checking",
            actual: "true".to_owned(),
            expected: "false",
        }
    );
}

#[test]
fn at_c20_mutant_non_rustsec_advisory_database_is_refused() {
    let mut inputs = inputs();
    inputs.deny = inputs.deny.replace(
        "unsound = \"all\"\n",
        "unsound = \"all\"\ndb-urls = [\"https://example.invalid/advisories\"]\n",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::AdvisoryDenial {
            line: 6,
            field: "db-urls",
            actual: "[\"https://example.invalid/advisories\"]".to_owned(),
            expected: "exactly the RustSec advisory database",
        }
    );
}

#[test]
fn at_c20_mutant_stale_advisory_database_window_is_refused() {
    let mut inputs = inputs();
    inputs.deny = inputs.deny.replace(
        "unsound = \"all\"
",
        "unsound = \"all\"
maximum-db-staleness = \"P180D\"
",
    );
    assert_eq!(
        refusal(&inputs),
        QualificationRefusal::AdvisoryDenial {
            line: 6,
            field: "maximum-db-staleness",
            actual: "P180D".to_owned(),
            expected: "no more than P90D",
        }
    );
}

#[test]
fn at_c20_advisory_duration_matches_cargo_deny_grammar() {
    for (value, accepted) in [
        ("P90D", true),
        ("PT1.5H", true),
        ("P1.5D", true),
        ("P90.000001D", false),
        ("P90DT0.1S", false),
        ("P1DT", false),
    ] {
        let mut inputs = inputs();
        inputs.deny = inputs.deny.replace(
            "unsound = \"all\"",
            &format!("unsound = \"all\"\nmaximum-db-staleness = \"{value}\""),
        );
        let result =
            qualify_locked_graph(&inputs.lock, &inputs.metadata, &inputs.policy, &inputs.deny);
        assert_eq!(result.is_ok(), accepted, "duration {value}");
    }
}

#[test]
fn at_c20_empty_advisory_ignore_list_remains_admissible() {
    let mut inputs = inputs();
    inputs.deny = inputs
        .deny
        .replace("unsound = \"all\"\n", "unsound = \"all\"\nignore = []\n");
    assert!(
        qualify_locked_graph(&inputs.lock, &inputs.metadata, &inputs.policy, &inputs.deny).is_ok()
    );
}

#[test]
fn at_c20_refusal_precedes_repo_open_keygen_and_network_effects() {
    for effect in ["repo-open", "keygen", "network-dispatch"] {
        let mut inputs = inputs();
        inputs.lock = mutate_lock_package(&inputs.lock, "hex", "0.4.3", |block| {
            block.replace(&format!("checksum = \"{}\"\n", sha('c')), "")
        });
        let mut effects = Vec::new();
        let outcome =
            qualify_locked_graph(&inputs.lock, &inputs.metadata, &inputs.policy, &inputs.deny).map(
                |report| {
                    report.run_with_permit(|_permit| effects.push(effect));
                },
            );
        assert!(matches!(
            outcome,
            Err(QualificationRefusal::MissingChecksum { .. })
        ));
        assert!(effects.is_empty(), "{effect} ran before qualification");
    }
}
