//! AT-C20 positive proof against the checked-in workspace.

use std::path::{Path, PathBuf};

use pqvcs_build_firewall::{check_workspace_offline, ReproducibilityStatus};

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("{} has no workspace ancestor", manifest.display()))
        .to_owned()
}

#[test]
fn at_c20_real_workspace_passes_every_firewall_rule_offline() {
    let root = workspace_root();
    let before = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock before: {e}"));
    let report =
        check_workspace_offline(&root).unwrap_or_else(|e| panic!("firewall input error: {e}"));
    assert!(
        report.violations.is_empty(),
        "workspace firewall violations: {:#?}",
        report.violations
    );
    assert!(report.workspace_crates >= 5);
    assert!(report.resolved_packages >= report.workspace_crates);
    let qualification = report
        .qualification
        .as_ref()
        .unwrap_or_else(|| panic!("workspace check did not record qualification"));
    assert_eq!(
        qualification.reproducibility,
        ReproducibilityStatus::NotClaimed
    );
    assert!(qualification.registry_packages > 0);
    assert_eq!(qualification.workspace_packages, report.workspace_crates);
    assert_eq!(
        qualification.locked_packages,
        qualification.resolved_packages
    );
    assert_eq!(
        qualification.registry_packages + qualification.workspace_packages,
        qualification.resolved_packages
    );
    assert!(qualification.qualified_feature_activations > 0);
    let permit = qualification.run_with_permit(|permit| permit);
    assert_eq!(permit, qualification.permit());
    let after = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock after: {e}"));
    assert_eq!(before, after, "firewall must not modify Cargo.lock");
}

fn resolved_features(root: &Path, scope_args: &[&str], package: &str) -> Vec<String> {
    let output = std::process::Command::new("cargo")
        .arg("tree")
        .arg("--locked")
        .arg("--offline")
        .args(scope_args)
        .args(["-i", package, "-e", "features", "--depth", "0", "-f", "{f}"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run cargo tree for {package}: {e}"));
    assert!(
        output.status.success(),
        "cargo tree failed for {package} ({scope_args:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)
        .unwrap_or_else(|e| panic!("cargo tree stdout not UTF-8 for {package}: {e}"));
    let mut lines: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

#[test]
fn workspace_and_interim_subset_resolve_identical_features_for_syn_rand_and_wire() {
    let root = workspace_root();
    let workspace_args = ["--workspace"];
    let interim_args = [
        "-p",
        "pqvcs-kernel",
        "-p",
        "pqvcs-sign",
        "-p",
        "pqvcs-cli-core",
        "-p",
        "pqvcs-cli-wc",
        "-p",
        "pqvcs-cli-git",
        "-p",
        "pqvcs-cli",
        "-p",
        "pqvcs-keystore",
        "--no-default-features",
    ];

    for package in ["syn@3.0.10", "rand@0.10.4", "pqvcs-wire"] {
        let workspace_features = resolved_features(&root, &workspace_args, package);
        let interim_features = resolved_features(&root, &interim_args, package);
        assert_eq!(
            workspace_features, interim_features,
            "feature drift detected for {package}: workspace={workspace_features:?}, interim={interim_features:?}"
        );
    }

    assert!(
        resolved_features(&root, &workspace_args, "pqvcs-wire").is_empty(),
        "pqvcs-wire must resolve with empty features in --workspace builds"
    );
    assert!(
        resolved_features(&root, &interim_args, "pqvcs-wire").is_empty(),
        "pqvcs-wire must resolve with empty features in interim --no-default-features builds"
    );
}
