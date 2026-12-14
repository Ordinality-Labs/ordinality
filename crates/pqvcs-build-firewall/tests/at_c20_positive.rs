//! AT-C20 positive proof against the checked-in workspace.

use std::path::{Path, PathBuf};

use pqvcs_build_firewall::check_workspace;

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("{} has no workspace ancestor", manifest.display()))
        .to_owned()
}

#[test]
fn at_c20_real_workspace_passes_every_firewall_rule() {
    let root = workspace_root();
    let before = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock before: {e}"));
    let report = check_workspace(&root).unwrap_or_else(|e| panic!("firewall input error: {e}"));
    assert!(
        report.violations.is_empty(),
        "workspace firewall violations: {:#?}",
        report.violations
    );
    assert!(report.workspace_crates >= 5);
    assert!(report.resolved_packages >= report.workspace_crates);
    let after = std::fs::read_to_string(root.join("Cargo.lock"))
        .unwrap_or_else(|e| panic!("read Cargo.lock after: {e}"));
    assert_eq!(before, after, "firewall must not modify Cargo.lock");
}
