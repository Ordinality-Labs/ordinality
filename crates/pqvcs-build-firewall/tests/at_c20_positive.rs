//! AT-C20 positive proof against the checked-in workspace.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pqvcs_build_firewall::{check_workspace, ReproducibilityStatus};

struct OfflineGuard {
    previous: Option<OsString>,
}

impl OfflineGuard {
    fn enable() -> Self {
        let previous = std::env::var_os("CARGO_NET_OFFLINE");
        std::env::set_var("CARGO_NET_OFFLINE", "true");
        Self { previous }
    }
}

impl Drop for OfflineGuard {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            std::env::set_var("CARGO_NET_OFFLINE", previous);
        } else {
            std::env::remove_var("CARGO_NET_OFFLINE");
        }
    }
}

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
    let _offline = OfflineGuard::enable();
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
