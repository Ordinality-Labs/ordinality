//! AT-C20 positive proof against the checked-in workspace.

use std::path::{Path, PathBuf};

use pqvcs_build_firewall::{
    check_workspace_offline, check_workspace_with_precomputed_graph, PrecomputedGraph,
    ReproducibilityStatus, PRECOMPUTED_GRAPH_ENV,
};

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

fn resolved_features(
    root: &Path,
    precomputed: Option<&PrecomputedGraph>,
    scope_name: &str,
    scope_args: &[&str],
    package: &str,
) -> Vec<String> {
    if let Some(bundle) = precomputed {
        return bundle
            .tree_features(scope_name, package)
            .unwrap_or_else(|e| panic!("precomputed tree features error for {package}: {e}"));
    }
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
        .filter(|line| !line.is_empty() && !(line.starts_with('[') && line.ends_with(']')))
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

#[test]
fn workspace_and_interim_subset_resolve_identical_features_for_syn_rand_and_wire() {
    let root = workspace_root();
    let precomputed = std::env::var_os(PRECOMPUTED_GRAPH_ENV).map(|path| {
        PrecomputedGraph::load_for_workspace(Path::new(&path), &root)
            .unwrap_or_else(|e| panic!("precomputed graph verification failed: {e}"))
    });
    let workspace_args = ["--workspace"];
    let interim_args = [
        "-p",
        "pqvcs-kernel",
        "-p",
        "pqvcs-sign",
        "-p",
        "pqvcs-cli-core",
        "-p",
        "pqvcs-cli-bridge-api",
        "-p",
        "pqvcs-cli-runtime",
        "-p",
        "pqvcs-cli-hosted",
        "-p",
        "pqvcs-cli-wc",
        "-p",
        "pqvcs-cli-git",
        "-p",
        "pqvcs-cli-engine",
        "-p",
        "pqvcs-cli-proof",
        "-p",
        "pqvcs-cli-rehearse",
        "-p",
        "pqvcs-cli-agent",
        "-p",
        "pqvcs-cli-inspect",
        "-p",
        "pqvcs-cli-mutate",
        "-p",
        "pqvcs-cli",
        "-p",
        "pqvcs-keystore",
        "--no-default-features",
    ];

    for package in [
        "syn@3.0.10",
        "rand@0.10.4",
        "pqvcs-wire",
        "pqvcs-wire-proofs",
        "rustix@1.1.6",
    ] {
        let workspace_features = resolved_features(
            &root,
            precomputed.as_ref(),
            "workspace",
            &workspace_args,
            package,
        );
        let interim_features = resolved_features(
            &root,
            precomputed.as_ref(),
            "interim",
            &interim_args,
            package,
        );
        assert_eq!(
            workspace_features, interim_features,
            "feature drift detected for {package}: workspace={workspace_features:?}, interim={interim_features:?}"
        );
    }

    let workspace_syn = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "syn@3.0.10",
    );
    assert_eq!(
        workspace_syn,
        vec!["clone-impls,default,derive,full,parsing,printing,proc-macro"],
        "unexpected workspace syn@3.0.10 feature set: {workspace_syn:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-kernel", &["-p", "pqvcs-kernel"][..]),
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
    ] {
        let scope_syn = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "syn@3.0.10",
        );
        assert_eq!(
            workspace_syn, scope_syn,
            "syn@3.0.10 feature drift in {scope_name}: workspace={workspace_syn:?}, {scope_name}={scope_syn:?}"
        );
    }

    let workspace_rustix = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "rustix@1.1.6",
    );
    #[cfg(unix)]
    assert_eq!(
        workspace_rustix,
        vec!["alloc,event,fs,pipe,process,std"],
        "unexpected workspace rustix@1.1.6 feature set on Unix: {workspace_rustix:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-kernel", &["-p", "pqvcs-kernel"][..]),
        ("pqvcs-hosted-service", &["-p", "pqvcs-hosted-service"][..]),
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
    ] {
        let scope_rustix = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "rustix@1.1.6",
        );
        assert_eq!(
            workspace_rustix, scope_rustix,
            "rustix@1.1.6 feature drift in {scope_name}: workspace={workspace_rustix:?}, {scope_name}={scope_rustix:?}"
        );
    }

    let workspace_libc = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace-no-build",
        &["--workspace", "-e", "no-build"],
        "libc@0.2.191",
    );
    #[cfg(unix)]
    assert_eq!(
        workspace_libc,
        vec!["default,std"],
        "unexpected workspace target libc@0.2.191 feature set on Unix: {workspace_libc:?}"
    );
    let interim_clippy_args = [
        "-p",
        "pqvcs-kernel",
        "-p",
        "pqvcs-sign",
        "-p",
        "pqvcs-keystore",
        "--no-default-features",
        "-e",
        "no-build",
    ];
    for (scope_name, scope_args) in [
        ("interim-clippy", &interim_clippy_args[..]),
        (
            "pqvcs-cli-no-build",
            &["-p", "pqvcs-cli", "-e", "no-build"][..],
        ),
        (
            "pqvcs-cli-inspect-no-build",
            &["-p", "pqvcs-cli-inspect", "-e", "no-build"][..],
        ),
    ] {
        let scope_libc = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "libc@0.2.191",
        );
        assert_eq!(
            workspace_libc, scope_libc,
            "target libc@0.2.191 feature drift in {scope_name}: workspace={workspace_libc:?}, {scope_name}={scope_libc:?}"
        );
    }
    for (scope_name, scope_args) in [
        (
            "pqvcs-sign-no-build",
            &["-p", "pqvcs-sign", "-e", "no-build"][..],
        ),
        (
            "pqvcs-keystore-no-build",
            &["-p", "pqvcs-keystore", "-e", "no-build"][..],
        ),
    ] {
        let scope_libc = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "libc@0.2.191",
        );
        assert!(
            scope_libc.is_empty(),
            "unexpected getrandom-only target libc@0.2.191 feature set in {scope_name}: {scope_libc:?}"
        );
    }

    let workspace_platform_signers = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "pqvcs-platform-signers",
    );
    assert_eq!(
        workspace_platform_signers,
        vec!["default,mldsa-context"],
        "unexpected workspace pqvcs-platform-signers feature set: {workspace_platform_signers:?}"
    );
    let sign_platform_signers = resolved_features(
        &root,
        precomputed.as_ref(),
        "pqvcs-sign",
        &["-p", "pqvcs-sign"],
        "pqvcs-platform-signers",
    );
    assert_eq!(
        workspace_platform_signers, sign_platform_signers,
        "pqvcs-platform-signers feature drift in pqvcs-sign: workspace={workspace_platform_signers:?}, pqvcs-sign={sign_platform_signers:?}"
    );

    let workspace_keystore = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "pqvcs-keystore",
    );
    assert_eq!(
        workspace_keystore,
        vec!["default,mldsa-context"],
        "unexpected workspace pqvcs-keystore feature set: {workspace_keystore:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
        ("pqvcs-sign", &["-p", "pqvcs-sign"][..]),
        ("pqvcs-keystore", &["-p", "pqvcs-keystore"][..]),
    ] {
        let scope_features = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "pqvcs-keystore",
        );
        assert_eq!(
            workspace_keystore, scope_features,
            "pqvcs-keystore feature drift in {scope_name}: workspace={workspace_keystore:?}, {scope_name}={scope_features:?}"
        );
    }

    let workspace_kernel = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "pqvcs-kernel",
    );
    assert_eq!(
        workspace_kernel,
        vec!["default,mldsa-context,storage"],
        "unexpected workspace pqvcs-kernel feature set: {workspace_kernel:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
        ("pqvcs-proof-verifier", &["-p", "pqvcs-proof-verifier"][..]),
        ("pqvcs-hosted-service", &["-p", "pqvcs-hosted-service"][..]),
    ] {
        let scope_features = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "pqvcs-kernel",
        );
        assert_eq!(
            workspace_kernel, scope_features,
            "pqvcs-kernel feature drift in {scope_name}: workspace={workspace_kernel:?}, {scope_name}={scope_features:?}"
        );
    }
    for (scope_name, scope_args) in [
        ("pqvcs-sign", &["-p", "pqvcs-sign"][..]),
        ("pqvcs-keystore", &["-p", "pqvcs-keystore"][..]),
        (
            "pqvcs-platform-signers",
            &["-p", "pqvcs-platform-signers", "--features", "pkcs11"][..],
        ),
    ] {
        let scope_features = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "pqvcs-kernel",
        );
        assert_eq!(
            scope_features,
            vec!["mldsa-context"],
            "pqvcs-kernel must omit `storage` in {scope_name}: got {scope_features:?}"
        );
    }

    let workspace_clap_builder = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "clap_builder@4.6.10",
    );
    assert_eq!(
        workspace_clap_builder,
        vec!["color,error-context,help,std,suggestions,unstable-ext,usage"],
        "unexpected workspace clap_builder@4.6.10 feature set: {workspace_clap_builder:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-cli", &["-p", "pqvcs-cli"][..]),
        ("pqvcs-cli-no-dev", &["-p", "pqvcs-cli", "-e", "no-dev"][..]),
        ("pqvcs-sign", &["-p", "pqvcs-sign"][..]),
        ("pqvcs-cli-inspect", &["-p", "pqvcs-cli-inspect"][..]),
    ] {
        let scope_features = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "clap_builder@4.6.10",
        );
        assert_eq!(
            workspace_clap_builder, scope_features,
            "clap_builder@4.6.10 feature drift in {scope_name}: workspace={workspace_clap_builder:?}, {scope_name}={scope_features:?}"
        );
    }

    let workspace_serde_core = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "serde_core@1.0.230",
    );
    assert_eq!(
        workspace_serde_core,
        vec!["result,std"],
        "unexpected workspace serde_core@1.0.230 feature set: {workspace_serde_core:?}"
    );
    let hosted_serde_core = resolved_features(
        &root,
        precomputed.as_ref(),
        "pqvcs-hosted-service",
        &["-p", "pqvcs-hosted-service"],
        "serde_core@1.0.230",
    );
    assert_eq!(
        workspace_serde_core, hosted_serde_core,
        "serde_core@1.0.230 feature drift in pqvcs-hosted-service: workspace={workspace_serde_core:?}, pqvcs-hosted-service={hosted_serde_core:?}"
    );

    let workspace_pki_types = resolved_features(
        &root,
        precomputed.as_ref(),
        "workspace",
        &workspace_args,
        "rustls-pki-types@1.16.0",
    );
    assert_eq!(
        workspace_pki_types,
        vec!["alloc,default,std"],
        "unexpected workspace rustls-pki-types@1.16.0 feature set: {workspace_pki_types:?}"
    );
    for (scope_name, scope_args) in [
        ("pqvcs-sign", &["-p", "pqvcs-sign"][..]),
        ("pqvcs-hosted-service", &["-p", "pqvcs-hosted-service"][..]),
    ] {
        let scope_features = resolved_features(
            &root,
            precomputed.as_ref(),
            scope_name,
            scope_args,
            "rustls-pki-types@1.16.0",
        );
        assert_eq!(
            workspace_pki_types, scope_features,
            "rustls-pki-types@1.16.0 feature drift in {scope_name}: workspace={workspace_pki_types:?}, {scope_name}={scope_features:?}"
        );
    }

    for wire_crate in ["pqvcs-wire", "pqvcs-wire-proofs"] {
        assert!(
            resolved_features(
                &root,
                precomputed.as_ref(),
                "workspace",
                &workspace_args,
                wire_crate
            )
            .is_empty(),
            "{wire_crate} must resolve with empty features in --workspace builds"
        );
        assert!(
            resolved_features(
                &root,
                precomputed.as_ref(),
                "interim",
                &interim_args,
                wire_crate
            )
            .is_empty(),
            "{wire_crate} must resolve with empty features in interim --no-default-features builds"
        );
    }
}

#[test]
fn precomputed_graph_fails_closed_on_mismatched_cargo_lock_digest() {
    let root = workspace_root();
    let unique = format!(
        "ord-firewall-bad-graph-{}-{:?}.json",
        std::process::id(),
        std::thread::current().id()
    )
    .replace(
        |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.',
        "_",
    );
    let bad_path = std::env::temp_dir().join(unique);
    let wrong_digest = "0".repeat(64);
    let payload = format!(
        r#"{{
  "schema_version": "1",
  "cargo_lock_sha256": "{wrong_digest}",
  "workspace_root": "/tmp/fake",
  "metadata_json": "{{}}",
  "tree_features": {{
    "workspace": {{"syn@3.0.10": [], "rand@0.10.4": [], "pqvcs-wire": []}},
    "interim": {{"syn@3.0.10": [], "rand@0.10.4": [], "pqvcs-wire": []}}
  }}
}}"#
    );
    std::fs::write(&bad_path, payload).unwrap_or_else(|e| panic!("write temp graph: {e}"));

    let load_err = PrecomputedGraph::load_for_workspace(&bad_path, &root).expect_err(
        "PrecomputedGraph::load_for_workspace must reject mismatched Cargo.lock digest",
    );
    assert!(
        load_err.to_string().contains("Cargo.lock SHA-256 mismatch"),
        "unexpected error: {load_err}"
    );

    let check_err = check_workspace_with_precomputed_graph(&root, &bad_path).expect_err(
        "check_workspace_with_precomputed_graph must reject mismatched Cargo.lock digest",
    );
    assert!(
        check_err
            .to_string()
            .contains("Cargo.lock SHA-256 mismatch"),
        "unexpected error: {check_err}"
    );

    let _ = std::fs::remove_file(&bad_path);

    let missing_err = check_workspace_with_precomputed_graph(&root, &bad_path)
        .expect_err("missing precomputed graph must fail closed");
    assert!(
        missing_err.to_string().contains("failed to read bundle"),
        "unexpected error: {missing_err}"
    );
}

#[test]
fn pqvcs_sign_default_features_omit_zstd_sys_and_cryptoki() {
    let root = workspace_root();
    if let Some(path) = std::env::var_os(PRECOMPUTED_GRAPH_ENV) {
        let bundle = PrecomputedGraph::load_for_workspace(Path::new(&path), &root)
            .unwrap_or_else(|e| panic!("precomputed graph verification failed: {e}"));
        let kernel_features = bundle
            .tree_features("pqvcs-sign", "pqvcs-kernel")
            .unwrap_or_else(|e| panic!("precomputed pqvcs-kernel features error: {e}"));
        assert_eq!(
            kernel_features,
            vec!["mldsa-context"],
            "pqvcs-sign default features must not enable pqvcs-kernel/storage: {kernel_features:?}"
        );
        let platform_features = bundle
            .tree_features("pqvcs-sign", "pqvcs-platform-signers")
            .unwrap_or_else(|e| panic!("precomputed pqvcs-platform-signers features error: {e}"));
        assert_eq!(
            platform_features,
            vec!["default,mldsa-context"],
            "pqvcs-sign default features must not enable pkcs11: {platform_features:?}"
        );
        return;
    }

    let output = std::process::Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--offline",
            "-p",
            "pqvcs-sign",
            "--prefix",
            "none",
            "-f",
            "{p}",
        ])
        .current_dir(&root)
        .output()
        .unwrap_or_else(|e| panic!("failed to run cargo tree -p pqvcs-sign: {e}"));
    assert!(
        output.status.success(),
        "cargo tree -p pqvcs-sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)
        .unwrap_or_else(|e| panic!("cargo tree stdout not UTF-8: {e}"));
    for forbidden in ["zstd-sys", "cryptoki"] {
        let hit = stdout
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .any(|pkg| pkg == forbidden);
        assert!(
            !hit,
            "cargo tree -p pqvcs-sign under default features must omit `{forbidden}`"
        );
    }
}
