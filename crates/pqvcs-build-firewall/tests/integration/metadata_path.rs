//! Integration tests for `--metadata-path` and `check_workspace_with_metadata_path`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_build_firewall::{
    check_workspace_offline, check_workspace_with_metadata_path, regular_file, FirewallError,
    PrecomputedGraph, QualificationRefusal, PRECOMPUTED_GRAPH_ENV,
};

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(2)
        .unwrap_or_else(|| panic!("{} has no workspace ancestor", manifest.display()))
        .to_owned()
}

fn tempdir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-metadata-path-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn firewall_bin() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-build-firewall")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-build-firewall"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-build-firewall")))
}

fn generate_workspace_metadata_json_with_bundle(
    root: &Path,
    precomputed_graph: Option<&Path>,
) -> String {
    if let Some(bundle_path) = precomputed_graph {
        let bundle = PrecomputedGraph::load_for_workspace(bundle_path, root)
            .expect("load precomputed firewall graph for workspace");
        return bundle.metadata_json().to_owned();
    }
    let offline = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
            "--offline",
        ])
        .current_dir(root)
        .output()
        .expect("run cargo metadata --offline");
    let output = if offline.status.success() {
        offline
    } else {
        Command::new("cargo")
            .args([
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--all-features",
            ])
            .current_dir(root)
            .output()
            .expect("run cargo metadata")
    };
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("cargo metadata stdout UTF-8")
}

fn generate_workspace_metadata_json(root: &Path) -> String {
    let precomputed_graph = std::env::var_os(PRECOMPUTED_GRAPH_ENV).map(PathBuf::from);
    generate_workspace_metadata_json_with_bundle(root, precomputed_graph.as_deref())
}

#[test]
fn generate_workspace_metadata_json_uses_precomputed_graph_without_cargo() {
    let dir = tempdir("precomputed-bundle");
    let fake_root = dir.join("fake-workspace");
    fs::create_dir_all(&fake_root).unwrap();
    // Write only Cargo.lock (no Cargo.toml) so any accidental `cargo metadata`
    // invocation would fail immediately.
    let lock_bytes = b"version = 4\n";
    let lock_sha256 = "083791b01c1a67ae66aca99070c9ee48082d04307473d494376e6de7cf9a654a";
    fs::write(fake_root.join("Cargo.lock"), lock_bytes).unwrap();

    let expected_metadata = r#"{"packages":[],"workspace_members":[],"resolve":{"nodes":[]}}"#;
    let bundle_path = dir.join("precomputed-graph.json");
    let bundle_json = format!(
        r#"{{
  "schema_version": "1",
  "cargo_lock_sha256": "{lock_sha256}",
  "workspace_root": "/fake/build/root",
  "metadata_json": "{escaped_metadata}",
  "tree_features": {{}}
}}"#,
        escaped_metadata = expected_metadata.replace('"', r#"\""#),
    );
    fs::write(&bundle_path, bundle_json).unwrap();

    let loaded = generate_workspace_metadata_json_with_bundle(&fake_root, Some(&bundle_path));
    assert_eq!(loaded, expected_metadata);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn metadata_path_valid_snapshot_matches_live_workspace_and_cli() {
    let root = workspace_root();
    let dir = tempdir("valid");
    let meta_path = dir.join("cargo-metadata.json");
    let metadata_json = generate_workspace_metadata_json(&root);
    fs::write(&meta_path, &metadata_json).unwrap();

    let live = check_workspace_offline(&root).expect("live offline workspace check");
    let precomputed = check_workspace_with_metadata_path(&root, &meta_path)
        .expect("precomputed metadata workspace check");

    assert!(precomputed.violations.is_empty());
    assert_eq!(precomputed.violations, live.violations);
    assert_eq!(precomputed.workspace_crates, live.workspace_crates);
    assert_eq!(precomputed.resolved_packages, live.resolved_packages);
    assert_eq!(precomputed.qualification, live.qualification);

    let output = Command::new(firewall_bin())
        .arg("--metadata-path")
        .arg(&meta_path)
        .arg(&root)
        .output()
        .expect("run pqvcs-build-firewall --metadata-path");
    assert!(
        output.status.success(),
        "CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("build firewall: PASS"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains(&format!("{} workspace crates", live.workspace_crates)),
        "expected workspace crate count in stdout: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn metadata_path_rejects_malformed_json_and_missing_file() {
    let root = workspace_root();
    let dir = tempdir("invalid");

    let missing = dir.join("missing.json");
    let missing_err = check_workspace_with_metadata_path(&root, &missing).unwrap_err();
    match missing_err {
        FirewallError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::NotFound);
        }
        other => panic!("expected FirewallError::Io(NotFound), got {other:?}"),
    }

    let missing_cli = Command::new(firewall_bin())
        .arg("--metadata-path")
        .arg(&missing)
        .arg(&root)
        .output()
        .expect("run CLI with missing metadata file");
    assert!(!missing_cli.status.success());

    let malformed = dir.join("malformed.json");
    fs::write(&malformed, "{not valid json").unwrap();
    let malformed_err = check_workspace_with_metadata_path(&root, &malformed).unwrap_err();
    assert!(
        matches!(
            malformed_err,
            FirewallError::LockedGraphQualification(QualificationRefusal::MetadataJson { .. })
        ),
        "expected MetadataJson refusal, got {malformed_err:?}"
    );

    let malformed_cli = Command::new(firewall_bin())
        .arg("--metadata-path")
        .arg(&malformed)
        .arg(&root)
        .output()
        .expect("run CLI with malformed metadata file");
    assert!(!malformed_cli.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn metadata_path_rejects_oversized_file_and_symlink() {
    let root = workspace_root();
    let dir = tempdir("bounded");

    let oversized = dir.join("oversized.json");
    let file = File::create(&oversized).unwrap();
    file.set_len(regular_file::MAX_METADATA_BYTES + 1).unwrap();
    drop(file);

    let oversized_err = check_workspace_with_metadata_path(&root, &oversized).unwrap_err();
    match oversized_err {
        FirewallError::Io { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::InvalidData);
            assert!(
                source.to_string().contains("maximum allowed size"),
                "unexpected error: {source}"
            );
        }
        other => panic!("expected FirewallError::Io(InvalidData), got {other:?}"),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let target = dir.join("real.json");
        fs::write(&target, "{}").unwrap();
        let link = dir.join("link.json");
        symlink(&target, &link).unwrap();

        let link_err = check_workspace_with_metadata_path(&root, &link).unwrap_err();
        match link_err {
            FirewallError::Io { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
            }
            other => panic!("expected FirewallError::Io(InvalidInput), got {other:?}"),
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn metadata_path_rejects_stale_metadata_disagreeing_with_cargo_lock() {
    let root = workspace_root();
    let dir = tempdir("stale");
    let stale_path = dir.join("stale-metadata.json");
    let metadata_json = generate_workspace_metadata_json(&root);

    // Mutate a resolved package version so the metadata disagrees with Cargo.lock.
    let needle = r#""name":"pqvcs-build-firewall","version":"0.1.0""#;
    let mutated = metadata_json.replacen(
        needle,
        r#""name":"pqvcs-build-firewall","version":"9.9.9""#,
        1,
    );
    assert_ne!(
        mutated, metadata_json,
        "expected pqvcs-build-firewall version entry in workspace metadata"
    );
    fs::write(&stale_path, &mutated).unwrap();

    let err = check_workspace_with_metadata_path(&root, &stale_path).unwrap_err();
    assert!(
        matches!(err, FirewallError::LockedGraphQualification(_)),
        "expected FirewallError::LockedGraphQualification, got {err:?}"
    );

    let cli = Command::new(firewall_bin())
        .arg("--metadata-path")
        .arg(&stale_path)
        .arg(&root)
        .output()
        .expect("run CLI with stale metadata");
    assert!(!cli.status.success());
    let stderr = String::from_utf8_lossy(&cli.stderr);
    assert!(
        stderr.contains("locked dependency qualification refused"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_rejects_duplicate_and_missing_metadata_path_flag() {
    let bin = firewall_bin();

    let missing_val = Command::new(&bin)
        .arg("--metadata-path")
        .output()
        .expect("run CLI with dangling --metadata-path");
    assert_eq!(missing_val.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_val.stderr)
        .contains("--metadata-path requires a file path"));

    let dup = Command::new(&bin)
        .args(["--metadata-path", "a.json", "--metadata-path", "b.json"])
        .output()
        .expect("run CLI with duplicate --metadata-path");
    assert_eq!(dup.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&dup.stderr).contains("--metadata-path may be given at most once")
    );
}
