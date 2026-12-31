//! Conformance tests in `pqvcs-cli-inspect` verifying `ord key import` and
//! `ord key export-manifest` against the `format = 1` team signer manifest
//! golden vector and `docs/m2/format.md` Section 10.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::keys::signer_path;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_inspect::commands::key::{self, KeyCommand, KeyExportManifestArgs, KeyImportArgs};
use pqvcs_cli_runtime::run_context::{OutputBuffer, RunContext};
use pqvcs_cli_runtime::trust::{local_store_path, parse_key_id, ScopeStore};
use pqvcs_cli_runtime::trust_manifest::{ManifestPublicKey, ManifestStatus, TrustManifest};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn golden_manifest_path() -> PathBuf {
    repo_root().join("crates/pqvcs-cli-runtime/vectors/team-manifest.manifest")
}

fn temp_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ord-inspect-manifest-{}-{}-{n}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn key_import_and_export_manifest_conform_to_golden_vector_and_m2_spec() {
    let dir = temp_dir("roundtrip");
    let work = dir.join("repo");
    let key_dir = dir.join("keys");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&key_dir).unwrap();

    let mut env = EnvGuard::new();
    env.set("PQVCS_KEY_DIR", key_dir.to_str().unwrap());

    let (trust_path, comp_signer_path, strict_signer_path) = {
        let repo = Repo::init(&work, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let comp_id = parse_key_id(
            "102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6",
        )
        .unwrap();
        let strict_id = parse_key_id(
            "4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394",
        )
        .unwrap();
        (
            local_store_path(&repo),
            signer_path(&repo, &comp_id),
            signer_path(&repo, &strict_id),
        )
    };
    let manifest_path = golden_manifest_path();

    // 1. Import the golden manifest into the repo-local store with --local --yes.
    let import_out = OutputBuffer::new();
    let import_err = OutputBuffer::new();
    let import_ctx = RunContext::resolve_from(&work, &[], None)
        .unwrap()
        .with_output_buffers(import_out, import_err);
    key::key(
        &KeyCommand::Import(KeyImportArgs {
            path: manifest_path.clone(),
            local: true,
            dry_run: false,
            check: false,
            prune: false,
            yes: true,
        }),
        &import_ctx,
    )
    .unwrap();

    // Verify `.ord/key-trust` matches the imported entries and round-trips through ScopeStore.
    let local_trust = ScopeStore::load(&trust_path).unwrap();
    let comp_id = parse_key_id(
        "102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6",
    )
    .unwrap();
    let strict_id = parse_key_id(
        "4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394",
    )
    .unwrap();
    let revoked_id = parse_key_id(&"cc".repeat(48)).unwrap();

    assert_eq!(local_trust.entries()[&comp_id].trusted, Some(true));
    assert_eq!(
        local_trust.entries()[&comp_id].label.as_deref(),
        Some("alice-laptop")
    );
    assert_eq!(local_trust.entries()[&strict_id].trusted, Some(true));
    assert_eq!(
        local_trust.entries()[&strict_id].label.as_deref(),
        Some("carol-release")
    );
    assert!(local_trust.entries()[&revoked_id].revoked);
    assert_eq!(
        local_trust.entries()[&revoked_id].label.as_deref(),
        Some("bob-old")
    );
    assert_eq!(
        local_trust.entries()[&revoked_id]
            .revocation_reason
            .as_deref(),
        Some("lost laptop")
    );

    // Both public keys (inline and relative public_key_path) were installed under `.ord/signers/`.
    assert!(comp_signer_path.is_file());
    assert!(strict_signer_path.is_file());

    // 2. Re-export via `ord key export-manifest --all` and verify deterministic format = 1 output.
    let export_out = OutputBuffer::new();
    let export_err = OutputBuffer::new();
    let export_ctx = RunContext::resolve_from(&work, &[], None)
        .unwrap()
        .with_output_buffers(export_out.clone(), export_err);
    key::key(
        &KeyCommand::ExportManifest(KeyExportManifestArgs {
            key_id: None,
            all: true,
            label: None,
            output: None,
            no_public_key: false,
        }),
        &export_ctx,
    )
    .unwrap();

    let exported_bytes = export_out.take_bytes();
    let exported_str = String::from_utf8(exported_bytes).unwrap();
    assert!(exported_str.starts_with("format = 1\n"), "{exported_str}");

    let reparsed = TrustManifest::parse(exported_str.as_bytes(), Path::new("exported")).unwrap();
    assert_eq!(reparsed.render(), exported_str);
    assert_eq!(reparsed.entries()[&comp_id].status, ManifestStatus::Active);
    assert!(matches!(
        reparsed.entries()[&comp_id].public_key,
        Some(ManifestPublicKey::Inline(_))
    ));
    assert_eq!(
        reparsed.entries()[&strict_id].status,
        ManifestStatus::Active
    );
    assert!(matches!(
        reparsed.entries()[&strict_id].public_key,
        Some(ManifestPublicKey::Inline(_))
    ));
    assert_eq!(
        reparsed.entries()[&revoked_id].status,
        ManifestStatus::Revoked
    );
    assert_eq!(
        reparsed.entries()[&revoked_id].reason.as_deref(),
        Some("lost laptop")
    );

    // 3. Verify `docs/m2/format.md` Section 10 references `pqvcs-cli-inspect`'s manifest command handler.
    let doc = fs::read_to_string(repo_root().join("docs/m2/format.md")).unwrap();
    assert!(doc.contains("crates/pqvcs-cli-inspect/src/commands/key/manifest.rs"));
    assert!(doc.contains("ord key export-manifest"));
    assert!(doc.contains("ord key import"));

    let _ = fs::remove_dir_all(&dir);
}
