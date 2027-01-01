//! Integration tests for unified trust-anchor loading, revocation/untrust filtering,
//! and plain-text `format = 1` team manifests across `ord proof verify` and `ord proof protect`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::in_process_runner::run_in_process_in;
use pqvcs_cli_runtime::trust_manifest::{
    ManifestEntry, ManifestPublicKey, ManifestStatus, TrustManifest,
};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;

use crate::m8_evidence::{self, BuildOptions};

fn extract_proof_path(stdout_bytes: &[u8]) -> String {
    let text = std::str::from_utf8(stdout_bytes).expect("UTF-8 proof create JSON");
    let marker = "\"proof_path\":\"";
    let start = text.find(marker).expect("proof_path field") + marker.len();
    let end = start + text[start..].find('"').expect("proof_path closing quote");
    text[start..end].to_owned()
}

fn first_signer_key_file(signers_dir: &Path) -> (PathBuf, PublicKeyFile) {
    let mut entries: Vec<PathBuf> = fs::read_dir(signers_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    let path = entries
        .into_iter()
        .next()
        .expect("at least one signer file");
    let bytes = fs::read(&path).unwrap();
    let pk = PublicKeyFile::decode(&bytes).unwrap();
    (path, pk)
}

#[test]
fn proof_verify_and_protect_repo_reject_revoked_untrusted_and_imported_revoked_signers() {
    let ord = OrdHarness::new("proof-repo-revoke-untrust");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());
    fs::write(ord.work().join("doc.txt"), b"signed change\n").unwrap();

    let create = ord.run_in_process(["proof", "create", "--json"]);
    assert!(create.status.success(), "{}", stderr(&create));
    let proof_path = ord.work().join(extract_proof_path(&create.stdout));
    let (signer_path, pk_file) = first_signer_key_file(&ord.work().join(".ord").join("signers"));
    let key_id_hex = hex::encode(pk_file.key.key_id().as_bytes());

    // 1. Baseline: `--repo` accepts the active repository signer.
    let ok_verify = ord.run_in_process([
        "proof",
        "verify",
        proof_path.to_str().unwrap(),
        "--repo",
        ord.work().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ok_verify.status.code(), Some(0), "{}", stderr(&ok_verify));

    // 2. `ord key untrust --local` keeps `.ord/signers/<key_id>` on disk but `--repo` refuses.
    let untrust = ord.run_in_process(["key", "untrust", &key_id_hex, "--local"]);
    assert!(untrust.status.success(), "{}", stderr(&untrust));
    assert!(
        signer_path.is_file(),
        "untrust must keep .ord/signers/<key_id> on disk"
    );

    let after_untrust = ord.run_in_process([
        "proof",
        "verify",
        proof_path.to_str().unwrap(),
        "--repo",
        ord.work().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(after_untrust.status.code(), Some(1));
    assert!(
        stderr(&after_untrust).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{}",
        stderr(&after_untrust)
    );

    // `ord proof protect --repo` also rejects when the only repo signer is untrusted.
    let dummy_desc = ord.dir().join("desc.bin");
    let dummy_recon = ord.dir().join("recon.bin");
    let dummy_out = ord.dir().join("out-untrusted.ocp");
    fs::write(&dummy_desc, b"placeholder").unwrap();
    fs::write(&dummy_recon, b"placeholder").unwrap();
    let protect_untrusted = ord.run_in_process([
        "proof",
        "protect",
        proof_path.to_str().unwrap(),
        "--descriptor",
        dummy_desc.to_str().unwrap(),
        "--reconciliation",
        dummy_recon.to_str().unwrap(),
        "--evaluation-time",
        "150",
        "--repo",
        ord.work().to_str().unwrap(),
        "--output",
        dummy_out.to_str().unwrap(),
    ]);
    assert_ne!(protect_untrusted.status.code(), Some(0));
    assert!(
        stderr(&protect_untrusted).contains("trust anchors are empty"),
        "{}",
        stderr(&protect_untrusted)
    );

    // 3. Re-trust locally -> `--repo` accepts again.
    let retrust = ord.run_in_process(["key", "trust", &key_id_hex, "--local"]);
    assert!(retrust.status.success(), "{}", stderr(&retrust));
    let ok_again = ord.run_in_process([
        "proof",
        "verify",
        proof_path.to_str().unwrap(),
        "--repo",
        ord.work().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ok_again.status.code(), Some(0), "{}", stderr(&ok_again));

    // 4. `ord key revoke --local` keeps `.ord/signers/<key_id>` on disk, and both
    //    `ord proof verify --repo` and `ord proof protect --repo` refuse.
    let revoke = ord.run_in_process([
        "key",
        "revoke",
        &key_id_hex,
        "--local",
        "--reason",
        "compromised",
    ]);
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    assert!(
        signer_path.is_file(),
        "revoke must keep .ord/signers/<key_id> on disk"
    );

    let after_revoke = ord.run_in_process([
        "proof",
        "verify",
        proof_path.to_str().unwrap(),
        "--repo",
        ord.work().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(after_revoke.status.code(), Some(1));
    assert!(
        stderr(&after_revoke).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{}",
        stderr(&after_revoke)
    );

    let protect_revoked = ord.run_in_process([
        "proof",
        "protect",
        proof_path.to_str().unwrap(),
        "--descriptor",
        dummy_desc.to_str().unwrap(),
        "--reconciliation",
        dummy_recon.to_str().unwrap(),
        "--evaluation-time",
        "150",
        "--repo",
        ord.work().to_str().unwrap(),
        "--output",
        ord.dir().join("out-revoked.ocp").to_str().unwrap(),
    ]);
    assert_ne!(protect_revoked.status.code(), Some(0));
    assert!(
        stderr(&protect_revoked).contains("trust anchors are empty"),
        "{}",
        stderr(&protect_revoked)
    );

    // 5. Export manifest with the revoked signer, clear `.ord/key-trust` and `.ord/signers/<key_id>`,
    //    then `ord key import` it back into the repository: `ord key import` re-installs
    //    `.ord/signers/<key_id>` on disk even for `status = revoked`, and `--repo` must refuse it.
    let exported_manifest = ord.dir().join("revoked-team.manifest");
    let export_out = ord.run_in_process([
        "key",
        "export-manifest",
        "--all",
        "-o",
        exported_manifest.to_str().unwrap(),
    ]);
    assert!(export_out.status.success(), "{}", stderr(&export_out));
    let manifest_text = fs::read_to_string(&exported_manifest).unwrap();
    assert!(
        manifest_text.contains("status = revoked"),
        "{manifest_text}"
    );

    fs::remove_file(ord.work().join(".ord").join("key-trust")).unwrap();
    fs::remove_file(&signer_path).unwrap();
    let import_out = ord.run_in_process([
        "key",
        "import",
        exported_manifest.to_str().unwrap(),
        "--local",
        "--yes",
    ]);
    assert!(import_out.status.success(), "{}", stderr(&import_out));
    assert!(
        signer_path.is_file(),
        "ord key import installs signer file on disk even for status = revoked"
    );

    let verify_imported_revoked = ord.run_in_process([
        "proof",
        "verify",
        proof_path.to_str().unwrap(),
        "--repo",
        ord.work().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(verify_imported_revoked.status.code(), Some(1));
    assert!(
        stderr(&verify_imported_revoked).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{}",
        stderr(&verify_imported_revoked)
    );
    let protect_imported_revoked = ord.run_in_process([
        "proof",
        "protect",
        proof_path.to_str().unwrap(),
        "--descriptor",
        dummy_desc.to_str().unwrap(),
        "--reconciliation",
        dummy_recon.to_str().unwrap(),
        "--evaluation-time",
        "150",
        "--repo",
        ord.work().to_str().unwrap(),
        "--output",
        ord.dir().join("out-imported-revoked.ocp").to_str().unwrap(),
    ]);
    assert_ne!(protect_imported_revoked.status.code(), Some(0));
    assert!(
        stderr(&protect_imported_revoked).contains("trust anchors are empty"),
        "{}",
        stderr(&protect_imported_revoked)
    );
}

#[test]
fn proof_verify_and_protect_accept_active_manifest_and_reject_revoked_manifest_entries() {
    // Build a real colocated v1 proof + M8 protected-proof fixture so we can exercise both
    // `ord proof verify` and `ord proof protect` end-to-end with plain-text `format = 1` manifests.
    let work = TestDir::new("proof-manifest-e2e");
    let ord = pqvcs_cli_test_support::git::colocated_repo("proof-manifest-e2e-repo");
    fs::write(ord.work().join("human.txt"), b"manifest test evidence\n").unwrap();
    let create = crate::in_process_runner::run_ord_in_process(&ord, &["proof", "create", "--json"]);
    assert!(create.status.success(), "{}", stderr(&create));
    let v1_proof = ord.work().join(extract_proof_path(&create.stdout));
    let envelope = pqvcs_wire_proofs::change_proof::decode(&fs::read(&v1_proof).unwrap()).unwrap();
    let receipt = envelope
        .record(pqvcs_wire_proofs::change_proof::RecordKind::Publication)
        .unwrap()
        .bytes(8)
        .unwrap();
    let git_evidence = work.path().join("git-evidence.bin");
    fs::write(&git_evidence, receipt).unwrap();

    let evidence_dir = work.path().join("evidence");
    m8_evidence::build_evidence(&BuildOptions {
        v1_proof: &v1_proof,
        git_evidence: &git_evidence,
        object_source: Some(&ord.work().join(".ord").join("objects").join("sha384")),
        output_dir: &evidence_dir,
        epoch: 0,
        tree_size: 4,
        evaluation_time: 150,
        self_contained: true,
        cut_sizes: &[],
        prior_receipts: &[],
    });

    let signers_dir = ord.work().join(".ord").join("signers");
    let (_pk_path, active_pk) = first_signer_key_file(&signers_dir);
    let active_pk_bytes = active_pk.encode().unwrap();

    // Create a second independent proof signed by a different key that we will mark revoked.
    let revoked_harness = OrdHarness::new("proof-manifest-revoked-signer");
    assert!(revoked_harness
        .run_in_process(["init", "--no-git"])
        .status
        .success());
    fs::write(revoked_harness.work().join("r.txt"), b"revoked\n").unwrap();
    let revoked_create = revoked_harness.run_in_process(["proof", "create", "--json"]);
    assert!(
        revoked_create.status.success(),
        "{}",
        stderr(&revoked_create)
    );
    let revoked_proof = revoked_harness
        .work()
        .join(extract_proof_path(&revoked_create.stdout));
    let (_rev_path, revoked_pk) =
        first_signer_key_file(&revoked_harness.work().join(".ord").join("signers"));
    let revoked_pk_bytes = revoked_pk.encode().unwrap();

    // Build a plain-text `format = 1` manifest containing BOTH the active and revoked signers.
    let mut mixed_manifest = TrustManifest::default();
    mixed_manifest
        .upsert(ManifestEntry {
            key_id: active_pk.key.key_id(),
            label: "team-active".to_owned(),
            status: ManifestStatus::Active,
            reason: None,
            public_key: Some(ManifestPublicKey::Inline(active_pk_bytes.clone())),
        })
        .unwrap();
    mixed_manifest
        .upsert(ManifestEntry {
            key_id: revoked_pk.key.key_id(),
            label: "team-revoked".to_owned(),
            status: ManifestStatus::Revoked,
            reason: Some("rotated out".to_owned()),
            public_key: Some(ManifestPublicKey::Inline(revoked_pk_bytes)),
        })
        .unwrap();
    let mixed_manifest_path = work.path().join("team.manifest");
    mixed_manifest.save(&mixed_manifest_path).unwrap();

    // 1. `ord proof verify --trust-anchors <manifest>` accepts the active signer's proof.
    let verify_active = run_in_process_in(
        work.path(),
        [
            "proof",
            "verify",
            v1_proof.to_str().unwrap(),
            "--trust-anchors",
            mixed_manifest_path.to_str().unwrap(),
            "--evaluation-time",
            "150",
            "--json",
        ],
    );
    assert_eq!(
        verify_active.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&verify_active),
        stderr(&verify_active)
    );

    // 2. `ord proof verify --trust-anchors <manifest>` rejects the revoked signer's proof.
    let verify_revoked = run_in_process_in(
        work.path(),
        [
            "proof",
            "verify",
            revoked_proof.to_str().unwrap(),
            "--trust-anchors",
            mixed_manifest_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(verify_revoked.status.code(), Some(1));
    assert!(
        stderr(&verify_revoked).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
        "{}",
        stderr(&verify_revoked)
    );

    // 3. `ord proof protect --trust-anchors <manifest>` accepts the active key from the manifest.
    let protected_out = work.path().join("protected-from-manifest.ocp");
    let protect_active = run_in_process_in(
        work.path(),
        [
            "proof",
            "protect",
            v1_proof.to_str().unwrap(),
            "--descriptor",
            evidence_dir.join("descriptor.bin").to_str().unwrap(),
            "--reconciliation",
            evidence_dir.join("reconciliation.bin").to_str().unwrap(),
            "--evaluation-time",
            "150",
            "--trust-anchors",
            mixed_manifest_path.to_str().unwrap(),
            "--witness-trust-anchors",
            evidence_dir.join("trust-anchors.bin").to_str().unwrap(),
            "--output",
            protected_out.to_str().unwrap(),
        ],
    );
    assert_eq!(
        protect_active.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&protect_active),
        stderr(&protect_active)
    );
    assert!(protected_out.is_file());

    // 4. `ord proof protect --trust-anchors <manifest>` rejects when the signer is marked revoked.
    let mut all_revoked = TrustManifest::default();
    all_revoked
        .upsert(ManifestEntry {
            key_id: active_pk.key.key_id(),
            label: "team-active-now-revoked".to_owned(),
            status: ManifestStatus::Revoked,
            reason: Some("compromised".to_owned()),
            public_key: Some(ManifestPublicKey::Inline(active_pk_bytes)),
        })
        .unwrap();
    let revoked_manifest_path = work.path().join("revoked-only.manifest");
    all_revoked.save(&revoked_manifest_path).unwrap();

    let protect_revoked = run_in_process_in(
        work.path(),
        [
            "proof",
            "protect",
            v1_proof.to_str().unwrap(),
            "--descriptor",
            evidence_dir.join("descriptor.bin").to_str().unwrap(),
            "--reconciliation",
            evidence_dir.join("reconciliation.bin").to_str().unwrap(),
            "--evaluation-time",
            "150",
            "--trust-anchors",
            revoked_manifest_path.to_str().unwrap(),
            "--witness-trust-anchors",
            evidence_dir.join("trust-anchors.bin").to_str().unwrap(),
            "--output",
            work.path().join("should-not-exist.ocp").to_str().unwrap(),
        ],
    );
    assert_ne!(protect_revoked.status.code(), Some(0));
    assert!(
        stderr(&protect_revoked).contains("trust anchors are empty"),
        "{}",
        stderr(&protect_revoked)
    );

    // 5. Binary `pqvcs/publickey/v1` single file and directory continue to work.
    let single_pub = work.path().join("single.pub");
    fs::write(&single_pub, active_pk.encode().unwrap()).unwrap();
    for anchor_arg in [single_pub.as_os_str(), signers_dir.as_os_str()] {
        let out = run_in_process_in(
            work.path(),
            [
                OsStr::new("proof"),
                OsStr::new("verify"),
                v1_proof.as_os_str(),
                OsStr::new("--trust-anchors"),
                anchor_arg,
                OsStr::new("--evaluation-time"),
                OsStr::new("150"),
                OsStr::new("--json"),
            ],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }
}
