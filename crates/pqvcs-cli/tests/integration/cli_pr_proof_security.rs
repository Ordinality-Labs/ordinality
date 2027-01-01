//! Integration tests proving `ord pr create`, `ord pr sync`, and `ord pr check`
//! reject forged, unsigned, untrusted/revoked, and expired `.ocp` proof bundles
//! and never stamp `Status: verified offline` on them.

#[cfg(unix)]
mod unix_pr_proof_security_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::in_process_runner::OrdHarnessInProcessExt;
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};
    use pqvcs_wire_proofs::change_proof::{self, PccValue, RecordKind};

    const AUTH_SIGNATURE_BYTES_FIELD: u64 = 12;
    const RESULT_TRANSPORT_DIGEST_FIELD: u64 = 6;
    const POSITIVE_AGENT_BUNDLE: &[u8] = include_bytes!("../fixtures/positive-agent-change.ocp");

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write_executable(dir: &TestDir, name: &str, body: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, body).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn recompute_transport_digest(envelope: &mut change_proof::ProofEnvelope) -> Vec<u8> {
        let provisional = change_proof::encode(envelope).unwrap();
        let decoded = change_proof::decode(&provisional).unwrap();
        let result_record = envelope
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Result)
            .unwrap();
        let transport_field = result_record
            .fields
            .iter_mut()
            .find(|f| f.id == RESULT_TRANSPORT_DIGEST_FIELD)
            .unwrap();
        transport_field.value = PccValue::Bytes(decoded.transport_digest.to_vec());
        change_proof::encode(envelope).unwrap()
    }

    fn mutate_action_sig(proof_bytes: &[u8], mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut envelope = change_proof::decode(proof_bytes).unwrap();
        let record = envelope
            .records
            .iter_mut()
            .find(|r| r.kind == RecordKind::Authorization)
            .unwrap();
        let field = record
            .fields
            .iter_mut()
            .find(|f| f.id == AUTH_SIGNATURE_BYTES_FIELD)
            .unwrap();
        let PccValue::Bytes(bytes) = &mut field.value else {
            panic!("expected signature bytes");
        };
        mutate(bytes);
        recompute_transport_digest(&mut envelope)
    }

    fn extract_proof_path(stdout_bytes: &[u8]) -> String {
        let text = std::str::from_utf8(stdout_bytes).unwrap();
        let marker = "\"proof_path\":\"";
        let start = text.find(marker).unwrap() + marker.len();
        let end = start + text[start..].find('"').unwrap();
        text[start..end].to_owned()
    }

    fn setup_colocated_feature_repo(name: &str) -> (OrdHarness, PathBuf) {
        let ord = OrdHarness::shared(name);
        run_git(&ord.work(), &["init", "-b", "main"]);
        run_git(
            &ord.work(),
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/acme/widgets.git",
            ],
        );
        fs::write(ord.work().join("README.md"), "base\n").unwrap();
        run_git(&ord.work(), &["add", "README.md"]);
        run_git(&ord.work(), &["commit", "-m", "init"]);
        assert!(ord.run_in_process(["init"]).status.success());

        assert!(ord
            .run_in_process(["branch", "create", "feat/sec"])
            .status
            .success());
        assert!(ord.run_in_process(["switch", "feat/sec"]).status.success());
        fs::write(ord.work().join("feature.txt"), "feature change\n").unwrap();

        let create = ord.run_in_process(["proof", "create", "--json"]);
        assert!(create.status.success(), "{}", stderr(&create));
        let proof_path = ord.work().join(extract_proof_path(&create.stdout));
        (ord, proof_path)
    }

    #[test]
    fn cli_pr_check_and_create_reject_forged_unsigned_untrusted_and_expired_proofs() {
        let (ord, valid_proof) = setup_colocated_feature_repo("pr-proof-security");
        let valid_bytes = fs::read(&valid_proof).unwrap();

        // 1. Forged signature (bit-flipped action signature with recomputed transport digest).
        let forged_path = ord.dir().join("forged.ocp");
        let forged_bytes = mutate_action_sig(&valid_bytes, |sig| {
            sig[0] ^= 0xff;
        });
        fs::write(&forged_path, &forged_bytes).unwrap();

        // 2. Unsigned / all-zero signature with recomputed transport digest.
        let unsigned_path = ord.dir().join("unsigned.ocp");
        let unsigned_bytes = mutate_action_sig(&valid_bytes, |sig| {
            sig.fill(0);
        });
        fs::write(&unsigned_path, &unsigned_bytes).unwrap();

        // 3. Expired warrant fixture (`positive-agent-change.ocp` has historical timestamps).
        let expired_path = ord.dir().join("expired-warrant.ocp");
        fs::write(&expired_path, POSITIVE_AGENT_BUNDLE).unwrap();

        for (label, bad_path) in [
            ("forged", &forged_path),
            ("unsigned", &unsigned_path),
            ("expired", &expired_path),
        ] {
            // `ord pr check --proof <bad>` must block and never report ready.
            let check = ord.run_in_process([
                "pr",
                "check",
                "--proof",
                bad_path.to_str().unwrap(),
                "--json",
            ]);
            assert_eq!(
                check.status.code(),
                Some(1),
                "{label}: pr check must fail closed: stdout={} stderr={}",
                stdout(&check),
                stderr(&check)
            );
            let check_json = stdout(&check);
            assert!(
                check_json.contains("\"status\":\"blocked\""),
                "{label}: {check_json}"
            );
            assert!(
                !check_json.contains("Status: verified offline"),
                "{label}: {check_json}"
            );

            // `ord pr create --proof <bad> --dry-run` must refuse and never stamp verified offline.
            let create = ord.run_in_process([
                "pr",
                "create",
                "--proof",
                bad_path.to_str().unwrap(),
                "--dry-run",
            ]);
            assert_ne!(
                create.status.code(),
                Some(0),
                "{label}: pr create must refuse invalid proof"
            );
            let combined = format!("{}{}", stdout(&create), stderr(&create));
            assert!(
                !combined.contains("Status: verified offline"),
                "{label}: {combined}"
            );
            assert!(
                combined.contains("refusing to attach unverified proof bundle"),
                "{label}: {combined}"
            );
        }

        // 4. Revoked signer: revoking the repo signer causes `ord pr check` and `ord pr create`
        //    to refuse the previously valid proof bundle!
        let signers_dir = ord.work().join(".ord").join("signers");
        let signer_hex = fs::read_dir(&signers_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name()
            .to_string_lossy()
            .into_owned();
        let revoke = ord.run_in_process(["key", "revoke", &signer_hex, "--local"]);
        assert!(revoke.status.success(), "{}", stderr(&revoke));

        let check_revoked = ord.run_in_process([
            "pr",
            "check",
            "--proof",
            valid_proof.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(check_revoked.status.code(), Some(1));
        assert!(
            stdout(&check_revoked).contains("\"status\":\"blocked\""),
            "{}",
            stdout(&check_revoked)
        );
        assert!(
            stdout(&check_revoked).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
            "{}",
            stdout(&check_revoked)
        );

        let create_revoked = ord.run_in_process([
            "pr",
            "create",
            "--proof",
            valid_proof.to_str().unwrap(),
            "--dry-run",
        ]);
        assert_ne!(create_revoked.status.code(), Some(0));
        assert!(
            stderr(&create_revoked).contains("ERR_PCC_ACTION_SIGNATURE_INVALID"),
            "{}",
            stderr(&create_revoked)
        );
        assert!(
            !stdout(&create_revoked).contains("Status: verified offline"),
            "{}",
            stdout(&create_revoked)
        );
    }

    #[test]
    fn cli_pr_sync_never_stamps_verified_offline_on_forged_proof() {
        let (ord, valid_proof) = setup_colocated_feature_repo("pr-sync-forged-proof");
        // Overwrite the `.ord/proofs/*.ocp` file with a forged signature copy.
        let valid_bytes = fs::read(&valid_proof).unwrap();
        let forged_bytes = mutate_action_sig(&valid_bytes, |sig| {
            sig[0] ^= 0xff;
        });
        fs::write(&valid_proof, &forged_bytes).unwrap();

        let tools = TestDir::new_executable("pr-sync-forged-gh");
        let edit_dir = tools.path().join("edits");
        fs::create_dir_all(&edit_dir).unwrap();
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  printf '42\tFeature sec\tOPEN\talice\tmain\tfeat/sec\taaaa\thttps://github.com/acme/widgets/pull/42\tBody\\n\\n<!-- ord-proof:begin -->\\n---\\nOrdinality Proof Receipt (.ocp)\\nProof Digest: sha384:stale\\n<!-- ord-proof:end -->\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  printf '%s\n' "$*" > "{edits}/edit.txt"
  exit 0
fi
exit 0
"#,
                edits = edit_dir.display()
            ),
        );

        let sync_out = ord.run_in_process_with_env(
            &ord.work(),
            [
                "pr",
                "sync",
                "--no-push",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
            &[("ORD_GH", Some(OsStr::new(gh.as_os_str())))],
        );
        // Sync must not stamp `Status: verified offline` or refresh the forged proof digest.
        let combined = format!("{}{}", stdout(&sync_out), stderr(&sync_out));
        assert!(!combined.contains("Status: verified offline"), "{combined}");
        assert!(
            !edit_dir.join("edit.txt").exists(),
            "pr sync must not edit PR body with a forged proof"
        );
    }
}
