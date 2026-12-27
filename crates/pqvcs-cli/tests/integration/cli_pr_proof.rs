//! End-to-end integration tests for fail-closed, trust-anchored `.ocp` proof
//! verification and stacked proof/body scoping in `ord pr create`.

#[cfg(unix)]
mod unix_pr_proof_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, ord_command};
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        ord_command(ord, args).output().unwrap()
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn find_only_ocp(dir: &Path) -> PathBuf {
        let mut ocp_files: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ocp"))
            .collect();
        ocp_files.sort();
        assert_eq!(
            ocp_files.len(),
            1,
            "expected 1 .ocp file in {dir:?}, got {ocp_files:?}"
        );
        ocp_files.remove(0)
    }

    #[test]
    fn cli_pr_create_rejects_untrusted_proof_when_signers_removed_and_honors_trust_anchors() {
        let ord =
            make_colocated_with_remote("pr-proof-trust", "https://github.com/acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat/trust"])
            .status
            .success());
        fs::write(ord.work().join("trusted.txt"), "signed change\n").unwrap();
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        let _ = run_ord(&ord, &["save", "-m", "Add signed feature"]);

        let proof_path = find_only_ocp(&ord.work().join(".ord").join("proofs"));
        let backup = TestDir::new("pr-proof-trust-backup");
        let signers_dir = ord.work().join(".ord").join("signers");
        for entry in fs::read_dir(&signers_dir).unwrap() {
            let entry = entry.unwrap();
            let dst = backup.path().join(entry.file_name());
            fs::copy(entry.path(), &dst).unwrap();
            fs::remove_file(entry.path()).unwrap();
        }

        // Removing `.ord/signers/*` must cause `ord pr create --proof <PATH> --dry-run` to fail closed.
        let untrusted_explicit = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--proof",
                proof_path.to_str().unwrap(),
                "--dry-run",
            ],
        )
        .output()
        .unwrap();
        assert!(
            !untrusted_explicit.status.success(),
            "expected failure when .ord/signers/* is empty: {untrusted_explicit:?}"
        );
        let err_text = String::from_utf8_lossy(&untrusted_explicit.stderr);
        assert!(
            err_text.contains("ERR_PCC_"),
            "expected structured refusal code matching ord proof verify: {err_text}"
        );
        assert!(
            !err_text.contains("PccRefusal {"),
            "must not leak Rust Debug formatting: {err_text}"
        );
        assert!(
            !err_text.contains("`gh`/`glab`"),
            "must not emit forge authentication hint: {err_text}"
        );
        assert!(
            err_text.contains("ord proof verify"),
            "expected proof recovery hint: {err_text}"
        );

        // Auto-discovery `--attach-proof --dry-run` must also fail closed when signers are missing.
        let untrusted_auto = ord_command(&ord, &["pr", "create", "--attach-proof", "--dry-run"])
            .output()
            .unwrap();
        assert!(!untrusted_auto.status.success(), "{untrusted_auto:?}");

        // Supplying `--trust-anchors <backup>` restores trust-anchored verification.
        let trusted_override = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--proof",
                proof_path.to_str().unwrap(),
                "--trust-anchors",
                backup.path().to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        )
        .output()
        .unwrap();
        assert!(trusted_override.status.success(), "{trusted_override:?}");
        let json_text = stdout(&trusted_override);
        assert!(
            json_text.contains("\"proof_digest\":\"sha384:"),
            "{json_text}"
        );
    }

    #[test]
    fn cli_pr_create_rejects_proof_from_unrelated_branch() {
        let ord =
            make_colocated_with_remote("pr-proof-branch", "https://github.com/acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat-a"]).status.success());
        fs::write(ord.work().join("a.txt"), "branch a\n").unwrap();
        assert!(run_ord(&ord, &["proof", "create"]).status.success());
        let _ = run_ord(&ord, &["save", "-m", "Add feature A"]);
        let feat_a_proof = find_only_ocp(&ord.work().join(".ord").join("proofs"));

        // Create an unrelated branch `feat-b` without creating a proof for it.
        assert!(run_ord(&ord, &["switch", "main"]).status.success());
        assert!(run_ord(&ord, &["switch", "-c", "feat-b"]).status.success());
        fs::write(ord.work().join("b.txt"), "branch b\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Add feature B"])
            .status
            .success());

        let auto_missing = ord_command(&ord, &["pr", "create", "--attach-proof", "--dry-run"])
            .output()
            .unwrap();
        assert!(
            !auto_missing.status.success(),
            "must not attach feat-a proof to feat-b: {auto_missing:?}"
        );
        let auto_err = String::from_utf8_lossy(&auto_missing.stderr);
        assert!(
            auto_err.contains("feat-b"),
            "error must name missing branch: {auto_err}"
        );
        assert!(
            auto_err.contains("ord proof create"),
            "error must suggest ord proof create: {auto_err}"
        );
        assert!(
            !auto_err.contains("`gh`/`glab`"),
            "must not emit forge authentication hint: {auto_err}"
        );

        // Passing `feat-a`'s proof explicitly on `feat-b` must also be rejected.
        let explicit_mismatch = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--proof",
                feat_a_proof.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        )
        .output()
        .unwrap();
        assert!(
            !explicit_mismatch.status.success(),
            "must reject mismatched explicit --proof: {explicit_mismatch:?}"
        );
        let mismatch_err = String::from_utf8_lossy(&explicit_mismatch.stderr);
        assert!(
            mismatch_err.contains("\"kind\":\"pr_proof_error\""),
            "{mismatch_err}"
        );
        assert!(mismatch_err.contains("feat-b"), "{mismatch_err}");
    }

    #[test]
    fn cli_pr_create_stack_rejects_explicit_proof_and_scopes_body_and_proofs_per_branch() {
        let ord = make_colocated_with_remote("pr-stack-proof", "git@github.com:acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat/base"])
            .status
            .success());
        fs::write(ord.work().join("base.txt"), "layer 1\n").unwrap();
        assert!(
            run_ord(&ord, &["proof", "create", "-m", "Base title\n\nBase body"])
                .status
                .success()
        );
        let base_proof = find_only_ocp(&ord.work().join(".ord").join("proofs"));

        assert!(run_ord(&ord, &["switch", "-c", "feat/top"])
            .status
            .success());
        fs::write(ord.work().join("top.txt"), "layer 2\n").unwrap();
        assert!(
            run_ord(&ord, &["proof", "create", "-m", "Top title\n\nTop body"])
                .status
                .success()
        );

        // 1. `--stack --proof <PATH>` must fail with a clap argument conflict before planning.
        let conflict = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--stack",
                "--proof",
                base_proof.to_str().unwrap(),
                "--dry-run",
            ],
        )
        .output()
        .unwrap();
        assert!(!conflict.status.success(), "{conflict:?}");
        let conflict_err = String::from_utf8_lossy(&conflict.stderr);
        assert!(
            conflict_err.contains("--proof") && conflict_err.contains("--stack"),
            "expected clap conflict error: {conflict_err}"
        );

        // 2. `--stack --title T --body B --attach-proof --dry-run` applies T & B only to the first
        //    branch, keeps the second branch's own description, and verifies distinct proofs.
        let dry = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--stack",
                "--title",
                "Override Title",
                "--body",
                "Override Body",
                "--attach-proof",
                "--dry-run",
                "--json",
            ],
        )
        .output()
        .unwrap();
        assert!(dry.status.success(), "{dry:?}");
        let dry_json = stdout(&dry);
        let base_pos = dry_json.find("\"head_ref\":\"feat/base\"").unwrap();
        let top_pos = dry_json.find("\"head_ref\":\"feat/top\"").unwrap();
        assert!(base_pos < top_pos, "{dry_json}");
        let base_slice = &dry_json[base_pos..top_pos];
        let top_slice = &dry_json[top_pos..];

        assert!(
            base_slice.contains("\"title\":\"Override Title\""),
            "first PR must use --title: {base_slice}"
        );
        assert!(
            base_slice.contains("Override Body"),
            "first PR must use --body: {base_slice}"
        );
        assert!(
            top_slice.contains("\"title\":\"Top title\""),
            "second PR must use its own title: {top_slice}"
        );
        assert!(
            !top_slice.contains("Override Body"),
            "second PR must NOT reuse --body: {top_slice}"
        );
        assert!(
            top_slice.contains("Top body"),
            "second PR must use its own body: {top_slice}"
        );

        let extract_digest = |slice: &str| -> String {
            let marker = "\"proof_digest\":\"";
            let start = slice.find(marker).unwrap() + marker.len();
            let rest = &slice[start..];
            let end = rest.find('"').unwrap();
            rest[..end].to_owned()
        };
        let base_digest = extract_digest(base_slice);
        let top_digest = extract_digest(top_slice);
        assert!(base_digest.starts_with("sha384:"), "{base_digest}");
        assert!(top_digest.starts_with("sha384:"), "{top_digest}");
        assert_ne!(
            base_digest, top_digest,
            "each stacked branch must attach its own distinct proof"
        );

        // 3. Adding a third branch without a proof must fail before invoking `gh` and name it.
        assert!(run_ord(&ord, &["switch", "-c", "feat/unproved"])
            .status
            .success());
        fs::write(ord.work().join("unproved.txt"), "layer 3\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Unproved layer"])
            .status
            .success());

        let tools = TestDir::new_executable("pr-stack-proof-tools");
        let log_file = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        );
        let missing_stack = ord_command(&ord, &["pr", "create", "--stack", "--attach-proof"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(!missing_stack.status.success(), "{missing_stack:?}");
        assert!(
            !log_file.exists(),
            "must fail before creating any PRs when a branch lacks a proof"
        );
        let missing_err = String::from_utf8_lossy(&missing_stack.stderr);
        assert!(
            missing_err.contains("feat/unproved"),
            "error must name missing branch: {missing_err}"
        );
    }
}
