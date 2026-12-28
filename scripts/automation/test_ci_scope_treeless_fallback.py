import os
import shutil
import unittest

from ci_scope_test_support import (
    CiScopeTestBase,
    expected_check_outputs,
    git,
    write_executable,
)


class CiScopeTreelessFallbackTest(CiScopeTestBase):
    def test_treeless_git_fallback_on_300_file_compare_ceiling(self) -> None:
        remote, base_sha = self.init_workspace_repo()
        git(remote, "config", "uploadpack.allowFilter", "true")
        git(remote, "config", "uploadpack.allowAnySHA1InWant", "true")
        git(remote, "config", "uploadpack.allowReachableSHA1InWant", "true")

        # Multi-commit PR branch with 2 Rust files in a single leaf crate, plus a later commit to verify rerun stability.
        git(remote, "checkout", "-b", "pr-large", base_sha)
        bench_dir = remote / "crates" / "pqvcs-bench" / "src"
        bench_dir.mkdir(parents=True, exist_ok=True)
        first_rel = "crates/pqvcs-bench/src/f0.rs"
        (remote / first_rel).write_text("// bulk\n", encoding="utf-8")
        git(remote, "add", first_rel)
        git(remote, "commit", "-m", "first pr commit")
        extra_rel = "crates/pqvcs-bench/src/extra.rs"
        (remote / extra_rel).write_text("// extra\n", encoding="utf-8")
        pr_paths = [first_rel, extra_rel]
        git(remote, "add", extra_rel)
        git(remote, "commit", "-m", "second pr commit")
        pr_head = git(remote, "rev-parse", "HEAD")

        wf_dir = remote / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        (wf_dir / "check.yml").write_text("name: newer\n", encoding="utf-8")
        git(remote, "add", ".github/workflows/check.yml")
        git(remote, "commit", "-m", "newer commit after rerun")

        # Multi-commit push branch with 2 docs files.
        git(remote, "checkout", "-b", "push-large", base_sha)
        docs_dir = remote / "docs" / "bulk"
        docs_dir.mkdir(parents=True, exist_ok=True)
        (docs_dir / "d0.md").write_text("doc\n", encoding="utf-8")
        git(remote, "add", "docs/bulk/d0.md")
        git(remote, "commit", "-m", "bulk docs 1")
        (docs_dir / "d1.md").write_text("doc\n", encoding="utf-8")
        git(remote, "add", "docs/bulk/d1.md")
        git(remote, "commit", "-m", "bulk docs 2")
        push_head = git(remote, "rev-parse", "HEAD")
        git(remote, "checkout", "main")

        bin_dir = self.tmp_root / "treeless_gh_bin"
        bin_dir.mkdir()
        stub_output = self.tmp_root / "treeless_gh_stub.txt"
        write_executable(bin_dir / "gh", '#!/bin/sh\ncat "$GH_STUB_OUTPUT"\n')
        stub_output.write_text("".join(f"docs/trunc-{i}.md\t\n" for i in range(300)), encoding="utf-8")
        remote_url = remote.as_uri()
        common_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_REPO": "danielrwhitaker/ordinality",
            "GH_STUB_OUTPUT": str(stub_output),
        }

        main_template = self.tmp_root / "shallow_main_template"
        git(self.tmp_root, "clone", "--depth=1", "--no-local", remote_url, str(main_template))
        push_template = self.tmp_root / "shallow_push_template"
        git(self.tmp_root, "clone", "--depth=1", "--branch", "push-large", "--no-local", remote_url, str(push_template))

        # 1. Shallow PR clone hits 300-file Compare API cap -> treeless fetch matches --classify-stdin and ignores newer PR head.
        shallow_pr = self.tmp_root / "shallow_pr"
        shutil.copytree(main_template, shallow_pr)
        pr_out = self.run_gha_mode(
            shallow_pr,
            {**common_env, "EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": pr_head},
            mode="check",
            include_metadata=True,
        )
        stdin_out = self.run_classify_stdin("\n".join(pr_paths) + "\n", mode="check", include_metadata=True)
        for key in (
            "rust", "linux_rust", "windows_rust", "macos_rust", "static_scripts", "conformance_static",
            "docs_static", "prototype_browser", "actions", "automation", "m8_lab", "cache_pruning",
            "sign_action", "verify_proof_action", "sentry_sidecar", "pulumi", "tier", "affected_crates",
        ):
            self.assertEqual(pr_out[key], stdin_out[key], f"mismatch for {key}")
        self.assertEqual(pr_out["affected_crates"], "pqvcs-bench")
        for skipped_flag in ("actions", "cache_pruning", "sign_action", "verify_proof_action", "sentry_sidecar", "prototype_browser", "pulumi"):
            self.assertEqual(pr_out[skipped_flag], "false", skipped_flag)

        # 2. Shallow push clone resolves ancestor-verified two-dot diff in both check and codeql modes.
        for mode in ("check", "codeql"):
            shallow_push = self.tmp_root / f"shallow_push_{mode}"
            shutil.copytree(push_template, shallow_push)
            push_out = self.run_gha_mode(
                shallow_push,
                {**common_env, "EVENT_NAME": "push", "EVENT_FORCED": "false", "BASE_SHA": base_sha, "HEAD_SHA": push_head},
                mode=mode,
                include_metadata=True,
            )
            self.assertEqual(push_out["rust"], "false")
            self.assertEqual(push_out["actions"], "false")
            self.assertEqual(push_out["tier"], "docs")

        # 3. Unreachable commit during treeless fetch preserves fail-open to all scope flags and tier=high-risk-core.
        shallow_fail = self.tmp_root / "shallow_fail"
        shutil.copytree(main_template, shallow_fail)
        fail_out = self.run_gha_mode(
            shallow_fail,
            {**common_env, "EVENT_NAME": "pull_request", "BASE_SHA": "b" * 40, "HEAD_SHA": pr_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(fail_out["tier"], "high-risk-core")
        self.assertEqual(fail_out["affected_crates"], "")
        for flag in ("rust", "linux_rust", "windows_rust", "macos_rust", "actions", "cache_pruning", "sign_action", "verify_proof_action", "sentry_sidecar", "pulumi"):
            self.assertEqual(fail_out[flag], "true", flag)

        # 4. Under 300 files uses Compare API without fetching additional git history (pull_request and push).
        shallow_fast = self.tmp_root / "shallow_fast"
        shutil.copytree(main_template, shallow_fast)
        stub_output.write_text("docs/only.md\t\n", encoding="utf-8")
        fast_out = self.run_gha_mode(
            shallow_fast,
            {**common_env, "EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": pr_head},
            mode="check",
        )
        self.assertEqual(fast_out, expected_check_outputs(False, False))
        self.assertEqual(git(shallow_fast, "rev-list", "--count", "HEAD"), "1")

        shallow_push_fast = self.tmp_root / "shallow_push_fast"
        shutil.copytree(push_template, shallow_push_fast)
        push_fast_out = self.run_gha_mode(
            shallow_push_fast,
            {**common_env, "EVENT_NAME": "push", "EVENT_FORCED": "false", "BASE_SHA": base_sha, "HEAD_SHA": push_head},
            mode="check",
        )
        self.assertEqual(push_fast_out, expected_check_outputs(False, False))
        self.assertEqual(git(shallow_push_fast, "rev-list", "--count", "HEAD"), "1")

        # 5. Compare API failure on shallow checkouts falls back to fetch_treeless_diff for pull_request and push.
        failing_bin_dir = self.tmp_root / "failing_gh_bin"
        failing_bin_dir.mkdir()
        write_executable(failing_bin_dir / "gh", "#!/bin/sh\nexit 1\n")
        failing_env = {
            "PATH": str(failing_bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_REPO": "danielrwhitaker/ordinality",
        }

        shallow_pr_api_fail = self.tmp_root / "shallow_pr_api_fail"
        shutil.copytree(main_template, shallow_pr_api_fail)
        pr_api_fail_out = self.run_gha_mode(
            shallow_pr_api_fail,
            {**failing_env, "EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": pr_head},
            mode="check",
            include_metadata=True,
        )
        for key in (
            "rust", "linux_rust", "windows_rust", "macos_rust", "static_scripts", "conformance_static",
            "docs_static", "prototype_browser", "actions", "automation", "m8_lab", "cache_pruning",
            "sign_action", "verify_proof_action", "sentry_sidecar", "pulumi", "tier", "affected_crates",
        ):
            self.assertEqual(pr_api_fail_out[key], stdin_out[key], f"api-fail pr mismatch for {key}")
        self.assertEqual(pr_api_fail_out["affected_crates"], "pqvcs-bench")

        for mode in ("check", "codeql"):
            shallow_push_api_fail = self.tmp_root / f"shallow_push_api_fail_{mode}"
            shutil.copytree(push_template, shallow_push_api_fail)
            push_api_fail_out = self.run_gha_mode(
                shallow_push_api_fail,
                {**failing_env, "EVENT_NAME": "push", "EVENT_FORCED": "false", "BASE_SHA": base_sha, "HEAD_SHA": push_head},
                mode=mode,
                include_metadata=True,
            )
            self.assertEqual(push_api_fail_out["rust"], "false")
            self.assertEqual(push_api_fail_out["actions"], "false")
            self.assertEqual(push_api_fail_out["tier"], "docs")


if __name__ == "__main__":
    unittest.main()
