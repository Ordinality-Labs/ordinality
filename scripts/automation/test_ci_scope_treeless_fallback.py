import os
import shutil
import tempfile
import unittest
from pathlib import Path

from ci_scope_test_support import (
    _SHARED_FIXTURES,
    CiScopeTestBase,
    expected_check_outputs,
    git,
    write_executable,
)


class CiScopeTreelessFallbackTest(CiScopeTestBase):
    _remote_tmp: tempfile.TemporaryDirectory[str]
    _remote_url: str
    _remote_base_sha: str
    _pr_head: str
    _pr_paths: list[str]
    _push_head: str
    _zero_head: str
    _zero_tree_sha: str

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._remote_tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._remote_tmp.cleanup)
        workspace_template, base_sha = _SHARED_FIXTURES.get_workspace_template_repo()
        remote = Path(cls._remote_tmp.name) / "treeless_remote"
        shutil.copytree(workspace_template, remote)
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
        cls._pr_paths = [first_rel, extra_rel]
        git(remote, "add", extra_rel)
        git(remote, "commit", "-m", "second pr commit")
        cls._pr_head = git(remote, "rev-parse", "HEAD")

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
        cls._push_head = git(remote, "rev-parse", "HEAD")

        # Zero-file merge branch whose HEAD has the exact same tree SHA as base_sha.
        git(remote, "checkout", "-b", "noop-branch", base_sha)
        (remote / "temp.txt").write_text("temp\n", encoding="utf-8")
        git(remote, "add", "temp.txt")
        git(remote, "commit", "-m", "add temp")
        git(remote, "rm", "temp.txt")
        git(remote, "commit", "-m", "remove temp")
        git(remote, "checkout", "-b", "zero-main", base_sha)
        git(remote, "merge", "--no-ff", "-m", "zero-file merge", "noop-branch")
        cls._zero_head = git(remote, "rev-parse", "HEAD")
        cls._zero_tree_sha = git(remote, "rev-parse", f"{base_sha}^{{tree}}")
        if cls._zero_tree_sha != git(remote, "rev-parse", f"{cls._zero_head}^{{tree}}"):
            raise AssertionError("zero-file merge tree mismatch")
        git(remote, "checkout", "main")

        cls._remote_url = remote.as_uri()
        cls._remote_base_sha = base_sha

    def test_treeless_git_fallback_on_300_file_compare_ceiling(self) -> None:
        base_sha = self._remote_base_sha
        pr_head = self._pr_head
        pr_paths = self._pr_paths
        push_head = self._push_head
        remote_url = self._remote_url

        bin_dir = self.tmp_root / "treeless_gh_bin"
        bin_dir.mkdir()
        stub_output = self.tmp_root / "treeless_gh_stub.txt"
        write_executable(bin_dir / "gh", '#!/bin/sh\ncat "$GH_STUB_OUTPUT"\n')
        stub_output.write_text("__META__|ahead|300||\n" + "".join(f"docs/trunc-{i}.md\t\n" for i in range(300)), encoding="utf-8")
        common_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_REPO": "danielrwhitaker/ordinality",
            "GH_STUB_OUTPUT": str(stub_output),
        }

        main_template = self.tmp_root / "shallow_main_template"
        git(
            self.tmp_root,
            "clone",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "--depth=1",
            "--no-local",
            remote_url,
            str(main_template),
        )
        push_template = self.tmp_root / "shallow_push_template"
        git(
            self.tmp_root,
            "clone",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "--depth=1",
            "--branch",
            "push-large",
            "--no-local",
            remote_url,
            str(push_template),
        )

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
        # Non-mutating: run directly against the untouched shallow templates.
        stub_output.write_text("__META__|ahead|1||\ndocs/only.md\t\n", encoding="utf-8")
        fast_out = self.run_gha_mode(
            main_template,
            {**common_env, "EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": pr_head},
            mode="check",
        )
        self.assertEqual(fast_out, expected_check_outputs(False, False))
        self.assertEqual(git(main_template, "rev-list", "--count", "HEAD"), "1")

        push_fast_out = self.run_gha_mode(
            push_template,
            {**common_env, "EVENT_NAME": "push", "EVENT_FORCED": "false", "BASE_SHA": base_sha, "HEAD_SHA": push_head},
            mode="check",
        )
        self.assertEqual(push_fast_out, expected_check_outputs(False, False))
        self.assertEqual(git(push_template, "rev-list", "--count", "HEAD"), "1")

        # 5. Compare API failure on shallow checkouts falls back to fetch_treeless_diff for pull_request and push.
        failing_bin_dir = self.tmp_root / "failing_gh_bin"
        failing_bin_dir.mkdir()
        write_executable(failing_bin_dir / "gh", "#!/bin/sh\nexit 1\n")
        failing_env = {
            "PATH": str(failing_bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_REPO": "danielrwhitaker/ordinality",
        }

        # Last consumer of main_template; safe to mutate directly.
        pr_api_fail_out = self.run_gha_mode(
            main_template,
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
            if mode == "check":
                shallow_push_api_fail = self.tmp_root / f"shallow_push_api_fail_{mode}"
                shutil.copytree(push_template, shallow_push_api_fail)
            else:
                # Last consumer of push_template; safe to mutate directly.
                shallow_push_api_fail = push_template
            push_api_fail_out = self.run_gha_mode(
                shallow_push_api_fail,
                {**failing_env, "EVENT_NAME": "push", "EVENT_FORCED": "false", "BASE_SHA": base_sha, "HEAD_SHA": push_head},
                mode=mode,
                include_metadata=True,
            )
            self.assertEqual(push_api_fail_out["rust"], "false")
            self.assertEqual(push_api_fail_out["actions"], "false")
            self.assertEqual(push_api_fail_out["tier"], "docs")

    def test_shallow_zero_file_merge_compare_api_and_treeless_fallback(self) -> None:
        import json

        base_sha = self._remote_base_sha
        zero_head = self._zero_head
        tree_sha = self._zero_tree_sha
        remote_url = self._remote_url

        shallow_template = self.tmp_root / "shallow_zero_template"
        git(
            self.tmp_root,
            "clone",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "--depth=1",
            "--branch",
            "zero-main",
            "--no-local",
            remote_url,
            str(shallow_template),
        )

        bin_dir, config_path, _ = self.install_gh_json_stub()
        compare_key = f"repos/danielrwhitaker/ordinality/compare/{base_sha}...{zero_head}"
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path),
            "GH_REPO": "danielrwhitaker/ordinality",
            "BASE_SHA": base_sha,
            "HEAD_SHA": zero_head,
        }

        # 1. Shallow push + PR with Compare API reporting zero files and matching trees -> all-false without git fetch.
        compare_ok_cases = (
            ("push", "ahead", "check", {"status": "ahead", "files": [], "base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
            ("push", "ahead", "codeql", {"status": "ahead", "files": [], "base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
            ("pull_request", "ahead", "check", {"status": "ahead", "files": [], "merge_base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
            ("pull_request", "diverged", "check", {"status": "diverged", "files": [], "merge_base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
        )
        for event_name, status, mode, payload in compare_ok_cases:
            with self.subTest(case=f"{event_name}_{status}_{mode}"):
                config_path.write_text(json.dumps({compare_key: {"json": payload}}), encoding="utf-8")
                out = self.run_gha_mode(
                    shallow_template,
                    {**base_env, "EVENT_NAME": event_name, "EVENT_FORCED": "false"},
                    mode=mode,
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "docs")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["actions"], "false")
                self.assertEqual(out["docs_static"], "false")
                self.assertEqual(git(shallow_template, "rev-list", "--count", "HEAD"), "1")

        # 2. Mismatched tree SHA, missing tree SHA, or invalid status in Compare API -> fail closed without git fetch.
        other_tree = "f" * 40
        fail_cases = (
            ("push", "mismatched_tree", {"status": "ahead", "files": [], "base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": other_tree}}}]}),
            ("push", "missing_tree", {"status": "ahead", "files": []}),
            ("push", "diverged_status", {"status": "diverged", "files": [], "base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
            ("push", "identical_status", {"status": "identical", "files": [], "base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
            ("pull_request", "behind_status", {"status": "behind", "files": [], "merge_base_commit": {"commit": {"tree": {"sha": tree_sha}}}, "commits": [{"commit": {"tree": {"sha": tree_sha}}}]}),
        )
        for event_name, label, payload in fail_cases:
            with self.subTest(case=f"fail_{event_name}_{label}"):
                config_path.write_text(json.dumps({compare_key: {"json": payload}}), encoding="utf-8")
                out = self.run_gha_mode(
                    shallow_template,
                    {**base_env, "EVENT_NAME": event_name, "EVENT_FORCED": "false"},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "high-risk-core")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "true")

        # 3. Compare API error on shallow repo falls back to fetch_treeless_diff and verifies zero-file merge.
        for mode in ("check", "codeql"):
            with self.subTest(case=f"treeless_zero_{mode}"):
                if mode == "check":
                    repo = self.tmp_root / f"shallow_treeless_zero_{mode}"
                    shutil.copytree(shallow_template, repo)
                else:
                    # Last consumer of shallow_template; safe to mutate directly.
                    repo = shallow_template
                config_path.write_text(json.dumps({compare_key: {"exit_code": 1}}), encoding="utf-8")
                out = self.run_gha_mode(
                    repo,
                    {**base_env, "EVENT_NAME": "push", "EVENT_FORCED": "false"},
                    mode=mode,
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "docs")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["actions"], "false")
                self.assertEqual(out["docs_static"], "false")

    def test_sparse_treeless_checkout_graph_parity_and_local_git_diff(self) -> None:
        import tomllib
        from ci_scope_test_support import ROOT
        from scripts import ci_scope_graph, ci_scope_graph_cache

        # 1. Sparse checkout of the real workspace matches full checkout fingerprint and graph outputs.
        # Omit --filter=blob:none on the local ROOT clone because CI jobs like linux_automation run
        # inside a shallow checkout without uploadpack.allowFilter, where --filter=blob:none hangs.
        # True treeless (--filter=blob:none --no-local) behavior is exercised below against a remote
        # with uploadpack.allowFilter=true.
        sparse_real = self.tmp_root / "sparse_real_workspace"
        git(self.tmp_root, "clone", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-checkout", str(ROOT), str(sparse_real))
        git(sparse_real, "sparse-checkout", "init", "--no-cone")
        git(
            sparse_real, "sparse-checkout", "set", "--no-cone",
            "scripts/", "Cargo.toml", "crates/*/Cargo.toml", "crates/*/src/lib.rs", ".github/workflows/check.yml",
        )
        git(sparse_real, "checkout", "HEAD")

        full_graph = ci_scope_graph.load_workspace_graph(ROOT)
        sparse_graph = ci_scope_graph.load_workspace_graph(sparse_real)
        # Verify no workspace crate uses a custom [lib] path omitted from the sparse checkout.
        for member in full_graph.member_dir_to_pkg:
            self.assertTrue(member.startswith("crates/"), member)
            lib_cfg = tomllib.loads((ROOT / member / "Cargo.toml").read_text(encoding="utf-8")).get("lib")
            if isinstance(lib_cfg, dict):
                self.assertNotIn("path", lib_cfg, f"{member} defines custom [lib] path")

        self.assertEqual(full_graph.member_dir_to_pkg, sparse_graph.member_dir_to_pkg)
        self.assertEqual(full_graph.closures, sparse_graph.closures)
        self.assertEqual(full_graph.reverse_deps_with_dev, sparse_graph.reverse_deps_with_dev)
        self.assertEqual(
            ci_scope_graph_cache.compute_workspace_manifest_fingerprint(ROOT, full_graph.member_dir_to_pkg),
            ci_scope_graph_cache.compute_workspace_manifest_fingerprint(sparse_real, sparse_graph.member_dir_to_pkg),
        )
        for sample_paths in (
            ["crates/pqvcs-server-concealment/src/lib.rs"],
            ["crates/pqvcs-hosted-service/src/lib.rs"],
            ["crates/pqvcs-sign/src/lib.rs"],
            ["crates/pqvcs-cli/src/main.rs"],
        ):
            self.assertEqual(
                ci_scope_graph.classify_secondary_lanes_for_graph(full_graph, sample_paths),
                ci_scope_graph.classify_secondary_lanes_for_graph(sparse_graph, sample_paths),
                sample_paths,
            )
            self.assertEqual(
                ci_scope_graph.compute_static_clippy_plan_for_graph(full_graph, sample_paths),
                ci_scope_graph.compute_static_clippy_plan_for_graph(sparse_graph, sample_paths),
                sample_paths,
            )

        # 3. Sparse treeless full-history PR clone resolves local git diff and check.yml workflow diff with zero gh api calls.
        remote, base_sha, workflow_text = self.init_check_workflow_workspace_repo()
        git(remote, "config", "uploadpack.allowFilter", "true")
        git(remote, "checkout", "-b", "pr-wf-edit", base_sha)
        marker = "    name: check (linux pulumi)"
        self.assertIn(marker, workflow_text)
        (remote / ".github" / "workflows" / "check.yml").write_text(
            workflow_text.replace(marker, marker + "\n        # sparse treeless workflow diff test", 1),
            encoding="utf-8",
        )
        git(remote, "add", ".github/workflows/check.yml")
        git(remote, "commit", "-m", "edit linux_pulumi step in check.yml")
        pr_head = git(remote, "rev-parse", "HEAD")

        sparse_pr = self.tmp_root / "sparse_treeless_pr"
        git(self.tmp_root, "clone", "-c", "maintenance.auto=false", "-c", "gc.auto=0", "--no-checkout", "--filter=blob:none", "--no-local", remote.as_uri(), str(sparse_pr))
        git(sparse_pr, "sparse-checkout", "init", "--no-cone")
        git(
            sparse_pr, "sparse-checkout", "set", "--no-cone",
            "scripts/", "Cargo.toml", "crates/*/Cargo.toml", "crates/*/src/lib.rs", ".github/workflows/check.yml",
        )
        git(sparse_pr, "checkout", pr_head)

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        config_path.write_text("{}", encoding="utf-8")
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(
            sparse_pr,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "GH_API_LOG": str(log_path),
                "GH_REPO": "danielrwhitaker/ordinality",
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": pr_head,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["pulumi"], "true")
        self.assertEqual(out["rust"], "false")
        self.assertEqual(out["docs_static"], "false")
        self.assertEqual(log_path.read_text(encoding="utf-8").strip(), "")


if __name__ == "__main__":
    unittest.main()
