"""Unit and contract tests for scoped PR static Clippy reverse-dependency closures."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from scripts import ci_scope_graph
from scripts.ci_scope_graph_cache import load_workspace_graph_from_cache, serialize_workspace_graph

try:
    from scripts.automation.ci_scope_test_support import CiScopeTestBase
    from scripts.automation.harness_helpers import git, copy_check_sh, read_check_sh_text
except ModuleNotFoundError:
    from ci_scope_test_support import CiScopeTestBase
    from harness_helpers import git

ROOT = Path(__file__).resolve().parents[2]
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_SH = ROOT / "scripts" / "check.sh"


class StaticClippyScopeGraphTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.graph = ci_scope_graph.load_workspace_graph(ROOT)

    def test_leaf_and_mid_tier_reverse_closures_and_feature_flags(self) -> None:
        cli_plan = ci_scope_graph.compute_static_clippy_plan_for_graph(
            self.graph, ["crates/pqvcs-cli/src/lib.rs"]
        )
        self.assertFalse(cli_plan.fail_closed)
        self.assertEqual(cli_plan.packages, ("pqvcs-cli", "pqvcs-cli-assets", "pqvcs-cli-test-support"))
        self.assertFalse(cli_plan.no_default_clippy)
        self.assertFalse(cli_plan.sign_https_clippy)
        self.assertFalse(cli_plan.firewall_provenance_clippy)

        mid_plan = ci_scope_graph.compute_static_clippy_plan_for_graph(
            self.graph,
            [
                "crates/pqvcs-cli-git/src/lib.rs",
                "crates/pqvcs-cli-inspect/src/lib.rs",
                "crates/pqvcs-cli/src/main.rs",
            ],
        )
        self.assertFalse(mid_plan.fail_closed)
        self.assertEqual(
            mid_plan.packages,
            (
                "pqvcs-cli",
                "pqvcs-cli-agent",
                "pqvcs-cli-assets",
                "pqvcs-cli-git",
                "pqvcs-cli-inspect",
                "pqvcs-cli-mutate",
                "pqvcs-cli-proof",
                "pqvcs-cli-rehearse",
                "pqvcs-cli-test-support",
            ),
        )
        self.assertFalse(mid_plan.no_default_clippy)
        self.assertFalse(mid_plan.sign_https_clippy)
        self.assertFalse(mid_plan.firewall_provenance_clippy)

        sign_plan = ci_scope_graph.compute_static_clippy_plan_for_graph(
            self.graph, ["crates/pqvcs-sign/src/lib.rs"]
        )
        self.assertFalse(sign_plan.fail_closed)
        self.assertIn("pqvcs-sign", sign_plan.packages)
        self.assertTrue(sign_plan.no_default_clippy)
        self.assertTrue(sign_plan.sign_https_clippy)
        self.assertFalse(sign_plan.firewall_provenance_clippy)

        fw_plan = ci_scope_graph.compute_static_clippy_plan_for_graph(
            self.graph, ["crates/pqvcs-build-firewall/src/lib.rs"]
        )
        self.assertFalse(fw_plan.fail_closed)
        self.assertEqual(fw_plan.packages, ("pqvcs-build-firewall",))
        self.assertFalse(fw_plan.no_default_clippy)
        self.assertFalse(fw_plan.sign_https_clippy)
        self.assertTrue(fw_plan.firewall_provenance_clippy)

    def test_compile_embedded_fixture_included_in_reverse_closure(self) -> None:
        plan = ci_scope_graph.compute_static_clippy_plan_for_graph(
            self.graph, ["docs/m4/operations-guide.md"]
        )
        self.assertFalse(plan.fail_closed)
        self.assertIn("pqvcs-server-hosted-lifecycle", plan.packages)
        for rdep in self.graph.reverse_deps_with_dev["pqvcs-server-hosted-lifecycle"]:
            self.assertIn(rdep, plan.packages)
        self.assertFalse(plan.no_default_clippy)
        self.assertFalse(plan.sign_https_clippy)
        self.assertFalse(plan.firewall_provenance_clippy)

    def test_fail_closed_paths_emit_workspace_and_all_feature_flags(self) -> None:
        cases = (
            ("empty", []),
            ("cargo_toml", ["Cargo.toml"]),
            ("cargo_lock", ["Cargo.lock"]),
            ("clippy_toml", ["clippy.toml"]),
            ("rustfmt_toml", ["rustfmt.toml"]),
            ("mixed_with_clippy_toml", ["crates/pqvcs-cli/src/lib.rs", "clippy.toml"]),
            ("unclassified", ["unclassified/top_level.txt"]),
            ("unknown_crate", ["crates/no-such-crate/src/lib.rs"]),
            ("non_rust_only", ["README.md"]),
        )
        for label, paths in cases:
            with self.subTest(case=label):
                plan = ci_scope_graph.compute_static_clippy_plan_for_graph(self.graph, paths)
                self.assertTrue(plan.fail_closed)
                self.assertEqual(plan.packages, ())
                self.assertTrue(plan.no_default_clippy)
                self.assertTrue(plan.sign_https_clippy)
                self.assertTrue(plan.firewall_provenance_clippy)

    def test_cli_subprocess_output_and_cache_round_trip(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
            input="crates/pqvcs-cli/src/lib.rs\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parsed = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        self.assertEqual(parsed["static_clippy_packages"], "pqvcs-cli,pqvcs-cli-assets,pqvcs-cli-test-support")
        self.assertEqual(parsed["no_default_clippy"], "false")
        self.assertEqual(parsed["sign_https_clippy"], "false")
        self.assertEqual(parsed["firewall_provenance_clippy"], "false")

        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "graph-cache.json"
            cache_path.write_text(json.dumps(serialize_workspace_graph(ROOT, self.graph)), encoding="utf-8")
            loaded = load_workspace_graph_from_cache(ROOT, cache_path)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.reverse_deps_with_dev, self.graph.reverse_deps_with_dev)


class CiScopeStaticClippyIntegrationTest(CiScopeTestBase):
    def test_ci_scope_emits_scoped_clippy_on_pr_and_workspace_on_main_or_cache_pruning(self) -> None:
        repo, base = self.init_workspace_repo()
        git(repo, "checkout", "-B", "pr-cli", base)
        cli_file = repo / "crates" / "pqvcs-cli" / "src" / "lib.rs"
        cli_file.parent.mkdir(parents=True, exist_ok=True)
        cli_file.write_text("// scoped cli edit\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-cli/src/lib.rs")
        git(repo, "commit", "-m", "edit pqvcs-cli")
        head_cli = git(repo, "rev-parse", "HEAD")

        pr_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_cli},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(pr_out["static_clippy_packages"], "pqvcs-cli,pqvcs-cli-assets,pqvcs-cli-test-support")
        self.assertEqual(pr_out["no_default_clippy"], "false")
        self.assertEqual(pr_out["sign_https_clippy"], "false")
        self.assertEqual(pr_out["firewall_provenance_clippy"], "false")

        main_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "push", "REF_NAME": "main", "BASE_SHA": base, "HEAD_SHA": head_cli},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(main_out["static_clippy_packages"], "workspace")
        self.assertEqual(main_out["no_default_clippy"], "true")
        self.assertEqual(main_out["sign_https_clippy"], "true")
        self.assertEqual(main_out["firewall_provenance_clippy"], "true")

        # cache_pruning=true on PR must force workspace mode and all secondary Clippy passes.
        prune_file = repo / "scripts" / "prune-target-cache.py"
        prune_file.parent.mkdir(parents=True, exist_ok=True)
        prune_file.write_text("# prune edit\n", encoding="utf-8")
        git(repo, "add", "scripts/prune-target-cache.py")
        git(repo, "commit", "-m", "edit cache pruning script")
        head_prune = git(repo, "rev-parse", "HEAD")
        prune_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_prune},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(prune_out["cache_pruning"], "true")
        self.assertEqual(prune_out["static_clippy_packages"], "workspace")
        self.assertEqual(prune_out["no_default_clippy"], "true")
        self.assertEqual(prune_out["sign_https_clippy"], "true")
        self.assertEqual(prune_out["firewall_provenance_clippy"], "true")

        # clippy.toml edit on PR must fail closed to workspace and all secondary Clippy passes.
        git(repo, "checkout", "-B", "pr-clippy-toml", base)
        (repo / "clippy.toml").write_text("msrv = \"1.80.0\"\n", encoding="utf-8")
        git(repo, "add", "clippy.toml")
        git(repo, "commit", "-m", "edit clippy.toml")
        head_clippy = git(repo, "rev-parse", "HEAD")
        clippy_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_clippy},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(clippy_out["linux_rust_static"], "true")
        self.assertEqual(clippy_out["static_clippy_packages"], "workspace")
        self.assertEqual(clippy_out["no_default_clippy"], "true")
        self.assertEqual(clippy_out["sign_https_clippy"], "true")
        self.assertEqual(clippy_out["firewall_provenance_clippy"], "true")


@unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
class CheckShStaticClippyCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.repo = self.tmp / "repo"
        self.bin_dir = self.tmp / "bin"
        self.target_dir = self.tmp / "target"
        self.cargo_log = self.tmp / "cargo.jsonl"
        (self.repo / "scripts" / "experiment-2").mkdir(parents=True)
        (self.repo / "docs" / "m8").mkdir(parents=True)
        self.bin_dir.mkdir(parents=True)
        self.target_dir.mkdir(parents=True)
        copy_check_sh(CHECK_SH, self.repo / "scripts" / "check.sh")
        (self.repo / "scripts" / "cargo-env.sh").write_text("restore_sparse_registry_config() { :; }\n", encoding="utf-8")
        (self.repo / "docs" / "m8" / "test_stub.py").write_text("# stub\n", encoding="utf-8")
        for rel in ("scripts/experiment-2/selftest.sh", "scripts/onramp-action-test.sh"):
            sp = self.repo / rel
            sp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sp.chmod(0o755)

        cargo_stub = textwrap.dedent(
            """\
            #!/bin/sh
            set -eu
            json_escape() {
              _s="$1"
              _out=""
              while :; do
                case "$_s" in
                  *\\\\*)
                    _out="${_out}${_s%%\\\\*}\\\\\\\\"
                    _s="${_s#*\\\\}"
                    ;;
                  *)
                    _out="${_out}${_s}"
                    break
                    ;;
                esac
              done
              _s="$_out"
              _out=""
              while :; do
                case "$_s" in
                  *\\"*)
                    _out="${_out}${_s%%\\"*}\\\\\\""
                    _s="${_s#*\\"}"
                    ;;
                  *)
                    _out="${_out}${_s}"
                    break
                    ;;
                esac
              done
              _escaped="$_out"
            }

            args_json=""
            sep=""
            for arg in "$@"; do
              json_escape "$arg"
              args_json="${args_json}${sep}\\"${_escaped}\\""
              sep=", "
            done
            printf '%s\\n' "[${args_json}]" >> "$STUB_CARGO_LOG"

            mkdir -p "$CARGO_TARGET_DIR/debug"
            case "${1:-}" in
              build)
                fw="$CARGO_TARGET_DIR/debug/pqvcs-build-firewall"
                printf '#!/bin/sh\\nexit 0\\n' > "$fw"
                chmod 0755 "$fw"
                ;;
              metadata)
                printf '%s\\n' '{"packages":[],"workspace_members":[]}'
                ;;
              test)
                printf '%s\\n' 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
                ;;
            esac
            """
        )
        py_stub = "#!/bin/sh\nexit 0\n"
        for name, body in (("cargo", cargo_stub), ("python3", py_stub), ("python", py_stub)):
            p = self.bin_dir / name
            p.write_text(body, encoding="utf-8")
            p.chmod(0o755)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_check_sh(self, extra_args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
        if self.cargo_log.exists():
            self.cargo_log.unlink()
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CARGO_TARGET_DIR"] = str(self.target_dir)
        env["STUB_CARGO_LOG"] = str(self.cargo_log)
        env.pop("CI", None)
        proc = subprocess.run(
            ["bash", str(self.repo / "scripts" / "check.sh"), "--ci-static", *extra_args],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        invocations = (
            [json.loads(line) for line in self.cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            if self.cargo_log.exists()
            else []
        )
        return proc, invocations

    def test_scoped_packages_and_secondary_feature_gating(self) -> None:
        proc, calls = self._run_check_sh([
            "--scope-clippy-packages", "pqvcs-cli,pqvcs-cli-test-support",
            "--scope-fault", "false",
            "--scope-no-default", "false",
            "--scope-sign-https", "false",
            "--scope-firewall-provenance", "false",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        clippy_calls = [c for c in calls if c[:1] == ["clippy"]]
        self.assertEqual(len(clippy_calls), 1, clippy_calls)
        self.assertNotIn("--workspace", clippy_calls[0])
        self.assertIn("-p", clippy_calls[0])
        idx = clippy_calls[0].index("-p")
        self.assertEqual(clippy_calls[0][idx : idx + 4], ["-p", "pqvcs-cli", "-p", "pqvcs-cli-test-support"])
        test_calls = [c for c in calls if c[:1] == ["test"]]
        self.assertEqual(test_calls, [], f"expected adapter and provenance tests to be skipped: {test_calls}")
        plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
        for skipped in (
            "==> cargo clippy (fault-injection) (skipped; outside fault closure)",
            "==> cargo clippy (no default features) (skipped; outside no_default closure)",
            "==> cargo clippy (pqvcs-sign https-transport) (skipped; outside sign_https closure)",
            "==> cargo clippy (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)",
            "==> cargo test (adapter crates) (skipped; outside clippy closure)",
            "==> cargo test (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)",
        ):
            self.assertIn(skipped, plain)

    def test_scoped_adapter_and_firewall_provenance_tests(self) -> None:
        cases = (
            (
                "single_e5_adapter_only",
                ["--scope-clippy-packages", "pqvcs-cli,pqvcs-e5-test-adapter", "--scope-firewall-provenance", "false"],
                ["pqvcs-e5-test-adapter"],
                False,
            ),
            (
                "single_fq_adapter_only",
                ["--scope-clippy-packages", "pqvcs-feature-qualification-adapter", "--scope-firewall-provenance", "false"],
                ["pqvcs-feature-qualification-adapter"],
                False,
            ),
            (
                "both_adapters_and_provenance",
                [
                    "--scope-clippy-packages",
                    "pqvcs-feature-qualification-adapter,pqvcs-e5-test-adapter",
                    "--scope-firewall-provenance",
                    "true",
                ],
                ["pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter"],
                True,
            ),
            (
                "workspace_fail_closed",
                ["--scope-clippy-packages", "workspace"],
                ["pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter"],
                True,
            ),
        )
        for label, extra_args, expected_adapters, expect_provenance in cases:
            with self.subTest(case=label):
                proc, calls = self._run_check_sh(extra_args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                test_calls = [c for c in calls if c[:1] == ["test"]]
                adapter_calls = [c for c in test_calls if "--lib" in c]
                provenance_calls = [c for c in test_calls if "pqvcs-build-firewall" in c and "provenance" in c]
                self.assertEqual(len(adapter_calls), 1, test_calls)
                for crate in ("pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter"):
                    if crate in expected_adapters:
                        self.assertIn(crate, adapter_calls[0], adapter_calls)
                    else:
                        self.assertNotIn(crate, adapter_calls[0], adapter_calls)
                self.assertEqual(len(provenance_calls), 1 if expect_provenance else 0, test_calls)

    def test_malformed_package_lists_and_flags_fail_closed(self) -> None:
        bad_values = (
            "",
            "workspace",
            "pqvcs-cli,",
            ",pqvcs-cli",
            "pqvcs-cli,,pqvcs-sign",
            "--all-targets",
            "pqvcs-cli bad",
        )
        proc, calls = self._run_check_sh([
            "--scope-clippy-packages=pqvcs-cli bad",
            "--scope-sign-https=bogus",
            "--scope-firewall-provenance=",
        ])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        clippy_calls = [c for c in calls if c[:1] == ["clippy"]]
        self.assertEqual(len(clippy_calls), 5, clippy_calls)
        self.assertIn("--workspace", clippy_calls[0])
        test_calls = [c for c in calls if c[:1] == ["test"]]
        self.assertEqual(len(test_calls), 2, test_calls)
        self.assertIn("pqvcs-e5-test-adapter", test_calls[0])
        self.assertIn("pqvcs-feature-qualification-adapter", test_calls[0])
        self.assertIn("pqvcs-build-firewall", test_calls[1])
        self.assertIn("provenance", test_calls[1])

        check_sh_text = read_check_sh_text(self.repo / "scripts" / "check.sh")
        parser_match = re.search(
            r'(?ms)^[ \t]*(ci_static_clippy_pkg_args=\(--workspace\)\n[ \t]*if \[\[ "\$ci_static_scope_clippy_packages".*?\n[ \t]*fi)$',
            check_sh_text,
        )
        self.assertIsNotNone(parser_match, "clippy package allowlist parser not found in scripts/check.sh")
        assert parser_match is not None
        parser_script = (
            "set -euo pipefail\n"
            'for ci_static_scope_clippy_packages in "$@"; do\n'
            f"{parser_match.group(1)}\n"
            "  IFS=' '\n"
            '  printf \'%s\\n\' "${ci_static_clippy_pkg_args[*]}"\n'
            "done\n"
        )
        parser_proc = subprocess.run(
            ["bash", "-c", parser_script, "_", *bad_values],
            cwd=self.repo,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(parser_proc.returncode, 0, parser_proc.stdout + parser_proc.stderr)
        parsed_outputs = parser_proc.stdout.splitlines()
        self.assertEqual(len(parsed_outputs), len(bad_values), parsed_outputs)
        for bad_val, resolved in zip(bad_values, parsed_outputs):
            with self.subTest(bad_val=bad_val):
                self.assertEqual(resolved, "--workspace")

        for flag in ("--scope-clippy-packages", "--scope-sign-https", "--scope-firewall-provenance"):
            with self.subTest(flag_without_ci_static=flag):
                bad_mode = subprocess.run(
                    ["bash", str(self.repo / "scripts" / "check.sh"), flag, "false"],
                    cwd=self.repo,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(bad_mode.returncode, 2, bad_mode.stdout + bad_mode.stderr)


class StaticClippyWorkflowContractTest(unittest.TestCase):
    def test_check_workflow_exposes_and_gates_static_clippy_scope_outputs(self) -> None:
        workflow_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        for key in ("static_clippy_packages", "no_default_clippy", "sign_https_clippy", "firewall_provenance_clippy"):
            self.assertIn(f"{key}: ${{{{ steps.scope.outputs.{key} }}}}", workflow_text)
        for env_line in (
            "SCOPE_CLIPPY_PACKAGES: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.static_clippy_packages || 'workspace' }}",
            "SCOPE_NO_DEFAULT: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.no_default_clippy || 'true' }}",
            "SCOPE_SIGN_HTTPS: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.sign_https_clippy || 'true' }}",
            "SCOPE_FIREWALL_PROVENANCE: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.firewall_provenance_clippy || 'true' }}",
        ):
            self.assertIn(env_line, workflow_text)
        windows_static_match = re.search(
            r"^  windows_static:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_static_match, "missing windows_static job in check.yml")
        assert windows_static_match is not None
        windows_static_body = windows_static_match.group(1)
        self.assertIn(
            "SCOPE_FIREWALL_PROVENANCE: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.firewall_provenance_clippy || 'true' }}",
            windows_static_body,
        )
        self.assertIn(
            '-ScopeFirewallProvenance "$env:SCOPE_FIREWALL_PROVENANCE"',
            windows_static_body,
        )

    @unittest.skipIf(os.name == "nt", "macos_clippy step script requires POSIX bash")
    def test_macos_clippy_scopes_packages_and_sign_https_in_workflow(self) -> None:
        workflow_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        tested_match = re.search(
            r"^  MACOS_TESTED_PACKAGES: >-\n((?:    -p [A-Za-z0-9_-]+\n)+)",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(tested_match, "missing MACOS_TESTED_PACKAGES in check.yml")
        assert tested_match is not None
        macos_tested_env = " ".join(tested_match.group(1).split())
        all_macos_crates = re.findall(r"-p ([A-Za-z0-9_-]+)", macos_tested_env)
        self.assertEqual(len(all_macos_crates), 38)

        job_match = re.search(
            r"^  macos_clippy:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing macos_clippy job in check.yml")
        assert job_match is not None
        macos_clippy_body = job_match.group(1)
        for env_line in (
            "SCOPE_CLIPPY_PACKAGES: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.static_clippy_packages || 'workspace' }}",
            "SCOPE_SIGN_HTTPS: ${{ (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning != 'true') && needs.scope.outputs.sign_https_clippy || 'true' }}",
        ):
            self.assertIn(env_line, macos_clippy_body)

        run_match = re.search(
            r"- name: Lint tested crates with clippy on Apple Silicon macOS\n.*?        run: \|\n((?:          [^\n]*\n)+)",
            macos_clippy_body,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(run_match, "missing Lint tested crates run block in macos_clippy")
        assert run_match is not None
        step_script = textwrap.dedent(run_match.group(1))

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            cargo_log = tmp / "cargo.jsonl"
            cargo_stub = bin_dir / "cargo"
            cargo_stub.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "with Path(os.environ['STUB_CARGO_LOG']).open('a', encoding='utf-8') as h:\n"
                "    h.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "if '--message-format=json-render-diagnostics' in sys.argv[1:]:\n"
                "    print(json.dumps({'reason': 'compiler-artifact', 'fresh': True, 'filenames': []}))\n",
                encoding="utf-8",
            )
            cargo_stub.chmod(0o755)

            def run_step(
                scope_pkgs: str,
                scope_sign_https: str,
                active_units: Path | None = None,
            ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
                if cargo_log.exists():
                    cargo_log.unlink()
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
                env["STUB_CARGO_LOG"] = str(cargo_log)
                env["MACOS_TESTED_PACKAGES"] = macos_tested_env
                env["SCOPE_CLIPPY_PACKAGES"] = scope_pkgs
                env["SCOPE_SIGN_HTTPS"] = scope_sign_https
                env.pop("BASH_ENV", None)
                if active_units is not None:
                    env["CARGO_ACTIVE_UNITS_FILE"] = str(active_units)
                else:
                    env.pop("CARGO_ACTIVE_UNITS_FILE", None)
                proc = subprocess.run(
                    ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", step_script],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                calls = (
                    [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                    if cargo_log.exists()
                    else []
                )
                return proc, calls

            # 1. Scoped PR intersecting MACOS_TESTED_PACKAGES (excludes non-macOS pqvcs-cli-test-support) and sign_https=false.
            proc, calls = run_step("pqvcs-cli,pqvcs-cli-test-support", "false")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(calls), 1, calls)
            self.assertEqual(
                calls[0],
                ["clippy", "--locked", "-p", "pqvcs-cli", "--lib", "--bins", "--tests", "--examples", "--", "-D", "warnings"],
            )
            self.assertIn("==> cargo clippy (pqvcs-sign https-transport) (skipped; outside sign_https closure)", proc.stdout)

            # 2. Scoped PR touching Linux-only crate skips primary macOS Clippy cleanly with informational log.
            proc, calls = run_step("pqvcs-build-firewall", "false")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(calls, [], calls)
            self.assertIn("==> cargo clippy (macos) (skipped; no MACOS_TESTED_PACKAGES in clippy closure)", proc.stdout)
            self.assertIn("==> cargo clippy (pqvcs-sign https-transport) (skipped; outside sign_https closure)", proc.stdout)

            # 3. Scoped PR touching pqvcs-sign runs primary pass for pqvcs-sign and https-transport pass.
            proc, calls = run_step("pqvcs-sign", "true")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(calls), 2, calls)
            self.assertIn("pqvcs-sign", calls[0])
            self.assertNotIn("pqvcs-kernel", calls[0])
            self.assertIn("https-transport", calls[1])

            # 4. Workspace / cache_pruning run with CARGO_ACTIVE_UNITS_FILE lints all 38 crates + sign https-transport.
            units_file = tmp / "macos-active-units.jsonl"
            proc, calls = run_step("workspace", "true", active_units=units_file)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(len(calls), 2, calls)
            self.assertEqual(calls[0].count("-p"), 38, calls[0])
            self.assertIn("--message-format=json-render-diagnostics", calls[0])
            self.assertIn("--message-format=json-render-diagnostics", calls[1])
            self.assertEqual(len(units_file.read_text(encoding="utf-8").splitlines()), 2)

            # 5. Empty or malformed scope flags fail closed to all 38 MACOS_TESTED_PACKAGES + sign https-transport.
            for bad_pkgs, bad_sign in (("", ""), ("pqvcs-cli bad", "bogus"), ("pqvcs-cli,", "invalid")):
                with self.subTest(bad_pkgs=bad_pkgs, bad_sign=bad_sign):
                    proc, calls = run_step(bad_pkgs, bad_sign)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(len(calls), 2, calls)
                    self.assertEqual(calls[0].count("-p"), 38, calls[0])
                    self.assertIn("https-transport", calls[1])


if __name__ == "__main__":
    unittest.main()
