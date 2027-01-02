#!/usr/bin/env python3
"""Tests for GHA sccache enablement, scoped secondary-lane target cache keys,
age-bounded sccache-gha cache pruning, and single-pass nextest archiving."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import parse_kv, read_check_sh_text, read_check_workflow_suite_text
except ModuleNotFoundError:
    from harness_helpers import parse_kv, read_check_sh_text, read_check_workflow_suite_text

ROOT = Path(__file__).resolve().parents[2]
PROBE_SCRIPT = ROOT / "scripts" / "sccache-probe.sh"
PROBE_PS1 = ROOT / "scripts" / "sccache-probe.ps1"
EXPORT_ACTION_JS = ROOT / "actions" / "export-gha-cache-env" / "index.js"
PRUNE_SCRIPT = ROOT / "scripts" / "prune-gha-target-caches.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


from scripts import ci_scope_graph as _ci_scope_graph
from scripts import prune_gha_target_caches as _prune_gha_target_caches


def _load_prune_gha_module():
    return _prune_gha_target_caches


def _load_ci_scope_graph_module():
    return _ci_scope_graph


class GhaSccacheProbeAndActionTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_probe(
        self,
        stats_json: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str], subprocess.CompletedProcess[str]]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        sccache = bin_dir / "sccache"
        sccache.write_text(
            f"""#!/usr/bin/env bash
case "${{1:-}}" in
  --start-server) exit 0 ;;
  --show-stats) printf '%s' '{stats_json}'; exit 0 ;;
  *) exit 0 ;;
esac
""",
            encoding="utf-8",
        )
        sccache.chmod(sccache.stat().st_mode | stat.S_IXUSR)
        cc_stub = bin_dir / "cc"
        cc_stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        cc_stub.chmod(cc_stub.stat().st_mode | stat.S_IXUSR)

        gh_env_file = self.tmp_root / "github_env"
        gh_out_file = self.tmp_root / "github_output"
        gh_env_file.write_text("", encoding="utf-8")
        gh_out_file.write_text("", encoding="utf-8")

        env = {
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            "GITHUB_ENV": str(gh_env_file),
            "GITHUB_OUTPUT": str(gh_out_file),
        }
        if extra_env:
            env.update(extra_env)

        proc = subprocess.run(
            ["bash", str(PROBE_SCRIPT)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return (
            parse_kv(gh_env_file.read_text(encoding="utf-8")),
            parse_kv(gh_out_file.read_text(encoding="utf-8")),
            proc,
        )

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_gha_mode_fails_open_when_cache_runtime_env_missing(self) -> None:
        gh_env, gh_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "READ_ONLY",
            },
        )
        self.assertEqual(gh_out.get("enabled"), "false")
        self.assertEqual(gh_env.get("RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("CARGO_BUILD_RUSTC_WRAPPER"), "")
        self.assertEqual(gh_env.get("SCCACHE_GHA_ENABLED"), "")
        self.assertEqual(gh_env.get("SCCACHE_GHA_RW_MODE"), "")

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_gha_mode_enables_readonly_on_pr_and_readwrite_on_main(self) -> None:
        pr_env, pr_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "READ_ONLY",
                "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(pr_out.get("enabled"), "true")
        self.assertEqual(pr_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(pr_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertEqual(pr_env.get("SCCACHE_GHA_RW_MODE"), "READ_ONLY")
        self.assertNotIn("SCCACHE_GHA_CACHE_FROM", pr_env)
        self.assertNotIn("SCCACHE_GHA_CACHE_TO", pr_env)
        self.assertNotIn("CC", pr_env)
        self.assertNotIn("AWS_LC_SYS_CC", pr_env)

        main_env, main_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={
                "SCCACHE_GHA_ENABLED": "true",
                "SCCACHE_GHA_RW_MODE": "READ_WRITE",
                "ACTIONS_CACHE_URL": "https://cache.example.invalid/",
                "ACTIONS_RUNTIME_TOKEN": "tok",
            },
        )
        self.assertEqual(main_out.get("enabled"), "true")
        self.assertEqual(main_env.get("RUSTC_WRAPPER"), "sccache")
        self.assertEqual(main_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertEqual(main_env.get("SCCACHE_GHA_RW_MODE"), "READ_WRITE")
        self.assertNotIn("CC", main_env)
        self.assertNotIn("AWS_LC_SYS_CC", main_env)

        empty_mode_env, empty_mode_out, _ = self._run_probe(
            '{"effective_cache_mode":"GitHub Actions","stats":{"compile_requests":0}}\n',
            extra_env={"SCCACHE_GHA_ENABLED": "true", "SCCACHE_GHA_RW_MODE": "", "ACTIONS_RESULTS_URL": "https://results.example.invalid/", "ACTIONS_RUNTIME_TOKEN": "tok"},
        )
        self.assertEqual(empty_mode_out.get("enabled"), "true")
        self.assertEqual(empty_mode_env.get("SCCACHE_GHA_ENABLED"), "true")
        self.assertNotIn("SCCACHE_GHA_RW_MODE", empty_mode_env)
        self.assertNotIn("CC", empty_mode_env)
        self.assertNotIn("AWS_LC_SYS_CC", empty_mode_env)

        self_hosted_env, self_hosted_out, _ = self._run_probe(
            '{"effective_cache_mode":"Local","stats":{"compile_requests":0}}\n',
            extra_env={"SCCACHE_GHA_ENABLED": "", "SCCACHE_GHA_RW_MODE": ""},
        )
        self.assertEqual(self_hosted_out.get("enabled"), "true")
        self.assertNotIn("SCCACHE_GHA_ENABLED", self_hosted_env)
        self.assertNotIn("SCCACHE_GHA_RW_MODE", self_hosted_env)
        self.assertEqual(self_hosted_env.get("CC"), "sccache cc")
        self.assertEqual(self_hosted_env.get("AWS_LC_SYS_CC"), "sccache cc")

    @unittest.skipUnless(shutil.which("node"), "requires node")
    def test_export_gha_cache_env_action_masks_token_and_exports_urls(self) -> None:
        github_env = self.tmp_root / "export_github_env"
        github_env.write_text("", encoding="utf-8")
        env = {
            "PATH": os.environ.get("PATH", ""), "GITHUB_ENV": str(github_env),
            "ACTIONS_RESULTS_URL": "https://results.example.invalid/",
            "ACTIONS_CACHE_SERVICE_V2": "true", "ACTIONS_RUNTIME_TOKEN": "secret-runtime-token",
        }
        res = subprocess.run([shutil.which("node"), str(EXPORT_ACTION_JS)], env=env, capture_output=True, text=True, check=True)
        self.assertIn("::add-mask::secret-runtime-token", res.stdout)
        exported = parse_kv(github_env.read_text(encoding="utf-8"))
        self.assertEqual(exported.get("ACTIONS_RESULTS_URL"), "https://results.example.invalid/")
        self.assertEqual(exported.get("ACTIONS_CACHE_SERVICE_V2"), "true")
        self.assertEqual(exported.get("ACTIONS_RUNTIME_TOKEN"), "secret-runtime-token")
        self.assertNotIn("ACTIONS_CACHE_URL", exported)

    def test_windows_sccache_probe_fails_open_and_clears_wrapper(self) -> None:
        ps1_text = PROBE_PS1.read_text(encoding="utf-8")
        sh_text = PROBE_SCRIPT.read_text(encoding="utf-8")
        for token in ("RUSTC_WRAPPER=", "CARGO_BUILD_RUSTC_WRAPPER=", "SCCACHE_GHA_ENABLED", "SCCACHE_GHA_RW_MODE=", "ACTIONS_RUNTIME_TOKEN"):
            self.assertIn(token, ps1_text)
        for obsolete in ("SCCACHE_GHA_CACHE_FROM", "SCCACHE_GHA_CACHE_TO"):
            self.assertNotIn(obsolete, ps1_text)
            self.assertNotIn(obsolete, sh_text)

    def test_windows_check_ps1_guards_cc_wrapping_under_gha_sccache(self) -> None:
        ps1_text = CHECK_PS1.read_text(encoding="utf-8")
        block_match = re.search(
            r"if \(\$sccacheReady\) \{\n(.*?)\n\s*Write-Host \"==> using sccache\"",
            ps1_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(block_match, "missing $sccacheReady setup block in scripts/check.ps1")
        assert block_match is not None
        block = block_match.group(1)
        guard_line = 'if (($env:SCCACHE_GHA_ENABLED -ne "true") -and (-not $hadCc -or -not $hadAwsLcSysCc)) {'
        self.assertIn("$env:RUSTC_WRAPPER = $sccacheExe", block)
        self.assertIn(guard_line, block)
        self.assertLess(block.index("$env:RUSTC_WRAPPER = $sccacheExe"), block.index(guard_line))
        guarded = block.split(guard_line, 1)[1]
        self.assertIn('$env:CC = "$sccacheToken $defaultCc"', guarded)
        self.assertIn('$env:AWS_LC_SYS_CC = "$sccacheToken $defaultCc"', guarded)


class SccacheGhaPruneAndWorkflowContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sccache_gha_uses_age_only_expiry_and_protects_sccache_tool_cache(self) -> None:
        mod = _load_prune_gha_module()
        self.assertEqual(
            mod.classify_cache_key("sccache/0/a/b/unit1"),
            ("sccache-gha", "sccache/"),
        )
        self.assertEqual(
            mod.classify_cache_key("sccache-gha-Linux-X64-tc1-obj1"),
            ("sccache-gha", "sccache-gha-Linux-X64"),
        )
        self.assertIsNone(mod.classify_cache_key("sccache-Linux-X64-0.21.0"))
        self.assertIsNone(mod.classify_cache_key("sccache-Windows-X64-0.21.0"))
        self.assertIsNone(mod.classify_cache_key("sccache-macOS-ARM64-0.21.0"))
        self.assertEqual(
            mod.classify_cache_key("ci-tools-Linux-X64-sccache-0.21.0-nextest-0.9.152-mold-3.0.0-deny-0.22.3"),
            ("ci-tools", "ci-tools-Linux-X64"),
        )

        def entry(cid: int, key: str, ts: str, size: int, *, ref: str = "refs/heads/main", accessed: str | None = None) -> dict[str, object]:
            return {
                "id": cid,
                "ref": ref,
                "key": key,
                "created_at": ts,
                "last_accessed_at": accessed or ts,
                "size_in_bytes": size,
            }

        mib = 1024 * 1024
        caches = [
            entry(8001, "sccache/unitA", "2026-12-20T01:00:00Z", 5 * mib, accessed="2026-12-20T01:00:00Z"),
            entry(8002, "sccache/unitB", "2026-12-20T02:00:00Z", 5 * mib, accessed="2026-12-20T02:00:00Z"),
            entry(8003, "sccache/unitC", "2026-12-21T01:00:00Z", 5 * mib, accessed="2026-12-21T01:00:00Z"),
            entry(8004, "sccache/unitOld", "2026-12-10T01:00:00Z", 5 * mib, accessed="2026-12-10T01:00:00Z"),
            entry(8005, "sccache-Linux-X64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8006, "sccache-Windows-X64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8007, "sccache-macOS-ARM64-0.21.0", "2026-11-20T00:00:00Z", 20 * mib),
            entry(8008, "sccache/pr-open-fresh", "2026-12-21T11:55:00Z", 5 * mib, ref="refs/pull/1887/merge"),
            entry(8009, "sccache/pr-merged", "2026-12-21T11:00:00Z", 5 * mib, ref="refs/pull/1885/merge"),
        ]

        caches_file = self.tmp_root / "caches.ndjson"
        caches_file.write_text("\n".join(json.dumps(c) for c in caches) + "\n", encoding="utf-8")
        deleted_log = self.tmp_root / "deleted.log"
        deleted_log.write_text("", encoding="utf-8")
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        gh_stub = bin_dir / "gh"
        gh_stub.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == *"DELETE"* ]]; then
  for arg in "$@"; do
    if [[ "$arg" == *"/actions/caches/"* ]]; then
      echo "${{arg##*/}}" >> "{deleted_log.as_posix()}"
    fi
  done
  exit 0
fi
if [[ "$*" == *"/pulls/"* ]]; then
  echo "open"
  exit 0
fi
cat "{caches_file.as_posix()}"
""",
            encoding="utf-8",
        )
        gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        # With --sccache-max-mib 10: 8004 expires by age, 8001 is evicted to fit 10 MiB (keeping 8002, 8003),
        # 8008 and 8009 are PR sccache/ entries deleted unconditionally, and tool caches 8005-8007 are protected.
        cmd_base = [sys.executable, str(PRUNE_SCRIPT), "--repo", "Ordinality-Labs/ordinality", "--ref", "refs/heads/main", "--keep", "1", "--delete-delay-ms", "0", "--now", "2026-12-21T12:00:00Z"]
        live = subprocess.run([*cmd_base, "--sccache-max-mib", "10"], env=env, capture_output=True, text=True, check=True)
        self.assertEqual(live.returncode, 0, live.stdout + live.stderr)
        deleted_ids = [line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(set(deleted_ids), {"8001", "8004", "8008", "8009"})
        # With --sccache-max-entries 1 and --sccache-max-mib 256: reused 8001 (if accessed later) is retained
        # ahead of never-reused 8002/8003, and tool caches 8005-8007 remain protected.
        caches[0]["last_accessed_at"] = "2026-12-20T05:00:00Z"
        caches_file.write_text("\n".join(json.dumps(c) for c in caches) + "\n", encoding="utf-8")
        deleted_log.write_text("", encoding="utf-8")
        cap = subprocess.run([*cmd_base, "--sccache-max-entries", "1"], env=env, capture_output=True, text=True, check=True)
        self.assertEqual(cap.returncode, 0, cap.stdout + cap.stderr)
        self.assertEqual({line.strip() for line in deleted_log.read_text(encoding="utf-8").splitlines() if line.strip()}, {"8002", "8003", "8004", "8008", "8009"})

    def test_check_workflow_enables_gha_sccache_and_single_pass_nextest_archive(self) -> None:
        text = read_check_workflow_suite_text(ROOT)
        export_count = text.count("uses: ./actions/export-gha-cache-env")
        self.assertGreaterEqual(export_count, 9)
        self.assertEqual(text.count("SCCACHE_GHA_ENABLED:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_RW_MODE:"), export_count)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_FROM:"), 0)
        self.assertEqual(text.count("SCCACHE_GHA_CACHE_TO:"), 0)
        expected_rw_expr = (
            "SCCACHE_GHA_RW_MODE: ${{ runner.environment == 'github-hosted' && "
            "((github.event_name == 'push' && github.ref == 'refs/heads/main' && 'READ_WRITE') || 'READ_ONLY') || '' }}"
        )
        self.assertEqual(text.count(expected_rw_expr), export_count)
        self.assertNotIn("runner.environment != 'github-hosted' && steps.sccache.outputs.enabled", text)
        self.assertEqual(text.count("run: sccache --show-stats"), export_count)
        self.assertEqual(export_count, 24)
        target_cached_jobs = {
            "linux_build": ("Restore target cache", "target_cache"), "linux_e5": ("Restore target cache", "target_cache"), "linux_cli_smoke": ("Restore target cache", "target_cache"),
            "linux_secondary": ("Restore target cache", "target_cache"),
            "linux_sign_action": ("Restore pqvcs-sign target cache", "sign_target_cache"),
            "linux_verify_proof_action": ("Restore verify-proof target cache", "verify_proof_target_cache"),
            "linux_verify_provenance_action": ("Restore verify-provenance target cache", "verify_provenance_target_cache"),
            "linux_sentry_sidecar": ("Restore sidecar target cache", "sidecar_target_cache"),
            "linux_ord_tui": ("Restore ord-tui target cache", "ord_tui_target_cache"),
            "linux_ord_mcp": ("Restore ord-mcp target cache", "ord_mcp_target_cache"),
            "linux_vscode_extension": ("Restore target cache", "target_cache"),
            "windows_build": ("Restore target cache", "target_cache"),
            "windows_e5": ("Restore target cache", "target_cache"),
            "windows_secondary_fault_build": ("Restore target cache", "target_cache"),
            "windows_secondary_no_default_build": ("Restore target cache", "target_cache"),
            "windows_sentry_sidecar": ("Restore sidecar target cache", "sidecar_target_cache"),
            "windows_pr_core_build": ("Restore target cache", "target_cache"),
            "windows_ord_tui": ("Restore ord-tui target cache", "ord_tui_target_cache"),
            "windows_vscode_extension": ("Restore target cache", "target_cache"),
            "macos_build": ("Restore target cache", "target_cache"),
            "macos_pr_core_build": ("Restore target cache", "target_cache"),
            "macos_secondary": ("Restore target cache", "target_cache"),
            "macos_ord_tui": ("Restore ord-tui target cache", "ord_tui_target_cache"),
            "macos_vscode_extension": ("Restore target cache", "target_cache"),
        }
        ui_standalone_guards = {
            "linux": "needs.scope.outputs.linux_rust != 'true'",
            "windows": "needs.windows_build.result != 'success' && needs.windows_pr_core_build.result != 'success'",
            "macos": "needs.macos_build.result != 'success' && needs.macos_pr_core_build.result != 'success'",
        }
        for job_name, (restore_name, cache_id) in target_cached_jobs.items():
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text, flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(job_match, f"missing job {job_name}")
            assert job_match is not None
            job_body = job_match.group(1)
            self.assertLess(
                job_body.index(f"- name: {restore_name}"),
                job_body.index("- name: Export GitHub Actions cache env"),
                f"{job_name} must restore target cache before export-gha-cache-env",
            )
            self.assertLess(
                job_body.index("- name: Export GitHub Actions cache env"),
                job_body.index("- name: Configure sccache"),
                f"{job_name} must export GHA cache env before Configure sccache",
            )
            if job_name == "windows_e5":
                expected_export_if = (
                    f"if: needs.windows_build.result != 'success' && ((inputs.windows_rust == 'true' && inputs.e5 == 'true') || steps.ord_cache.outputs.cache-hit != 'true') && "
                    f"runner.environment == 'github-hosted' && steps.{cache_id}.outputs.cache-matched-key == ''"
                )
                expected_sccache_if = (
                    f"if: needs.windows_build.result != 'success' && ((inputs.windows_rust == 'true' && inputs.e5 == 'true') || steps.ord_cache.outputs.cache-hit != 'true') && "
                    f"(runner.environment != 'github-hosted' || steps.{cache_id}.outputs.cache-matched-key == '')"
                )
            elif job_name in ("linux_verify_proof_action", "linux_verify_provenance_action"):
                expected_export_if = f"if: inputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted' && steps.{cache_id}.outputs.cache-matched-key == ''"
                expected_sccache_if = f"if: inputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true' && (runner.environment != 'github-hosted' || steps.{cache_id}.outputs.cache-matched-key == '')"
                mtime_step = "- name: Restore source mtimes from " + ("verify-proof" if job_name == "linux_verify_proof_action" else "verify-provenance") + " target cache"
                self.assertLess(job_body.index("- name: Configure sccache"), job_body.index(mtime_step), f"{job_name} must configure sccache before restoring source mtimes")
            elif job_name in ("linux_ord_tui", "linux_ord_mcp", "windows_ord_tui", "macos_ord_tui"):
                cold_ord_expr = f"({('inputs.linux_rust != \'true\'' if job_name.startswith('linux_') else ui_standalone_guards[job_name.split('_', 1)[0]])} && steps.ord_cache.outputs.cache-hit != 'true' && steps.target_cache.outputs.cache-matched-key == '')"
                expected_export_if = f"if: runner.environment == 'github-hosted' && (steps.{cache_id}.outputs.cache-matched-key == '' || {cold_ord_expr})"
                expected_sccache_if = f"if: runner.environment != 'github-hosted' || steps.{cache_id}.outputs.cache-matched-key == '' || {cold_ord_expr}"
                self.assertLess(job_body.index("- name: Restore source mtimes from target cache"), job_body.index(f"- name: {restore_name}"), f"{job_name} must restore sidecar target cache after restoring target cache mtimes")
                self.assertLess(job_body.index("- name: Configure sccache"), job_body.index("- name: Build ord CLI binary"), f"{job_name} must configure sccache before building ord CLI binary")
            elif job_name in ("linux_vscode_extension", "windows_vscode_extension", "macos_vscode_extension", "linux_e5", "linux_cli_smoke"):
                prefix = ("((needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.cli_smoke == 'true') || (needs.scope.outputs.linux_rust == 'true' && needs.scope.outputs.linux_test_packages != 'workspace' && !contains(format(',{0},', needs.scope.outputs.linux_test_packages), ',pqvcs-cli,')))" if job_name == "linux_cli_smoke" else ("inputs.linux_rust != 'true'" if job_name == "linux_vscode_extension" else ui_standalone_guards[job_name.split("_", 1)[0]]) + {"linux_e5": " && needs.scope.outputs.binary_replay == 'true'"}.get(job_name, "")) + " && steps.ord_cache.outputs.cache-hit != 'true'"
                expected_export_if = f"if: {prefix} && runner.environment == 'github-hosted' && steps.{cache_id}.outputs.cache-matched-key == ''"
                expected_sccache_if = f"if: {prefix} && (runner.environment != 'github-hosted' || steps.{cache_id}.outputs.cache-matched-key == '')"
            else:
                expected_export_if = f"if: runner.environment == 'github-hosted' && steps.{cache_id}.outputs.cache-matched-key == ''"
                expected_sccache_if = f"if: runner.environment != 'github-hosted' || steps.{cache_id}.outputs.cache-matched-key == ''"
            self.assertIn(
                expected_export_if,
                job_body,
                f"{job_name} must gate export-gha-cache-env on target cache miss",
            )
            self.assertIn(
                expected_sccache_if,
                job_body,
                f"{job_name} must skip Configure sccache on warm github-hosted target cache hit",
            )
        nightly_text = (ROOT / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8")
        tier4_match = re.search(r"^  tier4_rust:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", nightly_text, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(tier4_match, "missing job tier4_rust in nightly.yml")
        assert tier4_match is not None
        tier4_body = tier4_match.group(1)
        self.assertLess(tier4_body.index("- name: Restore target cache"), tier4_body.index("- name: Export GitHub Actions cache env"))
        self.assertLess(tier4_body.index("- name: Export GitHub Actions cache env"), tier4_body.index("- name: Configure sccache"))
        nightly_guard = "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key == ''"
        self.assertIn(f"- name: Export GitHub Actions cache env\n        {nightly_guard}", tier4_body)
        self.assertIn(f"- name: Configure sccache\n        id: sccache\n        {nightly_guard}", tier4_body)
        self.assertEqual(text.count('RUSTC_WRAPPER: ""'), 4)
        for static_job in ("linux_static", "windows_static"):
            job_match = re.search(
                rf"^  {re.escape(static_job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(job_match, f"missing job {static_job}")
            assert job_match is not None
            job_body = job_match.group(1)
            self.assertIn('RUSTC_WRAPPER: ""', job_body)
            for forbidden in (
                "Restore sccache cache",
                "Configure sccache",
                "uses: ./actions/export-gha-cache-env",
                "run: sccache --show-stats",
            ):
                self.assertNotIn(forbidden, job_body, f"{static_job} must not run {forbidden!r}")
        self.assertEqual(text.count("scripts/ci-scope-graph.py --repo-root . --lane-cache-hash"), 4)
        self.assertEqual(text.count("steps.lane_cache_key.outputs.manifest_hash"), 4)

        tools_action_text = (ROOT / "actions" / "setup-ci-tools" / "action.yml").read_text(encoding="utf-8")
        self.assertGreaterEqual(
            tools_action_text.count("Get-Command sccache -CommandType Application -ErrorAction SilentlyContinue"),
            1,
        )
        self.assertNotIn("& sccache --version", text)
        self.assertNotIn("& sccache --version", tools_action_text)

        check_sh = read_check_sh_text(CHECK_SH)
        self.assertNotIn("prune_nextest_archive.py", check_sh)
        self.assertIn(
            'cargo nextest archive --archive-file "$archive_file" --zstd-level "$nextest_zstd_level" --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )
        self.assertIn("ci_archive_target_args=(--tests)", check_sh)
        self.assertNotIn("load_ci_archive_target_args", check_sh)

    def test_lane_cache_hash_is_scoped_to_transitive_crate_closure(self) -> None:
        graph_mod = _load_ci_scope_graph_module()

        def run_hash(repo_dir: Path, lane: str) -> str:
            digest = graph_mod.compute_lane_cache_hash(repo_dir, lane)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            return digest

        self.assertEqual(run_hash(ROOT, "NoDefaultBackend"), run_hash(ROOT, "NoDefaultTests"))
        self.assertEqual(run_hash(ROOT, "FaultInjection"), run_hash(ROOT, "FaultTests"))
        self.assertEqual(run_hash(ROOT, "E5"), run_hash(ROOT, "e5"))
        for lane in ("NoDefaultBackend", "FaultInjection", "E5"):
            lane_inputs = graph_mod.collect_lane_cache_inputs(ROOT, lane)
            self.assertTrue(lane_inputs, f"expected non-empty cache inputs for {lane}")
            self.assertFalse(
                any(path.name == "build.rs" for path in lane_inputs),
                f"{lane} cache inputs must omit build.rs",
            )

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "lane_hash_ws"
            (ws / "crates").mkdir(parents=True)
            members = [
                "pqvcs-kernel", "pqvcs-sign", "pqvcs-cli-core", "pqvcs-cli-bridge-api",
                "pqvcs-cli-runtime",
                "pqvcs-cli-hosted", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli-engine",
                "pqvcs-cli-proof", "pqvcs-cli-rehearse", "pqvcs-cli-agent",
                "pqvcs-cli-inspect", "pqvcs-cli-mutate", "pqvcs-cli", "pqvcs-keystore",
                "pqvcs-e5-test-adapter", "pqvcs-server-admission",
                "pqvcs-server-concealment", "pqvcs-server-foundation", "pqvcs-server-governance",
                "pqvcs-server-hosted", "pqvcs-server-hosted-lifecycle", "pqvcs-server-hosted-ops",
                "pqvcs-server-hosted-runtime", "pqvcs-server-identity", "pqvcs-server-ops",
                "pqvcs-server-ops-core", "pqvcs-server-ops-workflows", "pqvcs-server-proofs",
                "pqvcs-server-proofs-aux", "pqvcs-server-proofs-change", "pqvcs-server-proofs-core",
                "pqvcs-server-proofs-custody", "pqvcs-server-proofs-witness",
                "pqvcs-server-qualification", "pqvcs-m8-production-service",
                "pqvcs-hosted-service", "pqvcs-unrelated",
            ]
            members_toml = ", ".join(f'"crates/{m}"' for m in members)
            (ws / "Cargo.toml").write_text(
                f'[workspace]\nresolver = "2"\nmembers = [{members_toml}]\n', encoding="utf-8"
            )
            (ws / "Cargo.lock").write_text("# lock v1\n", encoding="utf-8")
            (ws / ".cargo").mkdir(parents=True)
            (ws / ".cargo" / "config.toml").write_text("[build]\n", encoding="utf-8")
            for m in members:
                crate_dir = ws / "crates" / m
                (crate_dir / "src").mkdir(parents=True)
                (crate_dir / "tests").mkdir(parents=True)
                deps = '\n[dependencies]\npqvcs-kernel = { path = "../pqvcs-kernel" }\n' if m == "pqvcs-cli" else ""
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{m}"\nversion = "0.1.0"\nedition = "2021"\n{deps}', encoding="utf-8"
                )
                (crate_dir / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")
                (crate_dir / "tests" / "it.rs").write_text("#[test] fn t() {}\n", encoding="utf-8")
                if m in {"pqvcs-kernel", "pqvcs-sign", "pqvcs-e5-test-adapter", "pqvcs-unrelated"}:
                    (crate_dir / "build.rs").write_text("fn main() {}\n", encoding="utf-8")

            base_fault = run_hash(ws, "FaultInjection")
            base_fault_tests = run_hash(ws, "FaultTests")
            base_no_default = run_hash(ws, "NoDefaultBackend")
            base_no_default_tests = run_hash(ws, "NoDefaultTests")
            base_e5 = run_hash(ws, "E5")
            self.assertEqual(base_fault, base_fault_tests)
            self.assertEqual(base_no_default, base_no_default_tests)

            cli_res = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ws), "--lane-cache-hash", "FaultInjection"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(cli_res.stdout.strip(), base_fault)

            # General .rs source and test edits must leave all secondary lane hashes unchanged.
            for crate in ("pqvcs-unrelated", "pqvcs-kernel", "pqvcs-cli", "pqvcs-sign", "pqvcs-e5-test-adapter"):
                (ws / "crates" / crate / "src" / "lib.rs").write_text(
                    "pub fn v() -> u32 { 2 }\n", encoding="utf-8"
                )
                (ws / "crates" / crate / "tests" / "it.rs").write_text(
                    "#[test] fn t2() {}\n", encoding="utf-8"
                )
            for lane_name, expected in (
                ("FaultInjection", base_fault),
                ("FaultTests", base_fault_tests),
                ("NoDefaultBackend", base_no_default),
                ("NoDefaultTests", base_no_default_tests),
                ("E5", base_e5),
            ):
                self.assertEqual(run_hash(ws, lane_name), expected)

            # Unrelated crate manifest and build.rs edits must not invalidate any secondary lane.
            (ws / "crates" / "pqvcs-unrelated" / "Cargo.toml").write_text(
                '[package]\nname = "pqvcs-unrelated"\nversion = "0.2.0"\nedition = "2021"\n', encoding="utf-8"
            )
            (ws / "crates" / "pqvcs-unrelated" / "build.rs").write_text(
                'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n', encoding="utf-8"
            )
            self.assertEqual(run_hash(ws, "FaultInjection"), base_fault)
            self.assertEqual(run_hash(ws, "NoDefaultBackend"), base_no_default)
            self.assertEqual(run_hash(ws, "E5"), base_e5)

            # In-closure manifest edit in NoDefault-only crate rotates NoDefault only.
            (ws / "crates" / "pqvcs-sign" / "Cargo.toml").write_text(
                '[package]\nname = "pqvcs-sign"\nversion = "0.2.0"\nedition = "2021"\n', encoding="utf-8"
            )
            after_sign_manifest_no_default = run_hash(ws, "NoDefaultBackend")
            self.assertNotEqual(after_sign_manifest_no_default, base_no_default)
            self.assertEqual(run_hash(ws, "FaultInjection"), base_fault)
            self.assertEqual(run_hash(ws, "E5"), base_e5)

            # In-closure build.rs edits must leave all secondary lane hashes unchanged.
            for crate, body in (
                ("pqvcs-kernel", 'fn main() { println!("cargo:rustc-cfg=updated"); }\n'),
                ("pqvcs-sign", 'fn main() { println!("cargo:rustc-cfg=sign"); }\n'),
                ("pqvcs-e5-test-adapter", 'fn main() { println!("cargo:rustc-cfg=e5"); }\n'),
            ):
                (ws / "crates" / crate / "build.rs").write_text(body, encoding="utf-8")
            self.assertEqual(run_hash(ws, "FaultInjection"), base_fault)
            self.assertEqual(run_hash(ws, "FaultTests"), base_fault_tests)
            self.assertEqual(run_hash(ws, "NoDefaultBackend"), after_sign_manifest_no_default)
            self.assertEqual(run_hash(ws, "NoDefaultTests"), after_sign_manifest_no_default)
            self.assertEqual(run_hash(ws, "E5"), base_e5)

            # In-closure manifest edit in transitive dependency (pqvcs-kernel) rotates Fault and NoDefault, not E5.
            (ws / "crates" / "pqvcs-kernel" / "Cargo.toml").write_text(
                '[package]\nname = "pqvcs-kernel"\nversion = "0.2.0"\nedition = "2021"\n', encoding="utf-8"
            )
            after_kernel_manifest_fault = run_hash(ws, "FaultInjection")
            after_kernel_manifest_no_default = run_hash(ws, "NoDefaultBackend")
            self.assertNotEqual(after_kernel_manifest_fault, base_fault)
            self.assertNotEqual(after_kernel_manifest_no_default, after_sign_manifest_no_default)
            self.assertEqual(run_hash(ws, "E5"), base_e5)

            # In-closure manifest edit in E5-only crate rotates E5 only.
            (ws / "crates" / "pqvcs-e5-test-adapter" / "Cargo.toml").write_text(
                '[package]\nname = "pqvcs-e5-test-adapter"\nversion = "0.2.0"\nedition = "2021"\n', encoding="utf-8"
            )
            after_e5_manifest = run_hash(ws, "E5")
            self.assertNotEqual(after_e5_manifest, base_e5)
            self.assertEqual(run_hash(ws, "FaultInjection"), after_kernel_manifest_fault)
            self.assertEqual(run_hash(ws, "NoDefaultBackend"), after_kernel_manifest_no_default)

            # Workspace Cargo.toml, Cargo.lock, and .cargo/config.toml edits rotate all lanes.
            (ws / "Cargo.lock").write_text("# lock v2\n", encoding="utf-8")
            after_lock_fault = run_hash(ws, "FaultInjection")
            after_lock_e5 = run_hash(ws, "E5")
            self.assertNotEqual(after_lock_fault, after_kernel_manifest_fault)
            self.assertNotEqual(after_lock_e5, after_e5_manifest)

            (ws / ".cargo" / "config.toml").write_text("[build]\njobs = 4\n", encoding="utf-8")
            after_cfg_fault = run_hash(ws, "FaultInjection")
            self.assertNotEqual(after_cfg_fault, after_lock_fault)

            (ws / "Cargo.toml").write_text(
                f'[workspace]\nresolver = "2"\nmembers = [{members_toml}]\n# updated\n', encoding="utf-8"
            )
            self.assertNotEqual(run_hash(ws, "FaultInjection"), after_cfg_fault)

    def test_check_workflow_gates_tool_npm_and_sidecar_cache_saves_to_main(self) -> None:
        text = read_check_workflow_suite_text(ROOT)
        cache_sha = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
        main_guard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"

        # Verify no combined actions/cache or setup-node cache: npm remains for in-scope caches.
        self.assertNotIn("cache: npm", text)
        for step_match in re.finditer(
            r"^      - name: ([^\n]+)\n((?:        [^\n]*\n)+)",
            text,
            flags=re.MULTILINE,
        ):
            step_name, step_body = step_match.group(1), step_match.group(2)
            if f"uses: actions/cache@{cache_sha}" in step_body:
                for forbidden_prefix in (
                    "playwright-chromium-",
                    "playwright-venv-",
                    "cargo-nextest-",
                    "sccache-",
                    "mold-",
                    "cargo-deny-",
                    "node-cache-",
                    "sentry-sidecar-",
                    "ord-replay-",
                ):
                    self.assertNotIn(
                        forbidden_prefix,
                        step_body,
                        f"combined actions/cache step {step_name!r} must be split into restore + main-only save",
                    )

        expected_pairs = [
            ("linux_prototype_browser", "Restore Playwright virtual environment cache", "Save Playwright virtual environment cache", "playwright_venv_cache"),
            ("linux_prototype_browser", "Restore Playwright Chromium browser binaries cache", "Save Playwright Chromium browser binaries cache", "playwright_cache"),
            ("linux_pulumi", "Restore npm cache", "Save npm cache", "npm_cache"),
            ("macos_shard", "Restore Homebrew Bash 4+ cache", "Save Homebrew Bash 4+ cache", "homebrew_bash_cache"),
            ("linux_sentry_sidecar", "Restore sidecar target cache", "Save sidecar target cache", "sidecar_target_cache"),
            ("windows_sentry_sidecar", "Restore sidecar target cache", "Save sidecar target cache", "sidecar_target_cache"),
        ]

        # Verify zero standalone per-tool cache restore/save steps remain in check.yml.
        for obsolete_step in (
            "Restore sccache cache",
            "Save sccache cache",
            "Restore mold cache",
            "Save mold cache",
            "Restore cargo-nextest cache",
            "Save cargo-nextest cache",
            "Restore cargo-deny cache",
            "Save cargo-deny cache",
        ):
            self.assertNotIn(obsolete_step, text, f"obsolete inline step {obsolete_step!r} must use ./actions/setup-ci-tools")

        # Verify single-writer save contract for ./actions/setup-ci-tools.
        writers: set[str] = set()
        for job_match in re.finditer(
            r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            text,
            flags=re.MULTILINE | re.DOTALL,
        ):
            job_name, job_body = job_match.group(1), job_match.group(2)
            for step_match in re.finditer(
                r"^      - name: Setup CI tools\n((?:        [^\n]*\n)+)",
                job_body,
                flags=re.MULTILINE,
            ):
                step_body = step_match.group(1)
                self.assertIn("uses: ./actions/setup-ci-tools", step_body)
                if "save:" in step_body:
                    self.assertIn(f"save: ${{{{ {main_guard} }}}}", step_body)
                    writers.add(job_name)
        self.assertEqual(writers, {"linux_build", "windows_build", "macos_build"})

        tools_action_text = (ROOT / "actions" / "setup-ci-tools" / "action.yml").read_text(encoding="utf-8")
        self.assertIn('default: "false"', tools_action_text)
        self.assertIn(f"uses: actions/cache/restore@{cache_sha}", tools_action_text)
        self.assertIn(f"uses: actions/cache/save@{cache_sha}", tools_action_text)
        self.assertIn("inputs.save == 'true'", tools_action_text)
        self.assertIn("continue-on-error: true", tools_action_text)

        for job_name, restore_name, save_name, step_id in expected_pairs:
            with self.subTest(job=job_name, cache_step=save_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name}")
                assert job_match is not None
                job_body = job_match.group(1)
                restore_match = re.search(
                    rf"^      - name: {re.escape(restore_name)}\n((?:        [^\n]*\n)+)",
                    job_body,
                    flags=re.MULTILINE,
                )
                save_match = re.search(
                    rf"^      - name: {re.escape(save_name)}\n((?:        [^\n]*\n)+)",
                    job_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(restore_match, f"{job_name} missing {restore_name}")
                self.assertIsNotNone(save_match, f"{job_name} missing {save_name}")
                assert restore_match is not None and save_match is not None
                self.assertIn(f"id: {step_id}", restore_match.group(1))
                self.assertIn(f"uses: actions/cache/restore@{cache_sha}", restore_match.group(1))
                save_body = save_match.group(1)
                self.assertIn(f"uses: actions/cache/save@{cache_sha}", save_body)
                self.assertIn(main_guard, save_body)
                if job_name == "macos_shard":
                    self.assertIn("matrix.shard == 4", restore_match.group(1))
                    self.assertIn("matrix.shard == 4", save_body)
                self.assertIn(f"steps.{step_id}.outputs.cache-hit != 'true'", save_body)
                self.assertIn("continue-on-error: true", save_body)
                self.assertIn(f"key: ${{{{ steps.{step_id}.outputs.cache-primary-key }}}}", save_body)

        mod = _load_prune_gha_module()
        for family in ("sentry-sidecar", "cargo-registry-packed", "aws-lc-prefix"):
            self.assertIn(family, mod.FAMILY_ORDER)
            self.assertNotIn(family, mod.AGE_ONLY_FAMILIES)

    def test_macos_clippy_omits_sccache_lifecycle_steps(self) -> None:
        text = read_check_workflow_suite_text(ROOT)
        job_match = re.search(
            r"^  macos_clippy:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing job macos_clippy")
        assert job_match is not None
        job_body = job_match.group(1)
        for forbidden in (
            "actions/setup-ci-tools",
            "Restore sccache cache",
            "actions/export-gha-cache-env",
            "scripts/sccache-probe.sh",
            "sccache --show-stats",
        ):
            self.assertNotIn(forbidden, job_body)

    def test_buildkit_gha_caches_are_age_bounded_not_keep_truncated(self) -> None:
        mod = _load_prune_gha_module()
        self.assertEqual(mod.DEFAULT_BUILDKIT_MAX_MIB, 0)
        self.assertIn("buildkit-gha", mod.FAMILY_ORDER)
        self.assertIn("buildkit-gha", mod.AGE_ONLY_FAMILIES)
        digest = "a" * 64
        for key in (
            "buildkit-blob-sha256:abcdef0123456789",
            "buildkit-index-appliance-container-main",
            "buildkit-v1-appliance-container",
            f"sha256:{digest}",
            f"blob-1-sha256:{digest}",
            f"appliance-container-sha256:{digest}",
        ):
            self.assertEqual(mod.classify_cache_key(key), ("buildkit-gha", "buildkit-"))
        self.assertIsNone(mod.classify_cache_key("buildkit-"))
        self.assertEqual(
            mod.classify_cache_key("index-appliance-container-f921bd05#4"),
            ("buildkit-index", "index-appliance-container"),
        )

        caches = [
            {"id": 7001, "ref": "refs/heads/main", "key": "buildkit-blob-sha256:fresh1", "created_at": "2026-12-25T00:00:00Z", "last_accessed_at": "2026-12-26T00:00:00Z", "size_in_bytes": 50_000_000},
            {"id": 7002, "ref": "refs/heads/main", "key": f"sha256:{digest}", "created_at": "2026-12-25T01:00:00Z", "last_accessed_at": "2026-12-26T00:00:00Z", "size_in_bytes": 60_000_000},
            {"id": 7003, "ref": "refs/heads/main", "key": "buildkit-blob-sha256:stale", "created_at": "2026-12-18T00:00:00Z", "last_accessed_at": "2026-12-19T00:00:00Z", "size_in_bytes": 40_000_000},
            {"id": 7004, "ref": "refs/pull/999/merge", "key": "buildkit-blob-sha256:closed-pr", "created_at": "2026-12-26T00:00:00Z", "last_accessed_at": "2026-12-26T00:00:00Z", "size_in_bytes": 30_000_000},
        ]
        plan_kwargs = {
            "target_ref": "refs/heads/main",
            "keep": 1,
            "main_max_age_days": 5,
            "pr_states": {999: "closed"},
            "now": mod.parse_iso_timestamp("2026-12-26T12:00:00Z"),
        }
        default_plan = mod.plan_cache_pruning(caches, **plan_kwargs)
        self.assertEqual(default_plan.kept, [])
        self.assertEqual({a.entry["id"] for a in default_plan.to_delete}, {7001, 7002, 7003, 7004})
        self.assertEqual({a.entry["id"] for a in default_plan.to_delete if a.family == "buildkit-gha"}, {7001, 7002, 7003})
        self.assertEqual({a.entry["id"] for a in default_plan.to_delete if a.family == "stale-pr"}, {7004})

        plan = mod.plan_cache_pruning(caches, buildkit_max_mib=1024, **plan_kwargs)
        self.assertEqual({e["id"] for e in plan.kept}, {7001, 7002})
        self.assertEqual({a.entry["id"] for a in plan.to_delete}, {7003, 7004})
        self.assertEqual({a.entry["id"] for a in plan.to_delete if a.family == "buildkit-gha"}, {7003})
        self.assertEqual({a.entry["id"] for a in plan.to_delete if a.family == "stale-pr"}, {7004})

        # All pruner workflow callers purge retired BuildKit caches on main with --buildkit-max-mib 0.
        for workflow_path, expected_cmd in (
            (
                CHECK_WORKFLOW,
                'python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --expected-head "$EXPECTED_HEAD" --buildkit-max-mib 0',
            ),
            (
                CHECK_WORKFLOW,
                "python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run --buildkit-max-mib 0",
            ),
            (
                ROOT / ".github" / "workflows" / "codeql.yml",
                'python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --expected-head "$EXPECTED_HEAD" --buildkit-max-mib 0',
            ),
            (
                ROOT / ".github" / "workflows" / "bencher.yml",
                'python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --expected-head "$EXPECTED_HEAD" --buildkit-max-mib 0',
            ),
        ):
            self.assertIn(expected_cmd, workflow_path.read_text(encoding="utf-8"))

    def test_binary_closure_hash_is_scoped_to_non_dev_closure_and_fails_closed(self) -> None:
        graph_mod = _load_ci_scope_graph_module()
        real_hash = graph_mod.compute_binary_closure_hash(ROOT, "pqvcs-cli")
        self.assertRegex(real_hash, r"^[0-9a-f]{64}$")
        member_dir_to_pkg, closures = graph_mod.load_workspace_closures(
            ROOT, roots=("pqvcs-cli",), include_root_dev=False
        )
        closure_pkgs = closures["custom"][0] | closures["custom"][1]
        self.assertEqual(len(closure_pkgs), 24)
        self.assertLess(len(closure_pkgs), len(member_dir_to_pkg))

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "bin_hash_ws"
            (ws / "crates").mkdir(parents=True)
            members = ["pqvcs-cli", "pqvcs-dep", "pqvcs-dev-only", "pqvcs-unrelated", "pqvcs-server-hosted-lifecycle"]
            members_toml = ", ".join(f'"crates/{m}"' for m in members)
            (ws / "Cargo.toml").write_text(f'[workspace]\nresolver = "2"\nmembers = [{members_toml}]\n', encoding="utf-8")
            (ws / "Cargo.lock").write_text("# lock v1\n", encoding="utf-8")
            (ws / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.100.1"\n', encoding="utf-8")
            (ws / ".cargo").mkdir()
            (ws / ".cargo" / "config.toml").write_text("[build]\n", encoding="utf-8")
            (ws / "docs" / "m4").mkdir(parents=True)
            (ws / "docs" / "m4" / "operations-guide.md").write_text("v1\n", encoding="utf-8")
            for m in members:
                crate_dir = ws / "crates" / m
                (crate_dir / "src").mkdir(parents=True)
                extra = ""
                if m == "pqvcs-cli":
                    extra = (
                        '\n[dependencies]\npqvcs-dep = { path = "../pqvcs-dep" }\n'
                        '[dev-dependencies]\npqvcs-dev-only = { path = "../pqvcs-dev-only" }\n'
                    )
                (crate_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{m}"\nversion = "0.1.0"\nedition = "2021"\n{extra}', encoding="utf-8"
                )
                (crate_dir / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")

            base = graph_mod.compute_binary_closure_hash(ws, "pqvcs-cli")
            self.assertRegex(base, r"^[0-9a-f]{64}$")
            cli_ws = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ws), "--binary-closure-hash", "pqvcs-cli"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(cli_ws.stdout.strip(), base)

            # Unrelated crate, dev-only dep, and out-of-closure embedded fixture must not change hash.
            (ws / "crates" / "pqvcs-unrelated" / "src" / "lib.rs").write_text("pub fn v() -> u32 { 2 }\n", encoding="utf-8")
            (ws / "crates" / "pqvcs-dev-only" / "src" / "lib.rs").write_text("pub fn v() -> u32 { 2 }\n", encoding="utf-8")
            (ws / "docs" / "m4" / "operations-guide.md").write_text("v2\n", encoding="utf-8")
            self.assertEqual(graph_mod.compute_binary_closure_hash(ws, "pqvcs-cli"), base)

            # In-closure embedded fixture changes hash for its owning crate.
            lifecycle_base = graph_mod.compute_binary_closure_hash(ws, "pqvcs-server-hosted-lifecycle")
            (ws / "docs" / "m4" / "operations-guide.md").write_text("v3\n", encoding="utf-8")
            self.assertNotEqual(graph_mod.compute_binary_closure_hash(ws, "pqvcs-server-hosted-lifecycle"), lifecycle_base)

            # In-closure source and global files rotate the hash.
            (ws / "crates" / "pqvcs-dep" / "src" / "lib.rs").write_text("pub fn v() -> u32 { 3 }\n", encoding="utf-8")
            after_dep = graph_mod.compute_binary_closure_hash(ws, "pqvcs-cli")
            self.assertNotEqual(after_dep, base)
            (ws / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n', encoding="utf-8")
            self.assertNotEqual(graph_mod.compute_binary_closure_hash(ws, "pqvcs-cli"), after_dep)

            # Fail closed on unknown crate or corrupt manifest.
            with self.assertRaises(ValueError):
                graph_mod.compute_binary_closure_hash(ws, "nonexistent-crate")
            (ws / "crates" / "pqvcs-dep" / "Cargo.toml").write_text("not = [valid toml\n", encoding="utf-8")
            bad_cli = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ws), "--binary-closure-hash", "pqvcs-cli"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(bad_cli.returncode, 0)

    def test_check_workflow_ord_replay_main_population_and_restore_only_consumers(self) -> None:
        text = read_check_workflow_suite_text(ROOT)
        cache_sha = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
        main_guard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        self.assertEqual(text.count("scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli"), 15)
        for job_name in (
            "linux_build", "linux_e5", "linux_cli_smoke", "linux_verify_proof_action", "linux_verify_provenance_action", "linux_ord_tui", "linux_ord_mcp", "linux_vscode_extension",
            "windows_build", "windows_e5", "windows_ord_tui", "windows_vscode_extension",
            "macos_build", "macos_ord_tui", "macos_vscode_extension",
        ):
            with self.subTest(job=job_name):
                match = re.search(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(match, f"missing job {job_name}"); assert match is not None
                body = match.group(1)
                self.assertNotIn(f"uses: actions/cache@{cache_sha}", body)
                self.assertIn("scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli", body)
                self.assertIn(f"uses: actions/cache/restore@{cache_sha}", body)
                if job_name in ("linux_verify_proof_action", "linux_verify_provenance_action"):
                    self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", body); continue
                self.assertIn(f"uses: actions/cache/save@{cache_sha}", body)
                save_match = re.search(r"^      - name: Save ord binary cache[^\n]*\n((?:        [^\n]*\n)+)", body, flags=re.MULTILINE)
                self.assertIsNotNone(save_match, f"missing Save ord binary cache step in {job_name}"); assert save_match is not None
                save_body = save_match.group(1)
                self.assertIn(main_guard, save_body); self.assertIn("continue-on-error: true", save_body)
                expected_bin_path = "path: target/debug/ord.exe" if job_name.startswith("windows_") else "path: target/debug/ord"
                self.assertIn(expected_bin_path, save_body)

    def test_macos_target_cache_restores_use_macosbuild_prefix(self) -> None:
        """All restore-only macOS target caches must use macos_build's rust-target-macosbuild- prefix."""
        text = read_check_workflow_suite_text(ROOT)
        macos_jobs: dict[str, str] = {}
        for job_match in re.finditer(r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, flags=re.M | re.S):
            job_name, job_body = job_match.group(1), job_match.group(2)
            runs_on = re.search(r"^\s+runs-on:\s*(.+)$", job_body, flags=re.M)
            if runs_on and "macos" in runs_on.group(1).lower():
                macos_jobs[job_name] = job_body

        def _restore_keys(body: str) -> list[str]:
            step = re.search(r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)", body, flags=re.M | re.S)
            return re.findall(r"rust-target-[^\s]+", step.group(1)) if step else []
        self.assertIn("macos_build", macos_jobs)
        build_keys = _restore_keys(macos_jobs["macos_build"])
        self.assertEqual(len(build_keys), 9, "macos_build must define primary key + 8 restore-keys")
        self.assertTrue(all(k.startswith("rust-target-macosbuild-") for k in build_keys))
        self.assertIn("- name: Save target cache", macos_jobs["macos_build"])
        restore_only_consumers: set[str] = set()
        for job_name, job_body in macos_jobs.items():
            keys = _restore_keys(job_body)
            if not keys: continue
            with self.subTest(job=job_name):
                self.assertFalse(any(k.startswith("rust-target-build-") for k in keys), f"{job_name} uses nonexistent rust-target-build-")
                if "- name: Save target cache" not in job_body:
                    restore_only_consumers.add(job_name); self.assertEqual(keys, build_keys, f"{job_name} keys must match macos_build rust-target-macosbuild- keys")
        self.assertEqual(restore_only_consumers, {"macos_pr_core_build", "macos_ord_tui", "macos_vscode_extension"})


if __name__ == "__main__":
    unittest.main()
