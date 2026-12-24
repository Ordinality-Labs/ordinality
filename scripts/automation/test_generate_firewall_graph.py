#!/usr/bin/env python3
"""Unit tests for scripts/generate-firewall-graph.py and CI build overlap."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate-firewall-graph.py"

SPEC = importlib.util.spec_from_file_location("generate_firewall_graph", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def _completed(
    cmd: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _extract_tree_scope_and_pkg(cmd: list[str]) -> tuple[str, str]:
    scope = "workspace" if "--workspace" in cmd else "interim"
    pkg_idx = cmd.index("-i") + 1
    return scope, cmd[pkg_idx]


class GenerateFirewallGraphTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo_root = Path(self.tmp.name) / "repo"
        self.repo_root.mkdir()
        self.lock_bytes = b'version = 4\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n'
        (self.repo_root / "Cargo.lock").write_bytes(self.lock_bytes)
        self.expected_lock_sha = hashlib.sha256(self.lock_bytes).hexdigest()

    def test_parallel_out_of_order_completion_preserves_deterministic_json(self) -> None:
        total_queries = 1 + len(MOD.TREE_SCOPES) * len(MOD.TREE_PACKAGES)
        barrier = threading.Barrier(total_queries, timeout=5.0)
        lock = threading.Lock()
        active = 0
        peak_active = 0
        completion_order: list[str] = []

        # Reverse delays so interim/pqvcs-wire finishes first and metadata finishes last.
        delays: dict[str, float] = {
            "interim:pqvcs-wire": 0.00,
            "interim:rand@0.10.4": 0.02,
            "interim:syn@3.0.10": 0.04,
            "workspace:pqvcs-wire": 0.06,
            "workspace:rand@0.10.4": 0.08,
            "workspace:syn@3.0.10": 0.10,
            "metadata": 0.12,
        }
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal active, peak_active
            with lock:
                active += 1
                peak_active = max(peak_active, active)
            try:
                barrier.wait()
                if cmd[1] == "metadata":
                    key = "metadata"
                    time.sleep(delays[key])
                    with lock:
                        completion_order.append(key)
                    return _completed(cmd, stdout=metadata_payload)

                scope, pkg = _extract_tree_scope_and_pkg(cmd)
                key = f"{scope}:{pkg}"
                time.sleep(delays[key])
                with lock:
                    completion_order.append(key)
                stdout = f"zeta\n{scope}-{pkg}\nalpha\n{scope}-{pkg}\n"
                return _completed(cmd, stdout=stdout)
            finally:
                with lock:
                    active -= 1

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            bundle_a = MOD.generate_bundle(self.repo_root, [])
            completion_order.clear()
            bundle_b = MOD.generate_bundle(self.repo_root, [])

        self.assertEqual(peak_active, total_queries)
        self.assertEqual(list(bundle_a.keys()), [
            "schema_version",
            "cargo_lock_sha256",
            "workspace_root",
            "metadata_json",
            "tree_features",
        ])
        tree_features = bundle_a["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(list(tree_features.keys()), list(MOD.TREE_SCOPES.keys()))
        for scope_name in MOD.TREE_SCOPES:
            self.assertEqual(
                list(tree_features[scope_name].keys()),
                list(MOD.TREE_PACKAGES),
            )
            for pkg in MOD.TREE_PACKAGES:
                self.assertEqual(
                    tree_features[scope_name][pkg],
                    sorted({"alpha", f"{scope_name}-{pkg}", "zeta"}),
                )

        serialized_a = json.dumps(bundle_a, separators=(",", ":"))
        serialized_b = json.dumps(bundle_b, separators=(",", ":"))
        self.assertEqual(serialized_a, serialized_b)
        self.assertEqual(bundle_a["cargo_lock_sha256"], self.expected_lock_sha)

    def test_locked_online_fallback_propagates_and_preserves_cargo_args(self) -> None:
        recorded_cmds: list[list[str]] = []
        lock = threading.Lock()
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            with lock:
                recorded_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope, pkg = _extract_tree_scope_and_pkg(cmd)
            if scope == "interim" and pkg == "rand@0.10.4" and "--offline" in cmd:
                return _completed(cmd, returncode=101, stderr="offline cache miss")
            return _completed(cmd, stdout="default\nstd\n")

        stderr_buf = io.StringIO()
        cargo_args = ["--config", "net.git-fetch-with-cli=true"]
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                bundle = MOD.generate_bundle(self.repo_root, cargo_args)

        tree_features = bundle["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(tree_features["interim"]["rand@0.10.4"], ["default", "std"])
        self.assertIn("retrying locked online", stderr_buf.getvalue())

        online_retries = [
            cmd for cmd in recorded_cmds if "tree" in cmd and "--offline" not in cmd
        ]
        self.assertEqual(len(online_retries), 1)
        retry_cmd = online_retries[0]
        self.assertIn("--locked", retry_cmd)
        self.assertIn("--config", retry_cmd)
        self.assertIn("net.git-fetch-with-cli=true", retry_cmd)

    def test_run_cargo_raises_structured_error_instead_of_system_exit(self) -> None:
        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            return _completed(cmd, returncode=101, stderr="locked failure detail")

        stderr_buf = io.StringIO()
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                with self.assertRaises(MOD.CargoCommandError) as ctx:
                    MOD.run_cargo(
                        self.repo_root,
                        [],
                        ["metadata", "--format-version", "1", "--locked", "--offline"],
                    )

        self.assertEqual(ctx.exception.returncode, 101)
        self.assertIn("locked failure detail", ctx.exception.stderr)
        self.assertNotIn("--offline", ctx.exception.cmd)

        # Also verify allow_online_fallback=False does not retry.
        calls = 0

        def fake_no_fallback(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            return _completed(cmd, returncode=2, stderr="direct failure")

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_no_fallback):
            with self.assertRaises(MOD.CargoCommandError) as no_fb_ctx:
                MOD.run_cargo(
                    self.repo_root,
                    [],
                    ["tree", "--locked", "--offline"],
                    allow_online_fallback=False,
                )
        self.assertEqual(calls, 1)
        self.assertEqual(no_fb_ctx.exception.returncode, 2)

    def test_generate_bundle_reports_stderr_and_exits_nonzero_on_worker_failure(self) -> None:
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope, pkg = _extract_tree_scope_and_pkg(cmd)
            if scope == "workspace" and pkg == "pqvcs-wire":
                return _completed(cmd, returncode=101, stderr="simulated tree failure")
            return _completed(cmd, stdout="default\n")

        stderr_buf = io.StringIO()
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                with self.assertRaises(SystemExit) as ctx:
                    MOD.generate_bundle(self.repo_root, [])

        self.assertEqual(ctx.exception.code, 101)
        err_text = stderr_buf.getvalue()
        self.assertIn("generate-firewall-graph: command failed (101):", err_text)
        self.assertIn("simulated tree failure", err_text)

    def test_main_writes_bundle_atomically_and_forwards_cargo_args(self) -> None:
        out_path = self.repo_root / "out" / "firewall-graph.json"
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})
        seen_cmds: list[list[str]] = []
        lock = threading.Lock()

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            with lock:
                seen_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            return _completed(cmd, stdout="default\n")

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(
                [
                    "--output",
                    str(out_path),
                    "--repo-root",
                    str(self.repo_root),
                    "--cargo-arg=--config",
                    '--cargo-arg=build.rustc-wrapper=""',
                ]
            )

        self.assertEqual(rc, 0)
        self.assertTrue(out_path.is_file())
        raw = out_path.read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("\n"))
        parsed = json.loads(raw)
        self.assertEqual(parsed["schema_version"], MOD.SCHEMA_VERSION)
        self.assertEqual(parsed["cargo_lock_sha256"], self.expected_lock_sha)
        self.assertEqual(list(out_path.parent.glob("*.tmp.*")), [])
        self.assertEqual(len(seen_cmds), 1 + len(MOD.TREE_SCOPES) * len(MOD.TREE_PACKAGES))
        for cmd in seen_cmds:
            self.assertIn("--config", cmd)
            self.assertIn('build.rustc-wrapper=""', cmd)


if __name__ == "__main__":
    unittest.main()
