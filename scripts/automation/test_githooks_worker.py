"""scripts/check.sh worker manifest and fail-closed tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import site
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if not __package__:
    site.addsitedir(str(Path(__file__).resolve().parents[2]))

from scripts import ci_scope_graph as _ci_scope_graph
from scripts.automation import githooks_test_support as support
from scripts.automation.githooks_posix_shim import warm_python_dispatch_sh_snippet
from scripts.automation.githooks_warm_python import get_warm_python_dispatcher
from scripts.automation.githooks_test_support import (
    GitHooksTestBase,
    ROOT,
    ZERO_OID,
    assert_shared_deps_metadata,
    cargo_stub_script,
    git,
    link_tool,
    resolve_preinstalled_rustup_toolchain,
    shell_path,
    write_executable,
    write_text,
)
from scripts.ci_scope_graph_cache import (
    CI_SCOPE_GRAPH_CACHE_ENV,
    serialize_workspace_graph,
)
from scripts.ci_scope_helper import (
    WorkerPlanTcpHelper as _WorkerPlanTcpHelper,
    format_worker_plan_stdout as _format_worker_plan_stdout,
)


class CheckShWorkerHooksTest(GitHooksTestBase):
    @classmethod
    def _init_cargo_metadata_cache(cls) -> None:
        shared_metadata = os.environ.get("ORD_AUTOMATION_CARGO_METADATA_FILE")
        if shared_metadata:
            shared_path = Path(shared_metadata)
            try:
                with shared_path.open("rb") as handle:
                    has_content = bool(handle.read(1))
            except OSError:
                has_content = False
            if has_content:
                cls._cached_cargo_metadata_path = shared_path
                return
        real_cargo = shutil.which("cargo")
        if not real_cargo:
            return
        meta_tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(meta_tmp.cleanup)
        env = os.environ.copy()
        preinstalled_tc = resolve_preinstalled_rustup_toolchain()
        if preinstalled_tc and not env.get("RUSTUP_TOOLCHAIN"):
            env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
        proc = subprocess.run(
            [real_cargo, "metadata", "--locked", "--format-version", "1", "--all-features", "--offline"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            proc = subprocess.run(
                [real_cargo, "metadata", "--locked", "--format-version", "1", "--all-features"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
        if proc.returncode == 0 and proc.stdout:
            cached_path = Path(meta_tmp.name) / "cargo-metadata.json"
            cached_path.write_text(proc.stdout, encoding="utf-8")
            cls._cached_cargo_metadata_path = cached_path

    @classmethod
    def _init_scope_graph_cache_and_helper(cls) -> None:
        try:
            graph = _ci_scope_graph.load_workspace_graph(ROOT)
        except Exception:  # noqa: BLE001
            return

        existing_cache = os.environ.get(CI_SCOPE_GRAPH_CACHE_ENV, "").strip()
        if existing_cache and Path(existing_cache).is_file():
            cls._cached_scope_graph_path = Path(existing_cache)
        else:
            try:
                graph_tmp = tempfile.TemporaryDirectory()
                cls.addClassCleanup(graph_tmp.cleanup)
                payload = serialize_workspace_graph(ROOT, graph)
                cache_path = Path(graph_tmp.name) / "workspace-scope-graph.json"
                cache_path.write_text(
                    json.dumps(payload, separators=(",", ":")),
                    encoding="utf-8",
                )
                cls._cached_scope_graph_path = cache_path
            except Exception:  # noqa: BLE001
                cls._cached_scope_graph_path = None

        try:
            helper = _WorkerPlanTcpHelper(graph)
        except OSError:
            return
        cls.addClassCleanup(helper.close)
        cls._scope_helper_addr = helper.addr
        cls._scope_helper_token = helper.token

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._cached_cargo_metadata_path: Path | None = None
        cls._cached_scope_graph_path: Path | None = None
        cls._scope_helper_addr: str | None = None
        cls._scope_helper_token: str | None = None
        if sys.platform == "win32":
            return
        cls._init_cargo_metadata_cache()
        cls._init_scope_graph_cache_and_helper()

    def test_pre_push_passes_worker_manifest_needs_deps_and_cleans_up_temp_file(self):
        base_sha = self.init_hook_repo()
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "Cargo.toml",
            '[package]\nname = "pqvcs-server-ops"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn init() {}\n",
        )
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-server-ops"]\n',
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "add sample crate")
        crate_base_sha = git(self.repo, "rev-parse", "HEAD")

        # Replace stub check.sh to record args, env vars, manifest content, and manifest path.
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf 'ARGS=%s\\n' \"$*\" > \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'NEEDS_DEPS=%s\\n' \"${ORD_WORKER_NEEDS_DEPS-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'MANIFEST_PATH=%s\\n' \"${ORD_WORKER_CHANGED_FILES_FILE-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "if [ -n \"${ORD_WORKER_CHANGED_FILES_FILE:-}\" ] && [ -f \"$ORD_WORKER_CHANGED_FILES_FILE\" ]; then\n"
            "  printf 'MANIFEST_CONTENT_START\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  cat \"$ORD_WORKER_CHANGED_FILES_FILE\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  printf 'MANIFEST_CONTENT_END\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "fi\n"
            "exit \"${HOOK_TEST_CHECK_EXIT:-0}\"\n",
        )
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\n"
            "printf 'ARGS=%s\\n' \"$*\" > \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'NEEDS_DEPS=%s\\n' \"${ORD_WORKER_NEEDS_DEPS-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'MANIFEST_PATH=%s\\n' \"${ORD_WORKER_CHANGED_FILES_FILE-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "if [ -n \"${ORD_WORKER_CHANGED_FILES_FILE:-}\" ] && [ -f \"$ORD_WORKER_CHANGED_FILES_FILE\" ]; then\n"
            "  printf 'MANIFEST_CONTENT_START\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  cat \"$ORD_WORKER_CHANGED_FILES_FILE\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  printf 'MANIFEST_CONTENT_END\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "fi\n"
            "exit \"${HOOK_TEST_CHECK_EXIT:-0}\"\n",
        )

        # 1. Crate-local Rust edit -> needs_deps=0, manifest contains changed file, temp file cleaned up.
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn updated() {}\n",
        )
        git(self.repo, "add", "crates/pqvcs-server-ops/src/lib.rs")
        git(self.repo, "commit", "-m", "update crate lib")
        crate_edit_sha = git(self.repo, "rev-parse", "HEAD")

        worker_env_log = self.tmp_root / "worker_env.log"
        env = self.hook_env(bin_dir, HOOK_TEST_WORKER_ENV_LOG=worker_env_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("NEEDS_DEPS=0\n", log_text)
        self.assertIn("crates/pqvcs-server-ops/src/lib.rs\n", log_text)
        manifest_match = re.search(r"MANIFEST_PATH=(.+)", log_text)
        self.assertIsNotNone(manifest_match)
        manifest_path = Path(manifest_match.group(1).strip())
        self.assertFalse(manifest_path.exists(), f"temp manifest was not cleaned up: {manifest_path}")

        # 2. Failed worker run still cleans up the temp manifest via EXIT trap.
        fail_env = env.copy()
        fail_env["HOOK_TEST_CHECK_EXIT"] = "7"
        res_fail = self.run_hook(
            ".githooks/pre-push",
            fail_env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res_fail.returncode, 7, res_fail.stdout + res_fail.stderr)
        fail_log_text = worker_env_log.read_text(encoding="utf-8")
        fail_manifest_match = re.search(r"MANIFEST_PATH=(.+)", fail_log_text)
        self.assertIsNotNone(fail_manifest_match)
        self.assertFalse(
            Path(fail_manifest_match.group(1).strip()).exists(),
            "temp manifest was not cleaned up after failing push",
        )

        # 3. Root Cargo.toml edit -> needs_deps=1 and manifest contains Cargo.toml.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-server-ops"]\n',
        )
        git(self.repo, "add", "Cargo.toml")
        git(self.repo, "commit", "-m", "update root Cargo.toml")
        manifest_edit_sha = git(self.repo, "rev-parse", "HEAD")

        res_deps = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {manifest_edit_sha} refs/heads/main {crate_edit_sha}\n",
            "origin",
        )
        self.assertEqual(res_deps.returncode, 0, res_deps.stdout + res_deps.stderr)
        deps_log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("NEEDS_DEPS=1\n", deps_log_text)
        self.assertIn("Cargo.toml\n", deps_log_text)

        # 4. ORD_FULL_PREPUSH=1 bypasses worker mode and invokes full scripts/check.sh.
        full_env = env.copy()
        full_env["ORD_FULL_PREPUSH"] = "1"
        res_full = self.run_hook(
            ".githooks/pre-push",
            full_env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        self.assertIn("ORD_FULL_PREPUSH=1", res_full.stdout)
        full_log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertNotIn("--worker", full_log_text)
        self.assertNotIn("-Worker", full_log_text)
        _ = base_sha

    WORKER_EXPECTED_UNSCOPED_STATIC_CALLS = {
        ("scripts/check_fmt.py",),
        ("scripts/naming-guard.py", "--strict-baseline"),
        ("scripts/check-no-path-attrs.py",),
        ("scripts/check-file-size-ratchet.py",),
        ("scripts/check-wildcard-reexports.py",),
        ("scripts/check-cli-mldsa-cfg.py",),
        ("scripts/check-visibility-ratchet.py",),
    }
    WORKER_SILENT_STATIC_STUBS = (
        "scripts/automation/review_check.py",
        "scripts/check-archive-bin-allowlist.py",
        "scripts/check-test-target-hygiene.py",
    )

    def _make_check_sh_worker_runner(self):
        real_cargo = shutil.which("cargo")
        self.assertIsNotNone(real_cargo, "cargo is required for check_fmt.py metadata probe")

        bin_dir = self.tmp_root / "worker_bin"
        bin_dir.mkdir(exist_ok=True)
        cargo_log = self.tmp_root / "worker_cargo.log"
        static_log_dir = self.tmp_root / "worker_static_logs"
        write_executable(
            bin_dir / "cargo",
            cargo_stub_script(
                log_env="WORKER_TEST_CARGO_LOG",
                real_cargo_metadata=None if self._cached_cargo_metadata_path else real_cargo,
                cached_cargo_metadata_path=self._cached_cargo_metadata_path,
                nextest_ok=True,
            ),
        )
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        bash_bin = shutil.which("bash") or "/usr/bin/env bash"
        scope_helper_client = bin_dir / "scope_helper_client.bash"
        write_executable(
            scope_helper_client,
            f"#!{bash_bin}\n"
            "if [ -n \"${WORKER_TEST_SCOPE_HELPER_ADDR:-}\" ] && [ \"${1:-}\" = \"scripts/ci-scope-graph.py\" ]; then\n"
            "  _h_host=\"${WORKER_TEST_SCOPE_HELPER_ADDR%:*}\"\n"
            "  _h_port=\"${WORKER_TEST_SCOPE_HELPER_ADDR##*:}\"\n"
            "  if exec 3<>\"/dev/tcp/${_h_host}/${_h_port}\" 2>/dev/null; then\n"
            "    printf '%s\\n' \"${WORKER_TEST_SCOPE_HELPER_TOKEN:-}\" >&3\n"
            "    printf '%s\\n' \"$#\" >&3\n"
            "    for _arg in \"$@\"; do printf '%s\\n' \"$_arg\" >&3; done\n"
            "    while IFS= read -r _line || [ -n \"$_line\" ]; do printf '%s\\n' \"$_line\" >&3; done\n"
            "    printf '__ORD_END_%s__\\n' \"${WORKER_TEST_SCOPE_HELPER_TOKEN:-}\" >&3\n"
            "    IFS= read -r _rc <&3 || _rc=\"FALLBACK\"\n"
            "    if [ \"$_rc\" != \"FALLBACK\" ]; then\n"
            "      while IFS= read -r _out_line; do printf '%s\\n' \"$_out_line\"; done <&3\n"
            "      exec 3<&- 3>&-\n"
            "      exit \"$_rc\"\n"
            "    fi\n"
            "    exec 3<&- 3>&-\n"
            "  fi\n"
            "fi\n"
            f"{warm_python_dispatch_sh_snippet(shell_path(sys.executable))}"
            "_maybe_warm_dispatch \"$@\"\n"
            f"exec \"{shell_path(sys.executable)}\" \"$@\"\n",
        )
        logged_static_pat = "|".join(sorted(call[0] for call in self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS))
        silent_static_pat = "|".join(self.WORKER_SILENT_STATIC_STUBS)
        write_executable(
            bin_dir / "python3",
            "#!/bin/sh\n"
            "if [ -n \"${WORKER_TEST_STATIC_LOG_DIR:-}\" ]; then\n"
            "  if [ \"${WORKER_TEST_STUB_STATIC:-0}\" = \"1\" ]; then\n"
            "    case \"${1:-}\" in\n"
            f"      {logged_static_pat})\n"
            "        printf '%s\\0' \"$@\" > \"$WORKER_TEST_STATIC_LOG_DIR/call-$$\"\n"
            "        exit 0\n"
            "        ;;\n"
            f"      {silent_static_pat})\n"
            "        exit 0\n"
            "        ;;\n"
            "    esac\n"
            "  elif [ \"${WORKER_TEST_STUB_VISIBILITY_RATCHET:-0}\" = \"1\" ] && [ \"${1:-}\" = \"scripts/check-visibility-ratchet.py\" ]; then\n"
            "    printf '%s\\0' \"$@\" > \"$WORKER_TEST_STATIC_LOG_DIR/call-$$\"\n"
            "    exit 0\n"
            "  fi\n"
            "fi\n"
            "if [ -n \"${WORKER_TEST_SCOPE_HELPER_ADDR:-}\" ] && [ \"${1:-}\" = \"scripts/ci-scope-graph.py\" ]; then\n"
            f"  exec \"{shell_path(scope_helper_client)}\" \"$@\"\n"
            "fi\n"
            "if [ -n \"${ORD_WARM_PYTHON_ADDR:-}\" ]; then\n"
            f"  exec \"{shell_path(scope_helper_client)}\" \"$@\"\n"
            "fi\n"
            f"exec \"{shell_path(sys.executable)}\" \"$@\"\n",
        )

        preinstalled_tc = resolve_preinstalled_rustup_toolchain()

        def run_worker(
            manifest_content=None,
            needs_deps=None,
            check_workflow_scoped=None,
            cargo_lock_internal_only=None,
            cargo_lock_crates=None,
            missing_manifest=False,
            stub_static=True,
            stub_visibility_ratchet=True,
        ):
            if cargo_log.exists():
                cargo_log.unlink()
            if static_log_dir.exists():
                shutil.rmtree(static_log_dir)
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            if preinstalled_tc and not env.get("RUSTUP_TOOLCHAIN"):
                env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
            if self._cached_scope_graph_path is not None:
                env[CI_SCOPE_GRAPH_CACHE_ENV] = str(self._cached_scope_graph_path)
            if self._scope_helper_addr and self._scope_helper_token:
                env["WORKER_TEST_SCOPE_HELPER_ADDR"] = self._scope_helper_addr
                env["WORKER_TEST_SCOPE_HELPER_TOKEN"] = self._scope_helper_token
            else:
                env.pop("WORKER_TEST_SCOPE_HELPER_ADDR", None)
                env.pop("WORKER_TEST_SCOPE_HELPER_TOKEN", None)
            warm_info = get_warm_python_dispatcher() if os.name != "nt" else None
            if warm_info is not None:
                env["ORD_WARM_PYTHON_ADDR"], env["ORD_WARM_PYTHON_TOKEN"], env["ORD_WARM_PYTHON_TMPDIR"] = warm_info
            env["WORKER_TEST_CARGO_LOG"] = str(cargo_log)
            env["CARGO_TARGET_DIR"] = str(self.tmp_root / "worker_target")
            env.pop("WORKER_TEST_STATIC_LOG_DIR", None)
            env.pop("WORKER_TEST_STUB_STATIC", None)
            env.pop("WORKER_TEST_STUB_VISIBILITY_RATCHET", None)
            if stub_static or stub_visibility_ratchet:
                static_log_dir.mkdir(parents=True, exist_ok=True)
                env["WORKER_TEST_STATIC_LOG_DIR"] = str(static_log_dir)
            if stub_static:
                env["WORKER_TEST_STUB_STATIC"] = "1"
            if stub_visibility_ratchet:
                env["WORKER_TEST_STUB_VISIBILITY_RATCHET"] = "1"
            env.pop("ORD_WORKER_CHANGED_FILES_FILE", None)
            env.pop("ORD_WORKER_NEEDS_DEPS", None)
            env.pop("ORD_WORKER_CHECK_WORKFLOW_SCOPED", None)
            env.pop("ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY", None)
            env.pop("ORD_WORKER_CARGO_LOCK_CRATES", None)
            env.pop("ORD_WORKER_SKIP_NAMING_GUARD", None)
            if missing_manifest:
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(self.tmp_root / "does-not-exist.txt")
            elif manifest_content is not None:
                manifest_file = self.tmp_root / "changed-files.txt"
                manifest_file.write_text(manifest_content, encoding="utf-8")
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(manifest_file)
            if needs_deps is not None:
                env["ORD_WORKER_NEEDS_DEPS"] = needs_deps
            if check_workflow_scoped is not None:
                env["ORD_WORKER_CHECK_WORKFLOW_SCOPED"] = check_workflow_scoped
            if cargo_lock_internal_only is not None:
                env["ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY"] = cargo_lock_internal_only
            if cargo_lock_crates is not None:
                env["ORD_WORKER_CARGO_LOCK_CRATES"] = cargo_lock_crates
            proc = subprocess.run(
                [shutil.which("bash"), str(ROOT / "scripts" / "check.sh"), "--worker", "-p", "pqvcs-server-ops"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            cargo_calls = cargo_log.read_text(encoding="utf-8").splitlines() if cargo_log.exists() else []
            static_calls = []
            if static_log_dir.exists():
                for entry in sorted(static_log_dir.iterdir()):
                    raw = entry.read_text(encoding="utf-8")
                    args = raw.split("\0")
                    if args and args[-1] == "":
                        args = args[:-1]
                    static_calls.append(tuple(args))
            return proc, cargo_calls, static_calls

        return run_worker

    def _assert_fail_closed_worker_run(self, proc, cargo_calls, static_calls):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            len(static_calls),
            len(self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS),
            f"unexpected static check call count: {static_calls}",
        )
        self.assertEqual(
            set(static_calls),
            self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS,
            f"fail-closed run must invoke all seven static checks unscoped: {static_calls}",
        )
        self.assertTrue(any("pqvcs-build-firewall" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("clippy --locked --workspace --lib --bins --tests --examples" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("--features fault-injection" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("--no-default-features" in c for c in cargo_calls), cargo_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates(self):
        run_worker = self._make_check_sh_worker_runner()

        # 1. Single-crate edit outside fault & no_default closures (real static smoke check).
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-server-ops/src/lib.rs\n",
            needs_deps="0",
            stub_static=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Naming guard passed (1 specified files checked).", proc.stdout)
        self.assertIn("ok: scanned 1 Rust files", proc.stdout)
        self.assertIn("1 production files checked", proc.stdout)
        self.assertIn("across 1 Rust source files", proc.stdout)
        self.assertEqual(
            static_calls,
            [("scripts/check-visibility-ratchet.py", "crates/pqvcs-server-ops/src/lib.rs")],
        )
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-server-ops --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertFalse(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 2. Edit to pqvcs-kernel (inside both fault and no_default_clippy closures).
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-kernel/src/lib.rs\n",
            needs_deps="0",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            ("scripts/check-visibility-ratchet.py", "crates/pqvcs-kernel/src/lib.rs"),
            static_calls,
        )
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-kernel --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertTrue(any("--features fault-injection" in c for c in calls), calls)
        no_default_calls = [c for c in calls if "--no-default-features" in c]
        self.assertEqual(len(no_default_calls), 1, calls)
        self.assertIn(
            "clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings",
            no_default_calls,
        )

        # 2b. Edit confined to pqvcs-cli skips Pass 3 Clippy (guarded by check-cli-mldsa-cfg.py).
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-cli/src/main.rs\n",
            needs_deps="0",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            ("scripts/check-visibility-ratchet.py", "crates/pqvcs-cli/src/main.rs"),
            static_calls,
        )
        self.assertTrue(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 3. Runtime-only fixture skips all Clippy passes while still running targeted nextest.
        for runtime_fixture in (
            "docs/m9/schemas/log-v1.schema.json\n",
            "docs/format-spec/01-encoding.md\n",
        ):
            with self.subTest(runtime_fixture=runtime_fixture.strip()):
                proc, calls, _ = run_worker(runtime_fixture, needs_deps="0", stub_static=True)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("cargo clippy (skipped; no compile-affecting Rust changes)", proc.stdout)
                self.assertIn("cargo clippy (fault-injection) (skipped; no compile-affecting Rust changes)", proc.stdout)
                self.assertIn("cargo clippy (no default features) (skipped; no compile-affecting Rust changes)", proc.stdout)
                self.assertIn("cargo clippy (pqvcs-sign https-transport) (skipped; no compile-affecting Rust changes)", proc.stdout)
                self.assertFalse(any(c.startswith("clippy ") for c in calls), calls)
                self.assertTrue(any(c.startswith("nextest run ") for c in calls), calls)

        # 4. Compile-embedded fixture runs primary Clippy on the exact consuming crate.
        proc, calls, _ = run_worker("docs/m4/operations-guide.md\n", needs_deps="0", stub_static=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            "clippy --locked -p pqvcs-server-hosted-lifecycle --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertTrue(any(c.startswith("nextest run ") for c in calls), calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_handles_deleted_and_mixed_changed_files(self):
        run_worker = self._make_check_sh_worker_runner()

        # 1. Deleted .rs file only -> succeeds with no file-not-found errors.
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\n",
            needs_deps="0",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("static checks (skipped; no existing changed files)", proc.stdout)
        self.assertNotIn(("scripts/check-visibility-ratchet.py",), static_calls)
        self.assertEqual(static_calls, [])
        self.assertIn(
            "clippy --locked -p pqvcs-server-ops --lib --bins --tests --examples -- -D warnings",
            calls,
        )

        # 2. Mixed deleted + existing .rs file -> checks only the existing file.
        proc, _, static_calls = run_worker(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\ncrates/pqvcs-server-ops/src/lib.rs\n",
            needs_deps="0",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        expected_file = "crates/pqvcs-server-ops/src/lib.rs"
        expected_static_calls = {
            (*call, expected_file) for call in self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS
        }
        self.assertEqual(
            len(static_calls),
            len(expected_static_calls),
            f"unexpected static check call count: {static_calls}",
        )
        self.assertEqual(
            set(static_calls),
            expected_static_calls,
            f"mixed deleted + existing run must invoke all seven static checks scoped to {expected_file}: {static_calls}",
        )

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_propagates_ord_worker_check_workflow_scoped(self):
        run_worker = self._make_check_sh_worker_runner()
        mixed_manifest = ".github/workflows/check.yml\ncrates/pqvcs-server-ops/src/lib.rs\n"

        # 1. With ORD_WORKER_CHECK_WORKFLOW_SCOPED=1, check.yml does not fail closed --worker-plan.
        proc, calls, static_calls = run_worker(
            mixed_manifest,
            needs_deps="0",
            check_workflow_scoped="1",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            ("scripts/check-visibility-ratchet.py", "crates/pqvcs-server-ops/src/lib.rs"),
            static_calls,
        )
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-server-ops --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertFalse(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 2. Without ORD_WORKER_CHECK_WORKFLOW_SCOPED=1 (0 or unset), check.yml fails closed.
        for wf_val in ("0", None):
            with self.subTest(ord_worker_check_workflow_scoped=wf_val):
                fc_proc, fc_calls, fc_static = run_worker(
                    mixed_manifest,
                    needs_deps="0",
                    check_workflow_scoped=wf_val,
                    stub_static=True,
                )
                self._assert_fail_closed_worker_run(fc_proc, fc_calls, fc_static)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_propagates_ord_worker_cargo_lock_scope(self):
        run_worker = self._make_check_sh_worker_runner()
        lock_manifest = "Cargo.lock\ncrates/pqvcs-server-sim/src/lib.rs\n"

        # 1. With both env vars set, Cargo.lock scopes Clippy to pqvcs-server-sim and skips
        #    unrelated secondary feature Clippy passes.
        proc, calls, static_calls = run_worker(
            lock_manifest,
            needs_deps="0",
            cargo_lock_internal_only="1",
            cargo_lock_crates="pqvcs-server-sim",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            ("scripts/check-visibility-ratchet.py", "crates/pqvcs-server-sim/src/lib.rs"),
            static_calls,
        )
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-server-sim --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertFalse(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)
        self.assertFalse(any("--features https-transport" in c for c in calls), calls)

        # 2. When either env var is unset, 0, empty, or invalid, Cargo.lock fails closed.
        for lock_flag, lock_crates in (
            (None, None),
            ("0", "pqvcs-server-sim"),
            ("1", None),
            ("1", ""),
            ("1", "nonexistent-crate"),
        ):
            with self.subTest(lock_flag=lock_flag, lock_crates=lock_crates):
                fc_proc, fc_calls, fc_static = run_worker(
                    lock_manifest,
                    needs_deps="0",
                    cargo_lock_internal_only=lock_flag,
                    cargo_lock_crates=lock_crates,
                    stub_static=True,
                )
                self._assert_fail_closed_worker_run(fc_proc, fc_calls, fc_static)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    @mock.patch.dict(os.environ, {"ORD_WORKER_SKIP_NAMING_GUARD": "1"})
    def test_check_sh_worker_fail_closed_on_root_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker("Cargo.toml\n", needs_deps="0", stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_absent_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(manifest_content=None, stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_empty_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(manifest_content="\n", stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_unreadable_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(missing_manifest=True, stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "POSIX cargo metadata caching test")
    def test_setup_class_reuses_shared_cargo_metadata_env_without_running_cargo(self):
        shared_meta = self.tmp_root / "shared-cargo-metadata.json"
        shared_meta.write_text('{"packages": []}\n', encoding="utf-8")

        class _ProbeHooksTest(CheckShWorkerHooksTest):
            pass

        with (
            mock.patch.dict(os.environ, {"ORD_AUTOMATION_CARGO_METADATA_FILE": str(shared_meta)}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=AssertionError("cargo metadata must not run when shared file is provided")),
        ):
            _ProbeHooksTest.setUpClass()
            try:
                self.assertEqual(_ProbeHooksTest._cached_cargo_metadata_path, shared_meta)
            finally:
                _ProbeHooksTest.doClassCleanups()
                _ProbeHooksTest.tearDownClass()
        self.assertTrue(shared_meta.is_file(), "parent-owned shared metadata file must not be deleted")

    def test_resolve_preinstalled_rustup_toolchain_memoizes_and_invalidates(self):
        rustup_a = str(self.tmp_root / "rustup_a")
        rustup_b = str(self.tmp_root / "rustup_b")
        home_a = str(self.tmp_root / "rustup_home_a")
        home_b = str(self.tmp_root / "rustup_home_b")

        run_mock = mock.Mock(
            side_effect=[
                subprocess.CompletedProcess([rustup_a, "toolchain", "list"], 0, "stable-x86_64 (default)\n", ""),
                subprocess.CompletedProcess([rustup_a, "toolchain", "list"], 0, "1.99.0-x86_64 (default)\n", ""),
                subprocess.CompletedProcess([rustup_b, "toolchain", "list"], 0, "nightly-x86_64 (default)\n", ""),
            ]
        )

        with mock.patch.dict(support._RUSTUP_TOOLCHAIN_CACHE, {}, clear=True), mock.patch.object(support.subprocess, "run", run_mock):
            with mock.patch.dict(os.environ, {"RUSTUP_HOME": home_a, "RUSTUP_TOOLCHAIN": ""}, clear=False), mock.patch.object(support.shutil, "which", return_value=rustup_a):
                self.assertEqual(support.resolve_preinstalled_rustup_toolchain(), "stable-x86_64")
                self.assertEqual(support.resolve_preinstalled_rustup_toolchain(), "stable-x86_64")
                self.assertEqual(run_mock.call_count, 1)

            # RUSTUP_TOOLCHAIN override returns None without invoking rustup.
            with mock.patch.dict(os.environ, {"RUSTUP_HOME": home_a, "RUSTUP_TOOLCHAIN": "custom-tc"}, clear=False), mock.patch.object(support.shutil, "which", return_value=rustup_a):
                self.assertIsNone(support.resolve_preinstalled_rustup_toolchain())
                self.assertEqual(run_mock.call_count, 1)

            # Changing RUSTUP_HOME invalidates the cache key.
            with mock.patch.dict(os.environ, {"RUSTUP_HOME": home_b, "RUSTUP_TOOLCHAIN": ""}, clear=False), mock.patch.object(support.shutil, "which", return_value=rustup_a):
                self.assertEqual(support.resolve_preinstalled_rustup_toolchain(), "1.99.0-x86_64")
                self.assertEqual(run_mock.call_count, 2)

            # Changing resolved rustup binary path (e.g. via PATH) invalidates the cache key.
            with mock.patch.dict(os.environ, {"RUSTUP_HOME": home_b, "RUSTUP_TOOLCHAIN": ""}, clear=False), mock.patch.object(support.shutil, "which", return_value=rustup_b):
                self.assertEqual(support.resolve_preinstalled_rustup_toolchain(), "nightly-x86_64")
                self.assertEqual(run_mock.call_count, 3)

    def test_worker_static_stub_covers_all_worker_sh_static_python_scripts(self):
        worker_sh = (ROOT / "scripts" / "check_sh" / "worker.sh").read_text(encoding="utf-8")
        invoked_scripts = set(re.findall(r'"\$python"\s+(scripts/[A-Za-z0-9_./-]+\.py)\b', worker_sh))
        invoked_scripts.discard("scripts/ci-scope-graph.py")
        self.assertIn("scripts/check-test-target-hygiene.py", invoked_scripts)
        self.assertIn("scripts/automation/review_check.py", invoked_scripts)
        stubbed_scripts = {call[0] for call in self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS} | set(self.WORKER_SILENT_STATIC_STUBS)
        missing = sorted(invoked_scripts - stubbed_scripts)
        self.assertEqual(missing, [], f"worker.sh static Python scripts missing from WORKER_TEST_STUB_STATIC=1 stub list: {missing}")

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_worker_plan_helper_matches_ci_scope_graph_cli(self):
        graph = _ci_scope_graph.load_workspace_graph(ROOT)
        env = os.environ.copy()
        if self._cached_scope_graph_path is not None:
            env[CI_SCOPE_GRAPH_CACHE_ENV] = str(self._cached_scope_graph_path)
        for label, stdin_text, scoped in (
            ("scoped_crate", "crates/pqvcs-server-ops/src/lib.rs\n", False),
            ("fail_closed_root", "Cargo.toml\n", False),
            ("workflow_scoped", ".github/workflows/check.yml\ncrates/pqvcs-server-ops/src/lib.rs\n", True),
        ):
            with self.subTest(case=label):
                cmd = [sys.executable, str(ROOT / "scripts" / "ci-scope-graph.py"), "--repo-root", ".", "--worker-plan"]
                if scoped:
                    cmd.append("--check-workflow-scoped")
                cli_proc = subprocess.run(
                    cmd,
                    cwd=ROOT,
                    env=env,
                    input=stdin_text,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                helper_out = _format_worker_plan_stdout(
                    ROOT, graph, stdin_text.splitlines(), check_workflow_scoped=scoped
                )
                self.assertEqual(helper_out, cli_proc.stdout)


if __name__ == "__main__":
    unittest.main()
