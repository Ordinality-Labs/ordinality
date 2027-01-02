import json
import os
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        resolve_preinstalled_rustup_toolchain,
    )
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary, read_check_ps1_text
except ModuleNotFoundError:
    from githooks_test_support import resolve_preinstalled_rustup_toolchain
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _build_worker_cargo_stub(real_cargo: str | None, preinstalled_tc: str | None) -> str:
    return textwrap.dedent(
        f"""\
        import json
        import os
        import subprocess
        import sys
        from pathlib import Path

        args = sys.argv[1:]
        if args and args[0] == "metadata":
            metadata_file = os.environ.get("ORD_AUTOMATION_CARGO_METADATA_FILE")
            if metadata_file:
                metadata_path = Path(metadata_file)
                try:
                    if metadata_path.is_file():
                        content = metadata_path.read_text(encoding="utf-8")
                        if content:
                            sys.stdout.write(content)
                            raise SystemExit(0)
                except OSError:
                    pass
            cargo_env = os.environ.copy()
            preinstalled_tc = {preinstalled_tc!r}
            if preinstalled_tc and not cargo_env.get("RUSTUP_TOOLCHAIN"):
                cargo_env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
            real_cargo = {real_cargo!r}
            if not real_cargo:
                raise SystemExit(1)
            res = subprocess.run([real_cargo, *args], env=cargo_env)
            raise SystemExit(res.returncode)

        log_file = Path(os.environ["STUB_CARGO_LOG"])
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(args) + "\\n")

        if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
            debug_dir = Path(os.environ["CARGO_TARGET_DIR"]) / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "nt":
                import shutil
                fw_path = debug_dir / "pqvcs-build-firewall.exe"
                true_exe = shutil.which("true")
                if not true_exe:
                    git_exe = shutil.which("git")
                    if git_exe:
                        cand = Path(git_exe).resolve().parents[1] / "usr" / "bin" / "true.exe"
                        if cand.is_file():
                            true_exe = str(cand)
                if true_exe:
                    shutil.copy2(true_exe, fw_path)
                else:
                    fw_path.write_bytes(b"")
            else:
                fw_path = debug_dir / "pqvcs-build-firewall"
                fw_path.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                fw_path.chmod(0o755)
            raise SystemExit(0)

        if args and args[0] == "nextest":
            print("1 passed")
        raise SystemExit(0)
        """
    )


class CheckPs1WorkerModeMixin:
    def test_check_ps1_worker_mode_declares_scoped_parallel_static_and_scope_graph_gating(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("ORD_WORKER_CHANGED_FILES_FILE", text)
        self.assertIn("ORD_WORKER_NEEDS_DEPS", text)
        self.assertIn("ORD_WORKER_CHECK_WORKFLOW_SCOPED", text)
        self.assertIn("ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY", text)
        self.assertIn("ORD_WORKER_CARGO_LOCK_CRATES", text)
        self.assertIn("ORD_WORKER_SKIP_NAMING_GUARD", text)
        self.assertIn("scripts/ci-scope-graph.py --repo-root .", text)
        self.assertIn("--check-workflow-scoped", text)
        self.assertIn("--cargo-lock-internal-only", text)
        self.assertIn("--cargo-lock-crates", text)
        self.assertIn("scripts/check_fmt.py", text)
        self.assertIn('Args = (@("scripts/naming-guard.py", "--strict-baseline") + $existingArgs)', text)
        self.assertIn('Args = @("scripts/naming-guard.py", "--strict-baseline")', text)
        self.assertIn("scripts/check-no-path-attrs.py", text)
        self.assertIn("scripts/check-cli-mldsa-cfg.py", text)
        self.assertIn("scripts/check-file-size-ratchet.py", text)
        self.assertIn("scripts/check-wildcard-reexports.py", text)
        self.assertIn('Args = (@("scripts/check-visibility-ratchet.py") + $existingArgs)', text)
        self.assertIn("static checks (skipped; no existing changed files)", text)
        self.assertIn("RUN_CLIPPY=0", text)
        self.assertIn("CLIPPY_FAULT=0", text)
        self.assertIn("CLIPPY_NO_DEFAULT=0", text)
        self.assertIn("CLIPPY_CRATE=", text)
        self.assertIn("skipped; no compile-affecting Rust changes", text)
        self.assertIn("skipped; outside fault closure", text)
        self.assertIn("skipped; outside no_default closure", text)

        worker_start = text.rindex("    if ($Worker) {\n")
        worker_end = text.index('    $runFormat = Test-StepEnabled "Format"', worker_start)
        worker_block = text[worker_start:worker_end]
        self.assertIn("Invoke-StaticCargoMetadata $workerMetadataPath", worker_block)
        self.assertNotIn("Start-StaticCargoMetadataBg", worker_block)
        self.assertNotIn("Complete-StaticCargoMetadataBg", worker_block)
        self.assertLess(
            worker_block.index("Invoke-StaticCargoMetadata $workerMetadataPath"),
            worker_block.index("cargo build @cargoWrapperArgs --locked"),
            "-Worker must complete static cargo metadata before cargo build -p pqvcs-build-firewall",
        )
        self.assertIn("CreateRunspacePool", worker_block)
        self.assertNotIn("Start-Job", worker_block)
        self.assertNotIn("Wait-Job", worker_block)
        self.assertIn('Args = @("--metadata-path", $workerMetadataPath, ".")', worker_block)
        self.assertNotIn("cargo run @cargoWrapperArgs -q --locked -p pqvcs-build-firewall", worker_block)
        self.assertIn("(skipped; already verified by pre-push)", worker_block)
        self.assertLess(
            worker_block.index("BeginInvoke()"),
            worker_block.index('Record-CargoJsonUnits "cargo clippy"'),
            "worker static checks must start before cargo clippy",
        )
        self.assertLess(
            worker_block.index('Record-CargoJsonUnits "cargo clippy"'),
            worker_block.index("EndInvoke("),
            "cargo clippy must run before waiting on worker static runspace pool",
        )
        self.assertLess(
            worker_block.index("EndInvoke("),
            worker_block.index('Step-TestRun "worker: targeted nextest"'),
            "worker static checks must finish and flush before targeted nextest",
        )
        finally_block = text[text.index("} finally {"):]
        self.assertIn("Stop-RunspacePoolHandles $workerPool $workerHandles", finally_block)

    def test_check_ps1_local_pre_clippy_weights_follow_lpt_order_and_serialize_metadata(self) -> None:
        import re

        text = read_check_ps1_text(CHECK_PS1)
        local_start = text.index('    $runFormat = Test-StepEnabled "Format"')
        local_end = text.index("    function Invoke-BinaryConformanceSuites {", local_start)
        local_block = text[local_start:local_end]
        self.assertIn("Invoke-StaticCargoMetadata $localStaticMetadataPath", local_block)
        self.assertNotIn("Start-StaticCargoMetadataBg", local_block)
        self.assertNotIn("Complete-StaticCargoMetadataBg", local_block)
        self.assertLess(
            local_block.index("Invoke-StaticCargoMetadata $localStaticMetadataPath"),
            local_block.index("cargo build @cargoWrapperArgs --locked"),
            "local static path must complete cargo metadata before cargo build -p pqvcs-build-firewall",
        )

        weights: dict[str, int] = {}
        for key, weight in re.findall(
            r'\$prefix = Join-Path \$localPreClippyTmpDir "([a-z0-9_]+)".*?Weight = (\d+)',
            local_block,
            flags=re.DOTALL,
        ):
            weights[key] = int(weight)

        expected_keys = {
            "deny",
            "visibility_ratchet",
            "fmt",
            "python_imports",
            "wildcard_reexports",
            "legacy_names",
            "file_size_ratchet",
            "cli_mldsa_cfg",
            "internal_feature_forwarding",
            "archive_bin_allowlist",
            "test_target_hygiene",
            "no_path_attrs",
            "firewall",
            "feature_parity",
            "third_party_notice",
        }
        self.assertEqual(set(weights), expected_keys, weights)
        self.assertGreater(weights["deny"], weights["fmt"])
        self.assertGreater(weights["visibility_ratchet"], weights["fmt"])
        self.assertGreater(weights["fmt"], weights["legacy_names"])
        self.assertGreater(weights["python_imports"], weights["legacy_names"])
        self.assertGreater(weights["wildcard_reexports"], weights["legacy_names"])
        self.assertGreater(weights["wildcard_reexports"], weights["firewall"])
        self.assertLessEqual(weights["firewall"], weights["no_path_attrs"])

    def test_worker_cargo_stub_reuses_shared_metadata_and_pins_toolchain_on_fallback(self) -> None:
        bin_dir = self.tmp_root / "stub_unit_bin"
        bin_dir.mkdir()
        fake_real_cargo_dir = self.tmp_root / "fake_real_cargo"
        fake_real_cargo_dir.mkdir()
        _write_stub_binary(
            fake_real_cargo_dir,
            "real-cargo",
            textwrap.dedent(
                """\
                import json
                import os
                import sys

                print(json.dumps({
                    "argv": sys.argv[1:],
                    "toolchain": os.environ.get("RUSTUP_TOOLCHAIN"),
                }))
                """
            ),
        )
        suffix = ".cmd" if os.name == "nt" else ""
        fake_real_cargo = fake_real_cargo_dir / f"real-cargo{suffix}"
        _write_stub_binary(
            bin_dir,
            "cargo",
            _build_worker_cargo_stub(str(fake_real_cargo), "stable-test-toolchain"),
        )
        cargo_bin = bin_dir / f"cargo{suffix}"

        # 1. When ORD_AUTOMATION_CARGO_METADATA_FILE exists, stub prints it without invoking real cargo.
        shared_meta = self.tmp_root / "shared-meta.json"
        shared_meta.write_text('{"packages": [], "source": "shared"}\n', encoding="utf-8")
        env_cached = os.environ.copy()
        env_cached["ORD_AUTOMATION_CARGO_METADATA_FILE"] = str(shared_meta)
        env_cached.pop("RUSTUP_TOOLCHAIN", None)
        res_cached = subprocess.run(
            [str(cargo_bin), "metadata", "--format-version", "1"],
            env=env_cached,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_cached.returncode, 0, res_cached.stderr)
        self.assertEqual(json.loads(res_cached.stdout)["source"], "shared")

        # 2. When ORD_AUTOMATION_CARGO_METADATA_FILE is unset, stub pins RUSTUP_TOOLCHAIN for real cargo.
        env_fallback = os.environ.copy()
        env_fallback.pop("ORD_AUTOMATION_CARGO_METADATA_FILE", None)
        env_fallback.pop("RUSTUP_TOOLCHAIN", None)
        res_fallback = subprocess.run(
            [str(cargo_bin), "metadata", "--format-version", "1"],
            env=env_fallback,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stderr)
        payload = json.loads(res_fallback.stdout)
        self.assertEqual(payload["argv"], ["metadata", "--format-version", "1"])
        self.assertEqual(payload["toolchain"], "stable-test-toolchain")

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_worker_mode_scopes_static_firewall_clippy_and_fails_closed(self) -> None:
        real_cargo = shutil.which("cargo")
        shared_meta_env = os.environ.get("ORD_AUTOMATION_CARGO_METADATA_FILE")
        has_shared_meta = bool(shared_meta_env and Path(shared_meta_env).is_file())
        if not has_shared_meta:
            self.assertIsNotNone(real_cargo, "cargo is required for check_fmt.py metadata probe")

        preinstalled_tc = resolve_preinstalled_rustup_toolchain()
        bin_dir = self.tmp_root / "worker_bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "worker-cargo-invocations.jsonl"
        cargo_stub = _build_worker_cargo_stub(real_cargo, preinstalled_tc)
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        def run_worker(
            manifest_content: str | None = None,
            needs_deps: str | None = None,
            skip_naming_guard: str | None = None,
            cargo_lock_internal_only: str | None = None,
            cargo_lock_crates: str | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            if preinstalled_tc and not env.get("RUSTUP_TOOLCHAIN"):
                env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
            env["STUB_CARGO_LOG"] = str(log_path)
            env["CARGO_TARGET_DIR"] = str(self.tmp_root / "worker_target")
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            env.pop("ORD_WORKER_CHANGED_FILES_FILE", None)
            env.pop("ORD_WORKER_NEEDS_DEPS", None)
            env.pop("ORD_WORKER_SKIP_NAMING_GUARD", None)
            env.pop("ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY", None)
            env.pop("ORD_WORKER_CARGO_LOCK_CRATES", None)
            if manifest_content is not None:
                manifest_file = self.tmp_root / "ps1-changed-files.txt"
                manifest_file.write_text(manifest_content, encoding="utf-8")
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(manifest_file)
            if needs_deps is not None:
                env["ORD_WORKER_NEEDS_DEPS"] = needs_deps
            if skip_naming_guard is not None:
                env["ORD_WORKER_SKIP_NAMING_GUARD"] = skip_naming_guard
            if cargo_lock_internal_only is not None:
                env["ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY"] = cargo_lock_internal_only
            if cargo_lock_crates is not None:
                env["ORD_WORKER_CARGO_LOCK_CRATES"] = cargo_lock_crates
            proc = subprocess.run(
                [
                    "pwsh",
                    "-NoProfile",
                    "-File",
                    str(CHECK_PS1),
                    "-Worker",
                    "--package",
                    "pqvcs-server-ops",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            invocations = (
                [
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                if log_path.exists()
                else []
            )
            return proc, invocations

        # 1. Scoped single-crate edit outside secondary closures.
        proc, calls = run_worker("crates/pqvcs-server-ops/src/lib.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertTrue(
            any(
                c[:10]
                == [
                    "clippy",
                    "--config",
                    "build.rustc-wrapper=''",
                    "--locked",
                    "-p",
                    "pqvcs-server-ops",
                    "--lib",
                    "--bins",
                    "--tests",
                    "--examples",
                ]
                for c in calls
            ),
            calls,
        )
        self.assertFalse(any("fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 2. Edit in pqvcs-kernel triggers both secondary Clippy passes (narrowed 3-crate Pass 3).
        proc, calls = run_worker("crates/pqvcs-kernel/src/lib.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        no_default_calls = [c for c in calls if "--no-default-features" in c]
        self.assertEqual(len(no_default_calls), 1, calls)
        self.assertNotIn("pqvcs-cli", no_default_calls[0])
        self.assertIn("pqvcs-kernel", no_default_calls[0])
        self.assertIn("pqvcs-sign", no_default_calls[0])
        self.assertIn("pqvcs-keystore", no_default_calls[0])

        # 2b. Edit confined to pqvcs-cli skips Pass 3 Clippy while still running fault-injection.
        proc, calls = run_worker("crates/pqvcs-cli/src/main.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 3. Deleted file succeeds without file-not-found errors.
        proc, calls = run_worker("crates/pqvcs-server-ops/src/deleted_file.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("static checks (skipped; no existing changed files)", proc.stdout)

        # 4. Fail-closed on Cargo.toml runs firewall + all three Clippy passes.
        proc, calls = run_worker("Cargo.toml\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertTrue(any("--workspace" in c and c[0] == "clippy" for c in calls), calls)
        self.assertTrue(any("fault-injection" in c for c in calls), calls)
        self.assertTrue(any("--no-default-features" in c for c in calls), calls)

        # 5. ORD_WORKER_SKIP_NAMING_GUARD=1 skips scripts/naming-guard.py while still passing.
        proc, _ = run_worker("crates/pqvcs-server-ops/src/lib.rs\n", needs_deps="0", skip_naming_guard="1")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("legacy naming guard (skipped; already verified by pre-push)", proc.stdout)

        # 6. Runtime-only fixture skips all Clippy passes while still running targeted nextest.
        proc, calls = run_worker("docs/m9/schemas/log-v1.schema.json\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("cargo clippy (skipped; no compile-affecting Rust changes)", proc.stdout)
        self.assertIn("cargo clippy (fault-injection) (skipped; no compile-affecting Rust changes)", proc.stdout)
        self.assertIn("cargo clippy (no default features) (skipped; no compile-affecting Rust changes)", proc.stdout)
        self.assertIn("cargo clippy (pqvcs-sign https-transport) (skipped; no compile-affecting Rust changes)", proc.stdout)
        self.assertFalse(any(c and c[0] == "clippy" for c in calls), calls)
        self.assertTrue(any(c[:2] == ["nextest", "run"] for c in calls), calls)

        # 7. Compile-embedded fixture runs primary Clippy on pqvcs-server-hosted-lifecycle.
        proc, calls = run_worker("docs/m4/operations-guide.md\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(
            any(c and c[0] == "clippy" and "pqvcs-server-hosted-lifecycle" in c for c in calls),
            calls,
        )

        # 8. Internal-only Cargo.lock with both env vars scopes Clippy and skips unrelated passes.
        lock_manifest = "Cargo.lock\ncrates/pqvcs-server-sim/src/lib.rs\n"
        proc, calls = run_worker(
            lock_manifest,
            needs_deps="0",
            cargo_lock_internal_only="1",
            cargo_lock_crates="pqvcs-server-sim",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertTrue(
            any(c and c[0] == "clippy" and "-p" in c and "pqvcs-server-sim" in c for c in calls),
            calls,
        )
        self.assertFalse(any("--workspace" in c and c[0] == "clippy" for c in calls), calls)
        self.assertFalse(any("fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 9. Cargo.lock fails closed when either env var is unset, 0, or empty.
        for lock_flag, lock_crates in (
            (None, None),
            ("0", "pqvcs-server-sim"),
            ("1", None),
            ("1", ""),
        ):
            with self.subTest(lock_flag=lock_flag, lock_crates=lock_crates):
                proc, calls = run_worker(
                    lock_manifest,
                    needs_deps="0",
                    cargo_lock_internal_only=lock_flag,
                    cargo_lock_crates=lock_crates,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(any("pqvcs-build-firewall" in c for c in calls), calls)
                self.assertTrue(any("--workspace" in c and c[0] == "clippy" for c in calls), calls)
                self.assertTrue(any("fault-injection" in c for c in calls), calls)
                self.assertTrue(any("--no-default-features" in c for c in calls), calls)
