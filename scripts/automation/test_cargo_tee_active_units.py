import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
TEE_SH = ROOT / "scripts" / "cargo-tee-active-units.sh"
TEE_CMD = ROOT / "scripts" / "cargo-tee-active-units.cmd"
TEE_PY = ROOT / "scripts" / "cargo_tee_active_units.py"
PRUNE_SCRIPT = ROOT / "scripts" / "prune-target-cache.py"


class CargoTeeActiveUnitsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _make_fake_cargo(self) -> tuple[Path, Path]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        log_path = self.tmp_root / "cargo-calls.jsonl"
        stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(args) + "\\n")

            if "metadata" in args:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel"}]}))
                sys.stderr.write("metadata stderr\\n")
                raise SystemExit(int(os.environ.get("STUB_EXIT_CODE", "0")))

            if "test" in args:
                records = [
                    {
                        "reason": "compiler-artifact",
                        "fresh": True,
                        "filenames": [
                            "target/debug/build/pqvcs_cli/0123456789abcdef/out/libpqvcs_cli-0123456789abcdef.rlib"
                        ],
                    },
                    {
                        "reason": "build-script-executed",
                        "out_dir": "target/debug/build/pqvcs_kernel/1111222233334444/out",
                    },
                    {"reason": "build-finished", "success": True},
                ]
                for rec in records:
                    print(json.dumps(rec))
                sys.stderr.write("rendered diagnostic on stderr\\n")
                raise SystemExit(int(os.environ.get("STUB_EXIT_CODE", "0")))

            print("other-subcommand-out")
            raise SystemExit(int(os.environ.get("STUB_EXIT_CODE", "0")))
            """
        )
        _write_stub_binary(bin_dir, "fake-cargo", stub)
        suffix = ".cmd" if os.name == "nt" else ""
        return bin_dir / f"fake-cargo{suffix}", log_path

    def _verify_wrapper(self, cmd_prefix: list[str], label: str) -> None:
        fake_cargo, log_path = self._make_fake_cargo()
        units_file = self.tmp_root / f"units-{label}" / "active-units.jsonl"
        base_env = os.environ.copy()
        base_env["STUB_CARGO_LOG"] = str(log_path)
        base_env["ORD_REAL_CARGO"] = str(fake_cargo)
        base_env["ORD_ACTIVE_UNITS_FILE"] = str(units_file)
        base_env.pop("STUB_EXIT_CODE", None)

        # 1. `metadata` (bare or after leading global flags) forwards directly without writing active-units file.
        for meta_args in (
            ["metadata", "--format-version", "1"],
            ["--color=auto", "metadata", "--format-version=1"],
            ["--color", "always", "metadata", "--format-version=1"],
        ):
            meta_proc = subprocess.run(
                [*cmd_prefix, *meta_args],
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(meta_proc.returncode, 0, meta_proc.stderr)
            self.assertEqual(json.loads(meta_proc.stdout)["packages"][0]["name"], "pqvcs-kernel")
            self.assertIn("metadata stderr", meta_proc.stderr)
            self.assertFalse(units_file.exists(), f"{label}: metadata must not write active-units file")

        # 2. `test` (including after leading `--color=auto` emitted by cargo-nextest) streams stdout verbatim and appends JSONL.
        test_proc = subprocess.run(
            [*cmd_prefix, "--color=auto", "test", "--no-run", "--message-format", "json-render-diagnostics"],
            env=base_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(test_proc.returncode, 0, test_proc.stderr)
        self.assertIn("rendered diagnostic on stderr", test_proc.stderr)
        self.assertTrue(units_file.is_file(), f"{label}: test must create active-units file")
        self.assertEqual(
            units_file.read_text(encoding="utf-8"),
            test_proc.stdout,
            f"{label}: teed file must match streamed stdout verbatim",
        )
        recorded = [json.loads(line) for line in units_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(
            [rec["reason"] for rec in recorded],
            ["compiler-artifact", "build-script-executed", "build-finished"],
        )

        # 3. Non-zero exit code from `cargo test` (with separate `--color always` flag) is preserved across the tee pipe.
        fail_env = dict(base_env, STUB_EXIT_CODE="101")
        fail_proc = subprocess.run(
            [*cmd_prefix, "--color", "always", "test", "--no-run", "--message-format", "json-render-diagnostics"],
            env=fail_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(fail_proc.returncode, 101, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("rendered diagnostic on stderr", fail_proc.stderr)
        self.assertEqual(
            len(units_file.read_text(encoding="utf-8").splitlines()),
            6,
            f"{label}: second test invocation should append to active-units file",
        )

        # 4. Missing ORD_REAL_CARGO fails closed.
        missing_env = dict(base_env)
        missing_env.pop("ORD_REAL_CARGO", None)
        missing_proc = subprocess.run(
            [*cmd_prefix, "test", "--no-run"],
            env=missing_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(missing_proc.returncode, 0)
        self.assertIn("ORD_REAL_CARGO", missing_proc.stderr)

        # 5. prune-target-cache.py --dry-run accepts the teed JSONL stream.
        target_dir = self.tmp_root / f"target-{label}"
        active_out = target_dir / "debug" / "build" / "pqvcs_cli" / "0123456789abcdef" / "out"
        active_out.mkdir(parents=True)
        (active_out / "libpqvcs_cli-0123456789abcdef.rlib").write_bytes(b"active")
        prune_proc = subprocess.run(
            [
                sys.executable,
                str(PRUNE_SCRIPT),
                "--target",
                str(target_dir),
                "--active-units",
                str(units_file),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("mode=cargo-units, active_units=2", prune_proc.stdout)

    def test_python_tee_helper_streams_appends_and_propagates_exit_code(self) -> None:
        self._verify_wrapper([sys.executable, str(TEE_PY)], "py")

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "scripts/cargo-tee-active-units.sh requires POSIX bash",
    )
    def test_posix_shell_tee_wrapper_streams_appends_and_propagates_exit_code(self) -> None:
        self._verify_wrapper([str(TEE_SH)], "sh")

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "scripts/cargo-tee-active-units.sh requires POSIX bash",
    )
    def test_posix_shell_tee_wrapper_records_nextest_color_prefixed_test(self) -> None:
        self._verify_wrapper([str(TEE_SH)], "sh-color")
        calls = [json.loads(line) for line in (self.tmp_root / "cargo-calls.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(calls[1], ["--color=auto", "metadata", "--format-version=1"])
        self.assertEqual(calls[3][:2], ["--color=auto", "test"])
        self.assertEqual(calls[4][:3], ["--color", "always", "test"])

    def test_windows_cmd_wrapper_contract(self) -> None:
        text = TEE_CMD.read_text(encoding="utf-8")
        self.assertIn("ORD_REAL_CARGO", text)
        self.assertIn("ORD_ACTIVE_UNITS_FILE", text)
        self.assertIn("cargo_tee_active_units.py", text)
        self.assertNotIn('if not "%~1"=="test"', text)
        self.assertIn("exit /b %ERRORLEVEL%", text)


if __name__ == "__main__":
    unittest.main()
