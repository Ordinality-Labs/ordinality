import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
PRUNE_SCRIPT = ROOT / "scripts" / "prune-target-cache.py"


def _write_stub_binary(bin_dir: Path, name: str, python_body: str) -> None:
    impl_path = bin_dir / f"{name}_stub.py"
    impl_path.write_text(python_body, encoding="utf-8")
    if os.name == "nt":
        wrapper = bin_dir / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl_path}" %*\r\n',
            encoding="utf-8",
        )
    else:
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{impl_path}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)


class CheckPs1ActiveUnitsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _install_cargo_stubs(self) -> tuple[Path, Path]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "cargo-invocations.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    if idx + 1 < len(args):
                        archive = Path(args[idx + 1])
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(b"stub-nextest-archive")
                raise SystemExit(0)

            if args and args[0] == "test" and "--message-format=json" in args:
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
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        nextest_stub = "raise SystemExit(0)\n"
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)
        return bin_dir, log_path

    def _run_check_ps1(
        self,
        bin_dir: Path,
        log_path: Path,
        ps1_args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = ""
        env.pop("CI", None)
        return subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_check_ps1_declares_named_active_units_parameter_and_recorder(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('[string]$ActiveUnitsFile = ""', text)
        self.assertIn("function Record-CargoJsonUnits", text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_with_active_units_file_records_json_units(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "out" / "archive.tar.zst"
        active_units_path = self.tmp_root / "out" / "cargo-active-units.jsonl"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file(), "stub archive should be created")
        self.assertTrue(active_units_path.is_file(), "ActiveUnitsFile should be written")

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertEqual(invocations[1][:4], ["test", "--locked", "--no-run", "--message-format=json"])

        recorded_lines = [
            json.loads(line)
            for line in active_units_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        reasons = [rec["reason"] for rec in recorded_lines]
        self.assertIn("compiler-artifact", reasons)
        self.assertIn("build-script-executed", reasons)

        # Verify prune-target-cache.py --dry-run accepts the recorded active-units stream.
        target_dir = self.tmp_root / "target"
        active_unit_out = target_dir / "debug" / "build" / "pqvcs_cli" / "0123456789abcdef" / "out"
        active_unit_out.mkdir(parents=True)
        (active_unit_out / "libpqvcs_cli-0123456789abcdef.rlib").write_bytes(b"active")

        prune_proc = subprocess.run(
            [
                sys.executable,
                str(PRUNE_SCRIPT),
                "--target",
                str(target_dir),
                "--active-units",
                str(active_units_path),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("mode=cargo-units, active_units=2", prune_proc.stdout)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_fault_lane_binds_active_units_file_as_named_parameter(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "fault-archive.tar.zst"
        active_units_path = self.tmp_root / "fault-active-units.jsonl"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiLane",
                "FaultTests",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(active_units_path.is_file())

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertIn("fault-injection", invocations[0])
        self.assertIn("--message-format=json", invocations[1])
        self.assertIn("fault-injection", invocations[1])

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_with_empty_active_units_file_skips_json_recording(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "no-units-archive.tar.zst"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                "",
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 1, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])


if __name__ == "__main__":
    unittest.main()
