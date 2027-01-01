import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from scripts.automation.harness_helpers import read_check_ps1_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_SH = ROOT / "scripts" / "check.sh"


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class CheckScopeE5Test(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _install_stubs(self) -> tuple[Path, Path]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        log_path = self.tmp_root / "cargo-invocations.jsonl"

        cargo_py = bin_dir / "cargo_stub.py"
        cargo_py.write_text(
            textwrap.dedent(
                """\
                import json, os, sys
                from pathlib import Path
                args = sys.argv[1:]
                log_path = os.environ.get("ORD_STUB_CARGO_LOG")
                if log_path:
                    with open(log_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(args) + "\\n")
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    if idx + 1 < len(args):
                        archive = Path(args[idx + 1])
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(b"stub-archive")
                if args[:1] == ["metadata"]:
                    print(json.dumps({"packages": [], "workspace_members": []}))
                elif any(a.startswith("--message-format=json") for a in args):
                    print(json.dumps({"reason": "compiler-artifact", "filenames": ["target/debug/deps/stub.rlib"]}))
                """
            ),
            encoding="utf-8",
        )

        nextest_py = bin_dir / "nextest_stub.py"
        nextest_py.write_text(
            textwrap.dedent(
                """\
                import os, subprocess, sys
                from pathlib import Path
                args = sys.argv[1:]
                if args[:2] == ["nextest", "archive"]:
                    if "--archive-file" in args:
                        idx = args.index("--archive-file")
                        if idx + 1 < len(args):
                            archive = Path(args[idx + 1])
                            archive.parent.mkdir(parents=True, exist_ok=True)
                            archive.write_bytes(b"stub-archive")
                    cargo = os.environ.get("CARGO")
                    if cargo:
                        env = os.environ.copy()
                        rc = subprocess.call([cargo, "metadata", "--format-version", "1"], env=env)
                        if rc != 0:
                            sys.exit(rc)
                        sys.exit(subprocess.call([cargo, "test", "--no-run", "--message-format=json", *args[2:]], env=env))
                """
            ),
            encoding="utf-8",
        )

        if os.name == "nt":
            (bin_dir / "cargo.cmd").write_text(f'@"{sys.executable}" "{cargo_py}" %*\r\n', encoding="utf-8")
            (bin_dir / "cargo-nextest.cmd").write_text(f'@"{sys.executable}" "{nextest_py}" %*\r\n', encoding="utf-8")
        else:
            _write_executable(bin_dir / "cargo", f'#!/usr/bin/env bash\nexec "{sys.executable}" "{cargo_py}" "$@"\n')
            _write_executable(bin_dir / "cargo-nextest", f'#!/usr/bin/env bash\nexec "{sys.executable}" "{nextest_py}" "$@"\n')
        return bin_dir, log_path

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_ci_build_scope_e5_gating_and_fail_closed(self) -> None:
        bin_dir, log_path = self._install_stubs()

        def run_sh(args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            log_path.unlink(missing_ok=True)
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["ORD_STUB_CARGO_LOG"] = str(log_path)
            env.pop("CARGO_ACTIVE_UNITS_FILE", None)
            env.pop("CI", None)
            proc = subprocess.run(["bash", str(CHECK_SH), *args], cwd=ROOT, env=env, capture_output=True, text=True)
            calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()] if log_path.exists() else []
            return proc, calls

        for label, scope_args, units_args, expect_e5 in (
            ("omitted", [], [], True),
            ("false_with_active_units", ["--scope-e5", "false"], ["--active-units-file", str(self.tmp_root / "units-e5-false.jsonl")], False),
            ("eq_false_no_units", ["--scope-e5=false"], [], False),
            ("true_no_units", ["--scope-e5", "true"], [], True),
            ("eq_true_no_units", ["--scope-e5=true"], [], True),
            ("empty_fails_closed", ["--scope-e5", ""], [], True),
            ("invalid_fails_closed", ["--scope-e5=bogus"], [], True),
        ):
            with self.subTest(case=label):
                proc, calls = run_sh(["--ci-build", "--archive-file", str(self.tmp_root / f"{label}.tar.zst"), *scope_args, *units_args])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                adapter_builds = [c for c in calls if c[:1] == ["build"]]
                self.assertEqual(len(adapter_builds), 1, adapter_builds)
                self.assertIn("pqvcs-feature-qualification-adapter", adapter_builds[0])
                if expect_e5:
                    self.assertIn("pqvcs-e5-test-adapter", adapter_builds[0])
                else:
                    self.assertNotIn("pqvcs-e5-test-adapter", adapter_builds[0])

        proc_bad, _ = run_sh(["--ci-static", "--scope-e5", "false"])
        self.assertEqual(proc_bad.returncode, 2, proc_bad.stdout + proc_bad.stderr)
        self.assertIn("--scope-e5 requires --ci-build.", proc_bad.stderr)

        proc_missing_val, _ = run_sh(["--ci-build", "--archive-file", str(self.tmp_root / "m.tar.zst"), "--scope-e5"])
        self.assertEqual(proc_missing_val.returncode, 2, proc_missing_val.stdout + proc_missing_val.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_check_ps1_ci_build_scope_e5_gating_and_fail_closed(self) -> None:
        bin_dir, log_path = self._install_stubs()

        def run_ps1(args: list[str]) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            log_path.unlink(missing_ok=True)
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["ORD_STUB_CARGO_LOG"] = str(log_path)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CARGO_ACTIVE_UNITS_FILE", None)
            env.pop("CI", None)
            proc = subprocess.run(["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *args], cwd=ROOT, env=env, capture_output=True, text=True)
            calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()] if log_path.exists() else []
            return proc, calls

        for label, extra_args, expect_e5 in (
            ("false_with_active_units", ["-ScopeE5", "false", "-ActiveUnitsFile", str(self.tmp_root / "ps1-e5-false.jsonl")], False),
            ("false_without_active_units", ["-ScopeE5", "false"], False),
            ("omitted", [], True),
            ("true", ["-ScopeE5", "true"], True),
            ("empty_fails_closed", ["-ScopeE5", ""], True),
            ("invalid_fails_closed", ["-ScopeE5", "bogus"], True),
        ):
            with self.subTest(case=label):
                proc, calls = run_ps1(["-CiBuild", "-ArchiveFile", str(self.tmp_root / f"ps1-{label}.tar.zst"), *extra_args])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                has_e5_build = any(c[:1] == ["build"] and "pqvcs-e5-test-adapter" in c for c in calls)
                self.assertEqual(has_e5_build, expect_e5, calls)

        proc_bad, _ = run_ps1(["-CiStatic", "-ScopeE5", "false"])
        self.assertNotEqual(proc_bad.returncode, 0, proc_bad.stdout + proc_bad.stderr)
        self.assertIn("-ScopeE5 requires -CiBuild.", proc_bad.stdout + proc_bad.stderr)

    def test_check_ps1_declares_scope_e5_contract(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn('[string]$ScopeE5 = "true"', text)
        self.assertIn('throw "-ScopeE5 requires -CiBuild."', text)
        self.assertIn('if ($ScopeE5 -ne "false") {', text)


if __name__ == "__main__":
    unittest.main()
