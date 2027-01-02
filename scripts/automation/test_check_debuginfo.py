"""Regression tests for CI debug=0 defaults and opt-in debuginfo flags in check.sh and check.ps1."""

from __future__ import annotations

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
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary, copy_check_sh, read_check_ps1_text, read_check_sh_text
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckShDebugInfoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_debuginfo_defaults_overrides_and_opt_in_flag(self) -> None:
        repo = self.tmp_root / "repo-debuginfo"
        bin_dir = self.tmp_root / "bin-debuginfo"
        target_dir = self.tmp_root / "target-debuginfo"
        (repo / "scripts").mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        copy_check_sh(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / ".config").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / ".config" / "nextest-archive-bins.txt", repo / ".config" / "nextest-archive-bins.txt")
        (repo / "scripts" / "cargo-env.sh").write_text("# stub\n", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").write_text(
            "#!/usr/bin/env bash\nexit 0\n",
            encoding="utf-8",
        )
        (target_dir / "debug" / "pqvcs-build-firewall").chmod(0o755)

        cargo_log = self.tmp_root / "cargo-debuginfo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            record = {
                "args": args,
                "dev_debug": os.environ.get("CARGO_PROFILE_DEV_DEBUG"),
                "test_debug": os.environ.get("CARGO_PROFILE_TEST_DEBUG"),
                "dev_strip": os.environ.get("CARGO_PROFILE_DEV_STRIP"),
                "test_strip": os.environ.get("CARGO_PROFILE_TEST_STRIP"),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as h:
                h.write(json.dumps(record) + "\\n")

            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                p = Path(args[args.index("--archive-file") + 1])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"archive")
            elif args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        _write_stub_binary(
            bin_dir,
            "python3",
            "import sys\nif len(sys.argv) >= 2 and sys.argv[1] == '-c':\n    print('pqvcs-kernel')\nraise SystemExit(0)\n",
        )

        def run_sh(
            sh_args: list[str],
            extra_env: dict[str, str] | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
            if cargo_log.exists():
                cargo_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env.pop("CARGO_PROFILE_DEV_DEBUG", None)
            env.pop("CARGO_PROFILE_TEST_DEBUG", None)
            env.pop("CARGO_PROFILE_DEV_STRIP", None)
            env.pop("CARGO_PROFILE_TEST_STRIP", None)
            env.pop("CI", None)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(
                ["bash", str(check_sh_copy), *sh_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            calls = (
                [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                if cargo_log.exists()
                else []
            )
            return proc, calls

        # 1. Local default run (CI unset) leaves dev/test debuginfo and strip unset.
        archive = self.tmp_root / "default.tar.zst"
        proc, calls = run_sh(["--ci-build", "--archive-file", str(archive)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls, "expected stub cargo invocations")
        for rec in calls:
            self.assertIsNone(rec["dev_debug"], rec)
            self.assertIsNone(rec["test_debug"], rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)

        # 2. CI default run (CI=true) sets both dev and test debuginfo to 0 when unset and leaves strip unset.
        proc, calls = run_sh(["--ci-build", "--archive-file", str(archive)], {"CI": "true"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls, "expected stub cargo invocations")
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)

        # 3. Caller environment overrides are preserved on both local and CI runs when --with-debuginfo is absent.
        for ci_env in ({}, {"CI": "true"}):
            with self.subTest(ci_env=ci_env):
                proc, calls = run_sh(
                    ["--ci-build", "--archive-file", str(archive)],
                    {
                        **ci_env,
                        "CARGO_PROFILE_DEV_DEBUG": "2",
                        "CARGO_PROFILE_TEST_DEBUG": "1",
                        "CARGO_PROFILE_DEV_STRIP": "debuginfo",
                        "CARGO_PROFILE_TEST_STRIP": "none",
                    },
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(calls)
                for rec in calls:
                    self.assertEqual(rec["dev_debug"], "2", rec)
                    self.assertEqual(rec["test_debug"], "1", rec)
                    self.assertEqual(rec["dev_strip"], "debuginfo", rec)
                    self.assertEqual(rec["test_strip"], "none", rec)

        # 4. Partial caller override preserves the set variable; unset variable stays unset locally and defaults to 0 in CI.
        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CARGO_PROFILE_DEV_DEBUG": "2"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertIsNone(rec["test_debug"], rec)

        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CI": "true", "CARGO_PROFILE_DEV_DEBUG": "2"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        # 5. --with-debuginfo restores line-tables-only and strip=none in any flag position (even when CI=true or 0/symbols were inherited).
        for flag_order in (
            ["--with-debuginfo", "--ci-build", "--archive-file", str(archive)],
            ["--ci-build", "--archive-file", str(archive), "--with-debuginfo"],
        ):
            with self.subTest(flag_order=flag_order):
                proc, calls = run_sh(
                    flag_order,
                    {
                        "CI": "true",
                        "CARGO_PROFILE_DEV_DEBUG": "0",
                        "CARGO_PROFILE_TEST_DEBUG": "0",
                        "CARGO_PROFILE_DEV_STRIP": "symbols",
                        "CARGO_PROFILE_TEST_STRIP": "symbols",
                    },
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(calls)
                for rec in calls:
                    self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
                    self.assertEqual(rec["test_debug"], "line-tables-only", rec)
                    self.assertEqual(rec["dev_strip"], "none", rec)
                    self.assertEqual(rec["test_strip"], "none", rec)

        # 6. --worker leaves debuginfo/strip unset locally, defaults to debug=0 in CI, and accepts --with-debuginfo before --worker.
        proc, calls = run_sh(["--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertIsNone(rec["dev_debug"], rec)
            self.assertIsNone(rec["test_debug"], rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)

        proc, calls = run_sh(["--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"], {"CI": "true"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)

        proc, calls = run_sh(
            ["--with-debuginfo", "--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"],
            {"CI": "true", "CARGO_PROFILE_DEV_STRIP": "symbols", "CARGO_PROFILE_TEST_STRIP": "symbols"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
            self.assertEqual(rec["test_debug"], "line-tables-only", rec)
            self.assertEqual(rec["dev_strip"], "none", rec)
            self.assertEqual(rec["test_strip"], "none", rec)
        nextest_calls = [rec["args"] for rec in calls if rec["args"][:2] == ["nextest", "run"]]
        self.assertTrue(
            any("-p" in args and "pqvcs-cli" in args and "test(smoke)" in args for args in nextest_calls),
            nextest_calls,
        )

        # 7. Combining --worker with other mode flags still fails even with --with-debuginfo.
        proc_bad, _ = run_sh(["--with-debuginfo", "--compile-only", "--worker", "-p", "pqvcs-cli"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("--worker cannot be combined with other mode flags.", proc_bad.stderr)

    def test_check_sh_exports_debug_defaults_before_sourcing_cargo_env(self) -> None:
        text = read_check_sh_text(CHECK_SH)
        dev_idx = text.find("export CARGO_PROFILE_DEV_DEBUG=0")
        test_idx = text.find("export CARGO_PROFILE_TEST_DEBUG=0")
        source_idx = text.find('. "./scripts/cargo-env.sh"')
        self.assertNotEqual(dev_idx, -1)
        self.assertNotEqual(test_idx, -1)
        self.assertNotEqual(source_idx, -1)
        self.assertLess(dev_idx, source_idx)
        self.assertLess(test_idx, source_idx)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_cargo_env_sees_exported_debug_defaults(self) -> None:
        repo = self.tmp_root / "repo-cargo-env-order"
        bin_dir = self.tmp_root / "bin-cargo-env-order"
        target_dir = self.tmp_root / "target-cargo-env-order"
        (repo / "scripts").mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        copy_check_sh(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / ".config").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / ".config" / "nextest-archive-bins.txt", repo / ".config" / "nextest-archive-bins.txt")
        cargo_env_log = self.tmp_root / "cargo-env-seen.txt"
        (repo / "scripts" / "cargo-env.sh").write_text(
            f'printf "%s:%s:%s:%s\\n" "${{CARGO_PROFILE_DEV_DEBUG:-<unset>}}" "${{CARGO_PROFILE_TEST_DEBUG:-<unset>}}" "${{CARGO_PROFILE_DEV_STRIP:-<unset>}}" "${{CARGO_PROFILE_TEST_STRIP:-<unset>}}" > "{cargo_env_log}"\n',
            encoding="utf-8",
        )
        (target_dir / "debug" / "pqvcs-build-firewall").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").chmod(0o755)
        cargo_stub = textwrap.dedent(
            """\
            import sys
            from pathlib import Path
            args = sys.argv[1:]
            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                p = Path(args[args.index("--archive-file") + 1])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"archive")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive = self.tmp_root / "order.tar.zst"
        for sh_args, extra_env, expected in (
            (["--ci-build", "--archive-file", str(archive)], {}, "<unset>:<unset>:<unset>:<unset>"),
            (["--ci-build", "--archive-file", str(archive)], {"CI": "true"}, "0:0:<unset>:<unset>"),
            (
                ["--with-debuginfo", "--ci-build", "--archive-file", str(archive)],
                {"CI": "true"},
                "line-tables-only:line-tables-only:none:none",
            ),
        ):
            with self.subTest(sh_args=sh_args, extra_env=extra_env):
                if cargo_env_log.exists():
                    cargo_env_log.unlink()
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
                env["CARGO_TARGET_DIR"] = str(target_dir)
                env.pop("CARGO_PROFILE_DEV_DEBUG", None)
                env.pop("CARGO_PROFILE_TEST_DEBUG", None)
                env.pop("CARGO_PROFILE_DEV_STRIP", None)
                env.pop("CARGO_PROFILE_TEST_STRIP", None)
                env.pop("CI", None)
                env.update(extra_env)
                proc = subprocess.run(
                    ["bash", str(check_sh_copy), *sh_args],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(cargo_env_log.read_text(encoding="utf-8").strip(), expected)


class CheckPs1DebugInfoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_ps1_declares_with_debuginfo_and_scopes_debug_env(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("[switch]$WithDebugInfo", text)
        self.assertIn("$hadMsvcRustflags = Test-Path Env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", text)
        self.assertIn("$originalMsvcRustflags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", text)
        self.assertIn("$hadCargoProfileDevDebug = Test-Path Env:CARGO_PROFILE_DEV_DEBUG", text)
        self.assertIn("$hadCargoProfileTestDebug = Test-Path Env:CARGO_PROFILE_TEST_DEBUG", text)
        self.assertIn("$hadCargoProfileDevStrip = Test-Path Env:CARGO_PROFILE_DEV_STRIP", text)
        self.assertIn("$hadCargoProfileTestStrip = Test-Path Env:CARGO_PROFILE_TEST_STRIP", text)
        self.assertIn('$env:CARGO_PROFILE_DEV_DEBUG = "line-tables-only"', text)
        self.assertIn('$env:CARGO_PROFILE_TEST_DEBUG = "line-tables-only"', text)
        self.assertIn('$env:CARGO_PROFILE_DEV_STRIP = "none"', text)
        self.assertIn('$env:CARGO_PROFILE_TEST_STRIP = "none"', text)
        self.assertIn("elseif ($env:CI)", text)
        self.assertIn('$env:CARGO_PROFILE_DEV_DEBUG = "0"', text)
        self.assertIn('$env:CARGO_PROFILE_TEST_DEBUG = "0"', text)
        self.assertIn("(?i)(?:^|\\s|=)/DEBUG(?::|\\s|$)", text)
        self.assertIn("(?i)(?:^|\\s|=)/OPT(?::|\\s|$)", text)
        self.assertIn("-C link-arg=/DEBUG:NONE", text)
        self.assertIn("-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF", text)
        self.assertIn("Remove-Item Env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS -ErrorAction SilentlyContinue", text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_DEV_DEBUG -ErrorAction SilentlyContinue", text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_TEST_DEBUG -ErrorAction SilentlyContinue", text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_DEV_STRIP -ErrorAction SilentlyContinue", text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_TEST_STRIP -ErrorAction SilentlyContinue", text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_debuginfo_defaults_overrides_with_debuginfo_and_restores_env(self) -> None:
        bin_dir = self.tmp_root / "bin-debuginfo"
        bin_dir.mkdir()
        log_path = self.tmp_root / "cargo-debuginfo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            record = {
                "args": args,
                "dev_debug": os.environ.get("CARGO_PROFILE_DEV_DEBUG"),
                "test_debug": os.environ.get("CARGO_PROFILE_TEST_DEBUG"),
                "dev_strip": os.environ.get("CARGO_PROFILE_DEV_STRIP"),
                "test_strip": os.environ.get("CARGO_PROFILE_TEST_STRIP"),
                "msvc_rustflags": os.environ.get("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS"),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    if idx + 1 < len(args):
                        archive = Path(args[idx + 1])
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(b"stub-nextest-archive")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive_path = self.tmp_root / "out" / "debuginfo.tar.zst"

        def run_case(
            ps1_args: list[str],
            initial_env: dict[str, str],
        ) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]], dict[str, object]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_path)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            env.pop("CARGO_PROFILE_DEV_DEBUG", None)
            env.pop("CARGO_PROFILE_TEST_DEBUG", None)
            env.pop("CARGO_PROFILE_DEV_STRIP", None)
            env.pop("CARGO_PROFILE_TEST_STRIP", None)
            env.pop("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS", None)
            env.update(initial_env)
            post_path = self.tmp_root / "post-env.json"
            if post_path.exists():
                post_path.unlink()
            formatted_args = " ".join(
                arg if arg.startswith("-") else "'" + arg.replace("'", "''") + "'"
                for arg in ps1_args
            )
            ps1_literal = str(CHECK_PS1).replace("'", "''")
            post_literal = str(post_path).replace("'", "''")
            cmd = (
                "$LASTEXITCODE = 0; "
                f"& '{ps1_literal}' {formatted_args}; "
                "$ok = $?; "
                "$rc = if ($LASTEXITCODE) { $LASTEXITCODE } elseif (-not $ok) { 1 } else { 0 }; "
                "@{ dev_present = (Test-Path Env:CARGO_PROFILE_DEV_DEBUG); "
                "dev = $env:CARGO_PROFILE_DEV_DEBUG; "
                "test_present = (Test-Path Env:CARGO_PROFILE_TEST_DEBUG); "
                "test = $env:CARGO_PROFILE_TEST_DEBUG; "
                "dev_strip_present = (Test-Path Env:CARGO_PROFILE_DEV_STRIP); "
                "dev_strip = $env:CARGO_PROFILE_DEV_STRIP; "
                "test_strip_present = (Test-Path Env:CARGO_PROFILE_TEST_STRIP); "
                "test_strip = $env:CARGO_PROFILE_TEST_STRIP; "
                "rustflags_present = (Test-Path Env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS); "
                "rustflags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS } | "
                f"ConvertTo-Json -Compress | Set-Content -LiteralPath '{post_literal}' -Encoding UTF8; "
                "exit $rc"
            )
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", cmd],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            calls = (
                [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                if log_path.exists()
                else []
            )
            post_state = json.loads(post_path.read_text(encoding="utf-8")) if post_path.exists() else {}
            return proc, calls, post_state

        # 1. Local default run (CI unset) leaves debuginfo and strip variables unset, skips /DEBUG:NONE, and leaves env unset in finally.
        proc, calls, post = run_case(["-CiBuild", "-ArchiveFile", str(archive_path)], {})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertIsNone(rec["dev_debug"], rec)
            self.assertIsNone(rec["test_debug"], rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)
            self.assertIsNone(rec["msvc_rustflags"], rec)
        self.assertFalse(post.get("dev_present"), post)
        self.assertFalse(post.get("test_present"), post)
        self.assertFalse(post.get("dev_strip_present"), post)
        self.assertFalse(post.get("test_strip_present"), post)
        self.assertFalse(post.get("rustflags_present"), post)

        # 2. CI default run (CI=true) exports 0 when unset, leaves strip unset, appends /DEBUG:NONE and /OPT:NO{REF,ICF}, and restores unset state in finally.
        proc, calls, post = run_case(["-CiBuild", "-ArchiveFile", str(archive_path)], {"CI": "true"})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)
            self.assertIsNone(rec["dev_strip"], rec)
            self.assertIsNone(rec["test_strip"], rec)
            self.assertEqual(
                rec["msvc_rustflags"],
                "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
                rec,
            )
        self.assertFalse(post.get("dev_present"), post)
        self.assertFalse(post.get("test_present"), post)
        self.assertFalse(post.get("dev_strip_present"), post)
        self.assertFalse(post.get("test_strip_present"), post)
        self.assertFalse(post.get("rustflags_present"), post)

        # 3. Caller environment overrides are preserved and restored without /DEBUG:NONE on both local and CI runs.
        for ci_env in ({}, {"CI": "true"}):
            with self.subTest(ci_env=ci_env):
                proc, calls, post = run_case(
                    ["-CiBuild", "-ArchiveFile", str(archive_path)],
                    {
                        **ci_env,
                        "CARGO_PROFILE_DEV_DEBUG": "2",
                        "CARGO_PROFILE_TEST_DEBUG": "1",
                        "CARGO_PROFILE_DEV_STRIP": "debuginfo",
                        "CARGO_PROFILE_TEST_STRIP": "none",
                    },
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(calls)
                for rec in calls:
                    self.assertEqual(rec["dev_debug"], "2", rec)
                    self.assertEqual(rec["test_debug"], "1", rec)
                    self.assertEqual(rec["dev_strip"], "debuginfo", rec)
                    self.assertEqual(rec["test_strip"], "none", rec)
                    self.assertIsNone(rec["msvc_rustflags"], rec)
                self.assertTrue(post.get("dev_present"), post)
                self.assertEqual(post.get("dev"), "2", post)
                self.assertTrue(post.get("test_present"), post)
                self.assertEqual(post.get("test"), "1", post)
                self.assertTrue(post.get("dev_strip_present"), post)
                self.assertEqual(post.get("dev_strip"), "debuginfo", post)
                self.assertTrue(post.get("test_strip_present"), post)
                self.assertEqual(post.get("test_strip"), "none", post)
                self.assertFalse(post.get("rustflags_present"), post)

        # 4. -WithDebugInfo forces line-tables-only and strip=none, skips /DEBUG:NONE, and restores original env in finally (even in CI).
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path), "-WithDebugInfo"],
            {"CI": "true", "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_DEV_STRIP": "symbols"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
            self.assertEqual(rec["test_debug"], "line-tables-only", rec)
            self.assertEqual(rec["dev_strip"], "none", rec)
            self.assertEqual(rec["test_strip"], "none", rec)
            self.assertIsNone(rec["msvc_rustflags"], rec)
        self.assertTrue(post.get("dev_present"), post)
        self.assertEqual(post.get("dev"), "0", post)
        self.assertFalse(post.get("test_present"), post)
        self.assertTrue(post.get("dev_strip_present"), post)
        self.assertEqual(post.get("dev_strip"), "symbols", post)
        self.assertFalse(post.get("test_strip_present"), post)
        self.assertFalse(post.get("rustflags_present"), post)

        # 5. Pre-set rustflags without /DEBUG or /OPT get /DEBUG:NONE and /OPT:NO{REF,ICF} appended in CI and restored in finally.
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path)],
            {"CI": "true", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C target-feature=+crt-static"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(
                rec["msvc_rustflags"],
                "-C target-feature=+crt-static -C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
                rec,
            )
        self.assertTrue(post.get("rustflags_present"), post)
        self.assertEqual(post.get("rustflags"), "-C target-feature=+crt-static", post)

        # 6. Pre-set /DEBUG flag (case-insensitive) is preserved without appending /DEBUG:NONE in CI.
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path)],
            {"CI": "true", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/debug:full"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["msvc_rustflags"], "-C link-arg=/debug:full", rec)
        self.assertTrue(post.get("rustflags_present"), post)
        self.assertEqual(post.get("rustflags"), "-C link-arg=/debug:full", post)

        # 7. Pre-set /OPT flag (case-insensitive) is preserved without appending /OPT:NOREF or /OPT:NOICF in CI.
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path)],
            {"CI": "true", "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/opt:ref"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(
                rec["msvc_rustflags"],
                "-C link-arg=/opt:ref -C link-arg=/DEBUG:NONE",
                rec,
            )
        self.assertTrue(post.get("rustflags_present"), post)
        self.assertEqual(post.get("rustflags"), "-C link-arg=/opt:ref", post)

    def test_check_sh_and_ps1_no_fsync_defaults_and_real_fsync_flag(self) -> None:
        check_sh_text = read_check_sh_text(CHECK_SH)
        check_ps1_text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("--real-fsync)", check_sh_text)
        self.assertIn("export ORD_TEST_NO_FSYNC=0", check_sh_text)
        self.assertIn('if [[ -z "$compile_only" && -z "${ORD_TEST_NO_FSYNC+x}" ]]; then', check_sh_text)
        self.assertIn('if [[ -z "${ORD_TEST_NO_FSYNC+x}" ]]; then', check_sh_text)
        self.assertIn("export ORD_TEST_NO_FSYNC=1", check_sh_text)
        self.assertIn("env -u ORD_TEST_NO_FSYNC cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration", check_sh_text)
        self.assertIn('env -u ORD_TEST_NO_FSYNC "${nextest[@]}" "${worker_tests[@]}"', check_sh_text)

        self.assertIn("[switch]$RealFsync,", check_ps1_text)
        self.assertIn('if ($RealFsync) { $env:ORD_TEST_NO_FSYNC = "0" }', check_ps1_text)
        self.assertIn("Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue", check_ps1_text)
        fallback_start = check_ps1_text.rindex("} else {", 0, check_ps1_text.index("==> cargo-nextest not found"))
        fallback_block = check_ps1_text[fallback_start:]
        self.assertIn('if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }', fallback_block)
        self.assertLess(
            fallback_block.index("Remove-Item Env:ORD_TEST_NO_FSYNC"),
            fallback_block.index("--features fault-injection --test fault_integration"),
        )

    def test_windows_runner_no_fsync_defaults_and_fault_clearing(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("[switch]$RealFsync,", text)
        self.assertIn('if ($RealFsync) { $env:ORD_TEST_NO_FSYNC = "0" }', text)
        for start_m, end_m in (
            ("} elseif ($CiPrCore) {", '} elseif ($CiLane -ne "") {'),
            ('if (Test-StepEnabled "E5") {', '} elseif (Test-StepEnabled "ConformanceBinary")'),
            ('if (Test-StepEnabled "NoDefaultTests") {', 'if (Test-StepEnabled "FaultTests") {'),
            ("} elseif ($hasNextest) {", "==> cargo-nextest not found"),
        ):
            block = text[text.index(start_m):text.index(end_m, text.index(start_m))]
            self.assertIn('if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }', block)
        fault_block = text[text.index('if (Test-StepEnabled "FaultTests") {'):text.index("} elseif ($CiShard -ne 0) {")]
        self.assertNotIn('$env:ORD_TEST_NO_FSYNC = "1"', fault_block)
        self.assertGreaterEqual(fault_block.count("Remove-Item Env:ORD_TEST_NO_FSYNC"), 2)


if __name__ == "__main__":
    unittest.main()
