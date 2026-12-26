#!/usr/bin/env python3
"""Tests verifying cargo clippy bypasses RUSTC_WRAPPER/sccache in check.sh and check.ps1
while preserving sccache for non-Clippy compilation steps."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
    from scripts.automation.test_check_static_workers import CheckShCiStaticBehaviorTest
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary
    from test_check_static_workers import CheckShCiStaticBehaviorTest

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class ClippyNoSccacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_sh_all_clippy_invocations_clear_rustc_wrapper(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
        clippy_lines = [
            line.strip()
            for line in text.splitlines()
            if "cargo clippy " in line
            and not line.lstrip().startswith("#")
            and "printf " not in line
        ]
        self.assertGreaterEqual(len(clippy_lines), 14, clippy_lines)
        for line in clippy_lines:
            self.assertIn(
                'env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy ',
                line,
            )

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_ci_static_clippy_bypasses_rustc_wrapper_while_non_clippy_steps_preserve_it(self) -> None:
        helper = CheckShCiStaticBehaviorTest("setUp")
        helper.tmp = self.tmp
        helper.tmp_root = self.tmp_root
        repo, bin_dir, target_dir, py_log = helper._prepare_synthetic_repo()
        cargo_log = self.tmp_root / "cargo-wrapper-invocations.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            entry = {
                "args": args,
                "rustc_wrapper": os.environ.get("RUSTC_WRAPPER"),
                "cargo_build_rustc_wrapper": os.environ.get("CARGO_BUILD_RUSTC_WRAPPER"),
            }
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")

            target_dir = Path(os.environ["CARGO_TARGET_DIR"])
            debug_dir = target_dir / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                fw = debug_dir / "pqvcs-build-firewall"
                fw.write_text("#!/bin/sh\\necho 'firewall ok'\\n", encoding="utf-8")
                fw.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-sign" in args:
                sign = debug_dir / "pqvcs-sign"
                sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                sign.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["STUB_PYTHON_LOG"] = str(py_log)
        env["STUB_CARGO_LOG"] = str(cargo_log)
        env["RUSTC_WRAPPER"] = "sccache"
        env["CARGO_BUILD_RUSTC_WRAPPER"] = "sccache"
        env["CI"] = "true"

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        calls = [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        clippy_calls = [c for c in calls if c["args"][:1] == ["clippy"]]
        compile_calls = [c for c in calls if c["args"][:1] in (["build"], ["test"])]

        self.assertEqual(len(clippy_calls), 5, clippy_calls)
        for call in clippy_calls:
            self.assertEqual(call["rustc_wrapper"], "", call)
            self.assertEqual(call["cargo_build_rustc_wrapper"], "", call)

        self.assertGreaterEqual(len(compile_calls), 3, compile_calls)
        for call in compile_calls:
            self.assertEqual(call["rustc_wrapper"], "sccache", call)
            self.assertEqual(call["cargo_build_rustc_wrapper"], "sccache", call)

    def test_check_ps1_clippy_bypasses_rustc_wrapper_while_preserving_non_clippy_steps(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn("function Invoke-WithoutRustcWrapper([scriptblock]$Action)", text)
        helper_start = text.index("function Invoke-WithoutRustcWrapper([scriptblock]$Action)")
        helper_end = text.index("$isDeferred8WayArchiveShard =", helper_start)
        helper_body = text[helper_start:helper_end]
        for token in (
            '$env:RUSTC_WRAPPER = ""',
            '$env:CARGO_BUILD_RUSTC_WRAPPER = ""',
            "finally {",
            "Remove-Item Env:RUSTC_WRAPPER",
            "Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER",
        ):
            self.assertIn(token, helper_body)

        clippy_lines = [
            line.strip()
            for line in text.splitlines()
            if re.search(r"\{\s*(?:Invoke-WithoutRustcWrapper\s*\{\s*)?cargo clippy\b", line)
            and not line.lstrip().startswith("#")
        ]
        self.assertGreaterEqual(len(clippy_lines), 12, clippy_lines)
        for line in clippy_lines:
            self.assertIn("Invoke-WithoutRustcWrapper {", line)
            self.assertIn("""cargo clippy --config "build.rustc-wrapper=''" """, line)
            self.assertNotIn("@cargoWrapperArgs", line)

        # Non-Clippy compilation steps must continue honoring @cargoWrapperArgs / sccache.
        self.assertIn("cargo test @cargoWrapperArgs --locked -p pqvcs-e5-test-adapter", text)
        self.assertIn("cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-cli --bin ord", text)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_check_ps1_ci_static_clippy_bypasses_rustc_wrapper_while_adapter_tests_preserve_it(self) -> None:
        bin_dir = self.tmp_root / "bin-clippy-wrapper"
        bin_dir.mkdir()
        log_path = self.tmp_root / "cargo-clippy-wrapper.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            entry = {
                "args": args,
                "rustc_wrapper": os.environ.get("RUSTC_WRAPPER", ""),
                "cargo_build_rustc_wrapper": os.environ.get("CARGO_BUILD_RUSTC_WRAPPER", ""),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")
            if args[:1] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
            raise SystemExit(0)
            """
        )
        sccache_stub = textwrap.dedent(
            """\
            import sys
            if "--show-stats" in sys.argv[1:]:
                print('{"effective_cache_mode":"Local","stats":{"compile_requests":0}}')
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "sccache", sccache_stub)

        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = "sccache"
        env["CARGO_BUILD_RUSTC_WRAPPER"] = "sccache"
        env.pop("CI", None)

        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiStatic"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        clippy_calls = [c for c in calls if c["args"][:1] == ["clippy"]]
        test_calls = [c for c in calls if c["args"][:1] == ["test"]]

        self.assertEqual(len(clippy_calls), 4, clippy_calls)
        for call in clippy_calls:
            self.assertEqual(call["rustc_wrapper"], "", call)
            self.assertEqual(call["cargo_build_rustc_wrapper"], "", call)
            self.assertIn("--config", call["args"], call)
            self.assertIn("build.rustc-wrapper=''", call["args"], call)

        self.assertGreaterEqual(len(test_calls), 1, test_calls)
        for call in test_calls:
            self.assertIn("sccache", call["rustc_wrapper"].lower(), call)


if __name__ == "__main__":
    unittest.main()
