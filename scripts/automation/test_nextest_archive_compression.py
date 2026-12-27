"""Regression tests for tuned zstd nextest archive compression, allowlists, and telemetry."""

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
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def _job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


class NextestArchiveCompressionContractTests(unittest.TestCase):
    def test_no_hardcoded_zstd_level_1_in_ci_archive_builders(self) -> None:
        for path in (CHECK_SH, CHECK_PS1, CHECK_WORKFLOW):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "--zstd-level 1",
                text,
                f"{path.relative_to(ROOT)} must not hardcode --zstd-level 1",
            )

    def test_macos_build_enforces_package_filtered_allowlist_zstd_pipeline_and_telemetry(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        macos_build = _job_body(workflow_text, "macos_build")
        for token in (
            "scripts/check-archive-bin-allowlist.py --print-bins",
            "macos_archive_target_args=(--lib --tests)",
            '"${macos_archive_target_args[@]}"',
            "python3 scripts/pack-nextest-archive.py --label macos-default",
            "compression-level: 0",
        ):
            self.assertIn(token, macos_build)

    def test_all_nextest_archive_upload_steps_keep_compression_level_0(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        upload_steps = re.findall(
            r"^      - name: (Upload [^\n]*nextest archive)\n(.*?)(?=^      - |\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertGreaterEqual(len(upload_steps), 5, upload_steps)
        for step_name, body in upload_steps:
            self.assertIn(
                "compression-level: 0",
                body,
                f"{step_name} must keep compression-level: 0",
            )


class CheckShArchiveCompressionBehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _setup_fake_repo(self) -> tuple[Path, Path, Path]:
        repo = self.tmp_root / "repo"
        bin_dir = self.tmp_root / "bin"
        (repo / "scripts").mkdir(parents=True)
        (repo / ".config").mkdir(parents=True)
        bin_dir.mkdir(parents=True)

        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        shutil.copy2(
            ROOT / "scripts" / "pack-nextest-archive.py",
            repo / "scripts" / "pack-nextest-archive.py",
        )
        shutil.copy2(
            ROOT / ".config" / "nextest-archive-bins.txt",
            repo / ".config" / "nextest-archive-bins.txt",
        )
        (repo / "scripts" / "cargo-env.sh").write_text("# stub\n", encoding="utf-8")

        cargo_log = self.tmp_root / "cargo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                out = Path(args[args.index("--archive-file") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                # Write zstd magic bytes followed by synthetic payload so recompression triggers.
                out.write_bytes(b"\\x28\\xb5\\x2f\\xfd" + b"stage-payload" * 100)
                print("   Archiving 98 binaries (including 85 test binaries, 13 non-test binaries) to " + str(out), file=sys.stderr)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        return repo, bin_dir, cargo_log

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_recompresses_with_multithreaded_zstd_long_27_and_emits_telemetry(self) -> None:
        repo, bin_dir, cargo_log = self._setup_fake_repo()
        zstd_log = self.tmp_root / "zstd.jsonl"
        zstd_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_ZSTD_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            out_path = Path(args[args.index("-o") + 1])
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if "-d" in args:
                # Decompressed tar is larger than compressed output.
                out_path.write_bytes(b"U" * 1048576)
            else:
                out_path.write_bytes(b"\\x28\\xb5\\x2f\\xfd" + b"C" * 524288)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "zstd", zstd_stub)

        archive_path = self.tmp_root / "out" / "linux-nextest-archive.tar.zst"
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["STUB_CARGO_LOG"] = str(cargo_log)
        env["STUB_ZSTD_LOG"] = str(zstd_log)
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-build", "--archive-file", str(archive_path)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file())

        cargo_calls = [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(cargo_calls[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level=-5", cargo_calls[0])

        zstd_calls = [json.loads(line) for line in zstd_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(zstd_calls), 2, zstd_calls)
        self.assertIn("-d", zstd_calls[0])
        self.assertIn("-6", zstd_calls[1])
        self.assertIn("--long=27", zstd_calls[1])
        self.assertIn("-T0", zstd_calls[1])

        self.assertIn("==> nextest archive telemetry: label=linux-workspace binaries=98", proc.stdout)
        self.assertIn("uncompressed=1048576 (1.00 MiB)", proc.stdout)
        self.assertIn("compressed=524292 (0.50 MiB)", proc.stdout)
        self.assertIn("level=6 window_log=27 mode=zstd-mt", proc.stdout)
        self.assertIn("pack_s=", proc.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_rejects_window_log_above_27(self) -> None:
        repo, bin_dir, cargo_log = self._setup_fake_repo()
        archive_path = self.tmp_root / "out" / "bad-window.tar.zst"
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["STUB_CARGO_LOG"] = str(cargo_log)
        env["ORD_NEXTEST_ZSTD_WINDOW_LOG"] = "28"
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-build", "--archive-file", str(archive_path)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Invalid ORD_NEXTEST_ZSTD_WINDOW_LOG='28'", proc.stderr)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_falls_back_cleanly_when_zstd_is_absent(self) -> None:
        repo, bin_dir, cargo_log = self._setup_fake_repo()
        archive_path = self.tmp_root / "out" / "fallback.tar.zst"

        # Build a PATH without zstd by shadowing any PATH directory that contains zstd
        # with symlinks to all other executables (so bash and core POSIX tools remain usable).
        clean_path_dirs = [str(bin_dir)]
        seen_real_dirs: set[Path] = set()
        shadow_idx = 0
        for entry in os.environ.get("PATH", "").split(os.pathsep):
            if not entry:
                continue
            entry_path = Path(entry)
            if not entry_path.is_dir():
                continue
            real_dir = entry_path.resolve()
            if real_dir in seen_real_dirs:
                continue
            seen_real_dirs.add(real_dir)
            if not (real_dir / "zstd").exists():
                clean_path_dirs.append(entry)
                continue
            shadow_dir = self.tmp_root / f"no_zstd_bin_{shadow_idx}"
            shadow_idx += 1
            shadow_dir.mkdir(parents=True, exist_ok=True)
            for child in os.scandir(real_dir):
                if child.name == "zstd":
                    continue
                dst = shadow_dir / child.name
                if not dst.exists():
                    os.symlink(child.path, dst)
            clean_path_dirs.append(str(shadow_dir))

        clean_path = os.pathsep.join(clean_path_dirs)
        self.assertIsNone(shutil.which("zstd", path=clean_path))
        bash_bin = shutil.which("bash", path=clean_path)
        self.assertIsNotNone(bash_bin, "bash must remain available on clean PATH")
        assert bash_bin is not None

        env = os.environ.copy()
        env["PATH"] = clean_path
        env["STUB_CARGO_LOG"] = str(cargo_log)
        env.pop("CI", None)

        proc = subprocess.run(
            [bash_bin, str(repo / "scripts" / "check.sh"), "--ci-build", "--archive-file", str(archive_path)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        cargo_calls = [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(cargo_calls[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level", cargo_calls[0])
        self.assertEqual(cargo_calls[0][cargo_calls[0].index("--zstd-level") + 1], "6")
        self.assertIn("==> nextest archive telemetry: label=linux-workspace binaries=98", proc.stdout)
        self.assertIn("mode=nextest-direct", proc.stdout)


if __name__ == "__main__":
    unittest.main()
