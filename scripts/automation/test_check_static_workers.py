import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _extract_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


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


class CheckStaticWorkersContractTest(unittest.TestCase):
    def test_check_sh_ci_static_omits_duplicate_automation_tests_and_pairs_steps(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
        ci_static_block = _extract_block(
            text,
            'if [[ -n "$ci_static" ]]; then',
            'if [[ -n "$ci_lane" ]]; then',
        )

        # Duplicate automation and M8 lab unittest discovery are owned by check (linux automation).
        self.assertNotIn("automation_tests", ci_static_block)
        self.assertNotIn("discover -s scripts/automation", ci_static_block)
        self.assertNotIn("m8_lab", ci_static_block)
        self.assertNotIn("discover -s scripts/m8-lab", ci_static_block)

        # Snapshot drift check must remain in --ci-static.
        self.assertIn("$static_tmp/snapshot_drift", ci_static_block)
        self.assertIn("scripts/automation/stitch_snapshot.py check", ci_static_block)

        # Parallel Python worker pool must disable .pyc writes to avoid races.
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", ci_static_block)
        # Worker A runs unified parity mode and Worker B receives metadata + receipt env vars.
        self.assertIn("--verify-parity --parity-receipt", ci_static_block)
        self.assertIn('export ORD_CARGO_METADATA_PATH="$static_metadata_json"', ci_static_block)
        self.assertIn('export ORD_FMT_PARITY_RECEIPT="$static_fmt_receipt"', ci_static_block)
        self.assertIn('export ORD_FMT_PARITY_RC_PATH="$static_tmp/fmt.rc"', ci_static_block)

        launched = re.findall(
            r'(?:run_bg_step|bg_pool_launch\s+"[^"]+")\s+"\$static_tmp/([a-z0-9_]+)"',
            ci_static_block,
        )
        flushed = re.findall(
            r'flush_bg_step\s+"[^"]+"\s+"\$static_tmp/([a-z0-9_]+)"',
            ci_static_block,
        )
        self.assertTrue(launched, "expected background steps in --ci-static")
        self.assertEqual(
            len(launched),
            len(set(launched)),
            f"duplicate launched step prefixes in --ci-static: {launched}",
        )
        self.assertEqual(
            len(flushed),
            len(set(flushed)),
            f"duplicate flushed step prefixes in --ci-static: {flushed}",
        )
        self.assertEqual(
            set(launched),
            set(flushed),
            "every launched --ci-static step must be paired with a flush_bg_step",
        )

    def test_check_sh_local_path_retains_automation_tests_and_pairs_steps(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
        local_tail_block = _extract_block(
            text,
            'local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"',
            'printf \'\\033[32mAll checks passed.\\033[0m\\n\'',
        )

        self.assertIn(
            'bg_pool_launch "$local_tail_jobs" "$local_tmp/automation_tests" "$python" -m unittest discover -s scripts/automation',
            local_tail_block,
        )
        self.assertIn(
            'flush_bg_step "automation and snapshot contract tests" "$local_tmp/automation_tests"',
            local_tail_block,
        )
        self.assertIn(
            'bg_pool_launch "$local_tail_jobs" "$local_tmp/m8_lab" "$python" -m unittest discover -s scripts/m8-lab -p \'test_*.py\'',
            local_tail_block,
        )
        self.assertIn(
            'flush_bg_step "M8 lab harness unit tests" "$local_tmp/m8_lab"',
            local_tail_block,
        )

        launched = re.findall(
            r'bg_pool_launch\s+"[^"]+"\s+"\$local_tmp/([a-z0-9_]+)"',
            local_tail_block,
        )
        flushed = re.findall(
            r'flush_bg_step\s+"[^"]+"\s+"\$local_tmp/([a-z0-9_]+)"',
            local_tail_block,
        )
        self.assertEqual(len(launched), len(set(launched)))
        self.assertEqual(len(flushed), len(set(flushed)))
        self.assertEqual(set(launched), set(flushed))

    def test_check_ps1_ci_static_sets_dont_write_bytecode_and_pairs_steps(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        ci_static_block = _extract_block(
            text,
            "    if ($CiStatic) {",
            "    if ($Worker) {",
        )

        # Duplicate M8 lab unittest discovery is owned by check (linux automation).
        self.assertNotIn('"m8_lab"', ci_static_block)
        self.assertNotIn("scripts/m8-lab", ci_static_block)

        self.assertIn('$env:PYTHONDONTWRITEBYTECODE = "1"', ci_static_block)
        self.assertIn("--verify-parity --parity-receipt", ci_static_block)
        self.assertIn("$env:ORD_CARGO_METADATA_PATH = $metadataPath", ci_static_block)
        self.assertIn("$env:ORD_FMT_PARITY_RECEIPT = $fmtReceiptPath", ci_static_block)
        self.assertIn('$env:ORD_FMT_PARITY_RC_PATH = (Join-Path $tmpDir "fmt.rc")', ci_static_block)
        self.assertIn("CreateRunspacePool", ci_static_block)

        worker_a_steps = re.findall(
            r'Invoke-BgStep\s+\(Join-Path\s+\$tmpDir\s+"([a-z0-9_]+)"\)',
            ci_static_block,
        )
        worker_b_steps = re.findall(
            r'Prefix\s*=\s*\(Join-Path\s+\$tmpDir\s+"([a-z0-9_]+)"\)',
            ci_static_block,
        )
        flushed_steps = re.findall(
            r'Prefix\s*=\s*\(Join-Path\s+\$staticTmpDir\s+"([a-z0-9_]+)"\)',
            ci_static_block,
        )

        launched = worker_a_steps + worker_b_steps
        self.assertTrue(worker_a_steps)
        self.assertTrue(worker_b_steps)
        self.assertEqual(len(launched), len(set(launched)))
        self.assertEqual(len(flushed_steps), len(set(flushed_steps)))
        self.assertEqual(set(launched), set(flushed_steps))


class CheckShCiStaticBehaviorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _prepare_synthetic_repo(self) -> tuple[Path, Path, Path, Path]:
        repo = self.tmp_root / "repo"
        (repo / "scripts" / "experiment-2").mkdir(parents=True)
        (repo / "docs" / "m8").mkdir(parents=True)

        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)

        (repo / "scripts" / "cargo-env.sh").write_text(
            "restore_sparse_registry_config() { :; }\n",
            encoding="utf-8",
        )
        (repo / "scripts" / "experiment-2" / "selftest.sh").write_text(
            "#!/usr/bin/env bash\necho 'experiment2 ok'\n",
            encoding="utf-8",
        )
        (repo / "scripts" / "onramp-action-test.sh").write_text(
            "#!/usr/bin/env bash\necho \"onramp $1 ok\"\n",
            encoding="utf-8",
        )
        (repo / "docs" / "m8" / "test_stub.py").write_text(
            "# stub static m8 suite\n",
            encoding="utf-8",
        )

        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        target_dir = self.tmp_root / "target"
        py_log = self.tmp_root / "python-invocations.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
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

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_PYTHON_LOG"])
            entry = {
                "args": args,
                "dont_write_bytecode": os.environ.get("PYTHONDONTWRITEBYTECODE", ""),
                "metadata_path": os.environ.get("ORD_CARGO_METADATA_PATH", ""),
                "parity_receipt": os.environ.get("ORD_FMT_PARITY_RECEIPT", ""),
                "parity_rc_path": os.environ.get("ORD_FMT_PARITY_RC_PATH", ""),
            }
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")

            fail_substr = os.environ.get("STUB_FAIL_ARG_SUBSTR", "")
            joined = " ".join(args)
            if fail_substr and fail_substr in joined:
                print(f"simulated failure for: {joined}", file=sys.stderr)
                raise SystemExit(17)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )

        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "python3", python_stub)
        return repo, bin_dir, target_dir, py_log

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_skips_automation_tests_and_propagates_worker_failure_after_flush(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()

        def run_ci_static(fail_substr: str = "") -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env.pop("CI", None)
            return subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_ci_static()
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("==> context doc and snapshot drift check", ok_proc.stdout)
        self.assertNotIn("==> automation and snapshot contract tests", ok_proc.stdout)
        self.assertNotIn("==> M8 lab harness unit tests", ok_proc.stdout)
        self.assertIn("Linux CI static checks passed.", ok_proc.stdout)

        records = [
            json.loads(line)
            for line in py_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertFalse(
            any("scripts/automation" in " ".join(r["args"]) and "unittest" in r["args"] for r in records),
            f"unexpected scripts/automation unittest run in --ci-static: {records}",
        )
        self.assertFalse(
            any("scripts/m8-lab" in " ".join(r["args"]) and "unittest" in r["args"] for r in records),
            f"unexpected scripts/m8-lab unittest run in --ci-static: {records}",
        )
        fmt_records = [r for r in records if r["args"][:1] == ["scripts/check_fmt.py"]]
        self.assertEqual(len(fmt_records), 1, fmt_records)
        self.assertIn("--verify-parity", fmt_records[0]["args"])
        self.assertIn("--parity-receipt", fmt_records[0]["args"])
        worker_b_records = [r for r in records if r["args"][:1] != ["scripts/check_fmt.py"]]
        self.assertTrue(worker_b_records)
        for rec in worker_b_records:
            self.assertEqual(
                rec["dont_write_bytecode"],
                "1",
                f"expected PYTHONDONTWRITEBYTECODE=1 for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["metadata_path"].endswith("cargo-metadata.json"),
                f"expected ORD_CARGO_METADATA_PATH for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["parity_receipt"].endswith("fmt-parity.json"),
                f"expected ORD_FMT_PARITY_RECEIPT for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["parity_rc_path"].endswith("fmt.rc"),
                f"expected ORD_FMT_PARITY_RC_PATH for Worker B step: {rec}",
            )

        # Simulate a non-zero exit in a parallel Worker B step and verify all later
        # steps still flush deterministically before --ci-static exits non-zero.
        fail_proc = run_ci_static(fail_substr="docs/m7")
        self.assertEqual(fail_proc.returncode, 17, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: conformance suites (docs/m7)", fail_proc.stdout)
        self.assertIn("==> context doc and snapshot drift check", fail_proc.stdout)
        self.assertIn("==> experiment-2 harness self-test", fail_proc.stdout)
        self.assertIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("Linux CI static checks passed.", fail_proc.stdout)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    @unittest.skipIf(
        os.name == "nt",
        "check.ps1 runs target\\debug\\pqvcs-build-firewall.exe by absolute path on Windows, "
        "and a test cannot fake a real .exe without a compiler (a .cmd shim is not found). "
        "Linux CI runs this test through pwsh.",
    )
    def test_check_ps1_ci_static_propagates_worker_failure_after_flush(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()
        check_ps1_copy = repo / "scripts" / "check.ps1"
        shutil.copy2(CHECK_PS1, check_ps1_copy)

        # Ensure stub firewall binary exists for both POSIX and Windows names.
        fw_stub = textwrap.dedent(
            """\
            print("firewall ok")
            raise SystemExit(0)
            """
        )
        debug_dir = target_dir / "debug"
        debug_dir.mkdir(parents=True, exist_ok=True)
        _write_stub_binary(debug_dir, "pqvcs-build-firewall", fw_stub)

        def run_ps1_ci_static(fail_substr: str = "") -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            return subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(check_ps1_copy), "-CiStatic"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_ps1_ci_static()
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertNotIn("==> M8 lab harness unit tests", ok_proc.stdout)
        self.assertIn("Windows CI static checks passed.", ok_proc.stdout)

        records = [
            json.loads(line)
            for line in py_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertFalse(
            any("scripts/m8-lab" in " ".join(r["args"]) and "unittest" in r["args"] for r in records),
            f"unexpected scripts/m8-lab unittest run in -CiStatic: {records}",
        )
        fmt_records = [r for r in records if r["args"][:1] == ["scripts/check_fmt.py"]]
        self.assertEqual(len(fmt_records), 1, fmt_records)
        self.assertIn("--verify-parity", fmt_records[0]["args"])
        self.assertIn("--parity-receipt", fmt_records[0]["args"])
        worker_b_records = [r for r in records if r["args"][:1] != ["scripts/check_fmt.py"]]
        self.assertTrue(worker_b_records)
        for rec in worker_b_records:
            self.assertEqual(
                rec["dont_write_bytecode"],
                "1",
                f"expected PYTHONDONTWRITEBYTECODE=1 for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["metadata_path"].endswith("cargo-metadata.json"),
                f"expected ORD_CARGO_METADATA_PATH for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["parity_receipt"].endswith("fmt-parity.json"),
                f"expected ORD_FMT_PARITY_RECEIPT for Worker B step: {rec}",
            )
            self.assertTrue(
                rec["parity_rc_path"].endswith("fmt.rc"),
                f"expected ORD_FMT_PARITY_RC_PATH for Worker B step: {rec}",
            )

        fail_proc = run_ps1_ci_static(fail_substr="docs/m9")
        self.assertEqual(fail_proc.returncode, 17, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: M9 corpus, schema and byte-identical tests", fail_proc.stdout)
        self.assertIn("==> context doc and snapshot drift check", fail_proc.stdout)
        self.assertIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("Windows CI static checks passed.", fail_proc.stdout)


class CiBuildOverlapContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_ps1_ci_build_overlaps_firewall_graph_with_archive_and_cleans_up(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        start = text.index("if ($CiBuild) {")
        end = text.index("} elseif ($CiStatic) {", start)
        block = text[start:end]

        launch_idx = block.index("scripts/generate-firewall-graph.py")
        archive_idx = block.index('Step "cargo nextest archive"')
        flush_idx = block.index('Write-BgStepResult "generate precomputed firewall graph"')
        finally_idx = block.index("} finally {", flush_idx)

        self.assertLess(
            launch_idx,
            archive_idx,
            "check.ps1 -CiBuild must start generate-firewall-graph.py before cargo nextest archive",
        )
        self.assertLess(
            archive_idx,
            flush_idx,
            "check.ps1 -CiBuild must flush generate-firewall-graph.py via Write-BgStepResult after archive",
        )
        self.assertIn(".BeginInvoke()", block[launch_idx:archive_idx])
        self.assertIn(".EndInvoke(", block[archive_idx:flush_idx])
        self.assertIn(".Kill($true)", block[finally_idx:])

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "check.sh --ci-build subprocess overlap tests require POSIX bash",
    )
    def test_check_sh_ci_build_overlaps_and_propagates_firewall_graph_failure(self) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        overlap_marker = self.tmp_root / "graph-started"
        archive_saw_marker = self.tmp_root / "archive-saw-graph"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            mode = os.environ.get("STUB_MODE", "ok")

            if args[:2] == ["nextest", "archive"]:
                marker = Path(os.environ["STUB_OVERLAP_MARKER"])
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not marker.exists():
                    time.sleep(0.02)
                if marker.exists():
                    Path(os.environ["STUB_ARCHIVE_SAW_MARKER"]).write_text("yes", encoding="utf-8")
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    archive = Path(args[idx + 1])
                    archive.parent.mkdir(parents=True, exist_ok=True)
                    archive.write_bytes(b"stub-archive")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                Path(os.environ["STUB_OVERLAP_MARKER"]).write_text("started", encoding="utf-8")
                print(json.dumps({"workspace_root": os.getcwd()}))
                raise SystemExit(0)

            if args[:1] == ["tree"]:
                if mode == "graph_fail":
                    sys.stderr.write("stub tree exploded\\n")
                    raise SystemExit(42)
                print("default")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        minimal_path = f"{bin_dir}:/usr/bin:/bin"

        if shutil.which("zstd", path=minimal_path):
            clean_bin = self.tmp_root / "clean_bin"
            clean_bin.mkdir()
            for tool in ("bash", "sh", "dirname", "mkdir", "mktemp", "rm", "cat", "pgrep", "pkill", "kill", "python3"):
                resolved = shutil.which(tool)
                if resolved:
                    os.symlink(resolved, clean_bin / tool)
            minimal_path = f"{bin_dir}:{clean_bin}"

        def run_check_sh(mode: str, suffix: str) -> subprocess.CompletedProcess[str]:
            env = {
                "PATH": minimal_path,
                "HOME": str(self.tmp_root),
                "RUNNER_TEMP": str(self.tmp_root),
                "STUB_MODE": mode,
                "STUB_OVERLAP_MARKER": str(overlap_marker),
                "STUB_ARCHIVE_SAW_MARKER": str(archive_saw_marker),
            }
            return subprocess.run(
                [
                    "bash",
                    str(CHECK_SH),
                    "--ci-build",
                    "--archive-file",
                    str(self.tmp_root / f"archive-{suffix}.tar.zst"),
                    "--firewall-graph-json",
                    str(self.tmp_root / f"graph-{suffix}.json"),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_check_sh("ok", "ok")
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertTrue(
            archive_saw_marker.exists(),
            "expected generate-firewall-graph.py to overlap with cargo nextest archive",
        )
        graph_file = self.tmp_root / "graph-ok.json"
        self.assertTrue(graph_file.is_file())
        parsed = json.loads(graph_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed["schema_version"], "1")

        overlap_marker.unlink(missing_ok=True)
        archive_saw_marker.unlink(missing_ok=True)
        fail_proc = run_check_sh("graph_fail", "fail")
        self.assertEqual(fail_proc.returncode, 42, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: generate precomputed firewall graph", fail_proc.stdout)
        self.assertIn("stub tree exploded", fail_proc.stdout)

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "check.sh --ci-build cleanup trap test requires POSIX bash",
    )
    def test_check_sh_ci_build_kills_background_graph_on_archive_failure(self) -> None:
        import time

        bin_dir = self.tmp_root / "bin_cleanup"
        bin_dir.mkdir()
        pid_file = self.tmp_root / "bg-cargo.pid"

        cargo_stub = textwrap.dedent(
            """\
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            pid_file = Path(os.environ["STUB_BG_PID_FILE"])

            if args[:2] == ["nextest", "archive"]:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not pid_file.exists():
                    time.sleep(0.02)
                sys.stderr.write("simulated archive failure\\n")
                raise SystemExit(7)

            if args[:1] == ["metadata"]:
                pid_file.write_text(str(os.getpid()), encoding="utf-8")
                time.sleep(30.0)
                raise SystemExit(0)

            time.sleep(30.0)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        clean_bin = self.tmp_root / "clean_bin_cleanup"
        clean_bin.mkdir()
        for tool in ("bash", "sh", "dirname", "mkdir", "mktemp", "rm", "cat", "pgrep", "pkill", "kill", "python3"):
            resolved = shutil.which(tool)
            if resolved:
                os.symlink(resolved, clean_bin / tool)

        env = {
            "PATH": f"{bin_dir}:{clean_bin}",
            "HOME": str(self.tmp_root),
            "RUNNER_TEMP": str(self.tmp_root),
            "STUB_BG_PID_FILE": str(pid_file),
        }
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                "bash",
                str(CHECK_SH),
                "--ci-build",
                "--archive-file",
                str(self.tmp_root / "archive-cleanup.tar.zst"),
                "--firewall-graph-json",
                str(self.tmp_root / "graph-cleanup.json"),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        elapsed = time.monotonic() - t0
        self.assertNotEqual(proc.returncode, 0)
        self.assertLess(elapsed, 10.0, "check.sh should not wait for 30s background process")
        self.assertTrue(pid_file.exists(), "background metadata stub should have started")

        bg_pid = int(pid_file.read_text(encoding="utf-8").strip())
        alive = True
        for _ in range(25):
            try:
                os.kill(bg_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        self.assertFalse(alive, f"background cargo process {bg_pid} survived archive failure")


if __name__ == "__main__":
    unittest.main()
