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

_AUTOMATION_DIR = str(Path(__file__).resolve().parent)
if _AUTOMATION_DIR not in sys.path:
    sys.path.insert(0, _AUTOMATION_DIR)

from harness_helpers import write_stub_binary as _write_python_stub_binary  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _write_stub_binary(
    bin_dir: Path,
    name: str,
    python_body: str,
    posix_sh_body: str | None = None,
) -> None:
    if os.name != "nt" and posix_sh_body is not None:
        wrapper = bin_dir / name
        wrapper.write_text(f"#!/bin/sh\n{posix_sh_body}", encoding="utf-8")
        wrapper.chmod(0o755)
        return
    _write_python_stub_binary(bin_dir, name, python_body)


def _extract_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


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

        # Prototype audits must run alongside doc honesty and CLI coverage.
        self.assertIn("$static_tmp/prototype_audit", ci_static_block)
        self.assertIn("docs/prototypes/prototype_audit.py", ci_static_block)
        self.assertIn("$static_tmp/prototype_workbench_audit", ci_static_block)
        self.assertIn("docs/prototypes/action-log-workbench/prototype_audit.py", ci_static_block)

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
            'bg_pool_launch "$local_tail_jobs" "$local_tmp/automation_tests" "$python" scripts/automation/run_tests.py -j "$local_tail_jobs"',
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
        self.assertIn("docs/prototypes/prototype_audit.py", ci_static_block)
        self.assertIn("docs/prototypes/action-log-workbench/prototype_audit.py", ci_static_block)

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

        # Windows -CiStatic must use an in-process RunspacePool with zero Start-Job spawns.
        self.assertNotIn("Start-Job", ci_static_block)
        self.assertIn("Invoke-HostedClientLibTests -NoExit", ci_static_block)

    def test_check_ps1_record_cargo_json_units_hosted_client_and_local_overlap_contracts(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")

        record_block = _extract_block(
            text,
            "    function Record-CargoJsonUnits(",
            "    function Invoke-HostedClientLibTests(",
        )
        self.assertNotIn("ForEach-Object", record_block)
        self.assertIn("[IO.File]::AppendAllLines($ActiveUnitsFile", record_block)

        hosted_block = _extract_block(
            text,
            "    function Invoke-HostedClientLibTests(",
            "    $isDeferred8WayArchiveShard =",
        )
        self.assertIn(
            "cargo test @cargoWrapperArgs --locked --no-run --message-format=json-render-diagnostics -p pqvcs-hosted-client --lib",
            hosted_block,
        )
        self.assertIn('Step-TestRun "cargo test (hosted-client)" { & $hostedClientTestExe }', hosted_block)

        local_block = _extract_block(
            text,
            '    $runFormat = Test-StepEnabled "Format"',
            "    function Invoke-BinaryConformanceSuites {",
        )
        self.assertIn("Invoke-StaticCargoMetadata $localStaticMetadataPath", local_block)
        self.assertIn("CreateRunspacePool", local_block)
        self.assertIn('"scripts/check_fmt.py", "--metadata-path", $localStaticMetadataPath', local_block)
        self.assertIn('Args = @("--metadata-path", $localStaticMetadataPath, ".")', local_block)
        self.assertIn('"--metadata-path", $metadataPath, "--locked", "--all-features", "check"', local_block)
        self.assertNotIn('if (Test-StepEnabled "CargoDeny") {', text)

    def test_check_scripts_invoke_worker_plan_once_without_inline_reimport(self) -> None:
        for script_path in (CHECK_SH, CHECK_PS1):
            text = script_path.read_text(encoding="utf-8")
            self.assertIn("scripts/ci-scope-graph.py --repo-root . --worker-plan", text)
            self.assertNotIn('spec_from_file_location("ci_scope_graph"', text)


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

        cargo_sh_stub = textwrap.dedent(
            """\
            debug_dir="${CARGO_TARGET_DIR}/debug"
            mkdir -p "$debug_dir"
            if [ "${1:-}" = "build" ]; then
              for arg in "$@"; do
                if [ "$arg" = "pqvcs-build-firewall" ]; then
                  printf '#!/bin/sh\\necho '\\''firewall ok'\\''\\n' > "$debug_dir/pqvcs-build-firewall"
                  chmod 755 "$debug_dir/pqvcs-build-firewall"
                  exit 0
                fi
                if [ "$arg" = "pqvcs-sign" ]; then
                  printf '#!/bin/sh\\nexit 0\\n' > "$debug_dir/pqvcs-sign"
                  chmod 755 "$debug_dir/pqvcs-sign"
                  exit 0
                fi
              done
            fi
            if [ "${1:-}" = "test" ]; then
              printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\\n'
              exit 0
            fi
            exit 0
            """
        )

        python_sh_stub = textwrap.dedent(
            """\
            json_escape() {
              _s="$1"
              _out=""
              while :; do
                case "$_s" in
                  *\\\\*)
                    _out="${_out}${_s%%\\\\*}\\\\\\\\"
                    _s="${_s#*\\\\}"
                    ;;
                  *)
                    _out="${_out}${_s}"
                    break
                    ;;
                esac
              done
              _s="$_out"
              _out=""
              while :; do
                case "$_s" in
                  *\\"*)
                    _out="${_out}${_s%%\\"*}\\\\\\""
                    _s="${_s#*\\"}"
                    ;;
                  *)
                    _out="${_out}${_s}"
                    break
                    ;;
                esac
              done
              _escaped="$_out"
            }

            args_json=""
            sep=""
            for arg in "$@"; do
              json_escape "$arg"
              args_json="${args_json}${sep}\\"${_escaped}\\""
              sep=", "
            done

            json_escape "${PYTHONDONTWRITEBYTECODE:-}"
            dwb="$_escaped"
            json_escape "${ORD_CARGO_METADATA_PATH:-}"
            meta="$_escaped"
            json_escape "${ORD_FMT_PARITY_RECEIPT:-}"
            receipt="$_escaped"
            json_escape "${ORD_FMT_PARITY_RC_PATH:-}"
            rc_path="$_escaped"

            line="{\\"args\\": [${args_json}], \\"dont_write_bytecode\\": \\"${dwb}\\", \\"metadata_path\\": \\"${meta}\\", \\"parity_receipt\\": \\"${receipt}\\", \\"parity_rc_path\\": \\"${rc_path}\\"}"
            printf '%s\\n' "$line" >> "$STUB_PYTHON_LOG"

            IFS=' '
            joined="$*"
            if [ -n "${STUB_FAIL_ARG_SUBSTR:-}" ]; then
              case "$joined" in
                *"$STUB_FAIL_ARG_SUBSTR"*)
                  printf 'simulated failure for: %s\\n' "$joined" >&2
                  exit 17
                  ;;
              esac
            fi
            printf 'stub python ok: %s\\n' "$joined"
            exit 0
            """
        )

        _write_stub_binary(bin_dir, "cargo", cargo_stub, posix_sh_body=cargo_sh_stub)
        _write_stub_binary(bin_dir, "python3", python_stub, posix_sh_body=python_sh_stub)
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
        _write_stub_binary(
            debug_dir,
            "pqvcs-build-firewall",
            fw_stub,
            posix_sh_body="printf 'firewall ok\\n'\nexit 0\n",
        )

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

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_local_mode_shares_metadata_overlaps_checks_and_preserves_compile_only(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()
        cargo_log = self.tmp_root / "local-cargo-invocations.jsonl"
        fw_log = self.tmp_root / "local-firewall-invocations.jsonl"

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

            target_dir = Path(os.environ["CARGO_TARGET_DIR"])
            debug_dir = target_dir / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                fw = debug_dir / "pqvcs-build-firewall"
                fw.write_text(
                    '#!/bin/sh\\n'
                    'printf "%s\\\\n" "$*" >> "$STUB_FW_LOG"\\n'
                    'echo "firewall ok"\\n',
                    encoding="utf-8",
                )
                fw.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-cli" in args:
                ord_bin = debug_dir / "ord"
                ord_bin.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                ord_bin.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-sign" in args:
                sign = debug_dir / "pqvcs-sign"
                sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                sign.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
                raise SystemExit(0)

            if args[:1] == ["test"] or args[:1] == ["nextest"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            if len(args) >= 2 and args[0] == "-c":
                print("pqvcs-kernel")
                raise SystemExit(0)

            log_file = Path(os.environ["STUB_PYTHON_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"args": args}) + "\\n")

            fail_substr = os.environ.get("STUB_FAIL_ARG_SUBSTR", "")
            joined = " ".join(args)
            if fail_substr and fail_substr in joined:
                print(f"simulated local failure for: {joined}", file=sys.stderr)
                raise SystemExit(19)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "python3", python_stub)

        def run_local(extra_args: list[str], fail_substr: str = "") -> tuple[subprocess.CompletedProcess[str], list[list[str]], list[list[str]], list[list[str]]]:
            for p in (cargo_log, fw_log, py_log):
                if p.exists():
                    p.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env["STUB_FW_LOG"] = str(fw_log)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env.pop("CI", None)
            proc = subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), *extra_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            cargo_calls = [json.loads(l) for l in cargo_log.read_text(encoding="utf-8").splitlines() if l.strip()] if cargo_log.exists() else []
            fw_calls = [l.split() for l in fw_log.read_text(encoding="utf-8").splitlines() if l.strip()] if fw_log.exists() else []
            py_calls = [json.loads(l)["args"] for l in py_log.read_text(encoding="utf-8").splitlines() if l.strip()] if py_log.exists() else []
            return proc, cargo_calls, fw_calls, py_calls

        # 1. Full local mode: single shared metadata (--all-features) shared across fmt, firewall, and deny.
        ok_proc, cargo_calls, fw_calls, py_calls = run_local([])
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("All checks passed.", ok_proc.stdout)

        all_feat_meta_calls = [c for c in cargo_calls if c[:1] == ["metadata"] and "--all-features" in c]
        self.assertEqual(len(all_feat_meta_calls), 1, all_feat_meta_calls)

        fmt_calls = [c for c in py_calls if c[:1] == ["scripts/check_fmt.py"]]
        self.assertEqual(len(fmt_calls), 1, fmt_calls)
        self.assertIn("--metadata-path", fmt_calls[0])
        fmt_meta = fmt_calls[0][fmt_calls[0].index("--metadata-path") + 1]

        self.assertEqual(len(fw_calls), 1, fw_calls)
        self.assertIn("--metadata-path", fw_calls[0])
        fw_meta = fw_calls[0][fw_calls[0].index("--metadata-path") + 1]

        deny_calls = [c for c in cargo_calls if c[:1] == ["deny"]]
        self.assertEqual(len(deny_calls), 1, deny_calls)
        self.assertIn("--metadata-path", deny_calls[0])
        deny_meta = deny_calls[0][deny_calls[0].index("--metadata-path") + 1]

        self.assertEqual(fmt_meta, fw_meta)
        self.assertEqual(fw_meta, deny_meta)
        self.assertFalse(Path(fmt_meta).exists(), f"temp metadata dir not cleaned up: {fmt_meta}")

        # 2. --compile-only skips fmt, 3 pre-clippy guards, and cargo deny, but still runs firewall & wildcard guard.
        co_proc, co_cargo, co_fw, co_py = run_local(["--compile-only"])
        self.assertEqual(co_proc.returncode, 0, co_proc.stdout + co_proc.stderr)
        self.assertEqual([c for c in co_cargo if c[:1] == ["deny"]], [], co_cargo)
        self.assertEqual([c for c in co_py if c[:1] == ["scripts/check_fmt.py"]], [], co_py)
        self.assertEqual(len(co_fw), 1, co_fw)
        self.assertIn("--metadata-path", co_fw[0])
        self.assertTrue(any(c[:1] == ["scripts/check-wildcard-reexports.py"] for c in co_py), co_py)

        # 3. Failing background static step reports exact step name and exit code.
        fail_proc, _, _, _ = run_local([], fail_substr="check-no-path-attrs.py")
        self.assertEqual(fail_proc.returncode, 19, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: no #[path] attributes", fail_proc.stdout)
        self.assertIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("All checks passed.", fail_proc.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_active_units_capture_for_ci_build_static_and_lanes(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        repo = root / "repo"
        bin_dir = root / "bin"
        target_dir = root / "target"
        (repo / "scripts").mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        shutil.copy2(CHECK_SH, repo / "scripts" / "check.sh")
        (repo / "scripts" / "cargo-env.sh").write_text("# stub\n", encoding="utf-8")
        (repo / "scripts" / "onramp-action-test.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (repo / "scripts" / "onramp-action-test.sh").chmod(0o755)
        (repo / "scripts" / "experiment-2").mkdir(parents=True)
        (repo / "scripts" / "experiment-2" / "selftest.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (repo / "scripts" / "experiment-2" / "selftest.sh").chmod(0o755)
        (repo / "docs" / "m8").mkdir(parents=True)
        (repo / "docs" / "m8" / "test_stub.py").write_text("", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").chmod(0o755)

        cargo_log = root / "cargo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as h:
                h.write(json.dumps(args) + "\\n")

            if os.environ.get("STUB_FAIL_CLIPPY") == "1" and args[:1] == ["clippy"]:
                print("error[E0001]: simulated clippy diagnostic", file=sys.stderr)
                raise SystemExit(101)

            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                p = Path(args[args.index("--archive-file") + 1])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"archive")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
                raise SystemExit(0)

            if "--message-format=json-render-diagnostics" in args:
                tag = args[0]
                rec = {
                    "reason": "compiler-artifact",
                    "fresh": True,
                    "filenames": [f"target/debug/build/{tag}/0123456789abcdef/out/lib{tag}-0123456789abcdef.rlib"],
                }
                print(json.dumps(rec))
                print("rendered diagnostic line", file=sys.stderr)
                if args[:1] == ["test"] and "--doc" in args:
                    print("test result: ok. 2 passed; 0 failed")
                raise SystemExit(0)

            if args[:1] == ["test"] and "-p" in args and "pqvcs-hosted-client" in args:
                print("test result: ok. 3 passed; 0 failed")
                raise SystemExit(0)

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

        def run_sh(sh_args: list[str], extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
            if cargo_log.exists():
                cargo_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env.pop("CARGO_ACTIVE_UNITS_FILE", None)
            env.pop("PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN", None)
            env.pop("PQVCS_E5_TEST_ADAPTER_BIN", None)
            env.pop("PQVCS_SIGN_BIN", None)
            env.pop("ORD_M8_REPLAY_BIN", None)
            env.pop("CI", None)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(["bash", str(repo / "scripts" / "check.sh"), *sh_args], cwd=repo, env=env, capture_output=True, text=True)
            calls = [json.loads(l) for l in cargo_log.read_text(encoding="utf-8").splitlines() if l.strip()] if cargo_log.exists() else []
            return proc, calls

        # 1. --ci-build with --active-units-file records workspace, doctest, and adapter units.
        units_build = root / "units-build.jsonl"
        proc, calls = run_sh(["--ci-build", "--archive-file", str(root / "a.tar.zst"), "--active-units-file", str(units_build)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        json_calls = [c for c in calls if "--message-format=json-render-diagnostics" in c]
        self.assertEqual(len(json_calls), 3, calls)
        self.assertEqual(len(units_build.read_text(encoding="utf-8").splitlines()), 3)
        self.assertIn("rendered diagnostic line", proc.stderr)
        self.assertIn("test result: ok. 2 passed; 0 failed", proc.stdout)

        # 2. --ci-build with empty --active-units-file skips JSON recording.
        proc_empty, calls_empty = run_sh(["--ci-build", "--archive-file", str(root / "b.tar.zst"), "--active-units-file", ""])
        self.assertEqual(proc_empty.returncode, 0, proc_empty.stdout + proc_empty.stderr)
        self.assertEqual([c for c in calls_empty if "--message-format=json-render-diagnostics" in c], [])

        # 3. --ci-static honors CARGO_ACTIVE_UNITS_FILE for firewall, 3 clippy passes, sign, and hosted-client.
        units_static = root / "units-static.jsonl"
        proc_st, calls_st = run_sh(["--ci-static"], {"CARGO_ACTIVE_UNITS_FILE": str(units_static)})
        self.assertEqual(proc_st.returncode, 0, proc_st.stdout + proc_st.stderr)
        st_json = [c for c in calls_st if "--message-format=json-render-diagnostics" in c]
        self.assertEqual(len(st_json), 6, st_json)
        self.assertEqual(len(units_static.read_text(encoding="utf-8").splitlines()), 6)

        # 4. Non-zero exit code and stderr diagnostics are preserved on failure.
        proc_fail, _ = run_sh(["--ci-static", "--active-units-file", str(root / "units-fail.jsonl")], {"STUB_FAIL_CLIPPY": "1"})
        self.assertEqual(proc_fail.returncode, 101, proc_fail.stdout + proc_fail.stderr)
        self.assertIn("error[E0001]: simulated clippy diagnostic", proc_fail.stderr)

        # 5. --ci-lane NoDefaultBackend, FaultInjection, and E5 (including doctests stdout split and pqvcs-cli).
        for lane, extra, expected_json_count in (
            ("NoDefaultBackend", ["--evidence-dir", str(root / "ev1")], 2),
            ("FaultInjection", ["--evidence-dir", str(root / "ev2")], 2),
            ("E5", [], 4),
        ):
            with self.subTest(lane=lane):
                units_lane = root / f"units-{lane}.jsonl"
                proc_l, calls_l = run_sh(["--ci-lane", lane, *extra, "--active-units-file", str(units_lane)])
                self.assertEqual(proc_l.returncode, 0, proc_l.stdout + proc_l.stderr)
                l_json = [c for c in calls_l if "--message-format=json-render-diagnostics" in c]
                self.assertEqual(len(l_json), expected_json_count, l_json)
                recorded = [json.loads(l) for l in units_lane.read_text(encoding="utf-8").splitlines() if l.strip()]
                self.assertEqual(len(recorded), expected_json_count)
                if lane == "E5":
                    self.assertIn("test result: ok. 2 passed; 0 failed", proc_l.stdout)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_lane_e5_with_archive_file_runs_zero_cargo_and_reuses_extracted_ord(self) -> None:
        repo = self.tmp_root / "repo-e5"
        (repo / "scripts").mkdir(parents=True)
        (repo / "docs" / "m8").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / "scripts" / "cargo-env.sh").write_text(
            "restore_sparse_registry_config() { :; }\n",
            encoding="utf-8",
        )
        archive_file = self.tmp_root / "linux-nextest-archive.tar.zst"
        archive_file.write_bytes(b"stub-archive")

        bin_dir = self.tmp_root / "bin-e5"
        bin_dir.mkdir()
        adapter_log = self.tmp_root / "e5-adapter.log"
        m8_log = self.tmp_root / "m8-replay.log"

        # Fail immediately if `cargo` is invoked at all during archive-based E5.
        cargo_fail = bin_dir / "cargo"
        cargo_fail.write_text("#!/bin/sh\necho 'unexpected cargo call' >&2\nexit 99\n", encoding="utf-8")
        cargo_fail.chmod(0o755)

        nextest_stub = bin_dir / "cargo-nextest"
        nextest_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        nextest_stub.chmod(0o755)

        adapter_bin = self.tmp_root / "pqvcs-e5-test-adapter"
        adapter_bin.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s\\n' "$@" > "$E5_ADAPTER_LOG"
                extract_dir=""
                while [[ $# -gt 0 ]]; do
                  if [[ "$1" == "--extract-to" ]]; then
                    extract_dir="$2"
                    shift 2
                  else
                    shift
                  fi
                done
                mkdir -p "$extract_dir/target/debug"
                printf '#!/bin/sh\\nexit 0\\n' > "$extract_dir/target/debug/ord"
                chmod +x "$extract_dir/target/debug/ord"
                echo "E5 execution verified: stub"
                """
            ),
            encoding="utf-8",
        )
        adapter_bin.chmod(0o755)

        python_stub = bin_dir / "python3"
        python_stub.write_text(
            textwrap.dedent(
                """\
                #!/usr/bin/env bash
                set -euo pipefail
                printf '%s|%s\\n' "${ORD_M8_REPLAY_BIN:-}" "$*" > "$M8_REPLAY_LOG"
                test -x "${ORD_M8_REPLAY_BIN:-}"
                """
            ),
            encoding="utf-8",
        )
        python_stub.chmod(0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CI"] = "true"
        env["PQVCS_E5_TEST_ADAPTER_BIN"] = str(adapter_bin)
        env["E5_ADAPTER_LOG"] = str(adapter_log)
        env["M8_REPLAY_LOG"] = str(m8_log)
        env.pop("ORD_M8_REPLAY_BIN", None)

        proc = subprocess.run(
            ["bash", str(check_sh_copy), "--ci-lane", "E5", "--archive-file", str(archive_file)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Linux CI lane E5 checks passed.", proc.stdout)
        self.assertNotIn("==> cargo test --doc", proc.stdout)

        adapter_args = adapter_log.read_text(encoding="utf-8").splitlines()
        self.assertIn("--profile", adapter_args)
        self.assertIn("ci", adapter_args)
        self.assertIn("--e5-only", adapter_args)
        self.assertIn("--archive-file", adapter_args)
        self.assertEqual(adapter_args[adapter_args.index("--archive-file") + 1], str(archive_file))
        self.assertIn("--extract-to", adapter_args)
        extract_dir = adapter_args[adapter_args.index("--extract-to") + 1]

        m8_record = m8_log.read_text(encoding="utf-8").strip()
        recorded_ord_bin, recorded_py_args = m8_record.split("|", 1)
        self.assertEqual(recorded_ord_bin, f"{extract_dir}/target/debug/ord")
        self.assertIn("docs/m8/test_qualification_cases.py", recorded_py_args)
        self.assertFalse(Path(extract_dir).exists(), f"extract_dir not cleaned up: {extract_dir}")

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_debuginfo_defaults_overrides_and_opt_in_flag(self) -> None:
        repo = self.tmp_root / "repo-debuginfo"
        bin_dir = self.tmp_root / "bin-debuginfo"
        target_dir = self.tmp_root / "target-debuginfo"
        (repo / "scripts").mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / "scripts" / "cargo-env.sh").write_text("# stub\n", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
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

        # 1. Default run sets both dev and test debuginfo to 0 when unset.
        archive = self.tmp_root / "default.tar.zst"
        proc, calls = run_sh(["--ci-build", "--archive-file", str(archive)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls, "expected stub cargo invocations")
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        # 2. Caller environment overrides are preserved when --with-debuginfo is absent.
        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "1", rec)

        # 3. Partial caller override preserves the set variable and defaults the unset one to 0.
        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CARGO_PROFILE_DEV_DEBUG": "2"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        # 4. --with-debuginfo restores line-tables-only in any flag position (even if 0 was inherited).
        for flag_order in (
            ["--with-debuginfo", "--ci-build", "--archive-file", str(archive)],
            ["--ci-build", "--archive-file", str(archive), "--with-debuginfo"],
        ):
            with self.subTest(flag_order=flag_order):
                proc, calls = run_sh(
                    flag_order,
                    {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"},
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(calls)
                for rec in calls:
                    self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
                    self.assertEqual(rec["test_debug"], "line-tables-only", rec)

        # 5. --worker defaults to debug=0 and accepts --with-debuginfo before --worker.
        proc, calls = run_sh(["--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        proc, calls = run_sh(["--with-debuginfo", "--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
            self.assertEqual(rec["test_debug"], "line-tables-only", rec)
        nextest_calls = [rec["args"] for rec in calls if rec["args"][:2] == ["nextest", "run"]]
        self.assertTrue(
            any("-p" in args and "pqvcs-cli" in args and "test(smoke)" in args for args in nextest_calls),
            nextest_calls,
        )

        # 6. Combining --worker with other mode flags still fails even with --with-debuginfo.
        proc_bad, _ = run_sh(["--with-debuginfo", "--compile-only", "--worker", "-p", "pqvcs-cli"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("--worker cannot be combined with other mode flags.", proc_bad.stderr)


if __name__ == "__main__":
    unittest.main()
