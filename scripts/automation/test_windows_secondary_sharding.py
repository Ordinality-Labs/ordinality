import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import (
        git as _git,
        parse_kv as _parse_kv,
        write_stub_binary as _write_stub_binary, read_check_ps1_text,
)
except ModuleNotFoundError:
    from harness_helpers import (
        git as _git,
        parse_kv as _parse_kv,
        write_stub_binary as _write_stub_binary,
    )

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SCOPE_SCRIPT = ROOT / "scripts" / "ci-scope.sh"
BASH = shutil.which("bash") or "bash"


def _job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


def _parse_combined_default_filter(toml_text: str) -> set[tuple[str, str]]:
    profile = tomllib.loads(toml_text)["profile"]["ci-windows-shard-combined"]
    assert profile["inherits"] == "ci-windows-shard"
    expr = profile["default-filter"]
    if expr == "none()":
        return set()
    clause_re = re.compile(r"\(binary_id\(=([^)]+)\)\s*&\s*\((test\(=[^)]+\)(?:\s*\|\s*test\(=[^)]+\))*)\)\)")
    pairs = {
        (m.group(1), tm.group(1))
        for m in clause_re.finditer(expr)
        for tm in re.finditer(r"test\(=([^)]+)\)", m.group(2))
    }
    assert pairs, f"Failed to parse any tests from default-filter: {expr!r}"
    return pairs


class CheckPs1SecondaryShardingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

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

    def test_check_ps1_declares_secondary_lane_archive_build_and_sharding_contracts(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn(
            '$isArchiveCapableLane = ($CiLane -eq "FaultTests" -or $CiLane -eq "NoDefaultTests")',
            text,
        )
        self.assertIn('} elseif ($CiLane -eq "NoDefaultTests") {', text)
        self.assertIn("function Get-NoDefaultLibArchivePath([string]$archivePath)", text)
        self.assertIn("function Get-NoDefaultLibJunitPath([string]$junitPath)", text)
        self.assertIn(
            "[string]$ArchiveFile = $script:ArchiveFile, [string]$JunitOutput = $script:JunitOutput",
            text,
        )
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (no default features, lib)" (@("--archive-file", $noDefaultLibArchiveFile, "--zstd-level", "6", "--locked") + $cargoWrapperArgs + $interimLib + @("--lib"))',
            text,
        )
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (no default features, integration)" (@("--archive-file", $ArchiveFile, "--zstd-level", "6", "--locked") + $cargoWrapperArgs + $interimTests + @("--test", "integration", "--test", "unit_backend", "--test", "backend_integration"))',
            text,
        )
        self.assertIn(
            '$noDefaultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")',
            text,
        )
        self.assertIn('if ($ArchiveFile -ne "" -and $CiShard -ne 0) {', text)
        self.assertIn(
            'Invoke-WeightedArchiveShard -WorkPrefix "nextest-no-default-lib-extract-" -ConfigName "nextest-no-default-lib-shard.toml" -LogLabel "NoDefaultTests lib shard" -StepLabel "cargo nextest run (archive, no default features, lib backend_ tests)$nextestShardSuffix" -ListFailLabel "cargo nextest list (archive, no default features, lib backend_ tests)$nextestShardSuffix" -ListFilterArgs @("-E", "test(backend_)") -ArchiveFile $noDefaultLibArchiveFile -JunitOutput $noDefaultLibJunitOutput',
            text,
        )
        self.assertIn(
            'Invoke-WeightedArchiveShard -WorkPrefix "nextest-no-default-int-extract-" -ConfigName "nextest-no-default-int-shard.toml" -LogLabel "NoDefaultTests integration shard" -StepLabel "cargo nextest run (archive, no default features, integration backend_ tests)$nextestShardSuffix" -ListFailLabel "cargo nextest list (archive, no default features, integration backend_ tests)$nextestShardSuffix" -ListFilterArgs @("-E", "test(backend_)") -ArchiveFile $ArchiveFile -JunitOutput $JunitOutput',
            text,
        )
        self.assertIn(
            "cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @noDefaultPartitionArgs @interimLib --lib -E 'test(backend_)'",
            text,
        )
        self.assertIn(
            "cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @noDefaultPartitionArgs @interimTests --test integration --test unit_backend --test backend_integration -E 'test(backend_)'",
            text,
        )
        self.assertIn(
            '$faultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")',
            text,
        )
        self.assertIn("$env:ORD_TEST_WORKERS = $faultTestWorkers", text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_no_default_lane_binds_active_units_file_as_named_parameter(self) -> None:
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
                idx = args.index("--archive-file")
                archive = Path(args[idx + 1])
                archive.parent.mkdir(parents=True, exist_ok=True)
                archive.write_bytes(b"stub-nextest-archive")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel"}]}))
                raise SystemExit(0)

            if args and args[0] == "test" and "--message-format=json" in args:
                print(json.dumps({"reason": "build-finished", "success": True}))
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        nextest_stub = textwrap.dedent(
            """\
            import os
            import subprocess
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                cargo_bin = os.environ.get("CARGO", "cargo")
                meta = subprocess.run([cargo_bin, "metadata", "--format-version", "1"], capture_output=True, text=True)
                if meta.returncode != 0:
                    raise SystemExit(meta.returncode)
                res = subprocess.run(
                    [cargo_bin, "test", "--no-run", "--message-format=json", *args[2:]],
                    stdout=subprocess.PIPE,
                    text=True,
                )
                if res.returncode != 0:
                    raise SystemExit(res.returncode)
                if "build-finished" not in res.stdout:
                    sys.stderr.write("nextest stub missing build-finished stdout\\n")
                    raise SystemExit(3)
                idx = args.index("--archive-file")
                archive = Path(args[idx + 1])
                archive.parent.mkdir(parents=True, exist_ok=True)
                archive.write_bytes(b"stub-nextest-archive")
                raise SystemExit(0)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)

        archive_path = self.tmp_root / "no-default-archive.tar.zst"
        active_units_path = self.tmp_root / "no-default-active-units.jsonl"
        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiLane",
                "NoDefaultTests",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        lib_archive_path = self.tmp_root / "no-default-lib-archive.tar.zst"
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(lib_archive_path.is_file())
        self.assertTrue(archive_path.is_file())
        self.assertTrue(active_units_path.is_file())

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 4, invocations)
        self.assertEqual(invocations[0][:1], ["metadata"])
        self.assertEqual(invocations[1][:3], ["test", "--no-run", "--message-format=json"])
        self.assertIn("--no-default-features", invocations[1])
        self.assertIn("--lib", invocations[1])
        self.assertNotIn("pqvcs-cli", invocations[1])
        self.assertNotIn("pqvcs-kernel", invocations[1])
        self.assertEqual(invocations[2][:1], ["metadata"])
        self.assertEqual(invocations[3][:3], ["test", "--no-run", "--message-format=json"])
        self.assertIn("--no-default-features", invocations[3])
        self.assertNotIn("--lib", invocations[3])
        self.assertIn("backend_integration", invocations[3])
        self.assertEqual(len([c for c in invocations if c[:1] == ["test"]]), 2, invocations)
        self.assertNotIn('"packages"', active_units_path.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_lane_no_default_archive_shard_runs_weighted_partition_and_exports_junit(self) -> None:
        bin_dir = self.tmp_root / "no_default_shard_bin"
        bin_dir.mkdir()
        lib_suites = {
            "pqvcs-sign::lib": ("pqvcs-sign", ["backend_tests::sign_roundtrip", "backend_tests::verify_signature", "backend_tests::key_derivation", "backend_tests::context_reject"]),
            "pqvcs-keystore::lib": ("pqvcs-keystore", ["backend_tests::keystore_wrap", "backend_tests::keystore_unwrap"]),
        }
        int_suites = {
            "pqvcs-cli::backend_integration": ("pqvcs-cli", ["backend_prop_no_panic::prop_case_a", "backend_agent_scope::scope_case_a", "backend_agent_timeout_revert::timeout_case_a", "backend_ops::ops_case_a"]),
            "pqvcs-kernel::integration": ("pqvcs-kernel", ["backend_prop_signing::sign_case_a", "backend_prop_verify::verify_case_a"]),
        }
        lib_payload_path, int_payload_path = self.tmp_root / "lib-list.json", self.tmp_root / "int-list.json"
        for payload_path, suites in ((lib_payload_path, lib_suites), (int_payload_path, int_suites)):
            payload_path.write_text(json.dumps({"rust-suites": {bid: {"package-name": pkg, "binary-id": bid, "status": "listed", "testcases": {n: {"filter-match": {"status": "matches"}} for n in names}} for bid, (pkg, names) in suites.items()}}), encoding="utf-8")
        nextest_stub = textwrap.dedent(
            f"""\
            import json, os, sys
            from pathlib import Path
            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            if args[:2] == ["nextest", "list"]:
                archive_arg = args[args.index("--archive-file") + 1]
                meta_dir = Path(args[args.index("--extract-to") + 1]) / "target" / "nextest"
                meta_dir.mkdir(parents=True, exist_ok=True)
                (meta_dir / "cargo-metadata.json").write_text("{{}}", encoding="utf-8")
                (meta_dir / "binaries-metadata.json").write_text("{{}}", encoding="utf-8")
                is_lib = archive_arg.endswith(("-lib.tar.zst", "-lib-archive.tar.zst"))
                payload = Path({str(lib_payload_path)!r} if is_lib else {str(int_payload_path)!r}).read_text(encoding="utf-8")
                with log_file.open("a", encoding="utf-8") as h: h.write(json.dumps({{"op": "list", "args": args, "archive": archive_arg}}) + "\\n")
                print(payload); raise SystemExit(0)
            if args[:2] == ["nextest", "run"]:
                cfg_path = Path(args[args.index("--config-file") + 1])
                junit_path = Path(args[args.index("--target-dir-remap") + 1]) / "nextest" / "ci-windows-shard-combined" / "junit.xml"
                junit_path.parent.mkdir(parents=True, exist_ok=True)
                label = "lib" if "lib" in cfg_path.name else "int"
                junit_path.write_text(f'<testsuites name="nextest-run-{{label}}"></testsuites>\\n', encoding="utf-8")
                with log_file.open("a", encoding="utf-8") as h: h.write(json.dumps({{"op": "run", "args": args, "config": cfg_path.read_text(encoding="utf-8"), "label": label}}) + "\\n")
                print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped"); raise SystemExit(0)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)
        archive_path, lib_archive_path = self.tmp_root / "no-default-shard.tar.zst", self.tmp_root / "no-default-shard-lib.tar.zst"
        archive_path.write_bytes(b"stub-nextest-archive")
        lib_archive_path.write_bytes(b"stub-nextest-lib-archive")
        assigned_lib: list[tuple[str, str]] = []
        assigned_int: list[tuple[str, str]] = []
        for shard in (1, 2):
            log_path = self.tmp_root / f"no-default-shard-{shard}.jsonl"
            junit_out = self.tmp_root / "junit" / f"windows-no-default-shard-{shard}-junit.xml"
            lib_junit_out = self.tmp_root / "junit" / f"windows-no-default-shard-{shard}-lib-junit.xml"
            proc = self._run_check_ps1(bin_dir, log_path, ["-CiLane", "NoDefaultTests", "-CiShard", str(shard), "-CiShardCount", "2", "-ArchiveFile", str(archive_path), "-JunitOutput", str(junit_out)])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(f"NoDefaultTests lib shard {shard}/2 bin-packed:", proc.stdout)
            self.assertIn(f"NoDefaultTests integration shard {shard}/2 bin-packed:", proc.stdout)
            self.assertTrue(lib_junit_out.is_file() and junit_out.is_file())
            self.assertIn("nextest-run-lib", lib_junit_out.read_text(encoding="utf-8"))
            self.assertIn("nextest-run-int", junit_out.read_text(encoding="utf-8"))
            records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual([r["op"] for r in records], ["list", "run", "list", "run"], records)
            self.assertEqual((records[0]["archive"], records[2]["archive"]), (str(lib_archive_path), str(archive_path)))
            for list_rec in (records[0], records[2]):
                self.assertIn("-E", list_rec["args"]); self.assertIn("test(backend_)", list_rec["args"]); self.assertNotIn("--partition", list_rec["args"])
            assigned_lib.extend(_parse_combined_default_filter(records[1]["config"]))
            assigned_int.extend(_parse_combined_default_filter(records[3]["config"]))
        expected_lib = [(b, n) for b, (_pkg, names) in lib_suites.items() for n in names]
        expected_int = [(b, n) for b, (_pkg, names) in int_suites.items() for n in names]
        self.assertEqual((len(assigned_lib), sorted(assigned_lib)), (len(expected_lib), sorted(expected_lib)))
        self.assertEqual((len(assigned_int), sorted(assigned_int)), (len(expected_int), sorted(expected_int)))


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class WindowsSecondaryScopeAndGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _init_workspace_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        repo.mkdir()
        _git(repo, "init")
        _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
        _git(repo, "config", "user.name", "Scope Test")
        _git(repo, "config", "user.email", "scope-test@example.invalid")
        _git(repo, "config", "commit.gpgsign", "false")
        shutil.copy2(ROOT / "Cargo.toml", repo / "Cargo.toml")
        for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
            rel_dir = manifest.parent.relative_to(ROOT)
            dest_dir = repo / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, dest_dir / "Cargo.toml")
            if (manifest.parent / "src" / "lib.rs").is_file():
                src_dir = dest_dir / "src"
                src_dir.mkdir(parents=True, exist_ok=True)
                (src_dir / "lib.rs").write_text("// stub\n", encoding="utf-8")
        _git(repo, "add", "Cargo.toml", "crates")
        _git(repo, "commit", "-m", "workspace manifests")
        return repo, _git(repo, "rev-parse", "HEAD")

    def test_ci_scope_emits_windows_secondary_lane_flags(self) -> None:
        repo, base = self._init_workspace_repo()
        cases = (
            ("none_enabled", "crates/pqvcs-server-sim/tests/pr545.rs", [], "false", "false"),
            ("e5_only", "crates/pqvcs-server-ops/src/lib.rs", [], "false", "false"),
            (
                "no_default_only",
                "crates/pqvcs-sign/src/lib.rs",
                ["NoDefaultTests"],
                "false",
                "true",
            ),
            (
                "fault_and_no_default",
                "crates/pqvcs-cli/src/main.rs",
                ["NoDefaultTests", "FaultTests"],
                "true",
                "true",
            ),
        )
        for idx, (label, rel_path, expected_lanes, expected_fault, expected_no_default) in enumerate(cases):
            with self.subTest(case=label):
                _git(repo, "checkout", "-B", f"win-sec-shards-{idx}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"// change {label}\n", encoding="utf-8")
                _git(repo, "add", rel_path)
                _git(repo, "commit", "-m", label)
                head = _git(repo, "rev-parse", "HEAD")

                output_file = self.tmp_root / f"gh-out-{idx}.txt"
                output_file.write_text("", encoding="utf-8")
                env = os.environ.copy()
                env.update(
                    {
                        "GITHUB_OUTPUT": str(output_file),
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    }
                )
                proc = subprocess.run(
                    [BASH, SCOPE_SCRIPT.as_posix(), "--mode", "check"],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = _parse_kv(output_file.read_text(encoding="utf-8"))
                self.assertEqual(json.loads(out["windows_secondary_lanes"]), expected_lanes)
                self.assertEqual(out["fault"], expected_fault)
                self.assertEqual(out["no_default"], expected_no_default)
                self.assertNotIn("windows_secondary_build_lanes", out)
                self.assertNotIn("windows_secondary_shards", out)

    def test_windows_secondary_workflow_topology_and_gate_cases(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        fault_build = _job_body(workflow_text, "windows_secondary_fault_build")
        self.assertIn("name: check (windows FaultTests build)", fault_build)
        self.assertIn("needs: [scope]", fault_build)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            fault_build,
        )
        self.assertIn("name: windows-FaultTests-archive", fault_build)
        self.assertIn("retention-days: 1", fault_build)
        self.assertIn("compression-level: 0", fault_build)
        self.assertIn(
            "key: rust-target-FaultTests-${{ runner.os }}-${{ runner.arch }}-",
            fault_build,
        )
        self.assertIn(
            'run: ./scripts/check.ps1 -CiBuild -CiLane FaultTests -ArchiveFile "$env:RUNNER_TEMP\\windows-FaultTests-archive.tar.zst" -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            fault_build,
        )
        self.assertIn("steps.prune_target_cache.outputs.should_save == 'true'", fault_build)
        fault_upload_match = re.search(
            r"^      - name: Upload Windows FaultTests nextest archive\n(.*?)(?=^      - |\Z)",
            fault_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(fault_upload_match)
        assert fault_upload_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            fault_upload_match.group(1),
        )

        fault_shard = _job_body(workflow_text, "windows_secondary_fault_shard")
        self.assertIn("name: check (windows FaultTests shard ${{ matrix.shard }}/2)", fault_shard)
        self.assertIn("needs: [scope, windows_secondary_fault_build]", fault_shard)
        self.assertNotIn("windows_secondary_no_default", fault_shard)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            fault_shard,
        )
        self.assertIn("shard: [1, 2]", fault_shard)
        self.assertIn("name: windows-FaultTests-archive", fault_shard)
        self.assertIn(
            'run: ./scripts/check.ps1 -CiLane FaultTests -CiShard ${{ matrix.shard }} -CiShardCount 2 -ArchiveFile "$env:RUNNER_TEMP\\windows-FaultTests-archive.tar.zst"',
            fault_shard,
        )
        self.assertNotIn("Swatinem/rust-cache", fault_shard)
        self.assertNotIn("./actions/setup-rust-toolchain", fault_shard)

        no_default_build = _job_body(workflow_text, "windows_secondary_no_default_build")
        self.assertIn("name: check (windows NoDefaultTests build)", no_default_build)
        self.assertIn("needs: [scope]", no_default_build)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            no_default_build,
        )
        self.assertIn("name: windows-NoDefaultTests-archive", no_default_build)
        self.assertIn("retention-days: 1", no_default_build)
        self.assertIn("compression-level: 0", no_default_build)
        self.assertIn(
            "key: rust-target-NoDefaultTests-${{ runner.os }}-${{ runner.arch }}-",
            no_default_build,
        )
        self.assertIn(
            'run: ./scripts/check.ps1 -CiBuild -CiLane NoDefaultTests -ArchiveFile "$env:RUNNER_TEMP\\windows-NoDefaultTests-archive.tar.zst" -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            no_default_build,
        )
        self.assertIn("steps.prune_target_cache.outputs.should_save == 'true'", no_default_build)
        no_default_upload_match = re.search(
            r"^      - name: Upload Windows NoDefaultTests nextest archive\n(.*?)(?=^      - |\Z)",
            no_default_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(no_default_upload_match)
        assert no_default_upload_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            no_default_upload_match.group(1),
        )
        self.assertIn(
            "${{ runner.temp }}/windows-NoDefaultTests-lib-archive.tar.zst",
            no_default_upload_match.group(1),
        )
        self.assertIn(
            "${{ runner.temp }}/windows-NoDefaultTests-archive.tar.zst",
            no_default_upload_match.group(1),
        )
        self.assertIn(
            "${{ runner.temp }}/cargo-nextest.exe",
            no_default_upload_match.group(1),
        )

        no_default_shard = _job_body(workflow_text, "windows_secondary_no_default_shard")
        self.assertIn(
            "name: check (windows NoDefaultTests shard ${{ matrix.shard }}/2)",
            no_default_shard,
        )
        self.assertIn("needs: [scope, windows_secondary_no_default_build]", no_default_shard)
        self.assertNotIn("windows_secondary_fault_build", no_default_shard)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            no_default_shard,
        )
        self.assertIn("shard: [1, 2]", no_default_shard)
        self.assertIn("name: windows-NoDefaultTests-archive", no_default_shard)
        self.assertIn(
            'run: ./scripts/check.ps1 -CiLane NoDefaultTests -CiShard ${{ matrix.shard }} -CiShardCount 2 -ArchiveFile "$env:RUNNER_TEMP\\windows-NoDefaultTests-archive.tar.zst" -JunitOutput "$env:RUNNER_TEMP\\windows-no-default-shard-${{ matrix.shard }}-junit.xml"',
            no_default_shard,
        )
        self.assertIn(
            "name: Upload Windows NoDefaultTests shard JUnit XML (shard ${{ matrix.shard }}/2)",
            no_default_shard,
        )
        self.assertIn("name: windows-shard-junit-no-default-${{ matrix.shard }}", no_default_shard)
        self.assertIn(
            "${{ runner.temp }}/windows-no-default-shard-${{ matrix.shard }}-lib-junit.xml",
            no_default_shard,
        )
        self.assertIn(
            "${{ runner.temp }}/windows-no-default-shard-${{ matrix.shard }}-junit.xml",
            no_default_shard,
        )
        self.assertNotIn("Swatinem/rust-cache", no_default_shard)
        self.assertNotIn("./actions/setup-rust-toolchain", no_default_shard)
        self.assertNotIn("\n  windows_secondary_no_default:\n", workflow_text)

        prune_body = _job_body(workflow_text, "prune_target_caches")
        self.assertIn("windows_e5", prune_body)
        self.assertIn("windows_secondary_fault_build", prune_body)
        self.assertIn("windows_secondary_no_default_build", prune_body)
        self.assertNotIn("windows_secondary_build", prune_body)
        self.assertNotIn("windows_secondary_no_default,", prune_body)
        self.assertNotIn("windows_secondary_no_default]", prune_body)

        gate_body = _job_body(workflow_text, "windows")
        gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        assert gate_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_match.group(1).splitlines()
        )

        base_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_WINDOWS_RUST": "true",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "SCOPE_DOCTEST": "false",
            "WINDOWS_SECONDARY_LANES": "[]",
            "WINDOWS_BUILD_RESULT": "success",
            "WINDOWS_STATIC_RESULT": "success",
            "WINDOWS_E5_RESULT": "skipped",
            "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
            "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SHARD_RESULT": "success",
            "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
            "SCOPE_ORD_TUI": "false",
            "WINDOWS_ORD_TUI_RESULT": "skipped",
            "SCOPE_VSCODE_EXTENSION": "false",
            "WINDOWS_VSCODE_EXTENSION_RESULT": "skipped",
        }
        cases = (
            (
                "no_default_only_succeeded_passes",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "no_default_only_build_failed_fails",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "failure",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "no_default_only_shard_failed_fails",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "failure",
                },
                1,
            ),
            (
                "no_default_only_disabled_fault_build_failed_fails",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "fault_and_e5_all_succeeded_passes",
                {
                    "SCOPE_FAULT": "true",
                    "SCOPE_E5": "true",
                    "WINDOWS_E5_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "fault_only_shard_failed_fails",
                {
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "failure",
                },
                1,
            ),
            (
                "fault_only_disabled_no_default_cancelled_fails",
                {
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "cancelled",
                },
                1,
            ),
            (
                "both_lanes_enabled_succeeded_passes",
                {
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "disabled_but_secondary_fault_build_failed_fails",
                {
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "disabled_but_secondary_no_default_build_failed_fails",
                {
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "disabled_but_secondary_no_default_shard_failed_fails",
                {
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "failure",
                },
                1,
            ),
            (
                "standard_pr_skips_secondary_build_and_shard_passes",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "cache_pruning_pr_runs_secondary_build_and_skips_secondary_shard_passes",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "cache_pruning_pr_allows_skipped_secondary_builds",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "full_ci_pr_requires_secondary_build_and_shard_fails_when_skipped",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "full_ci_pr_requires_no_default_shard_fails_when_skipped",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "draft_pr_skips_all_secondary_jobs_passes",
                {
                    "SCOPE_SKIP": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
        )
        for label, overrides, expected_rc in cases:
            with self.subTest(gate_case=label):
                env = os.environ.copy()
                env.update(base_env)
                env.update(overrides)
                proc = subprocess.run(
                    [BASH, "-e", "-c", gate_script],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    expected_rc,
                    f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )


if __name__ == "__main__":
    unittest.main()
