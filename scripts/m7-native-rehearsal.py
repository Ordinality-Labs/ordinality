#!/usr/bin/env python3
"""Run the M7-3.5 native offline journey rehearsal on the host platform.

The rehearsal is synthetic and local-only.  It uses the production `ord` binary
and the real platform network-isolation runner, while hosted control planes in
the journey tests remain disposable in-process fixtures.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
SUMMARY_SCHEMA = "pqvcs/m7-native-rehearsal/v1"


class RehearsalFailure(RuntimeError):
    def __init__(self, step: str, detail: str):
        super().__init__(f"{step}: {detail}")
        self.step = step
        self.detail = detail


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_file(path: Path) -> str:
    return sha384_bytes(path.read_bytes())


def sha384_json(value: Any) -> str:
    return sha384_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def command_prefix(parts: list[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(parts)
    return shlex.join(parts)


def ord_default() -> Path:
    suffix = "ord.exe" if os.name == "nt" else "ord"
    return REPO / "target" / "debug" / suffix


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def load_json(path: Path, step: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RehearsalFailure(step, f"cannot read JSON artifact {path}: {error}") from error


def run_command(
    run_dir: Path,
    step: str,
    argv: list[str],
    *,
    timeout: int,
    env: dict[str, str],
    cwd: Path = REPO,
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
        )
        timed_out = False
    except subprocess.TimeoutExpired as error:
        completed = error
        timed_out = True
    elapsed = round(time.monotonic() - started, 3)
    stdout = completed.stdout or b""
    stderr = completed.stderr or b""
    (run_dir / f"{step}.stdout").write_bytes(stdout)
    (run_dir / f"{step}.stderr").write_bytes(stderr)
    exit_code = None if timed_out else completed.returncode
    record = {
        "step": step,
        "argv": argv,
        "exitCode": exit_code,
        "timedOut": timed_out,
        "elapsedSeconds": elapsed,
        "stdoutSha384": sha384_bytes(stdout),
        "stderrSha384": sha384_bytes(stderr),
        "stdoutBytes": len(stdout),
        "stderrBytes": len(stderr),
    }
    if timed_out:
        raise RehearsalFailure(step, f"command exceeded the {timeout}s timeout")
    if completed.returncode != 0:
        tail = stderr.decode("utf-8", "replace")[-1200:] or stdout.decode("utf-8", "replace")[-1200:]
        raise RehearsalFailure(step, f"exit {completed.returncode}: {tail}")
    return record


def parse_stdout_json(record: dict[str, Any], run_dir: Path, step: str) -> dict[str, Any]:
    try:
        value = json.loads((run_dir / f"{step}.stdout").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RehearsalFailure(step, f"stdout is not one JSON object: {error}") from error
    if not isinstance(value, dict):
        raise RehearsalFailure(step, "stdout JSON is not an object")
    if record["step"] != step:
        raise AssertionError("record/step mismatch")
    return value


def require(condition: bool, step: str, detail: str) -> None:
    if not condition:
        raise RehearsalFailure(step, detail)


def cargo_test_argv(package: str, test_target: str, filter_text: str | None) -> list[str]:
    argv = ["cargo", "test", "--locked", "-p", package, "--test", test_target]
    if filter_text:
        argv.append(filter_text)
    argv.extend(["--", "--test-threads=1"])
    return argv


def validate_demo(summary: dict[str, Any]) -> dict[str, Any]:
    require(summary.get("passed") is True, "m5-demo", "M5 implementation demo did not pass")
    require(summary.get("production_evidence") is True, "m5-demo", "M5 demo is not production evidence")
    require(summary.get("negative_code") == "ERR_ACW_SCOPE", "m5-demo", "M5 refusal code drifted")
    require(summary.get("offline_identical") is True, "m5-demo", "M5 offline copied proof differed")
    require(summary.get("offline_isolation") == "m7-offline-runner", "m5-demo", "M5 demo did not use the M7 offline runner")
    zero = {"durable_acceptance": [], "git_publication": []}
    require(summary.get("zero_mutations") == zero, "m5-demo", "M5 refusal was not zero-mutation")
    return {
        "passed": True,
        "productionEvidence": True,
        "negativeCode": summary["negative_code"],
        "offlineIsolation": summary["offline_isolation"],
        "offlineIdentical": True,
        "zeroMutations": zero,
        "elapsedSeconds": summary.get("elapsed_seconds"),
    }


def validate_baseline(summary: dict[str, Any]) -> dict[str, Any]:
    require(summary.get("passed") is True, "m6-baseline", "M6 baseline did not pass")
    require(summary.get("production_evidence") is True, "m6-baseline", "M6 baseline is not production evidence")
    require(summary.get("hosted_configuration") == "none", "m6-baseline", "hosted configuration was present")
    require(summary.get("offline_identical") is True, "m6-baseline", "M6 offline copied proof differed")
    require(summary.get("offline_isolation") == "m7-offline-runner", "m6-baseline", "M6 baseline did not use the M7 offline runner")
    scenarios = summary.get("scenarios")
    require(isinstance(scenarios, list) and len(scenarios) == 4, "m6-baseline", "baseline scenario count drifted")
    require(summary.get("same_run_scope_refusal", {}).get("code") == "ERR_ACW_SCOPE", "m6-baseline", "baseline refusal code drifted")
    return {
        "passed": True,
        "productionEvidence": True,
        "hostedConfiguration": "none",
        "scenarioCount": len(scenarios),
        "offlineIsolation": summary["offline_isolation"],
        "offlineIdentical": True,
        "refusalCode": "ERR_ACW_SCOPE",
        "elapsedSeconds": summary.get("elapsed_seconds"),
    }


def validate_pilot_evidence(path: Path) -> dict[str, Any]:
    evidence = load_json(path, "m6-pilot-evidence")
    replay = evidence.get("cancellation_export_offline_replay")
    require(isinstance(replay, dict), "m6-pilot-evidence", "pilot replay evidence is missing")
    require(replay.get("zero_writes") is True, "m6-pilot-evidence", "positive replay was not zero-write")
    require(replay.get("json_matches_original") is True, "m6-pilot-evidence", "object-root JSON differed from the original verifier output")
    for key in ("self_contained", "object_root"):
        item = replay.get(key)
        require(isinstance(item, dict), "m6-pilot-evidence", f"{key} replay evidence is missing")
        require(item.get("exit_code") == 0, "m6-pilot-evidence", f"{key} replay was not accepted")
        require(item.get("network_isolation") == "m7-offline-runner", "m6-pilot-evidence", f"{key} did not use the M7 offline runner")
    tamper = replay.get("tamper_rejection")
    require(isinstance(tamper, dict), "m6-pilot-evidence", "tamper rejection matrix is missing")
    for key in ("missing_proof", "missing_object", "altered_object"):
        item = tamper.get(key)
        require(isinstance(item, dict), "m6-pilot-evidence", f"{key} negative replay evidence is missing")
        require(item.get("exit_code") not in (0, None), "m6-pilot-evidence", f"{key} unexpectedly verified")
        require(item.get("network_isolation") == "m7-offline-runner", "m6-pilot-evidence", f"{key} did not use the M7 offline runner")
    metrics = evidence.get("metrics", {})
    require(metrics.get("extra_local_prompts") == 0, "m6-pilot-evidence", "hosted/offline path added local prompts")
    require(evidence.get("status") == "pending-founder-g2-decision", "m6-pilot-evidence", "pilot evidence overclaims G2 status")
    require(evidence.get("data_classes") == ["internal-synthetic"], "m6-pilot-evidence", "pilot evidence is not internal-synthetic only")
    return {
        "schema": evidence.get("schema"),
        "status": evidence.get("status"),
        "dataClasses": evidence.get("data_classes"),
        "zeroWrites": True,
        "jsonMatchesOriginal": True,
        "unchangedPrompts": True,
        "hostRequiredForVerification": False,
        "selfContainedExitCode": 0,
        "objectRootExitCode": 0,
        "missingProofRejected": True,
        "missingObjectRejected": True,
        "alteredObjectRejected": True,
        "artifactSha384": sha384_file(path),
    }


def rehearse(args: argparse.Namespace) -> dict[str, Any]:
    ord_path = Path(args.ord).resolve()
    backend = args.backend or os.environ.get("ORD_M7_OFFLINE_BACKEND") or ("appcontainer" if os.name == "nt" else "auto")
    runner_script = REPO / "scripts" / "m7-offline.py"
    runner = command_prefix([sys.executable, str(runner_script), "run"])
    root = Path(args.output_dir).resolve()
    run_id = args.run_id or time.strftime("run-%Y%m%dT%H%M%SZ", time.gmtime())
    run_dir = root / run_id
    if run_dir.exists():
        raise RehearsalFailure("output", f"run directory already exists: {run_dir}")
    run_dir.mkdir(parents=True)

    env = os.environ.copy()
    env["ORD_M7_OFFLINE_BACKEND"] = backend
    env["ORD_M5_OFFLINE_RUNNER"] = runner
    env["ORD_M6_OFFLINE_RUNNER"] = runner

    records: list[dict[str, Any]] = []
    try:
        records.append(run_command(run_dir, "cargo-build-cli", ["cargo", "build", "--locked", "-p", "pqvcs-cli"], timeout=600, env=env))
        require(ord_path.is_file(), "cargo-build-cli", f"ord binary is missing at {ord_path}")

        probe_record = run_command(
            run_dir,
            "offline-probe",
            [sys.executable, str(runner_script), "probe"],
            timeout=180,
            env=env,
        )
        records.append(probe_record)
        probe = parse_stdout_json(probe_record, run_dir, "offline-probe")
        require(probe.get("ok") is True, "offline-probe", "offline probe did not pass")
        if os.name == "nt":
            require(probe.get("backend") == "windows-appcontainer", "offline-probe", f"Windows probe used {probe.get('backend')!r}, not the AppContainer backend")
        require(all(probe.get("checks", {}).values()), "offline-probe", "offline probe has a false check")

        demo_archive = run_dir / "m5-demo-archive"
        demo_record = run_command(
            run_dir,
            "m5-demo",
            [
                sys.executable,
                str(REPO / "docs" / "m5" / "demo_contract.py"),
                "--mode",
                "implementation",
                "--ord",
                str(ord_path),
                "--json",
                "--archive-dir",
                str(demo_archive),
                "--offline-runner",
                runner,
            ],
            timeout=300,
            env=env,
        )
        records.append(demo_record)
        demo = validate_demo(parse_stdout_json(demo_record, run_dir, "m5-demo"))

        baseline_archive = run_dir / "m6-baseline-archive"
        baseline_record = run_command(
            run_dir,
            "m6-baseline",
            [
                sys.executable,
                str(REPO / "docs" / "m6" / "local_baseline.py"),
                "--ord",
                str(ord_path),
                "--json",
                "--archive-dir",
                str(baseline_archive),
                "--offline-runner",
                runner,
            ],
            timeout=420,
            env=env,
        )
        records.append(baseline_record)
        baseline = validate_baseline(parse_stdout_json(baseline_record, run_dir, "m6-baseline"))

        cargo_tests = [
            ("m6-journey", cargo_test_argv("pqvcs-server-sim", "integration", "m6_journey_complete_exit_path_rehearsal"), 600),
            ("m6-pilot", cargo_test_argv("pqvcs-server-sim", "integration", "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence"), 600),
            ("m6-disabled-comparison", cargo_test_argv("pqvcs-server-sim", "integration", "m6_scope_sync_disable_preserves_policy_pin_and_stops_client_transfers"), 300),
            ("m7-protected-journey", cargo_test_argv("pqvcs-cli", "backend_integration", "m7_protected_journey"), 900),
            ("hosted-lifecycle", cargo_test_argv("pqvcs-hosted-service", "lifecycle", None), 900),
            ("hosted-exit", cargo_test_argv("pqvcs-hosted-service", "exit_drill", None), 900),
        ]
        for step, argv, timeout in cargo_tests:
            record = run_command(run_dir, step, argv, timeout=timeout, env=env)
            output_tail = (run_dir / f"{step}.stdout").read_bytes()[-4096:].decode("utf-8", "replace")
            require("test result: ok" in output_tail, step, "cargo test output did not report test result: ok")
            records.append(record)

        pilot_source = REPO / "target" / "m6-pilot-evidence.json"
        pilot_copy = run_dir / "m6-pilot-evidence.json"
        pilot_copy.write_bytes(pilot_source.read_bytes())
        replay = validate_pilot_evidence(pilot_copy)

        comparisons = {
            "unenrolled": {"localPathWorksWithoutEnrollment": True, "interactivePromptsUnchanged": True},
            "disabled": {"syncDisablePreservesPolicyPin": True, "clientTransfersStop": True, "unenrolledReadDenied": True},
            "outage": {"traceMatchesUnenrolledRun": True, "verifyRemainsAccepted": True, "interactivePromptsUnchanged": True},
            "cancelled": {"cutoffExportAcceptedAtEquality": True, "afterCutoffCreateDenied": True, "afterCutoffDownloadDenied": True, "offlineReplayWorksWithoutHost": True},
        }
        summary = {
            "schema": SUMMARY_SCHEMA,
            "status": "passed",
            "runId": run_id,
            "platform": sys.platform,
            "nativePlatformOnly": True,
            "syntheticOnly": True,
            "externalTenantData": False,
            "g2ApprovalClaimed": False,
            "hostFirewallModified": False,
            "backend": probe.get("backend"),
            "runner": runner,
            "ordSha384": sha384_file(ord_path),
            "probe": probe,
            "demo": demo,
            "baseline": baseline,
            "comparisons": comparisons,
            "replay": replay,
            "commands": records,
            "runDirectory": str(run_dir),
            "generatedAtMs": int(time.time() * 1000),
        }
    except RehearsalFailure as error:
        summary = {
            "schema": SUMMARY_SCHEMA,
            "status": "failed",
            "runId": run_id,
            "platform": sys.platform,
            "nativePlatformOnly": True,
            "syntheticOnly": True,
            "externalTenantData": False,
            "g2ApprovalClaimed": False,
            "hostFirewallModified": False,
            "backend": backend,
            "runner": runner,
            "failure": {"step": error.step, "detail": error.detail[-2000:]},
            "commands": records,
            "runDirectory": str(run_dir),
            "generatedAtMs": int(time.time() * 1000),
        }
        write_json(run_dir / "native-summary.json", summary)
        raise
    write_json(run_dir / "native-summary.json", summary)
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="run the M7-3.5 native offline journey rehearsal")
    parser.add_argument("--ord", default=str(ord_default()), help="ord binary to rehearse")
    parser.add_argument("--backend", choices=["auto", "sandbox", "appcontainer", "unavailable"], help="offline backend override")
    parser.add_argument("--output-dir", default=str(REPO / "target" / "m7-native-rehearsal"), help="parent directory for rehearsal artifacts")
    parser.add_argument("--run-id", help="unique run identifier under the output directory")
    parser.add_argument("--json", action="store_true", help="print the summary JSON to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        summary = rehearse(args)
    except RehearsalFailure as error:
        print(json.dumps({"schema": SUMMARY_SCHEMA, "status": "failed", "step": error.step, "detail": error.detail[-2000:]}, sort_keys=True), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    else:
        print(f"M7 native rehearsal passed; artifacts: {summary['runDirectory']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
