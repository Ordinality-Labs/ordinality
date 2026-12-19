#!/usr/bin/env python3
"""Run the M7-3.5 native Linux offline rehearsal matrix.

This harness is synthetic-only.  It orchestrates the frozen M5/M6 contracts and
the Rust journey tests that compare unenrolled, disabled, outage, cancellation,
service-rotation, export-replay, and tamper behavior on the host on which it is
run.  It refuses to run on non-Linux hosts rather than silently relabeling
portability evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "pqvcs/m7-native-rehearsal/v1"
ERR_USAGE = "ERR_M7_NATIVE_REHEARSAL_USAGE"
ERR_PLATFORM = "ERR_M7_NATIVE_REHEARSAL_PLATFORM"
ERR_PREREQUISITE = "ERR_M7_NATIVE_REHEARSAL_PREREQUISITE"
ERR_CASE = "ERR_M7_NATIVE_REHEARSAL_CASE"


@dataclass(frozen=True)
class Step:
    step_id: str
    argv: tuple[str, ...]
    timeout_seconds: int


@dataclass(frozen=True)
class Case:
    case_id: str
    title: str
    assertions: tuple[str, ...]
    steps: tuple[Step, ...]


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_json(value: Any) -> str:
    return sha384_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def quoted_runner() -> str:
    return " ".join(
        [
            shlex.quote(sys.executable),
            shlex.quote(str(ROOT / "scripts" / "m7-offline.py")),
            "run",
        ]
    )


def cargo_step(step_id: str, package: str, test_target: str, filter_text: str, timeout_seconds: int = 900) -> Step:
    return Step(
        step_id,
        (
            "cargo",
            "test",
            "--locked",
            "-p",
            package,
            "--test",
            test_target,
            filter_text,
            "--",
            "--test-threads=1",
        ),
        timeout_seconds,
    )


def rehearsal_cases(runner: str, archive_root: Path) -> list[Case]:
    ord_binary = str(ROOT / "target" / "debug" / "ord")
    m5_archive = archive_root / "m5-demo"
    m6_archive = archive_root / "m6-baseline"
    return [
        Case(
            "M7Q-NATIVE-001",
            "native Linux isolation probe, M5 implementation demo, and M6 local baseline",
            (
                "linux-isolation-probe",
                "m5-demo-contract",
                "m6-local-baseline",
            ),
            (
                Step("m7-offline-probe", (sys.executable, str(ROOT / "scripts" / "m7-offline.py"), "probe"), 60),
                Step(
                    "m5-demo-contract",
                    (
                        "bash",
                        str(ROOT / "scripts" / "m5-demo-contract.sh"),
                        "--ord",
                        ord_binary,
                        "--offline-runner",
                        runner,
                        "--json",
                        "--archive-dir",
                        str(m5_archive),
                    ),
                    360,
                ),
                Step(
                    "m6-local-baseline",
                    (
                        "bash",
                        str(ROOT / "scripts" / "m6-local-baseline.sh"),
                        "--ord",
                        ord_binary,
                        "--offline-runner",
                        runner,
                        "--json",
                        "--archive-dir",
                        str(m6_archive),
                    ),
                    360,
                ),
            ),
        ),
        Case(
            "M7Q-NATIVE-002",
            "unenrolled, disabled, outage, cancellation, M6 journey, and pilot comparison",
            (
                "unenrolled-disabled-comparison",
                "outage-cancelled-comparison",
                "journey-pilot-replay",
            ),
            (
                cargo_step(
                    "hosted-disabled-unenrolled-cli",
                    "pqvcs-cli",
                    "cli_integration",
                    "hosted_disable_sync_preserves_local_cli_and_offline_proof_verification",
                ),
                cargo_step(
                    "m6-complete-exit-journey",
                    "pqvcs-server-sim",
                    "integration",
                    "m6_journey_complete_exit_path_rehearsal",
                ),
                cargo_step(
                    "m6-pilot-walkthrough",
                    "pqvcs-server-sim",
                    "integration",
                    "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence",
                ),
            ),
        ),
        Case(
            "M7Q-NATIVE-003",
            "M7 protected service journey, roster rotations, stale witness denial, restart, and portable exit drill",
            (
                "protected-service-journey",
                "roster-rotation-stale-denial",
                "exit-restart-cutoff",
            ),
            (
                cargo_step(
                    "m7-protected-service-journey",
                    "pqvcs-cli",
                    "backend_integration",
                    "protected_agent_journey_across_two_roster_rotation_cuts",
                ),
                cargo_step(
                    "m7-exit-cutoff-restart-drill",
                    "pqvcs-hosted-service",
                    "exit_drill",
                    "m7exit_cutoff_before_expiry_exit_drill",
                ),
            ),
        ),
        Case(
            "M7Q-NATIVE-004",
            "self-contained and object-root frozen export replay is write-free, identical, and tamper-refusing",
            (
                "write-free-identical-replay",
                "object-root-and-self-contained-parity",
                "tamper-and-missing-object-rejection",
            ),
            (
                cargo_step(
                    "m6-export-replay-matrix",
                    "pqvcs-server-sim",
                    "integration",
                    "m6_export_",
                ),
            ),
        ),
    ]


def failure_payload(code: str, message: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "ok": False,
        "error": {"code": code, "message": message},
    }
    payload.update(extra)
    return payload


def write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def run_step(step: Step, case_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    started = time.monotonic()
    transcript_path = case_dir / f"{step.step_id}.transcript.txt"
    try:
        proc = subprocess.run(
            list(step.argv),
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=step.timeout_seconds,
            check=False,
        )
        timed_out = False
        returncode: int | None = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired as error:
        timed_out = True
        returncode = None
        stdout = error.stdout or b""
        stderr = (error.stderr or b"") + f"\nTIMEOUT after {step.timeout_seconds}s\n".encode("utf-8")
    duration_ms = int((time.monotonic() - started) * 1000)
    command_json = json.dumps(step.argv, ensure_ascii=False)
    transcript = (
        f"command = {command_json}\n"
        f"timeout_seconds = {step.timeout_seconds}\n"
        f"timed_out = {str(timed_out).lower()}\n"
        f"returncode = {returncode}\n"
        "--- stdout ---\n"
        + stdout.decode("utf-8", "replace")
        + "\n--- stderr ---\n"
        + stderr.decode("utf-8", "replace")
    )
    write_text_lf(transcript_path, transcript)
    return {
        "stepId": step.step_id,
        "command": list(step.argv),
        "returncode": returncode,
        "timedOut": timed_out,
        "durationMs": duration_ms,
        "transcriptDigest": sha384_bytes(transcript.encode("utf-8")),
        "stdoutDigest": sha384_bytes(stdout),
        "stderrDigest": sha384_bytes(stderr),
        "passed": returncode == 0 and not timed_out,
    }


def execute(archive_root: Path, selected: set[str] | None = None) -> dict[str, Any]:
    if not sys.platform.startswith("linux"):
        return failure_payload(ERR_PLATFORM, "M7-3.5 native rehearsal evidence must be collected on native Linux")
    ord_binary = ROOT / "target" / "debug" / "ord"
    if not ord_binary.is_file():
        return failure_payload(ERR_PREREQUISITE, "target/debug/ord is missing; run cargo build --locked -p pqvcs-cli first")
    runner = quoted_runner()
    env = dict(os.environ)
    env["ORD_M6_OFFLINE_RUNNER"] = runner
    env["ORD_M5_OFFLINE_RUNNER"] = runner
    env["ORD_M7_OFFLINE_BACKEND"] = "auto"

    cases = rehearsal_cases(runner, archive_root)
    if selected is not None:
        unknown = sorted(selected - {case.case_id for case in cases})
        if unknown:
            return failure_payload(ERR_USAGE, "unknown native rehearsal case id", unknownCases=unknown)
        cases = [case for case in cases if case.case_id in selected]

    archive_root.mkdir(parents=True, exist_ok=False)
    run_started = int(time.time() * 1000)
    case_results: list[dict[str, Any]] = []
    all_steps: list[dict[str, Any]] = []
    for case in cases:
        case_dir = archive_root / case.case_id
        case_dir.mkdir(parents=True, exist_ok=False)
        step_results = []
        for step in case.steps:
            result = run_step(step, case_dir, env)
            step_results.append(result)
            all_steps.append({"caseId": case.case_id, **result})
        passed_steps = [step["stepId"] for step in step_results if step["passed"]]
        passed = len(passed_steps) == len(step_results)
        assertions = [
            {
                "id": assertion,
                "result": "passed" if passed else "failed",
                "detailDigest": sha384_json({"case": case.case_id, "assertion": assertion, "steps": step_results}),
            }
            for assertion in case.assertions
        ]
        case_results.append(
            {
                "caseId": case.case_id,
                "title": case.title,
                "status": "passed" if passed else "failed",
                "assertions": assertions,
                "steps": step_results,
            }
        )

    ok = all(case["status"] == "passed" for case in case_results)
    result = {
        "schema": SCHEMA,
        "ok": ok,
        "platform": {
            "system": "linux",
            "nativeLinuxOnly": True,
            "machine": os.uname().machine,
            "release": os.uname().release,
        },
        "boundary": "synthetic local fixtures only; no G1 external tenant data and no G2 approval claim",
        "generatedAtMs": run_started,
        "offlineRunner": runner,
        "cases": case_results,
        "steps": all_steps,
        "summary": {
            "caseCount": len(case_results),
            "passed": sum(1 for case in case_results if case["status"] == "passed"),
            "failed": sum(1 for case in case_results if case["status"] != "passed"),
            "stepCount": len(all_steps),
        },
    }
    evidence_text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    write_text_lf(archive_root / "m7-native-rehearsal.json", evidence_text)
    if not ok:
        result["error"] = {"code": ERR_CASE, "message": "one or more native Linux rehearsal cases failed"}
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="run the native Linux M7-3.5 rehearsal matrix")
    parser.add_argument("--json", action="store_true", help="write the stable JSON result envelope to stdout")
    parser.add_argument("--archive-dir", help="write command transcripts and m7-native-rehearsal.json to a fresh directory")
    parser.add_argument("--case-id", action="append", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.archive_dir:
        archive_root = Path(args.archive_dir)
        if archive_root.exists():
            print(json.dumps(failure_payload(ERR_USAGE, "archive directory already exists"), sort_keys=True), file=sys.stderr)
            return 2
        temporary = None
    else:
        temporary = tempfile.TemporaryDirectory(prefix="ord-m7-native-rehearsal-")
        archive_root = Path(temporary.name) / "archive"

    selected = set(args.case_id) if args.case_id else None
    try:
        result = execute(archive_root, selected)
    except FileExistsError:
        print(json.dumps(failure_payload(ERR_USAGE, "archive directory already exists"), sort_keys=True), file=sys.stderr)
        return 2
    finally:
        if temporary is not None:
            temporary.cleanup()

    if args.json:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok") is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
