#!/usr/bin/env python3
"""M8 compatibility matrix runner owned by M8-1.2.

The runner executes the independent reader and, when explicitly supplied,
pinned historical and candidate proof-verifier binaries.  It never infers a
binary pin, uses a network service, or treats a table lookup as a matrix run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "docs" / "m8"))

import compatibility_manifest as compatibility  # noqa: E402
import generate_compatibility_vectors as vector_generator  # noqa: E402
import independent_reader as independent  # noqa: E402

RESULT_SCHEMA = "pqvcs/m8-matrix-result/v1"
ERROR_SCHEMA = "pqvcs/m8-matrix-error/v1"
PIN_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
WIRE_MANIFEST_PATH = REPO / "docs/m7/wire-vectors/manifest.json"
LEGACY_PROOF_PATH = REPO / "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp"


class MatrixError(Exception):
    def __init__(self, code: str, message: str, path: str = "$"):
        super().__init__(f"{code}: {message} at {path}")
        self.code = code
        self.message = message
        self.path = path


def fail(code: str, message: str, path: str = "$") -> None:
    raise MatrixError(code, message, path)


def sha384_file(path: Path) -> str:
    digest = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha384:" + digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def require_binary(path_text: str, pin: str, label: str) -> dict[str, Any]:
    if not path_text:
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary path is required", f"$.{label}Binary")
    if not PIN_RE.fullmatch(pin or ""):
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary requires an explicit SHA-384 pin", f"$.{label}Sha384")
    path = Path(path_text)
    if not path.is_file():
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary does not exist: {path}", f"$.{label}Binary")
    actual = sha384_file(path)
    if actual != pin:
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary digest changed", f"$.{label}Sha384")
    if not os.access(path, os.X_OK):
        fail("ERR_M8_MATRIX_BINARY_PIN", f"{label} binary is not executable: {path}", f"$.{label}Binary")
    return {"path": str(path), "sha384": actual, "bytes": path.stat().st_size}


def snapshot_tree(path: Path) -> list[tuple[str, bytes]]:
    rows = []
    for item in sorted(path.rglob("*")):
        if item.is_file():
            rows.append((item.relative_to(path).as_posix(), item.read_bytes()))
    return rows


def run_verify(binary: Path, proof: Path, cwd: Path) -> dict[str, Any]:
    before = snapshot_tree(cwd)
    completed = subprocess.run(
        [str(binary), "proof", "verify", str(proof), "--json"],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=30,
    )
    after = snapshot_tree(cwd)
    return {
        "exitCode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "unchanged": before == after,
    }


def check(condition: bool, row: str, detail: str) -> None:
    if not condition:
        fail("ERR_M8_MATRIX_CELL", detail, f"$.rows.{row}")


def wire_objects() -> dict[str, Any]:
    return load_json(WIRE_MANIFEST_PATH)["objects"]


def object_bytes(objects: dict[str, Any], object_id: str) -> bytes:
    return bytes.fromhex(str(objects[object_id]["bytesHex"]))


def run_independent_reader_rows() -> list[dict[str, Any]]:
    objects = wire_objects()
    rows = []

    def row(row_id: str, writer: str, target: str, fn: Callable[[], None]) -> dict[str, Any]:
        try:
            fn()
        except Exception as exc:  # converted below into a fail-closed matrix cell
            return {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "fail", "detail": str(exc)}
        return {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "pass"}

    legacy = object_bytes(objects, "legacy/change-proof-v1")
    protected = object_bytes(objects, "strict/change-proof-v2/epoch1")

    def v1_as_v2() -> None:
        try:
            independent.parse_pcc(legacy, expected_version=2)
        except independent.WireError as exc:
            if exc.code == "ERR_PCC_SCHEMA_VERSION" and exc.offset == 0:
                return
        raise AssertionError("original v1 was not refused at offset zero by the v2-only reader")

    def v2_as_v1() -> None:
        try:
            independent.parse_pcc(protected, expected_version=1)
        except independent.WireError as exc:
            if exc.code == "ERR_PCC_SCHEMA_VERSION" and exc.offset == 0:
                return
        raise AssertionError("protected v2 was not refused at offset zero by the v1-only reader")

    def v2_matrix() -> None:
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                raw = object_bytes(objects, f"{profile}/change-proof-v2/epoch{epoch}")
                parsed = independent.parse_pcc(raw, expected_version=2)
                if parsed["canonicalBytes"] != raw:
                    raise AssertionError(f"{profile} epoch {epoch} did not re-encode byte-exactly")

    def transition_authority() -> None:
        roster_dir = REPO / "docs/m7/roster-transition-vectors"
        roster_manifest = load_json(roster_dir / "manifest.json")
        case = next(item for item in roster_manifest["cases"] if item["id"] == "accept-epoch-1")
        package = (roster_dir / case["file"]).read_bytes()
        genesis = (roster_dir / roster_manifest["genesis"]["rosterFile"]).read_bytes()
        pins = dict(roster_manifest["pins"])
        pins["policy"] = dict(case["policy"])
        pins["policySignerKeyIds"] = list(case["policySignerKeyIds"])
        state = independent.genesis_state(genesis, pins)
        result = independent.verify_transition_authority(package, state, pins, case["facts"])
        if result["epoch"] != 1 or result["transitionId"].hex() != case["expect"]["transitionId"]:
            raise AssertionError("independent transition authority decision differs from the pinned vector")

    rows.append(row("original-v1-to-v2-only", "original v1", "independent v2-only parser", v1_as_v2))
    rows.append(row("protected-v2-to-v1-only", "protected v2", "independent v1-only parser", v2_as_v1))
    rows.append(row("protected-v2-dual-matrix", "protected v2", "independent v2 reader", v2_matrix))
    rows.append(row("transition-authority-epoch1", "valid transition package", "independent reader", transition_authority))
    return rows


def run_binary_rows(historical: dict[str, Any], candidate: dict[str, Any], work: Path) -> list[dict[str, Any]]:
    rows = []
    objects = wire_objects()
    legacy_source = LEGACY_PROOF_PATH.read_bytes()
    protected = object_bytes(objects, "strict/change-proof-v2/epoch1")
    legacy_proof = work / "legacy-positive.ocp"
    legacy_proof.write_bytes(legacy_source)
    protected_proof = work / "protected-v2.ocp"
    protected_proof.write_bytes(protected)

    def binary_row(row_id: str, writer: str, target: str, fn: Callable[[], None]) -> dict[str, Any]:
        try:
            fn()
        except Exception as exc:
            return {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "fail", "detail": str(exc)}
        return {"id": row_id, "writerOrInput": writer, "readerOrTarget": target, "status": "pass"}

    def legacy_replay() -> None:
        historical_run = run_verify(Path(historical["path"]), legacy_proof, work)
        candidate_run = run_verify(Path(candidate["path"]), legacy_proof, work)
        if historical_run["exitCode"] != 0 or candidate_run["exitCode"] != 0:
            raise AssertionError("legacy replay did not exit zero under both pinned binaries")
        if historical_run["stdout"] != candidate_run["stdout"]:
            raise AssertionError("historical and candidate JSON verdicts differ")
        if b'"accepted":true' not in historical_run["stdout"] or b'"code":"OK"' not in historical_run["stdout"]:
            raise AssertionError("legacy replay does not report accepted=true code=OK")
        if not historical_run["unchanged"] or not candidate_run["unchanged"]:
            raise AssertionError("proof verification mutated the isolated working directory")

    def historical_refuses_v2() -> None:
        refused = run_verify(Path(historical["path"]), protected_proof, work)
        if refused["exitCode"] == 0:
            raise AssertionError("historical consumer accepted protected v2")
        if not refused["unchanged"]:
            raise AssertionError("historical consumer wrote state while refusing protected v2")

    rows.append(binary_row("original-v1-legacy-and-dual", "original v1", "pinned historical and candidate proof verifiers", legacy_replay))
    rows.append(binary_row("protected-v2-historical-consumer", "protected v2", "pinned historical v1 consumer", historical_refuses_v2))
    return rows


def execute(args: argparse.Namespace) -> dict[str, Any]:
    compatibility.validate_manifest(compatibility.load_manifest(REPO), REPO)
    expected_corpus = vector_generator.render(vector_generator.build())
    corpus_path = REPO / "docs/m8/compatibility-vectors/manifest.json"
    if not corpus_path.is_file() or corpus_path.read_text(encoding="utf-8") != expected_corpus:
        fail("ERR_M8_MATRIX_CORPUS", "independent compatibility vector corpus is stale", "$.corpus")
    rows = run_independent_reader_rows()
    binaries = None
    if args.historical_binary or args.candidate_binary or args.historical_sha384 or args.candidate_sha384:
        historical = require_binary(args.historical_binary, args.historical_sha384, "historical")
        candidate = require_binary(args.candidate_binary, args.candidate_sha384, "candidate")
        binaries = {"historical": historical, "candidate": candidate}
        with tempfile.TemporaryDirectory(prefix="m8-matrix-") as temporary:
            rows.extend(run_binary_rows(historical, candidate, Path(temporary)))
    else:
        rows.append({
            "id": "pinned-binary-cells",
            "writerOrInput": "original v1 and protected v2",
            "readerOrTarget": "pinned historical and candidate binaries",
            "status": "blocked-prerequisite",
            "detail": "binary paths and explicit SHA-384 pins were not supplied; no binary matrix cell was executed or claimed",
        })
    failures = [row for row in rows if row["status"] == "fail"]
    blocked = [row for row in rows if row["status"] == "blocked-prerequisite"]
    if failures:
        fail("ERR_M8_MATRIX_CELL", "one or more matrix cells failed: " + ",".join(row["id"] for row in failures), "$.rows")
    status = "passed" if not blocked else "blocked-prerequisite"
    result = {
        "schema": RESULT_SCHEMA,
        "status": status,
        "generatedAtMs": int(time.time() * 1000),
        "rows": rows,
        "independentReader": "docs/m8/independent_reader.py",
        "vectorCorpus": "docs/m8/compatibility-vectors/manifest.json",
        "binaryPins": binaries,
        "boundary": "synthetic local compatibility evidence only; G1 closed; no external tenant data; no 1.0 freeze claim",
    }
    if blocked:
        fail("ERR_M8_MATRIX_BINARY_PIN", "binary-backed matrix cells remain blocked until pinned historical and candidate binaries are supplied", "$.binaryPins")
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the M8 compatibility matrix with explicit binary pins.")
    parser.add_argument("--historical-binary", default="", help="unchanged historical pqvcs binary")
    parser.add_argument("--historical-sha384", default="", help="sha384:<hex> pin of the historical binary")
    parser.add_argument("--candidate-binary", default="", help="candidate pqvcs binary")
    parser.add_argument("--candidate-sha384", default="", help="sha384:<hex> pin of the candidate binary")
    return parser


def error_json(error: MatrixError) -> dict[str, Any]:
    return {"schema": ERROR_SCHEMA, "code": error.code, "message": error.message, "path": error.path}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = execute(args)
    except MatrixError as error:
        print(json.dumps(error_json(error), sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
