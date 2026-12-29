#!/usr/bin/env python3
"""M8 replay runner owned by M8-2.2.

The runner stages explicitly pinned `ord` binaries and local proof exports in
fresh isolated directories.  It performs no network or hosted-service access;
the absence of a host is part of the replay boundary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    from scripts.qualify_common import CodedPathError
except ModuleNotFoundError:
    from qualify_common import CodedPathError

RESULT_SCHEMA = "pqvcs/m8-replay-result/v1"
ERROR_SCHEMA = "pqvcs/m8-replay-error/v1"
PIN_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
BOUNDARY = "synthetic local compatibility evidence only; G1 closed; no external tenant data; no 1.0 freeze claim"


class ReplayError(CodedPathError):
    pass


def fail(code: str, message: str, path: str = "$") -> None:
    raise ReplayError(code, message, path)


def sha384_file(path: Path) -> str:
    digest = hashlib.sha384()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha384:" + digest.hexdigest()


def is_executable_file(path: Path) -> bool:
    return path.is_file() and (os.name == "nt" or os.access(path, os.X_OK))


def replay_ord_is_fresh(binary: Path, repo_root: Path) -> bool:
    if not is_executable_file(binary):
        return False
    try:
        binary_mtime = binary.stat().st_mtime_ns
        for manifest in (repo_root / "Cargo.toml", repo_root / "Cargo.lock"):
            if not manifest.is_file() or manifest.stat().st_mtime_ns > binary_mtime:
                return False
        crates_dir = repo_root / "crates"
        if not crates_dir.is_dir():
            return False
        stack = [str(crates_dir)]
        while stack:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in {".git", "target", "__pycache__"}:
                            stack.append(entry.path)
                    elif entry.stat().st_mtime_ns > binary_mtime:
                        return False
    except OSError:
        return False
    return True


def require_binary(path_text: str, pin: str) -> dict[str, Any]:
    if not path_text:
        fail("ERR_M8_REPLAY_BINARY_PIN", "ord binary path is required", "$.ordBinary")
    if not PIN_RE.fullmatch(pin or ""):
        fail("ERR_M8_REPLAY_BINARY_PIN", "ord binary requires an explicit SHA-384 pin", "$.ordSha384")
    path = Path(path_text)
    if not path.is_file():
        fail("ERR_M8_REPLAY_BINARY_PIN", f"ord binary does not exist: {path}", "$.ordBinary")
    actual = sha384_file(path)
    if actual != pin:
        fail("ERR_M8_REPLAY_BINARY_PIN", "ord binary digest differs from the explicit pin", "$.ordSha384")
    return {"path": str(path), "sha384": actual, "bytes": path.stat().st_size}


def snapshot_tree(root: Path) -> list[tuple[str, bytes]]:
    return [
        (item.relative_to(root).as_posix(), item.read_bytes())
        for item in sorted(root.rglob("*"))
        if item.is_file()
    ]


def copy_export(source: Path, target: Path) -> None:
    target.mkdir(parents=True)
    shutil.copy2(source / "change.ocp", target / "change.ocp")
    signers = source / "signers"
    if signers.is_dir():
        shutil.copytree(signers, target / "signers")
    trust_anchors = source / "trust-anchors.bin"
    if trust_anchors.is_file():
        shutil.copy2(trust_anchors, target / "trust-anchors.bin")
    objects = source / "objects"
    if objects.is_dir():
        shutil.copytree(objects, target / "objects")


def verify(binary: Path, cwd: Path, object_root: bool, evaluation_time: int | None) -> dict[str, Any]:
    before = snapshot_tree(cwd)
    command = [str(binary), "proof", "verify", "change.ocp"]
    if (cwd / "signers").is_dir():
        command += ["--trust-anchors", "signers"]
    if object_root:
        command += ["--object-root", "objects"]
    if (cwd / "trust-anchors.bin").is_file():
        command += ["--witness-trust-anchors", "trust-anchors.bin"]
    if evaluation_time is not None:
        command += ["--evaluation-time", str(evaluation_time)]
    command.append("--json")
    completed = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    after = snapshot_tree(cwd)
    return {
        "command": " ".join(command[1:]),
        "exitCode": completed.returncode,
        "stdoutHex": completed.stdout.hex(),
        "stderrHex": completed.stderr.hex(),
        "unchangedFiles": before == after,
    }


def load_export(path: Path) -> dict[str, Any]:
    if not path.is_dir():
        fail("ERR_M8_REPLAY_EXPORT", f"export directory does not exist: {path}", "$.exports")
    if not (path / "change.ocp").is_file():
        fail("ERR_M8_REPLAY_EXPORT", f"export lacks change.ocp: {path}", "$.exports.change")
    metadata: dict[str, Any] = {}
    metadata_path = path / "replay.json"
    if metadata_path.is_file():
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        except Exception as exc:
            fail("ERR_M8_REPLAY_EXPORT", f"replay metadata is not JSON: {exc}", "$.exports.replayJson")
    evaluation = metadata.get("evaluationTimeMs")
    if evaluation is not None and (isinstance(evaluation, bool) or not isinstance(evaluation, int) or evaluation < 0):
        fail("ERR_M8_REPLAY_EXPORT", "evaluationTimeMs must be a nonnegative integer", "$.exports.evaluationTimeMs")
    return {"path": path, "evaluationTimeMs": evaluation, "hasObjects": (path / "objects").is_dir()}


def require_unchanged(row: dict[str, Any], path: str) -> None:
    if not row["unchangedFiles"]:
        fail("ERR_M8_REPLAY_RUN", "proof verification mutated the isolated export", path)


def replay_one(binary: Path, export: dict[str, Any], work: Path) -> dict[str, Any]:
    source: Path = export["path"]
    stage = work / source.name
    copy_export(source, stage)
    rows = []
    plain = verify(binary, stage, False, export["evaluationTimeMs"])
    rows.append({"variant": "self-contained-command", **plain})
    require_unchanged(plain, "$.runs.selfContained")
    positive = plain
    if export["hasObjects"]:
        object_run = verify(binary, stage, True, export["evaluationTimeMs"])
        rows.append({"variant": "object-root-command", **object_run})
        require_unchanged(object_run, "$.runs.objectRoot")
        positive = object_run
    if positive["exitCode"] != 0:
        fail("ERR_M8_REPLAY_RUN", "positive replay did not exit zero", "$.runs.positive")

    if export["hasObjects"]:
        object_files = sorted(item for item in (stage / "objects").rglob("*") if item.is_file())
        if not object_files:
            fail("ERR_M8_REPLAY_EXPORT", "object-root export has an empty inventory", "$.exports.objects")
        victim_path = object_files[0].relative_to(stage / "objects")
        victim = victim_path.as_posix()
        missing_stage = work / (source.name + "-missing")
        copy_export(source, missing_stage)
        (missing_stage / "objects" / victim_path).unlink()
        missing = verify(binary, missing_stage, True, export["evaluationTimeMs"])
        rows.append({"variant": "missing-dependency", "removed": victim, **missing})
        require_unchanged(missing, "$.runs.missing")
        if missing["exitCode"] != 3:
            fail("ERR_M8_REPLAY_RUN", "missing dependency did not exit 3", "$.runs.missing")

        altered_stage = work / (source.name + "-altered")
        copy_export(source, altered_stage)
        victim_bytes = (altered_stage / "objects" / victim_path).read_bytes()
        if not victim_bytes:
            fail("ERR_M8_REPLAY_EXPORT", "object inventory entry is empty", "$.exports.objects")
        altered = bytearray(victim_bytes)
        altered[0] ^= 1
        (altered_stage / "objects" / victim_path).write_bytes(bytes(altered))
        altered_run = verify(binary, altered_stage, True, export["evaluationTimeMs"])
        rows.append({"variant": "altered-inventory-entry", "altered": victim, **altered_run})
        require_unchanged(altered_run, "$.runs.altered")
        if altered_run["exitCode"] == 0:
            fail("ERR_M8_REPLAY_RUN", "altered inventory entry verified successfully", "$.runs.altered")
    return {
        "export": str(source),
        "evaluationTimeMs": export["evaluationTimeMs"],
        "rows": rows,
    }


def execute_verified(
    ord_binary: Path | str,
    ord_sha384: str,
    ord_bytes: int,
    export_paths: list[Path | str],
) -> dict[str, Any]:
    if not PIN_RE.fullmatch(ord_sha384 or ""):
        fail("ERR_M8_REPLAY_BINARY_PIN", "ord binary requires an explicit SHA-384 pin", "$.ordSha384")
    binary = Path(ord_binary)
    if not binary.is_file():
        fail("ERR_M8_REPLAY_BINARY_PIN", f"ord binary does not exist: {binary}", "$.ordBinary")
    if isinstance(ord_bytes, bool) or not isinstance(ord_bytes, int) or ord_bytes < 0:
        fail("ERR_M8_REPLAY_BINARY_PIN", "ord binary size must be a nonnegative integer", "$.ordBytes")
    binary_info = {"path": str(binary), "sha384": ord_sha384, "bytes": ord_bytes}
    exports = [load_export(Path(item)) for item in export_paths]
    if not exports:
        fail("ERR_M8_REPLAY_EXPORT", "at least one export directory is required", "$.exports")
    with tempfile.TemporaryDirectory(prefix="m8-replay-") as temporary:
        runs = [replay_one(binary, export, Path(temporary)) for export in exports]
    return {
        "schema": RESULT_SCHEMA,
        "status": "passed",
        "generatedAtMs": int(time.time() * 1000),
        "ord": binary_info,
        "host": "stopped",
        "runs": runs,
        "boundary": BOUNDARY,
    }


def execute(args: argparse.Namespace) -> dict[str, Any]:
    binary_info = require_binary(args.ord_binary, args.ord_sha384)
    return execute_verified(binary_info["path"], binary_info["sha384"], binary_info["bytes"], list(args.export))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Replay pinned local proof exports with an explicitly pinned ord binary.")
    parser.add_argument("--ord-binary", default=os.environ.get("ORD_M8_REPLAY_BINARY", ""))
    parser.add_argument("--ord-sha384", default=os.environ.get("ORD_M8_REPLAY_SHA384", ""))
    parser.add_argument("--export", action="append", default=[])
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = execute(args)
    except ReplayError as error:
        payload = {
            "schema": ERROR_SCHEMA,
            "code": error.code,
            "message": error.message,
            "path": error.path,
        }
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
