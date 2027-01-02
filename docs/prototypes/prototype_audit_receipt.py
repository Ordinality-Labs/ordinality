"""Fail-closed receipt helpers for sharing prototype_audit.py results across CI steps."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Mapping
from pathlib import Path

ENV_PROTOTYPE_AUDIT_RECEIPT = "ORD_PROTOTYPE_AUDIT_RECEIPT"
ENV_PROTOTYPE_AUDIT_RC_PATH = "ORD_PROTOTYPE_AUDIT_RC_PATH"
PROTOTYPE_AUDIT_RECEIPT_SCHEMA_VERSION = 1
RECEIPT_WAIT_TIMEOUT_SECS = 120.0
RECEIPT_POLL_INTERVAL_SECS = 0.05

_REQUIRED_REPORT_KEYS = (
    "passed",
    "core_view_prototype_coverage",
    "cli_commands",
    "site_audit",
)


def _env_path(var_name: str) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    return Path(raw) if raw else None


def _wait_for_receipt(
    receipt_path: Path,
    rc_path: Path | None,
    timeout_secs: float = RECEIPT_WAIT_TIMEOUT_SECS,
) -> None:
    if receipt_path.is_file() or rc_path is None:
        return
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if receipt_path.is_file() or rc_path.is_file():
            return
        time.sleep(RECEIPT_POLL_INTERVAL_SECS)


def write_prototype_audit_receipt(
    report: Mapping[str, object],
    prototype_dir: Path,
    *,
    receipt_path: Path | None = None,
) -> bool:
    """Atomically write a verified prototype audit receipt when the report passed."""
    target = receipt_path if receipt_path is not None else _env_path(ENV_PROTOTYPE_AUDIT_RECEIPT)
    if target is None:
        return False
    if report.get("passed") is not True:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        return False

    resolved_proto = prototype_dir.resolve()
    payload = {
        "schema_version": PROTOTYPE_AUDIT_RECEIPT_SCHEMA_VERSION,
        "status": "ok",
        "repo_root": str(resolved_proto.parents[1]),
        "prototype_dir": str(resolved_proto),
        "exec_ord_bin": None,
        "report": dict(report),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, target)
    return True


def try_load_verified_prototype_audit_receipt(
    prototype_dir: Path,
    *,
    receipt_path: Path | None = None,
    rc_path: Path | None = None,
    timeout_secs: float = RECEIPT_WAIT_TIMEOUT_SECS,
) -> dict[str, object] | None:
    """Load and validate a prototype audit receipt; return None on any error (fail closed)."""
    target = receipt_path if receipt_path is not None else _env_path(ENV_PROTOTYPE_AUDIT_RECEIPT)
    if target is None:
        return None
    producer_rc = rc_path if rc_path is not None else _env_path(ENV_PROTOTYPE_AUDIT_RC_PATH)
    _wait_for_receipt(target, producer_rc, timeout_secs=timeout_secs)
    if not target.is_file():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("schema_version") != PROTOTYPE_AUDIT_RECEIPT_SCHEMA_VERSION:
        return None
    if data.get("status") != "ok" or data.get("exec_ord_bin") is not None:
        return None

    resolved_proto = prototype_dir.resolve()
    raw_root = data.get("repo_root")
    raw_proto = data.get("prototype_dir")
    if not isinstance(raw_root, str) or not isinstance(raw_proto, str):
        return None
    if Path(raw_root).resolve() != resolved_proto.parents[1] or Path(raw_proto).resolve() != resolved_proto:
        return None

    report = data.get("report")
    if not isinstance(report, dict) or report.get("passed") is not True:
        return None
    if any(key not in report for key in _REQUIRED_REPORT_KEYS):
        return None
    return report
