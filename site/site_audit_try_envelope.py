"""CLI v1 envelope and proof-verify payload validators for site/site_audit_try.py."""

from __future__ import annotations

import re
from typing import Any

_PROOF_VERIFY_CONTRACT = "pqvcs/read-only-verifier-contract/v1"
_PROOF_VERIFY_FABRICATED_KEYS = ("bundle", "signature_profile", "run_id", "scope_match", "verified_offline")
_PROOF_VERIFY_EVIDENCE_KEYS = (
    "repository", "proposal", "policy", "warrant",
    "authorization", "integration", "durability", "publication",
)
_PROOF_VERIFY_REFUSAL_CODE_RE = re.compile(r"^ERR_(?:PCC|ACW)_[A-Z0-9_]+$")


def _validate_cli_v1_envelope(
    payload: Any, label: str, *, expected_schema: str = "ordinality.cli.v1"
) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]

    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version' (use 'schema')")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy top-level key 'result' (use 'data' or 'error')")

    if payload.get("schema") != expected_schema:
        errors.append(
            f"{label}: expected schema={expected_schema!r}, got {payload.get('schema')!r}"
        )

    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{label}: 'command' must be a non-empty string")

    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
        return errors

    is_pending = (not ok) and payload.get("status") == "pending"
    if is_pending:
        required_keys = {"schema", "command", "ok", "status", "verified_offline"}
        allowed_keys = required_keys | {"bundle", "signature_profile", "run_id"}
    else:
        required_keys = {"schema", "command", "ok", "data" if ok else "error"}
        allowed_keys = required_keys
    actual_keys = set(payload.keys())
    extra = sorted(actual_keys - allowed_keys - {"schema_version", "result"})
    missing = sorted(required_keys - actual_keys)
    if missing:
        errors.append(f"{label}: missing required envelope key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{label}: unexpected top-level envelope key(s): {', '.join(extra)}")

    if ok:
        if "data" in payload and not isinstance(payload["data"], dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
    elif is_pending:
        if payload.get("verified_offline") is not False:
            errors.append(f"{label}: 'verified_offline' must be false when status is 'pending'")
    else:
        err_obj = payload.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
        else:
            if not isinstance(err_obj.get("kind"), str) or not err_obj["kind"].strip():
                errors.append(f"{label}: error.kind must be a non-empty string")
            if not isinstance(err_obj.get("message"), str) or not err_obj["message"].strip():
                errors.append(f"{label}: error.message must be a non-empty string")

    if command == "proof verify" and not errors:
        errors.extend(_validate_proof_verify_payload(payload, label))

    return errors


def _validate_proof_verify_payload(payload: dict[str, Any], label: str) -> list[str]:
    errors: list[str] = []
    ok = payload.get("ok")
    body = payload.get("data") if ok else payload.get("error")
    if not isinstance(body, dict):
        return errors
    for bad_key in _PROOF_VERIFY_FABRICATED_KEYS:
        if bad_key in body:
            errors.append(f"{label}: fabricated proof verify key {bad_key!r}")
    if body.get("contract") != _PROOF_VERIFY_CONTRACT:
        errors.append(f"{label}: proof verify contract must be {_PROOF_VERIFY_CONTRACT!r}, got {body.get('contract')!r}")
    ev = body.get("evidence")
    if not isinstance(ev, dict) or any(not isinstance(ev.get(k), dict) or not isinstance(ev[k].get("status"), str) for k in _PROOF_VERIFY_EVIDENCE_KEYS):
        errors.append(f"{label}: proof verify evidence must contain all 8 canonical status objects")
    if not isinstance(body.get("missing_dependencies"), list):
        errors.append(f"{label}: proof verify missing_dependencies must be an array")
    if not isinstance(body.get("resource_budget"), dict) or not isinstance(body.get("input"), dict) or "evaluation_time" not in body:
        errors.append(f"{label}: proof verify missing resource_budget, input, or evaluation_time")
    if ok:
        if body.get("accepted") is not True or body.get("status") != "accepted" or body.get("code") != "OK":
            errors.append(f"{label}: accepted proof verify must have accepted=true, status='accepted', code='OK'")
        if not isinstance(body.get("proof_digest"), str) or not isinstance(body.get("capsule_digest"), str):
            errors.append(f"{label}: accepted proof verify missing proof_digest or capsule_digest")
        if not isinstance(body.get("verifier_status"), dict):
            errors.append(f"{label}: accepted proof verify missing verifier_status")
    else:
        if body.get("kind") != "proof_refused":
            errors.append(f"{label}: proof verify refusal error.kind must be 'proof_refused', got {body.get('kind')!r}")
        if body.get("accepted") is not False or body.get("status") != "refused":
            errors.append(f"{label}: proof verify refusal must have accepted=false and status='refused'")
        code = body.get("code")
        if not isinstance(code, str) or not _PROOF_VERIFY_REFUSAL_CODE_RE.match(code):
            errors.append(f"{label}: proof verify refusal code must be canonical ERR_PCC_*/ERR_ACW_*, got {code!r}")
        if not isinstance(body.get("field"), str) or not body["field"].strip() or not isinstance(body.get("next_action"), str) or not body["next_action"].strip():
            errors.append(f"{label}: proof verify refusal missing field or next_action")
        if "expected_scope" in body or code == "ERR_ACW_SCOPE":
            exp = body.get("expected_scope")
            if not isinstance(exp, list) or not all(isinstance(p, str) for p in exp):
                errors.append(f"{label}: proof verify expected_scope must be a JSON array of strings")
    return errors
