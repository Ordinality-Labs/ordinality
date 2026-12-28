#!/usr/bin/env python3
"""Executable M5 read-only verifier contract for the wave-0 fixture corpus.

Checks contract semantics from M5-0.2 diagnostic JSON projections (not canonical
proof bytes and not the production ``ord proof verify`` binary). Stdlib-only,
deterministic, zero-write, and guarded against accidental network use."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import struct
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # must precede the local fixture-reader import

try:
    from docs.m5 import proof_fixture_reader as fixture_reader
except ModuleNotFoundError:
    import proof_fixture_reader as fixture_reader

CLI_ENVELOPE_SCHEMA = "ordinality.cli.v1"
LEGACY_PROOF_JSON_ENV = "ORD_LEGACY_PROOF_JSON"
VERIFY_SCHEMA = "pqvcs/proof-verify-result/v1"
REFUSAL_SCHEMA = "pqvcs/proof-refusal/v1"
INCOMPLETE_SCHEMA = "pqvcs/proof-incomplete/v1"
CONTRACT_SCHEMA = "pqvcs/read-only-verifier-contract/v1"
FIXTURE_FORMAT = "m5-proof-fixture/v1"
STRICT_PROFILE = "pqvcs-profile-strict-v1"

EXIT_ACCEPTED = 0
EXIT_REFUSED = 1
EXIT_INCOMPLETE = 3
EXIT_USAGE = 64
EXIT_INPUT = 74

MAX_BYTES = 268_435_456
MAX_FRAMED_ITEMS = 65_536
MAX_PATHS = 4_096
MAX_OBJECTS = 4_096
MAX_PROOF_WORK = 65_536
MAX_PATH_BYTES = 4_096
MAX_PATH_SEGMENT_BYTES = 255
MAX_NESTING = 32
MAX_PROOF_PATH_NODES = 64

_MAX_UINT64 = 18_446_744_073_709_551_615
_JSON_NESTING_TOKEN_RE = re.compile(
    rb'"(?:\\.|[^"\\])*(?:"|\\?$)|([\[\]{}])',
    re.DOTALL,
)
_W3_WIRE_PATH_RE = re.compile(
    rf"\A[A-Za-z0-9._-]{{1,{MAX_PATH_SEGMENT_BYTES}}}(?:/[A-Za-z0-9._-]{{1,{MAX_PATH_SEGMENT_BYTES}}})*\Z",
    re.ASCII,
)

STRUCTURAL_EXCEPTIONS = (
    fixture_reader.FixtureError,
    ValueError,
    TypeError,
    AttributeError,
    KeyError,
    IndexError,
    UnicodeError,
    struct.error,
    RecursionError,
)

EVIDENCE_CATEGORIES = [
    "repository",
    "proposal",
    "policy",
    "warrant",
    "authorization",
    "integration",
    "durability",
    "publication",
]

NEXT_ACTIONS = {
    "ERR_PCC_SCHEMA_UNSUPPORTED": "use-canonical-schema",
    "ERR_PCC_UNKNOWN_FIELD": "remove-unknown-field",
    "ERR_PCC_NONCANONICAL": "reencode-canonical",
    "ERR_PCC_TRUNCATED": "supply-complete-bytes",
    "ERR_PCC_TRAILING_BYTES": "remove-trailing-bytes",
    "ERR_PCC_RESOURCE_LIMIT": "reduce-input-or-budget",
    "ERR_PCC_DIGEST_MISMATCH": "supply-matching-bytes",
    "ERR_PCC_MISSING_OBJECT": "supply-evidence-object",
    "ERR_PCC_CAPSULE_MALFORMED": "supply-valid-capsule",
    "ERR_PCC_CAPSULE_INCOMPLETE": "supply-complete-capsule",
    "ERR_PCC_CAPSULE_MISMATCH": "rebind-capsule",
    "ERR_PCC_REPOSITORY_MISMATCH": "verify-correct-repository",
    "ERR_PCC_STALE_PREVIOUS": "refresh-previous-state",
    "ERR_PCC_PROPOSAL_MISMATCH": "rebuild-proposal",
    "ERR_PCC_POLICY_MISSING": "supply-policy-evidence",
    "ERR_PCC_POLICY_MISMATCH": "rebind-policy",
    "ERR_PCC_POLICY_DENIED": "change-policy-or-proposal",
    "ERR_PCC_AUTHORIZATION_INCOMPLETE": "supply-authorization-evidence",
    "ERR_PCC_ACTION_SIGNATURE_INVALID": "resign-action",
    "ERR_PCC_AUTHORIZATION_MISMATCH": "rebind-authorization",
    "ERR_PCC_AUTHORIZATION_DENIED": "obtain-authorization",
    "ERR_PCC_MERGE_ENGINE_MISMATCH": "use-recorded-engine",
    "ERR_PCC_MERGE_BASE_AMBIGUOUS": "recompute-merge-bases",
    "ERR_PCC_MERGE_CONFLICT": "resolve-conflict",
    "ERR_PCC_INTEGRATION_MISMATCH": "rebind-integration",
    "ERR_PCC_DURABILITY_INCOMPLETE": "complete-durability-evidence",
    "ERR_PCC_DURABILITY_MISMATCH": "rebind-durability",
    "ERR_PCC_STALE_WRITER": "retry-from-current-state",
    "ERR_PCC_PUBLICATION_MISSING": "complete-publication-evidence",
    "ERR_PCC_PUBLICATION_MISMATCH": "rebind-publication",
    "ERR_PCC_PUBLICATION_RACE": "refresh-and-retry",
    "ERR_PCC_PUBLICATION_INDETERMINATE": "reconcile-publication",
    "ERR_PCC_WITNESS_REQUIRED": "supply-required-witness",
    "ERR_PCC_WITNESS_QUORUM_INSUFFICIENT": "obtain-witness-quorum",
    "ERR_PCC_WITNESS_STALE": "refresh-witness-evidence",
    "ERR_PCC_WITNESS_MISMATCH": "rebind-witness-evidence",
    "ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT": "reconcile-witness-quorum-intersection",
    "ERR_ACW_SCHEMA_UNSUPPORTED": "use-supported-warrant",
    "ERR_ACW_UNKNOWN_FIELD": "remove-unknown-field",
    "ERR_ACW_NONCANONICAL": "reencode-canonical",
    "ERR_ACW_MALFORMED": "supply-complete-warrant",
    "ERR_ACW_SIGNATURE_INVALID": "reissue-warrant",
    "ERR_ACW_PROFILE_MISMATCH": "use-device-profile",
    "ERR_ACW_REPOSITORY_MISMATCH": "issue-for-repository",
    "ERR_ACW_BRANCH_MISMATCH": "issue-for-target",
    "ERR_ACW_RUN_MISMATCH": "issue-for-run",
    "ERR_ACW_DELEGATION_MISMATCH": "rebind-delegation",
    "ERR_ACW_DELEGATION_REJECTED": "repair-delegation",
    "ERR_ACW_KEY_MISMATCH": "use-bound-keys",
    "ERR_ACW_ACTION_MISMATCH": "issue-land-warrant",
    "ERR_ACW_SCOPE": "narrow-change-or-reissue",
    "ERR_ACW_PATH_SET_MISMATCH": "reissue-exact-warrant",
    "ERR_ACW_PREVIOUS_MISMATCH": "reissue-for-previous",
    "ERR_ACW_POLICY_MISMATCH": "reissue-for-policy",
    "ERR_ACW_RESULT_MISMATCH": "reissue-for-result",
    "ERR_ACW_USE_KEY_MISMATCH": "reissue-warrant",
    "ERR_ACW_WINDOW_INVALID": "reissue-valid-window",
    "ERR_ACW_NOT_YET_VALID": "wait-or-reissue",
    "ERR_ACW_EXPIRED": "reissue-warrant",
    "ERR_ACW_ALREADY_USED": "issue-new-warrant",
    "ERR_ACW_REQUIRED": "issue-warrant",
}


class NetworkDisabledError(RuntimeError):
    """The read-only verifier attempted to open a network socket."""


def disable_network() -> None:
    """Fail closed if any dependency or future edit attempts network use."""
    if getattr(socket.socket, "_pqvcs_network_disabled", False):
        return

    class DeniedSocket(socket.socket):
        _pqvcs_network_disabled = True

        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            raise NetworkDisabledError("read-only verifier network access is disabled")

        def connect(self, _address: Any) -> None:
            raise NetworkDisabledError("read-only verifier network access is disabled")

        def connect_ex(self, _address: Any) -> int:
            raise NetworkDisabledError("read-only verifier network access is disabled")

        def sendto(self, *_args: Any, **_kwargs: Any) -> int:
            raise NetworkDisabledError("read-only verifier network access is disabled")

        def sendmsg(self, *_args: Any, **_kwargs: Any) -> int:
            raise NetworkDisabledError("read-only verifier network access is disabled")

    def blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise NetworkDisabledError("read-only verifier network access is disabled")

    socket.socket = DeniedSocket  # type: ignore[assignment]
    socket.create_connection = blocked  # type: ignore[assignment]
    socket.getaddrinfo = blocked  # type: ignore[assignment]
    socket.gethostbyname = blocked  # type: ignore[assignment]
    socket.gethostbyname_ex = blocked  # type: ignore[assignment]
    socket.gethostbyaddr = blocked  # type: ignore[assignment]


def canonical_json(value: Mapping[str, Any]) -> bytes:
    """Deterministic machine output: sorted keys, compact separators, LF."""

    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def emit(value: Mapping[str, Any]) -> None:
    sys.stdout.buffer.write(canonical_json(value))


def resource_budget() -> dict[str, int]:
    return {
        "max_bytes": MAX_BYTES,
        "max_framed_items": MAX_FRAMED_ITEMS,
        "max_objects": MAX_OBJECTS,
        "max_path_bytes": MAX_PATH_BYTES,
        "max_path_segment_bytes": MAX_PATH_SEGMENT_BYTES,
        "max_paths": MAX_PATHS,
        "max_nesting": MAX_NESTING,
        "max_proof_path_nodes": MAX_PROOF_PATH_NODES,
        "max_proof_work": MAX_PROOF_WORK,
    }


def verifier_status_projection(value: Any) -> dict[str, Any]:
    """Project orthogonal verifier status with stable snake_case keys."""

    if not isinstance(value, Mapping):
        return {}
    out: dict[str, Any] = {}
    for key, child in value.items():
        snake = []
        for char in str(key):
            if char.isupper() and snake:
                snake.append("_")
            snake.append(char.lower())
        out["".join(snake)] = child
    return out


def evidence_projection(evidence: Mapping[str, str]) -> dict[str, dict[str, str]]:
    statuses = {
        "passed": "verified",
        "failed": "refused",
        "not-evaluated": "not_checked",
    }
    return {
        name: {"status": statuses[evidence.get(name, "not-evaluated")]}
        for name in EVIDENCE_CATEGORIES
    }


def base_report(
    *,
    status: str,
    accepted: bool,
    code: str | None,
    field: str | None,
    path: str | None,
    evidence: Mapping[str, str] | None = None,
    digests: Mapping[str, Any] | None = None,
    missing_dependencies: list[dict[str, Any]] | None = None,
    orthogonal_status: Any = None,
    evaluation_time: int | None = None,
    offset: int | None = None,
    cause: Any = None,
) -> dict[str, Any]:
    if evidence is None:
        evidence = {name: "not-evaluated" for name in EVIDENCE_CATEGORIES}
    schema = {
        "accepted": VERIFY_SCHEMA,
        "refused": REFUSAL_SCHEMA,
        "incomplete": INCOMPLETE_SCHEMA,
    }[status]
    out: dict[str, Any] = {
        "accepted": accepted,
        "code": code,
        "contract": CONTRACT_SCHEMA,
        "evidence": evidence_projection(evidence),
        "evaluation_time": evaluation_time,
        "input": {
            "canonical": False,
            "digest_basis": "m5-wave0-fixture-projection",
            "format": FIXTURE_FORMAT,
        },
        "missing_dependencies": missing_dependencies or [],
        "resource_budget": resource_budget(),
        "schema": schema,
        "status": status,
    }
    if status == "accepted":
        proof_digest = digests["changeProofEnvelopeDigest"] if digests else ""
        capsule_digest = digests["capsuleDigest"] if digests else ""
        out["proof_digest"] = f"sha384:{proof_digest}"
        out["capsule_digest"] = f"sha384:{capsule_digest}"
        out["verifier_status"] = verifier_status_projection(orthogonal_status)
    else:
        out["field"] = field
        out["path"] = path
        out["next_action"] = NEXT_ACTIONS.get(code or "")
        out["offset"] = offset
        out["cause"] = cause
    return out


def failure(
    code: str,
    field: str,
    evidence: Mapping[str, str],
    *,
    category: str | None = None,
    path: str | None = None,
    offset: int | None = None,
    cause: Any = None,
    evaluation_time: int | None = None,
) -> dict[str, Any]:
    out = dict(evidence)
    if category in out:
        out[category] = "failed"
    return base_report(
        status="refused",
        accepted=False,
        code=code,
        field=field,
        path=path,
        evidence=out,
        evaluation_time=evaluation_time,
        offset=offset,
        cause=cause,
    )


def structural_failure(exc: BaseException, *, evaluation_time: int | None = None) -> dict[str, Any]:
    message = str(exc) or exc.__class__.__name__
    if "exceeds" in message and ("M4" in message or "framed-item bound" in message):
        code = "ERR_PCC_RESOURCE_LIMIT"
        field = message.split(":", 1)[0]
    elif "unknown" in message:
        code = "ERR_PCC_UNKNOWN_FIELD"
        field = message.split(":", 1)[0]
    elif "truncated" in message:
        code = "ERR_PCC_TRUNCATED"
        field = message.split(":", 1)[0]
    elif "trailing bytes" in message:
        code = "ERR_PCC_TRAILING_BYTES"
        field = message.split(":", 1)[0]
    else:
        code = "ERR_PCC_NONCANONICAL"
        field = message.split(":", 1)[0]
    if field.startswith("fixture."):
        field = field.removeprefix("fixture.")
    if not field or not isinstance(exc, fixture_reader.FixtureError):
        field = "fixture"
    return failure(
        code,
        field,
        {name: "not-evaluated" for name in EVIDENCE_CATEGORIES},
        evaluation_time=evaluation_time,
    )


def json_nesting_depth(raw: bytes) -> int:
    """Count JSON container nesting without allocating the decoded document."""

    depth = 0
    maximum = 0
    for match in _JSON_NESTING_TOKEN_RE.finditer(raw):
        token = match.group(1)
        if token is None:
            continue
        if token in (b"[", b"{"):
            depth += 1
            if depth > maximum:
                maximum = depth
                if maximum > MAX_NESTING:
                    return maximum
        elif depth:
            depth -= 1
    return maximum


def _has_lone_surrogate_str(value: str) -> bool:
    return not value.isascii() and any(0xD800 <= ord(char) <= 0xDFFF for char in value)


def _format_json_path(root: str, segments: list[str | int]) -> str:
    parts = [root]
    for segment in segments:
        if isinstance(segment, int):
            parts.append(f"[{segment}]")
        else:
            parts.append(f".{segment}")
    return "".join(parts)


def json_node_count(value: Any) -> int:
    count = 0
    stack = [value]
    while stack:
        current = stack.pop()
        count += 1
        if count > MAX_FRAMED_ITEMS:
            return count
        current_type = type(current)
        if current_type is dict:
            stack.extend(current.values())
        elif current_type is list:
            stack.extend(current)
    return count


def contains_lone_surrogate(value: Any) -> bool:
    stack = [value]
    while stack:
        current = stack.pop()
        current_type = type(current)
        if current_type is str:
            if not current.isascii() and _has_lone_surrogate_str(current):
                return True
        elif current_type is dict:
            for key in current:
                if not key.isascii() and _has_lone_surrogate_str(key):
                    return True
            stack.extend(current.values())
        elif current_type is list:
            stack.extend(current)
    return False


def validate_uint64_width(value: Any, path: str = "fixture") -> None:
    segments: list[str | int] = []

    def walk(node: Any) -> None:
        if isinstance(node, bool):
            return
        if isinstance(node, int):
            if node < 0 or node > _MAX_UINT64:
                raise fixture_reader.FixtureError(
                    f"{_format_json_path(path, segments)}: integer outside unsigned 64-bit width"
                )
            return
        if isinstance(node, float):
            raise fixture_reader.FixtureError(
                f"{_format_json_path(path, segments)}: non-integer JSON number is not canonical"
            )
        if isinstance(node, dict):
            for key, child in node.items():
                segments.append(key)
                walk(child)
                segments.pop()
        elif isinstance(node, list):
            for index, child in enumerate(node):
                segments.append(index)
                walk(child)
                segments.pop()

    walk(value)


def _validate_json_tree(value: Any) -> None:
    count = 1
    has_number_error = False
    stack: list[Any] = []
    value_type = type(value)
    if value_type is dict or value_type is list:
        stack.append(value)
    elif value_type is str:
        if not value.isascii() and _has_lone_surrogate_str(value):
            raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
    elif value_type is int:
        if value < 0 or value > _MAX_UINT64:
            has_number_error = True
    elif value_type is float:
        has_number_error = True

    while stack:
        current = stack.pop()
        if type(current) is dict:
            for key, child in current.items():
                if not key.isascii() and _has_lone_surrogate_str(key):
                    raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
                count += 1
                if count > MAX_FRAMED_ITEMS:
                    if contains_lone_surrogate(value):
                        raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
                    raise fixture_reader.FixtureError("fixture: JSON item count exceeds M4 framed-item bound")
                child_type = type(child)
                if child_type is str:
                    if not child.isascii() and _has_lone_surrogate_str(child):
                        raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
                elif child_type is int:
                    if not has_number_error and (child < 0 or child > _MAX_UINT64):
                        has_number_error = True
                elif child_type is dict or child_type is list:
                    stack.append(child)
                elif child_type is float:
                    has_number_error = True
        else:
            count += len(current)
            if count > MAX_FRAMED_ITEMS:
                if contains_lone_surrogate(value):
                    raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
                raise fixture_reader.FixtureError("fixture: JSON item count exceeds M4 framed-item bound")
            for child in current:
                child_type = type(child)
                if child_type is str:
                    if not child.isascii() and _has_lone_surrogate_str(child):
                        raise fixture_reader.FixtureError("fixture: string is not valid Unicode scalar data")
                elif child_type is int:
                    if not has_number_error and (child < 0 or child > _MAX_UINT64):
                        has_number_error = True
                elif child_type is dict or child_type is list:
                    stack.append(child)
                elif child_type is float:
                    has_number_error = True

    if has_number_error:
        validate_uint64_width(value)


def load_fixture_bytes(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_BYTES:
        raise fixture_reader.FixtureError("bundle.bytes: exceeds 256 MiB M4 bound")
    if json_nesting_depth(raw) > MAX_NESTING:
        raise fixture_reader.FixtureError("fixture: nesting exceeds M4 nesting bound")
    try:
        data = fixture_reader.strict_json(raw, "fixture")
    except fixture_reader.FixtureError as exc:
        if "invalid strict JSON" in str(exc):
            try:
                text = raw.decode("utf-8")
                json.loads(text)
            except UnicodeDecodeError:
                pass
            except json.JSONDecodeError as json_exc:
                if json_exc.msg == "Extra data":
                    kind = "trailing bytes in strict JSON"
                elif json_exc.pos >= len(text) or json_exc.msg.startswith("Unterminated string"):
                    kind = "truncated strict JSON"
                else:
                    kind = "invalid strict JSON"
                raise fixture_reader.FixtureError(f"fixture: {kind}: {json_exc}") from exc
        raise
    if raw != fixture_reader.canonical_json(data):
        raise fixture_reader.FixtureError("fixture: fixture bytes are not deterministic canonical JSON")
    _validate_json_tree(data)
    bundle = data.get("bundle")
    if isinstance(bundle, dict):
        try:
            over_budget = validate_adapter_budgets(bundle)
        except (AttributeError, KeyError, TypeError):
            over_budget = None
        if over_budget is not None:
            raise fixture_reader.FixtureError(f"{over_budget}: exceeds M4 resource bound")
    fixture_reader.validate_shape(data, "fixture")
    validate_fixture_details(data["bundle"])
    return data


def require_bool(value: Any, path: str) -> None:
    if not isinstance(value, bool):
        raise fixture_reader.FixtureError(f"{path}: expected boolean")


def require_hex_list(values: Any, path: str, byte_len: int) -> None:
    if not isinstance(values, list):
        raise fixture_reader.FixtureError(f"{path}: expected list")
    for item in values:
        fixture_reader.require_hex(item, f"{path}[]", byte_len)


def validate_wire_paths(
    values: Any,
    path: str,
    *,
    already_validated_paths: bool = False,
) -> None:
    if not already_validated_paths:
        fixture_reader.validate_paths(values, path)
    wire_match = _W3_WIRE_PATH_RE.match
    for index, item in enumerate(values):
        if (
            len(item) > MAX_PATH_BYTES
            or wire_match(item) is None
            or ("." in item and any(segment in (".", "..") for segment in item.split("/")))
        ):
            raise fixture_reader.FixtureError(f"{path}[{index}]: not a canonical W3 wire path")


def validate_fixture_details(bundle: Mapping[str, Any]) -> None:
    """Strictly validate nested projection records consumed by this oracle."""

    git = bundle["repository"]["gitObservation"]
    require_bool(git["present"], "fixture.repository.gitObservation.present")
    fixture_reader.require_text(git["branch"], "fixture.repository.gitObservation.branch")
    fixture_reader.require_text(git["conversion"], "fixture.repository.gitObservation.conversion")

    warrant = bundle["warrant"]
    fixture_reader.require_text(warrant["branchOrTarget"], "fixture.warrant.branchOrTarget")
    fixture_reader.require_text(warrant["action"], "fixture.warrant.action")
    validate_wire_paths(
        bundle["proposal"]["paths"],
        "fixture.proposal.paths",
        already_validated_paths=True,
    )
    validate_wire_paths(
        warrant["paths"],
        "fixture.warrant.paths",
        already_validated_paths=True,
    )

    fixture_reader.require_text(bundle["authorization"]["decision"], "fixture.authorization.decision")
    if not isinstance(bundle["authorization"]["reasonSet"], list):
        raise fixture_reader.FixtureError("fixture.authorization.reasonSet: expected list")
    for index, row in enumerate(bundle["authorization"]["reasonSet"]):
        path = f"fixture.authorization.reasonSet[{index}]"
        fixture_reader.require_keys(row, path, ["code", "path", "rule"])
        fixture_reader.require_text(row["code"], f"{path}.code")
        if row["path"] is not None and not isinstance(row["path"], str):
            raise fixture_reader.FixtureError(f"{path}.path: expected path or null")
        fixture_reader.require_text(row["rule"], f"{path}.rule")

    for index, row in enumerate(bundle["policy"]["ruleDecisions"]):
        path = f"fixture.policy.ruleDecisions[{index}]"
        fixture_reader.require_keys(row, path, ["decision", "reason", "rule"])
        fixture_reader.require_text(row["decision"], f"{path}.decision")
        fixture_reader.require_text(row["reason"], f"{path}.reason")
        fixture_reader.require_text(row["rule"], f"{path}.rule")

    fixture_reader.require_text(bundle["integration"]["mergeEngineId"], "fixture.integration.mergeEngineId")
    fixture_reader.require_int(bundle["integration"]["mergeEngineVersion"], "fixture.integration.mergeEngineVersion")

    require_bool(bundle["durability"]["dataSync"], "fixture.durability.dataSync")
    require_bool(bundle["durability"]["directorySync"], "fixture.durability.directorySync")

    fixture_reader.require_text(bundle["publication"]["kind"], "fixture.publication.kind")
    fixture_reader.require_text(bundle["publication"]["targetRef"], "fixture.publication.targetRef")

    action = bundle["authorization"]["action"]
    fixture_reader.require_keys(
        action,
        "fixture.authorization.action",
        [
            "actionCode",
            "actionType",
            "actorKeyIdHex",
            "agentRunIdHex",
            "baseEntryIdHex",
            "baseLogIndex",
            "clientTime",
            "delegationIdHex",
            "inputObjectIdsHex",
            "intentAttachmentIdHex",
            "outputObjectIdsHex",
            "paths",
            "repositoryIdHex",
            "workloadId",
        ],
    )
    fixture_reader.require_int(action["actionCode"], "fixture.authorization.action.actionCode")
    fixture_reader.require_text(action["actionType"], "fixture.authorization.action.actionType")
    fixture_reader.require_hex(action["actorKeyIdHex"], "fixture.authorization.action.actorKeyIdHex", 48)
    fixture_reader.require_hex(action["agentRunIdHex"], "fixture.authorization.action.agentRunIdHex")
    fixture_reader.require_hex(action["baseEntryIdHex"], "fixture.authorization.action.baseEntryIdHex", 48)
    fixture_reader.require_int(action["baseLogIndex"], "fixture.authorization.action.baseLogIndex")
    fixture_reader.require_int(action["clientTime"], "fixture.authorization.action.clientTime")
    fixture_reader.require_hex(action["delegationIdHex"], "fixture.authorization.action.delegationIdHex", 48)
    require_hex_list(action["inputObjectIdsHex"], "fixture.authorization.action.inputObjectIdsHex", 48)
    fixture_reader.require_hex(
        action["intentAttachmentIdHex"], "fixture.authorization.action.intentAttachmentIdHex", 48
    )
    require_hex_list(action["outputObjectIdsHex"], "fixture.authorization.action.outputObjectIdsHex", 48)
    validate_wire_paths(action["paths"], "fixture.authorization.action.paths")
    fixture_reader.require_hex(action["repositoryIdHex"], "fixture.authorization.action.repositoryIdHex", 16)
    fixture_reader.require_text(action["workloadId"], "fixture.authorization.action.workloadId")

    signature = bundle["authorization"]["signature"]
    fixture_reader.require_keys(signature, "fixture.authorization.signature", ["algorithm", "bytesHex", "profile"])
    fixture_reader.require_text(signature["algorithm"], "fixture.authorization.signature.algorithm")
    fixture_reader.require_hex(signature["bytesHex"], "fixture.authorization.signature.bytesHex")
    fixture_reader.require_text(signature["profile"], "fixture.authorization.signature.profile")

    append = bundle["durability"]["appendReceipt"]
    fixture_reader.require_keys(
        append,
        "fixture.durability.appendReceipt",
        ["journalSequence", "operationIdHex", "rereadHex", "status"],
    )
    fixture_reader.require_int(append["journalSequence"], "fixture.durability.appendReceipt.journalSequence")
    fixture_reader.require_hex(append["operationIdHex"], "fixture.durability.appendReceipt.operationIdHex", 48)
    fixture_reader.require_hex(append["rereadHex"], "fixture.durability.appendReceipt.rereadHex", 48)
    fixture_reader.require_text(append["status"], "fixture.durability.appendReceipt.status")

    generation = bundle["durability"]["generationReceipt"]
    fixture_reader.require_keys(
        generation,
        "fixture.durability.generationReceipt",
        ["compared", "fence", "generation", "writerHex"],
    )
    require_bool(generation["compared"], "fixture.durability.generationReceipt.compared")
    fixture_reader.require_int(generation["fence"], "fixture.durability.generationReceipt.fence")
    fixture_reader.require_int(generation["generation"], "fixture.durability.generationReceipt.generation")
    fixture_reader.require_hex(generation["writerHex"], "fixture.durability.generationReceipt.writerHex", 48)

    receipt = bundle["publication"]["publicationReceipt"]
    fixture_reader.require_keys(
        receipt,
        "fixture.publication.publicationReceipt",
        ["receiptHex", "reread", "status"],
    )
    fixture_reader.require_hex(receipt["receiptHex"], "fixture.publication.publicationReceipt.receiptHex", 48)
    require_bool(receipt["reread"], "fixture.publication.publicationReceipt.reread")
    fixture_reader.require_text(receipt["status"], "fixture.publication.publicationReceipt.status")

    witness_requirement = bundle["publication"]["witnessRequirement"]
    fixture_reader.require_keys(
        witness_requirement,
        "fixture.publication.witnessRequirement",
        ["required", "strictRequired"],
    )
    require_bool(witness_requirement["required"], "fixture.publication.witnessRequirement.required")
    require_bool(witness_requirement["strictRequired"], "fixture.publication.witnessRequirement.strictRequired")
    if not isinstance(bundle["publication"]["witnessResults"], list):
        raise fixture_reader.FixtureError("fixture.publication.witnessResults: expected list")

    result = bundle["result"]
    require_bool(result["accepted"], "fixture.result.accepted")
    fixture_reader.require_text(result["code"], "fixture.result.code")
    if result["firstFailedField"] is not None and not isinstance(result["firstFailedField"], str):
        raise fixture_reader.FixtureError("fixture.result.firstFailedField: expected field or null")

    status = result["orthogonalVerifierStatus"]
    fixture_reader.require_keys(
        status,
        "fixture.result.orthogonalVerifierStatus",
        [
            "approvalAssurance",
            "authorization",
            "flags",
            "freshness",
            "integrity",
            "legacyUnbound",
            "order",
            "redactionStatus",
            "strictWitness",
            "timeTier",
            "witnessQuorum",
        ],
    )
    if not isinstance(status["flags"], list):
        raise fixture_reader.FixtureError("fixture.result.orthogonalVerifierStatus.flags: expected list")
    for key, value in status.items():
        if key != "flags":
            fixture_reader.require_text(value, f"fixture.result.orthogonalVerifierStatus.{key}")
    if not isinstance(result["missingDependencies"], list):
        raise fixture_reader.FixtureError("fixture.result.missingDependencies: expected list")


def validate_adapter_budgets(bundle: Mapping[str, Any]) -> str | None:
    """Return the first over-budget field in fixture record order."""

    def object_list(field: str, values: Any) -> str | None:
        return field if isinstance(values, list) and len(values) > MAX_OBJECTS else None

    def framed_list(field: str, values: Any) -> str | None:
        return field if isinstance(values, list) and len(values) > MAX_FRAMED_ITEMS else None

    def path_list(field: str, values: Any) -> str | None:
        if not isinstance(values, list):
            return None
        if len(values) > MAX_PATHS:
            return field
        for item in values:
            encoded = item.encode("utf-8")
            segment_overrun = any(
                len(part.encode("utf-8")) > MAX_PATH_SEGMENT_BYTES for part in item.split("/")
            )
            if len(encoded) > MAX_PATH_BYTES or segment_overrun:
                return field
        return None

    def checks() -> Iterator[str | None]:
        proposal = bundle["proposal"]
        yield object_list("proposal.parentIdsHex", proposal["parentIdsHex"])
        yield path_list("proposal.paths", proposal["paths"])
        yield object_list("proposal.inputObjectIdsHex", proposal["inputObjectIdsHex"])
        yield object_list("proposal.outputObjectIdsHex", proposal["outputObjectIdsHex"])
        yield framed_list("policy.ruleDecisions", bundle["policy"]["ruleDecisions"])
        yield path_list("warrant.paths", bundle["warrant"]["paths"])
        action = bundle["authorization"]["action"]
        yield path_list("authorization.action.paths", action["paths"])
        yield object_list("authorization.action.inputObjectIdsHex", action["inputObjectIdsHex"])
        yield object_list("authorization.action.outputObjectIdsHex", action["outputObjectIdsHex"])
        yield framed_list("authorization.reasonSet", bundle["authorization"]["reasonSet"])
        yield object_list("integration.maximalBasesHex", bundle["integration"]["maximalBasesHex"])
        yield framed_list("integration.conflictSet", bundle["integration"]["conflictSet"])
        yield object_list("durability.objectIdsHex", bundle["durability"]["objectIdsHex"])
        yield framed_list("publication.witnessResults", bundle["publication"]["witnessResults"])
        sections = bundle["capsule"]["sections"]
        yield framed_list("capsule.sections", sections)
        if len(sections) <= MAX_FRAMED_ITEMS:
            for index, section in enumerate(sections):
                yield framed_list(f"capsule.sections[{index}].itemsHex", section["itemsHex"])
        yield framed_list("result.missingDependencies", bundle["result"]["missingDependencies"])

    for check in checks():
        if check is not None:
            return check
    return None


def read_u64(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 8 > len(data):
        raise ValueError("truncated u64")
    return struct.unpack_from(">Q", data, offset)[0], offset + 8


def read_b(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated byte length")
    size = struct.unpack_from(">I", data, offset)[0]
    offset += 4
    if size > len(data) - offset:
        raise ValueError("byte length exceeds remaining input")
    return data[offset : offset + size], offset + size


def read_n(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ValueError("truncated count")
    count = struct.unpack_from(">I", data, offset)[0]
    if count > MAX_FRAMED_ITEMS:
        raise ValueError("count exceeds framed-item bound")
    return count, offset + 4


def read_manifest_id(data: bytes, offset: int) -> tuple[tuple[bytes, bytes], int]:
    algorithm, offset = read_b(data, offset)
    digest, offset = read_b(data, offset)
    return (algorithm, digest), offset


def decode_manifest(data: bytes) -> dict[str, Any]:
    """Decode the M4 kind-2 manifest fields needed by the fixture oracle."""

    offset = 0
    subject_kind, offset = read_u64(data, offset)
    domain, offset = read_b(data, offset)
    repo, offset = read_b(data, offset)
    subject, offset = read_manifest_id(data, offset)
    result, offset = read_manifest_id(data, offset)
    seq, offset = read_u64(data, offset)
    index, offset = read_u64(data, offset)
    object_count, offset = read_n(data, offset)
    objects = []
    for _ in range(object_count):
        object_id, offset = read_manifest_id(data, offset)
        objects.append(object_id)
    statement_count, offset = read_n(data, offset)
    statements = []
    for _ in range(statement_count):
        statement_id, offset = read_manifest_id(data, offset)
        statements.append(statement_id)
    if offset != len(data):
        raise ValueError("trailing bytes in manifest")
    if len(domain) != 16 or len(repo) != 16:
        raise ValueError("manifest domain or repository is not 16 bytes")
    return {
        "domain": domain,
        "index": index,
        "objects": objects,
        "repo": repo,
        "result": result,
        "seq": seq,
        "statements": statements,
        "subject": subject,
        "subjectKind": subject_kind,
    }


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def evaluate_fixture(fixture: Mapping[str, Any], evaluation_time: int | None = None) -> dict[str, Any]:
    """Evaluate the wave-0 diagnostic fixture in the contract failure order.

    Only the computable wave-0 fixture predicates are executed here.  Synthetic
    signature/delegation byte strings are checked for presence and exact binding,
    not represented as post-quantum cryptographic verification.
    """

    bundle = fixture["bundle"]
    header = bundle["header"]
    repository = bundle["repository"]
    proposal = bundle["proposal"]
    policy = bundle["policy"]
    warrant = bundle["warrant"]
    authorization = bundle["authorization"]
    integration = bundle["integration"]
    durability = bundle["durability"]
    publication = bundle["publication"]
    capsule_record = bundle["capsule"]
    result_record = bundle["result"]
    evidence = {name: "not-evaluated" for name in EVIDENCE_CATEGORIES}

    over_budget = validate_adapter_budgets(bundle)
    if over_budget is not None:
        return failure(
            "ERR_PCC_RESOURCE_LIMIT",
            over_budget,
            evidence,
            evaluation_time=evaluation_time,
        )

    # 2. Repository and previous-state pins.
    if repository["repositoryIdHex"] != header["repositoryIdHex"]:
        return failure(
            "ERR_PCC_REPOSITORY_MISMATCH",
            "repository.repositoryId",
            evidence,
            category="repository",
            evaluation_time=evaluation_time,
        )
    git = repository["gitObservation"]
    previous = repository["previous"]
    if git["present"] and git["ordinalRevisionHex"] != previous["revisionHex"]:
        return failure(
            "ERR_PCC_STALE_PREVIOUS",
            "repository.previous.revision",
            evidence,
            category="repository",
            evaluation_time=evaluation_time,
        )
    evidence["repository"] = "passed"

    # 3. Policy bytes and digest.  The wave-0 diagnostic projection predates
    # canonical envelope bytes and pins plain SHA-384 policy bytes; canonical
    # verification uses the domain-separated digest implemented by server-core.
    policy_bytes = bytes.fromhex(policy["bytesHex"])
    policy_digest = sha384_hex(policy_bytes)
    if not policy_bytes:
        return failure(
            "ERR_PCC_POLICY_MISSING",
            "policy.bytes",
            evidence,
            category="policy",
            evaluation_time=evaluation_time,
        )
    if policy_digest != policy["policyDigestHex"]:
        return failure(
            "ERR_PCC_POLICY_MISMATCH",
            "policy.bytes",
            evidence,
            category="policy",
            evaluation_time=evaluation_time,
        )
    evidence["policy"] = "passed"

    # The proposal projection itself is structurally verified before the ACW
    # coverage predicate consumes it.  Integration still replays its result
    # binding at the later ordering stage.
    evidence["proposal"] = "passed"

    # 4. ACW and signed-action binding.  Cryptographic signature validation is
    # outside the synthetic wave-0 fixture oracle, but every exact scope binding
    # needed by the corpus is evaluated before integration.
    if warrant["present"] is not True:
        return failure(
            "ERR_ACW_REQUIRED",
            "warrant",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["schema"] != fixture_reader.WARRANT_SCHEMA:
        return failure(
            "ERR_ACW_SCHEMA_UNSUPPORTED",
            "warrant.schema",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["repositoryIdHex"] != header["repositoryIdHex"]:
        return failure(
            "ERR_ACW_REPOSITORY_MISMATCH",
            "warrant.repositoryId",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["branchOrTarget"] != publication["targetRef"]:
        return failure(
            "ERR_ACW_BRANCH_MISMATCH",
            "warrant.branchOrTarget",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["runIdHex"] != proposal["agentRunIdHex"]:
        return failure(
            "ERR_ACW_RUN_MISMATCH",
            "warrant.runId",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["delegationIdHex"] != proposal["delegationIdHex"]:
        return failure(
            "ERR_ACW_DELEGATION_MISMATCH",
            "warrant.delegationId",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    action = authorization["action"]
    if (
        warrant["agentKeyIdHex"] != authorization["signerKeyIdHex"]
        or warrant["agentKeyIdHex"] != action["actorKeyIdHex"]
    ):
        return failure(
            "ERR_ACW_KEY_MISMATCH",
            "warrant.agentKey",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    signature = authorization["signature"]
    if signature["profile"] != STRICT_PROFILE or signature["algorithm"] != "ML-DSA-87":
        return failure(
            "ERR_PCC_ACTION_SIGNATURE_INVALID",
            "authorization.signature",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    if action["repositoryIdHex"] != header["repositoryIdHex"] or action["baseLogIndex"] != previous["logPosition"]:
        return failure(
            "ERR_PCC_AUTHORIZATION_MISMATCH",
            "authorization.action",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    if (
        warrant["action"] != "Land"
        or warrant["actionCode"] != 1
        or action["actionType"] != warrant["action"]
        or action["actionCode"] != warrant["actionCode"]
    ):
        return failure(
            "ERR_ACW_ACTION_MISMATCH",
            "authorization.action.actionType",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    warrant_paths = set(warrant["paths"])
    uncovered = sorted(
        (item for item in proposal["paths"] if item not in warrant_paths),
        key=lambda item: item.encode("utf-8"),
    )
    if uncovered:
        report = failure(
            "ERR_ACW_SCOPE",
            "warrant.paths",
            evidence,
            category="warrant",
            path=uncovered[0],
            evaluation_time=evaluation_time,
        )
        report["rule"] = "canonical-path-coverage"
        report["expected_scope"] = list(warrant["paths"])
        report["next_action_detail"] = (
            f"reissue the agent change warrant with {uncovered[0]} in its canonical path list, "
            "or remove that path from the proposal"
        )
        return report
    if len(warrant["paths"]) != len(proposal["paths"]):
        return failure(
            "ERR_ACW_PATH_SET_MISMATCH",
            "warrant.paths",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if (
        warrant["previousRevisionHex"] != previous["revisionHex"]
        or warrant["previousTreeHex"] != previous["treeHex"]
    ):
        return failure(
            "ERR_ACW_PREVIOUS_MISMATCH",
            "warrant.previous",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["policyDigestHex"] != policy_digest or warrant["policyEpoch"] != policy["epoch"]:
        return failure(
            "ERR_ACW_POLICY_MISMATCH",
            "warrant.policy",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if warrant["proposalDigestHex"] != proposal["proposalDigestHex"]:
        return failure(
            "ERR_ACW_RESULT_MISMATCH",
            "warrant.proposal",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    use_key = sha384_hex(
        bytes.fromhex(header["repositoryIdHex"])
        + bytes.fromhex(warrant["warrantIdHex"])
        + bytes.fromhex(warrant["proposalDigestHex"])
    )
    if use_key != warrant["useKeyIdHex"]:
        return failure(
            "ERR_ACW_USE_KEY_MISMATCH",
            "warrant.useKey",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if (
        warrant["maximumOneUseWindow"] == 0
        or warrant["notBefore"] > warrant["expiry"]
        or warrant["expiry"] - warrant["notBefore"] > warrant["maximumOneUseWindow"]
    ):
        return failure(
            "ERR_ACW_WINDOW_INVALID",
            "warrant.maximumOneUseWindow" if warrant["maximumOneUseWindow"] == 0 else "warrant.notBefore",
            evidence,
            category="warrant",
            evaluation_time=evaluation_time,
        )
    if evaluation_time is not None:
        if evaluation_time < warrant["notBefore"]:
            return failure(
                "ERR_ACW_NOT_YET_VALID",
                "warrant.notBefore",
                evidence,
                category="warrant",
                evaluation_time=evaluation_time,
            )
        if evaluation_time > warrant["expiry"]:
            return failure(
                "ERR_ACW_EXPIRED",
                "warrant.expiry",
                evidence,
                category="warrant",
                evaluation_time=evaluation_time,
            )
    evidence["warrant"] = "passed"

    # 5. Proposal inputs and deterministic integration.  The inner capsule is
    # decoded here only to compare its subject/result pins; capsule structural
    # refusal remains at its later ordering stage when no integration pin can be
    # evaluated.
    capsule_bytes = bytes.fromhex(capsule_record["bytesHex"])
    decoded_capsule: dict[str, Any] | None = None
    manifest: dict[str, Any] | None = None
    try:
        decoded_capsule = fixture_reader.decode_capsule(capsule_bytes)
        manifest = decode_manifest(decoded_capsule["manifest"])
    except (fixture_reader.FixtureError, ValueError, struct.error):
        decoded_capsule = None
        manifest = None

    if (
        integration["mergeEngineId"] != fixture_reader.MERGE_ENGINE_ID
        or integration["mergeEngineVersion"] != fixture_reader.MERGE_ENGINE_VERSION
    ):
        return failure(
            "ERR_PCC_MERGE_ENGINE_MISMATCH",
            "integration.mergeEngineId",
            evidence,
            category="integration",
            evaluation_time=evaluation_time,
        )
    if integration["baseTreeHex"] != previous["treeHex"]:
        return failure(
            "ERR_PCC_INTEGRATION_MISMATCH",
            "integration.baseTree",
            evidence,
            category="integration",
            evaluation_time=evaluation_time,
        )
    if integration["integratedResultIdHex"] != proposal["changeIdHex"]:
        return failure(
            "ERR_PCC_INTEGRATION_MISMATCH",
            "integration.integratedResultId",
            evidence,
            category="integration",
            evaluation_time=evaluation_time,
        )
    if integration["conflictSet"]:
        return failure(
            "ERR_PCC_MERGE_CONFLICT",
            "integration.conflictSet",
            evidence,
            category="integration",
            evaluation_time=evaluation_time,
        )
    if manifest is not None and manifest["result"][1].hex() != integration["integratedTreeHex"]:
        return failure(
            "ERR_PCC_INTEGRATION_MISMATCH",
            "integration.integratedTree",
            evidence,
            category="integration",
            evaluation_time=evaluation_time,
        )
    evidence["integration"] = "passed"

    # 6. Replayed authorization decision and exact action/delegation binding.
    if (
        not authorization["signedActionBytesHex"]
        or not authorization["delegationBytesHex"]
        or not authorization["reasonSet"]
    ):
        return failure(
            "ERR_PCC_AUTHORIZATION_INCOMPLETE",
            "authorization.delegationBytes" if not authorization["delegationBytesHex"] else "authorization.reasonSet",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    if (
        authorization["delegationIdHex"] != proposal["delegationIdHex"]
        or action["delegationIdHex"] != proposal["delegationIdHex"]
        or action["agentRunIdHex"] != proposal["agentRunIdHex"]
    ):
        return failure(
            "ERR_PCC_AUTHORIZATION_MISMATCH",
            "authorization.delegation",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    if (
        action["paths"] != proposal["paths"]
        or action["inputObjectIdsHex"] != proposal["inputObjectIdsHex"]
        or action["outputObjectIdsHex"] != proposal["outputObjectIdsHex"]
    ):
        return failure(
            "ERR_PCC_AUTHORIZATION_MISMATCH",
            "authorization.action",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    if authorization["decision"] != "allow":
        return failure(
            "ERR_PCC_AUTHORIZATION_DENIED",
            "authorization.decision",
            evidence,
            category="authorization",
            evaluation_time=evaluation_time,
        )
    evidence["authorization"] = "passed"

    # 7. Durable operation/object receipts and generation/fence facts.
    append = durability["appendReceipt"]
    generation = durability["generationReceipt"]
    if append["operationIdHex"] != durability["operationIdHex"]:
        return failure(
            "ERR_PCC_DURABILITY_MISMATCH",
            "durability.appendReceipt.operationId",
            evidence,
            category="durability",
            evaluation_time=evaluation_time,
        )
    if append["journalSequence"] != durability["operationPosition"]:
        return failure(
            "ERR_PCC_DURABILITY_MISMATCH",
            "durability.appendReceipt.journalSequence",
            evidence,
            category="durability",
            evaluation_time=evaluation_time,
        )
    if not generation["compared"] or generation["generation"] != generation["fence"]:
        return failure(
            "ERR_PCC_STALE_WRITER",
            "durability.generationReceipt",
            evidence,
            category="durability",
            evaluation_time=evaluation_time,
        )
    if not durability["dataSync"] or not durability["directorySync"] or append["status"] != "durable":
        return failure(
            "ERR_PCC_DURABILITY_INCOMPLETE",
            "durability.sync",
            evidence,
            category="durability",
            evaluation_time=evaluation_time,
        )
    evidence["durability"] = "passed"

    # 8. Publication and Git mapping evidence.
    receipt = publication["publicationReceipt"]
    if publication["ordinalHeadHex"] != integration["integratedResultIdHex"]:
        return failure(
            "ERR_PCC_PUBLICATION_MISMATCH",
            "publication.ordinalHead",
            evidence,
            category="publication",
            evaluation_time=evaluation_time,
        )
    if publication["mappingRecordHex"] != git["mappingRecordHex"]:
        return failure(
            "ERR_PCC_PUBLICATION_MISMATCH",
            "publication.mappingRecord",
            evidence,
            category="publication",
            evaluation_time=evaluation_time,
        )
    if publication["beforeGitHeadHex"] != git["headHex"]:
        return failure(
            "ERR_PCC_PUBLICATION_MISMATCH",
            "publication.before.gitHead",
            evidence,
            category="publication",
            evaluation_time=evaluation_time,
        )
    if not receipt["reread"] or receipt["status"] != "published":
        return failure(
            "ERR_PCC_PUBLICATION_MISSING",
            "publication.publicationReceipt",
            evidence,
            category="publication",
            evaluation_time=evaluation_time,
        )
    if publication["witnessRequirement"]["required"] and not publication["witnessResults"]:
        missing = [{"category": "witness-evidence", "field": "publication.witnessResults"}]
        out = dict(evidence)
        return base_report(
            status="incomplete",
            accepted=False,
            code="ERR_PCC_WITNESS_REQUIRED",
            field="publication.witnessResults",
            path=None,
            evidence=out,
            missing_dependencies=missing,
            evaluation_time=evaluation_time,
        )
    evidence["publication"] = "passed"

    # 9. Inner capsule framing, transport digest, manifest, and completeness.
    if capsule_record["kind"] != 2 or capsule_record["requestedProfile"] != STRICT_PROFILE:
        return failure(
            "ERR_PCC_CAPSULE_MISMATCH",
            "capsule.kind",
            evidence,
            evaluation_time=evaluation_time,
        )
    if decoded_capsule is None or manifest is None:
        return failure(
            "ERR_PCC_CAPSULE_MALFORMED",
            "capsule.bytes",
            evidence,
            evaluation_time=evaluation_time,
        )
    if sha384_hex(capsule_bytes) != capsule_record["capsuleDigestHex"]:
        return failure(
            "ERR_PCC_CAPSULE_MISMATCH",
            "capsule.bytes",
            evidence,
            evaluation_time=evaluation_time,
        )
    manifest_bytes = bytes.fromhex(capsule_record["manifestBytesHex"])
    if sha384_hex(manifest_bytes) != capsule_record["manifestHashHex"]:
        return failure(
            "ERR_PCC_CAPSULE_MISMATCH",
            "capsule.manifestHash",
            evidence,
            evaluation_time=evaluation_time,
        )
    if (
        decoded_capsule["manifest"] != manifest_bytes
        or decoded_capsule["manifestHash"].hex() != capsule_record["manifestHashHex"]
    ):
        return failure(
            "ERR_PCC_CAPSULE_MISMATCH",
            "capsule.manifest",
            evidence,
            evaluation_time=evaluation_time,
        )
    empty_sections = [row["kind"] for row in decoded_capsule["sections"] if not row["items"]]
    if empty_sections:
        missing = [
            {"category": "capsule-section", "section": section}
            for section in empty_sections
        ]
        return base_report(
            status="incomplete",
            accepted=False,
            code="ERR_PCC_CAPSULE_INCOMPLETE",
            field=f"capsule.sections[{empty_sections[0]}]",
            path=None,
            evidence=evidence,
            missing_dependencies=missing,
            evaluation_time=evaluation_time,
        )
    # 10. The producer result record is never authority.  It is projected only
    # after every independent predicate above has passed.
    return base_report(
        status="accepted",
        accepted=True,
        code="OK",
        field=None,
        path=None,
        evidence=evidence,
        digests={
            "changeProofEnvelopeDigest": sha384_hex(fixture_reader.canonical_json(fixture)),
            "capsuleDigest": sha384_hex(capsule_bytes),
        },
        missing_dependencies=[],
        orthogonal_status=result_record["orthogonalVerifierStatus"],
        evaluation_time=evaluation_time,
    )


class ContractArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def evaluation_time_value(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("evaluation time must be a nonnegative integer") from exc
    if value < 0 or value > 18_446_744_073_709_551_615:
        raise argparse.ArgumentTypeError("evaluation time must fit an unsigned 64-bit integer")
    return value


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = ContractArgumentParser(
        description="execute the M5 read-only verifier contract against a wave-0 diagnostic fixture"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    verify = subparsers.add_parser(
        "verify-fixture",
        help="verify one m5-proof-fixture/v1 diagnostic projection",
    )
    verify.add_argument("fixture", type=Path)
    verify.add_argument(
        "--evaluation-time",
        type=evaluation_time_value,
        default=None,
        help="explicit logical evaluation time; the wall clock is never read",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    disable_network()
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        with args.fixture.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    except OSError as exc:
        print(f"{args.fixture}: {exc}", file=sys.stderr)
        return EXIT_INPUT
    try:
        fixture = load_fixture_bytes(raw)
    except STRUCTURAL_EXCEPTIONS as exc:
        report = structural_failure(exc, evaluation_time=args.evaluation_time)
        emit(report)
        return EXIT_REFUSED
    try:
        report = evaluate_fixture(fixture, args.evaluation_time)
    except STRUCTURAL_EXCEPTIONS as exc:
        report = structural_failure(exc, evaluation_time=args.evaluation_time)
        emit(report)
        return EXIT_REFUSED
    emit(report)
    if report["status"] == "accepted":
        return EXIT_ACCEPTED
    if report["status"] == "incomplete":
        return EXIT_INCOMPLETE
    return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
