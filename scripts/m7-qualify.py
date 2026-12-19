#!/usr/bin/env python3
"""M7 service qualification fixture freeze and evidence harness.

This module is deliberately stdlib-only.  It validates the frozen M7 case
manifest, operator-supplied disposable test profiles, and common run-evidence
shape.  Contract-oracle cases in the manifest qualify this fixture freeze
only; they are not evidence for later hosted-service features.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO / "docs" / "m7" / "qualification-case-manifest.json"
EVIDENCE_SCHEMA_PATH = REPO / "docs" / "m7" / "qualification-evidence-schema.json"
SERVICE_CONTRACT_PATH = REPO / "docs" / "m7" / "service-fixture-contract.md"
OPERATIONS_CONTRACT_PATH = REPO / "docs" / "m7" / "operations-contract.json"
OPERATIONS_ORACLE_PATH = REPO / "scripts" / "m7_operations_contract.py"
INCIDENT_CONTRACT_PATH = REPO / "docs" / "m7" / "incident-contract.json"
NATIVE_REHEARSAL_PATH = REPO / "scripts" / "m7-native-rehearsal.py"

CASE_MANIFEST_SCHEMA = "pqvcs/m7-qualification-cases/v1"
EVIDENCE_SCHEMA = "pqvcs/m7-qualification-evidence/v1"
PROFILE_SCHEMA = "pqvcs/m7-test-profile/v1"
RESULT_SCHEMA = "pqvcs/m7-qualification-result/v1"
ERROR_SCHEMA = "pqvcs/m7-qualification-error/v1"
SECRET_SCANNER = "m7-qualify-secret-scan/v1"
DISPOSABLE_ENVIRONMENT = "m7-disposable-qualification"

ERR_MANIFEST = "ERR_M7_MANIFEST"
ERR_SCHEMA = "ERR_M7_SCHEMA"
ERR_PROFILE = "ERR_M7_PROFILE"
ERR_MODE = "ERR_M7_MODE"
ERR_PREREQUISITE = "ERR_M7_PREREQUISITE"
ERR_PRODUCTION_TARGET = "ERR_M7_PRODUCTION_TARGET"
ERR_MISSING_SERVICE = "ERR_M7_MISSING_SERVICE"
ERR_SIMULATED_REAL_MODE = "ERR_M7_SIMULATED_REAL_MODE"
ERR_ZERO_CASES = "ERR_M7_ZERO_CASES"
ERR_SECRET_IN_OUTPUT = "ERR_M7_SECRET_IN_OUTPUT"
ERR_ENDPOINT_NOT_DISPOSABLE = "ERR_M7_ENDPOINT_NOT_DISPOSABLE"
ERR_EVIDENCE = "ERR_M7_EVIDENCE"

SHA384_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
GIT_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
CASE_ID_RE = re.compile(r"^M7Q-[A-Z0-9]+(?:-[A-Z0-9]+)*-[0-9]{3}$")
ALIAS_RE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)*$")
CREDENTIAL_REF_RE = re.compile(r"^secretref://m7q/[a-z0-9][a-z0-9/_-]{0,119}$")

SUITE_MODES = {
    "fixtures": "contract",
    "store": "real",
    "network": "real",
    "terms": "contract",
    "signals": "contract",
    "policy": "real",
    "review": "real",
    "lifecycle": "real",
    "witness": "real",
    "backup": "real",
    "incident": "real",
    "protected": "real",
    "exit": "real",
    "restore": "real",
    "rollout": "real",
    "native": "real",
    "audit-m6": "evidence",
    "audit-m7": "evidence",
    "dossier": "evidence",
    "decision": "evidence",
}

SUITE_OWNERS = {
    "fixtures": "M7-0.4",
    "store": "M7-1.1",
    "network": "M7-1.2",
    "terms": "M7-1.3",
    "signals": "M7-1.6",
    "policy": "M7-2.1",
    "review": "M7-2.1",
    "lifecycle": "M7-2.2",
    "witness": "M7-2.3",
    "backup": "M7-2.5",
    "incident": "M7-2.6",
    "protected": "M7-3.1",
    "exit": "M7-3.2",
    "restore": "M7-3.3",
    "rollout": "M7-3.4",
    "native": "M7-3.5",
    "audit-m6": "M7-4.1",
    "audit-m7": "M7-4.2",
    "dossier": "M7-4.3",
    "decision": "M7-4.4",
}

REQUIRED_CLOCKS = {
    "SVC-T0",
    "SVC-T1",
    "SVC-T2",
    "SVC-T3",
    "SVC-T4",
    "SVC-T5",
    "SVC-T6",
    "SVC-T7",
    "SVC-T8",
    "SVC-T9",
    "SVC-T10",
    "SVC-T11",
    "SVC-T12",
    "SVC-WORKLOAD-MID",
    "SVC-WORKLOAD-END",
    "SVC-CANCEL",
    "EXPORT-CUTOFF",
    "RETENTION-EXPIRY",
    "DELETE-JOB",
}

REQUIRED_CAPACITY_EDGES = {
    "CAP-TRANSPORT-FRAME-BYTES",
    "CAP-ARCHIVE-REQUEST-BYTES",
    "CAP-ARCHIVE-DEPENDENCIES",
    "CAP-EXPORT-PROOFS",
    "CAP-EXPORT-BYTES",
    "CAP-EXPORT-OBJECTS",
    "CAP-INVENTORY-ENTRIES",
    "CAP-PAGE-ROWS",
    "CAP-REQUEST-ID-BYTES",
    "CAP-REVIEW-EVENTS",
    "CAP-WITNESS-REQUESTS",
    "CAP-ARCHIVE-JOBS",
    "CAP-EXPORT-JOBS",
    "CAP-PROOF-BYTES",
    "CAP-FRAMED-PROOF-ITEMS",
}

REQUIRED_FAULT_POINTS = {
    "FP-NETWORK-PARTITION",
    "FP-STORE-BEFORE-COMMIT",
    "FP-STORE-AFTER-COMMIT-LOST-RESPONSE",
    "FP-SERVICE-CRASH-BEFORE-CAS",
    "FP-SERVICE-CRASH-AFTER-CAS",
    "FP-STALE-WRITER",
    "FP-RESTART-DURING-RESYNC",
    "FP-AUDIT-DURABILITY-LOSS",
    "FP-TELEMETRY-LOSS",
    "FP-CLOCK-UNKNOWN",
    "FP-CLOCK-REGRESSING",
    "FP-WITNESS-LAG",
    "FP-BACKUP-JOURNAL-GAP",
    "FP-CAPACITY-SATURATION",
}

REQUIRED_BACKEND_SERVICES = {
    "SVC-HOSTED-01",
    "STORE-PG-01",
    "BACKUP-CUSTODY-01",
    "WITNESS-OP-01",
    "WITNESS-OP-02",
    "WITNESS-OP-03",
    "WITNESS-OP-04",
    "TELEMETRY-01",
}

REQUIRED_PROFILE_SERVICES = ("hostedService", "postgres", "backupCustody", "telemetry", "witnessOperators")

EXACT_CAPACITY_LIMITS = {
    "CAP-TRANSPORT-FRAME-BYTES": 1 * 1024 * 1024,
    "CAP-ARCHIVE-REQUEST-BYTES": 16 * 1024 * 1024,
    "CAP-ARCHIVE-DEPENDENCIES": 512,
    "CAP-EXPORT-PROOFS": 32,
    "CAP-EXPORT-BYTES": 64 * 1024 * 1024,
    "CAP-EXPORT-OBJECTS": 2048,
    "CAP-INVENTORY-ENTRIES": 4096,
    "CAP-PAGE-ROWS": 50,
    "CAP-REQUEST-ID-BYTES": 128,
    "CAP-REVIEW-EVENTS": 256,
    "CAP-WITNESS-REQUESTS": 8,
    "CAP-ARCHIVE-JOBS": 4,
    "CAP-EXPORT-JOBS": 2,
    "CAP-PROOF-BYTES": 256 * 1024 * 1024,
    "CAP-FRAMED-PROOF-ITEMS": 65_536,
}

REQUIRED_FIXTURE_SETS = {
    "clocks": REQUIRED_CLOCKS,
    "revocations": {"REV-A2-EXPORTER", "REV-B2-EXPORTER", "REV-WIT-A-04-NOTE-KEY", "REV-B1-READER"},
    "capacityEdges": REQUIRED_CAPACITY_EDGES,
    "faultPoints": REQUIRED_FAULT_POINTS,
}

WITNESS_OPERATOR_ALIASES = ("WIT-A-01", "WIT-A-02", "WIT-A-03", "WIT-A-04")
WITNESS_ENDPOINT_IDS = ("WITNESS-OP-01", "WITNESS-OP-02", "WITNESS-OP-03", "WITNESS-OP-04")
PROFILE_LOGICAL_IDS = {
    "hostedService": "SVC-HOSTED-01",
    "postgres": "STORE-PG-01",
    "backupCustody": "BACKUP-CUSTODY-01",
    "telemetry": "TELEMETRY-01",
}
TASK_ID_RE = re.compile(r"^M7-(?:0\.[1-5]|1\.[1-6]|2\.[1-6]|3\.[1-5]|4\.[1-4])$")
CASE_STATUS_BY_MODE = {
    "contract": "frozen-contract-oracle",
    "real": "frozen-real-case",
    "evidence": "frozen-evidence-record",
}

# Evidence lanes are review records, but they still must point at the exact
# durable artifacts being reviewed.  These pins make dossier/decision lanes
# fail closed when a case envelope is well-formed yet omits the artifact it
# claims to qualify.  Digests remain per-case because the frozen evidence
# schema intentionally carries artifact references inside each case.
EVIDENCE_SUITE_REQUIRED_REFS = {
    "dossier": {
        "artifact:docs/m7/m8-wire-dossier.md",
        "artifact:docs/m7/m8-wire-dossier.json",
        "artifact:docs/m7/candidate-wire-table.json",
        "artifact:docs/m7/wire-vectors/manifest.json",
        "artifact:docs/m7/roster-transition-vectors/manifest.json",
        "ledger:docs/m7/m6-postfix-audit-ledger.md",
        "audit:docs/m7/independent-audit-m7.md",
    },
    "decision": {
        "artifact:docs/m7/founder-decision-record.md",
        "artifact:docs/m7/decision-evidence-index.json",
        "artifact:docs/m7/m8-wire-dossier.md",
        "evidence:docs/m7/dossier-evidence.json",
        "audit:docs/m7/m6-postfix-audit-ledger.md",
        "audit:docs/m7/independent-audit-m7.md",
    },
}

SERVICE_OUTCOMES = [
    "host-accepted",
    "host-inert-retry",
    "host-conflict",
    "host-deny-scope",
    "host-incomplete",
    "host-indeterminate",
    "host-unavailable",
    "host-retention-expired",
]
LOCAL_OUTCOMES = ["local-accepted", "local-refused", "local-incomplete"]
ORACLE_OUTCOMES = ["oracle-passed", "oracle-refused", "evidence-passed", "evidence-refused"]

SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "accesstoken",
    "sessionkey",
    "cookie",
    "authorization",
    "bearer",
}
SENSITIVE_KEY_SUFFIXES = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "accesskey",
    "accesstoken",
    "sessionkey",
    "cookie",
    "authorization",
    "bearer",
)
SECRET_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|session[_-]?key)\s*[:=]\s*[^\s,;]+", re.IGNORECASE),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE),
    re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


class HarnessFailure(Exception):
    """A deterministic, redacted harness validation failure."""

    def __init__(self, code: str, message: str, path: str = "$"):
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path

    def as_json(self) -> dict[str, Any]:
        return {
            "schema": ERROR_SCHEMA,
            "error": {
                "code": self.code,
                "message": self.message,
                "path": self.path,
            },
        }


def fail(code: str, message: str, path: str = "$") -> None:
    raise HarnessFailure(code, message, path)


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def require_object(value: Any, path: str, code: str = ERR_MANIFEST) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail(code, "expected an object", path)
    return value


def require_array(value: Any, path: str, code: str = ERR_MANIFEST) -> list[Any]:
    if not isinstance(value, list):
        fail(code, "expected an array", path)
    return value


def require_string(value: Any, path: str, code: str = ERR_MANIFEST) -> str:
    if not isinstance(value, str) or not value:
        fail(code, "expected a non-empty string", path)
    return value


def require_bool(value: Any, path: str, code: str = ERR_MANIFEST) -> bool:
    if not isinstance(value, bool):
        fail(code, "expected a boolean", path)
    return value


def require_int(value: Any, path: str, minimum: int = 0, code: str = ERR_MANIFEST) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        fail(code, f"expected an integer >= {minimum}", path)
    return value


def require_keys(obj: dict[str, Any], required: set[str], path: str, code: str = ERR_MANIFEST) -> None:
    for key in sorted(required - set(obj)):
        fail(code, "required field is missing", f"{path}.{key}")


def reject_unknown_keys(obj: dict[str, Any], allowed: set[str], path: str, code: str = ERR_MANIFEST) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        fail(code, "unknown field in versioned object", f"{path}.{unknown[0]}")


def require_exact_keys(obj: dict[str, Any], keys: set[str], path: str, code: str = ERR_MANIFEST) -> None:
    require_keys(obj, keys, path, code)
    reject_unknown_keys(obj, keys, path, code)


def require_digest(value: Any, path: str, code: str = ERR_MANIFEST) -> str:
    text = require_string(value, path, code)
    if not SHA384_RE.fullmatch(text):
        fail(code, "expected sha384:<96 lowercase hex digits>", path)
    return text


def _json_object_no_duplicates(pairs: list[tuple[str, Any]], path: str, code: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(code, "duplicate JSON object key", f"{path}.{key}")
        result[key] = value
    return result


def load_json_file(path: Path, code: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        fail(code, "required JSON file is missing or unreadable", str(path))
    try:
        return json.loads(
            text,
            object_pairs_hook=lambda pairs: _json_object_no_duplicates(pairs, str(path), code),
            parse_constant=lambda constant: fail(code, "non-standard JSON numeric constant", f"{str(path)}:{constant}"),
        )
    except HarnessFailure:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        fail(code, "invalid or unsupported JSON syntax", str(path))


def sha384_bytes(data: bytes) -> str:
    return "sha384:" + hashlib.sha384(data).hexdigest()


def sha384_file(path: Path) -> str:
    return sha384_bytes(path.read_bytes())


def sha384_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha384_bytes(encoded)


def current_git_text(arguments: list[str], path: str) -> str:
    try:
        process = subprocess.Popen(
            ["git", *arguments],
            cwd=REPO,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as error:
        fail(ERR_EVIDENCE, f"cannot establish the checked-out git source: {error}", path)
    try:
        stdout, _ = process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        fail(ERR_EVIDENCE, "cannot establish the checked-out git source: git timed out", path)
    if process.returncode != 0:
        fail(ERR_EVIDENCE, "cannot establish the checked-out git source: git failed", path)
    return stdout.decode("utf-8", "replace").strip()


def _compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _key_is_sensitive(key: str) -> bool:
    compact = _compact_key(key)
    if compact.endswith(("ref", "refs", "reference", "references", "digest", "digests", "hash", "id", "ids")):
        return False
    if compact in SENSITIVE_KEY_NAMES:
        return True
    return any(compact.endswith(suffix) for suffix in SENSITIVE_KEY_SUFFIXES)


def scan_for_secrets(value: Any, path: str = "$") -> None:
    """Fail closed on raw secret-shaped keys or values in harness output."""
    pending = [(value, path)]
    while pending:
        current, current_path = pending.pop()
        if isinstance(current, dict):
            for key, child in current.items():
                key_text = str(key)
                child_path = f"{current_path}.{key_text}"
                if _key_is_sensitive(key_text) and child not in (None, "", [], {}):
                    fail(ERR_SECRET_IN_OUTPUT, "secret-shaped field must not appear in output", child_path)
                pending.append((child, child_path))
            continue
        if isinstance(current, list):
            for index, child in enumerate(current):
                pending.append((child, f"{current_path}[{index}]"))
            continue
        if isinstance(current, str):
            for pattern in SECRET_VALUE_PATTERNS:
                if pattern.search(current):
                    fail(ERR_SECRET_IN_OUTPUT, "secret-shaped literal must not appear in output", current_path)


def safe_error_json(error: HarnessFailure) -> dict[str, Any]:
    """Return a deterministic error object without echoing secret-shaped path text."""
    result = error.as_json()
    try:
        scan_for_secrets(result, "$")
    except HarnessFailure:
        result["error"]["message"] = "validation failure detail redacted"
        result["error"]["path"] = "$"
        scan_for_secrets(result, "$")
    return result


def validate_outcome_token(value: Any, path: str) -> str:
    token = require_string(value, path)
    if token not in SERVICE_OUTCOMES + LOCAL_OUTCOMES + ORACLE_OUTCOMES:
        fail(ERR_MANIFEST, "outcome is not in the frozen vocabulary", path)
    return token


def validate_case_manifest(manifest: Any, source: str = "case manifest") -> dict[str, Any]:
    scan_for_secrets(manifest, "$")
    root = require_object(manifest, "$")
    allowed = {
        "schema",
        "task",
        "status",
        "revision",
        "acceptanceCriteria",
        "contractReferences",
        "outcomeVocabulary",
        "fixtureIdentity",
        "tenants",
        "repositories",
        "witnessRoster",
        "roles",
        "clocks",
        "revocations",
        "capacityEdges",
        "workload",
        "backendIdentity",
        "faultPoints",
        "suites",
        "cases",
        "harness",
    }
    require_keys(
        root,
        allowed,
        "$",
    )
    reject_unknown_keys(root, allowed, "$")
    if root["schema"] != CASE_MANIFEST_SCHEMA:
        fail(ERR_MANIFEST, "case manifest schema mismatch", "$.schema")
    if root["task"] != "M7-0.4":
        fail(ERR_MANIFEST, "case manifest task owner mismatch", "$.task")
    if root["status"] != "frozen-service-qualification-fixtures":
        fail(ERR_MANIFEST, "case manifest is not marked frozen", "$.status")
    require_int(root["revision"], "$.revision", 1)
    if root["acceptanceCriteria"] != ["AC-01", "AC-03", "AC-04", "AC-11"]:
        fail(ERR_MANIFEST, "M7-0.4 acceptance criteria mismatch", "$.acceptanceCriteria")

    references = require_object(root["contractReferences"], "$.contractReferences")
    reference_keys = {"requirements", "design", "tasks", "m6FixtureContract", "evidenceSchema", "serviceFixtureContract"}
    require_exact_keys(references, reference_keys, "$.contractReferences")
    for key in sorted(reference_keys):
        require_string(references.get(key), f"$.contractReferences.{key}")

    vocabulary = require_object(root["outcomeVocabulary"], "$.outcomeVocabulary")
    require_exact_keys(vocabulary, {"service", "local", "oracle"}, "$.outcomeVocabulary")
    if vocabulary.get("service") != SERVICE_OUTCOMES:
        fail(ERR_MANIFEST, "service outcome vocabulary drifted from the M6 contract", "$.outcomeVocabulary.service")
    if vocabulary.get("local") != LOCAL_OUTCOMES:
        fail(ERR_MANIFEST, "local outcome vocabulary mismatch", "$.outcomeVocabulary.local")
    if vocabulary.get("oracle") != ORACLE_OUTCOMES:
        fail(ERR_MANIFEST, "oracle outcome vocabulary mismatch", "$.outcomeVocabulary.oracle")

    identity = require_object(root["fixtureIdentity"], "$.fixtureIdentity")
    require_exact_keys(identity, {"syntheticOnly", "externalAdmission", "fixtureSetId", "m6Contract", "wireContracts"}, "$.fixtureIdentity")
    if identity.get("syntheticOnly") is not True:
        fail(ERR_MANIFEST, "fixtures must be synthetic-only", "$.fixtureIdentity.syntheticOnly")
    if identity.get("externalAdmission") != "closed-pending-g1-g2-g3":
        fail(ERR_MANIFEST, "external admission must remain closed", "$.fixtureIdentity.externalAdmission")
    require_string(identity.get("fixtureSetId"), "$.fixtureIdentity.fixtureSetId")
    wires = require_object(identity.get("wireContracts"), "$.fixtureIdentity.wireContracts")
    expected_wires = {
        "proofBundleV1": "pqvcs/change-proof/v1",
        "proofBundleV2Candidate": "pqvcs/change-proof/v2",
        "agentChangeWarrant": "pqvcs/agent-change-warrant/v1",
        "hostedPolicyRelease": "pqvcs/hosted-policy-release/v2",
        "rosterTransitionCandidate": "pqvcs/rostertransition/v1",
        "witnessEvidenceDescriptor": "pqvcs/witnessevidence/v1",
    }
    require_exact_keys(wires, set(expected_wires), "$.fixtureIdentity.wireContracts")
    for key, expected in expected_wires.items():
        if wires.get(key) != expected:
            fail(ERR_MANIFEST, "wire contract pin mismatch", f"$.fixtureIdentity.wireContracts.{key}")

    roles = require_object(root["roles"], "$.roles")
    require_exact_keys(roles, {"definitions"}, "$.roles")
    definitions = require_object(roles.get("definitions"), "$.roles.definitions")
    required_roles = {
        "scoped-administrator",
        "policy-publisher",
        "enrolled-reader",
        "witness-submitter",
        "evidence-writer",
        "reviewer",
        "exporter",
        "auditor",
        "witness-operator",
        "backup-custodian",
        "restore-owner",
    }
    if set(definitions) != required_roles:
        fail(ERR_MANIFEST, "role definition set mismatch", "$.roles.definitions")
    for role, definition in definitions.items():
        definition_obj = require_object(definition, f"$.roles.definitions.{role}")
        require_exact_keys(definition_obj, {"may", "mustNot"}, f"$.roles.definitions.{role}")
        require_array(definition_obj.get("may"), f"$.roles.definitions.{role}.may")
        require_array(definition_obj.get("mustNot"), f"$.roles.definitions.{role}.mustNot")

    tenants = require_array(root["tenants"], "$.tenants")
    if [tenant.get("alias") for tenant in tenants if isinstance(tenant, dict)] != ["TEAM-ALPHA", "TEAM-BETA"]:
        fail(ERR_MANIFEST, "exactly TEAM-ALPHA and TEAM-BETA are required in order", "$.tenants")
    expected_clients = {
        "TEAM-ALPHA": ["CLIENT-A1", "CLIENT-A2"],
        "TEAM-BETA": ["CLIENT-B1", "CLIENT-B2"],
    }
    all_clients: list[str] = []
    all_principals: set[str] = set()
    for tenant in tenants:
        tenant_obj = require_object(tenant, "$.tenants[]")
        require_exact_keys(tenant_obj, {"alias", "logicalId", "description", "collidingHumanLabel", "clients", "administrators"}, "$.tenants[]")
        require_string(tenant_obj.get("logicalId"), "$.tenants[].logicalId")
        require_string(tenant_obj.get("description"), "$.tenants[].description")
        require_string(tenant_obj.get("collidingHumanLabel"), "$.tenants[].collidingHumanLabel")
        alias = tenant_obj["alias"]
        clients = require_array(tenant_obj.get("clients"), f"$.tenants.{alias}.clients")
        if [client.get("alias") for client in clients if isinstance(client, dict)] != expected_clients[alias]:
            fail(ERR_MANIFEST, "each tenant must pin exactly two clients", f"$.tenants.{alias}.clients")
        for client in clients:
            client_obj = require_object(client, f"$.tenants.{alias}.clients[]")
            require_exact_keys(client_obj, {"alias", "platform", "principal", "roles"}, f"$.tenants.{alias}.clients[]")
            client_alias = client_obj["alias"]
            all_clients.append(client_alias)
            if client_obj.get("platform") not in {"linux", "windows"}:
                fail(ERR_MANIFEST, "client platform must be linux or windows", f"$.tenants.{alias}.clients.{client_alias}.platform")
            client_roles = require_array(client_obj.get("roles"), f"$.tenants.{alias}.clients.{client_alias}.roles")
            if "enrolled-reader" not in client_roles:
                fail(ERR_MANIFEST, "every fixture client must be an enrolled reader", f"$.tenants.{alias}.clients.{client_alias}.roles")
            if "scoped-administrator" in client_roles:
                fail(ERR_MANIFEST, "client roles must remain separated from administration", f"$.tenants.{alias}.clients.{client_alias}.roles")
            unknown_roles = sorted(set(client_roles) - required_roles)
            if unknown_roles:
                fail(ERR_MANIFEST, "client uses an undefined role", f"$.tenants.{alias}.clients.{client_alias}.roles")
            principal = require_string(client_obj.get("principal"), f"$.tenants.{alias}.clients.{client_alias}.principal")
            if principal in all_principals:
                fail(ERR_MANIFEST, "principal aliases must be unique", f"$.tenants.{alias}.clients.{client_alias}.principal")
            all_principals.add(principal)
        administrators = require_array(tenant_obj.get("administrators"), f"$.tenants.{alias}.administrators")
        if len(administrators) != 1:
            fail(ERR_MANIFEST, "exactly one scoped administrator is pinned per tenant", f"$.tenants.{alias}.administrators")
        admin = require_object(administrators[0], f"$.tenants.{alias}.administrators[0]")
        require_exact_keys(admin, {"alias", "principal", "roles"}, f"$.tenants.{alias}.administrators[0]")
        require_string(admin.get("principal"), f"$.tenants.{alias}.administrators[0].principal")
        admin_roles = require_array(admin.get("roles"), f"$.tenants.{alias}.administrators[0].roles")
        forbidden_admin_roles = {"policy-publisher", "witness-submitter", "evidence-writer", "reviewer", "exporter", "witness-operator"}
        if forbidden_admin_roles & set(admin_roles):
            fail(ERR_MANIFEST, "administrator role separation violated", f"$.tenants.{alias}.administrators[0].roles")

    repositories = require_array(root["repositories"], "$.repositories")
    if [repo.get("alias") for repo in repositories if isinstance(repo, dict)] != ["REPO-ALPHA", "REPO-BETA"]:
        fail(ERR_MANIFEST, "exactly REPO-ALPHA and REPO-BETA are required", "$.repositories")
    collision_labels = []
    for repo in repositories:
        repo_obj = require_object(repo, "$.repositories[]")
        require_exact_keys(repo_obj, {"alias", "tenant", "target", "collisionLabel", "identity", "authorityJournal", "targetLog"}, "$.repositories[]")
        alias = repo_obj["alias"]
        if repo_obj.get("tenant") not in {"TEAM-ALPHA", "TEAM-BETA"}:
            fail(ERR_MANIFEST, "repository references an unknown tenant", f"$.repositories.{alias}.tenant")
        for key in ("target", "authorityJournal", "targetLog"):
            require_string(repo_obj.get(key), f"$.repositories.{alias}.{key}")
        identity_obj = require_object(repo_obj.get("identity"), f"$.repositories.{alias}.identity")
        require_exact_keys(identity_obj, {"format", "hash", "signatureProfile"}, f"$.repositories.{alias}.identity")
        if identity_obj.get("format") != "generated-16-byte-id":
            fail(ERR_MANIFEST, "repository identity format pin mismatch", f"$.repositories.{alias}.identity.format")
        if identity_obj.get("hash") != "sha384":
            fail(ERR_MANIFEST, "repository hash pin mismatch", f"$.repositories.{alias}.identity.hash")
        if identity_obj.get("signatureProfile") != "pqvcs-profile-strict-v1":
            fail(ERR_MANIFEST, "repository signature profile pin mismatch", f"$.repositories.{alias}.identity.signatureProfile")
        collision_labels.append(require_string(repo_obj.get("collisionLabel"), f"$.repositories.{alias}.collisionLabel"))
    if collision_labels[0] != collision_labels[1]:
        fail(ERR_MANIFEST, "repositories must intentionally collide in human-readable labels", "$.repositories")

    witness_roster = require_object(root["witnessRoster"], "$.witnessRoster")
    require_exact_keys(witness_roster, {"scope", "operatorAliases", "quorum", "transitionPins", "digestRule", "independenceRule"}, "$.witnessRoster")
    scope = require_object(witness_roster.get("scope"), "$.witnessRoster.scope")
    require_exact_keys(scope, {"tenant", "repository", "target"}, "$.witnessRoster.scope")
    if (scope.get("tenant"), scope.get("repository"), scope.get("target")) != ("TEAM-ALPHA", "REPO-ALPHA", "TARGET-ALPHA"):
        fail(ERR_MANIFEST, "witness roster scope pin mismatch", "$.witnessRoster.scope")
    operator_aliases: set[str] = set()
    operators = require_array(witness_roster.get("operatorAliases"), "$.witnessRoster.operatorAliases")
    if [operator.get("alias") for operator in operators if isinstance(operator, dict)] != list(WITNESS_OPERATOR_ALIASES):
        fail(ERR_MANIFEST, "witness operators must be exactly WIT-A-01 through WIT-A-04 in sorted order", "$.witnessRoster.operatorAliases")
    for index, operator in enumerate(operators):
        operator_obj = require_object(operator, "$.witnessRoster.operatorAliases[]")
        require_exact_keys(operator_obj, {"alias", "endpointLogicalId", "identity", "noteVerifierKeys", "strictVerifierKeys", "monitorVerifierKeys"}, "$.witnessRoster.operatorAliases[]")
        alias = operator_obj["alias"]
        operator_aliases.add(alias)
        if operator_obj.get("endpointLogicalId") != WITNESS_ENDPOINT_IDS[index]:
            fail(ERR_MANIFEST, "witness operator endpoint identity mapping mismatch", f"$.witnessRoster.operatorAliases.{alias}.endpointLogicalId")
        if operator_obj.get("identity") != "generated-16-byte-id":
            fail(ERR_MANIFEST, "witness operator identity format pin mismatch", f"$.witnessRoster.operatorAliases.{alias}.identity")
        for key, expected in (("noteVerifierKeys", 2), ("strictVerifierKeys", 1), ("monitorVerifierKeys", 1)):
            if operator_obj.get(key) != expected:
                fail(ERR_MANIFEST, "witness operator key-count pin mismatch", f"$.witnessRoster.operatorAliases.{alias}.{key}")
    quorum = require_object(witness_roster.get("quorum"), "$.witnessRoster.quorum")
    require_exact_keys(quorum, {"n", "q", "f", "minimumIntersectionDistinctOperators", "shapeInvariant"}, "$.witnessRoster.quorum")
    require_string(quorum.get("shapeInvariant"), "$.witnessRoster.quorum.shapeInvariant")
    if (quorum.get("n"), quorum.get("q"), quorum.get("f"), quorum.get("minimumIntersectionDistinctOperators")) != (4, 3, 1, 2):
        fail(ERR_MANIFEST, "witness quorum shape must be n=4 q=3 f=1 with two-operator intersection", "$.witnessRoster.quorum")
    transition_pins = require_object(witness_roster.get("transitionPins"), "$.witnessRoster.transitionPins")
    require_exact_keys(transition_pins, {"initial", "epoch1", "epoch2Requirement", "rollbackProhibition", "historicalReplay", "mandatoryRotationCase"}, "$.witnessRoster.transitionPins")
    if transition_pins.get("mandatoryRotationCase") != "HF-WIT-07":
        fail(ERR_MANIFEST, "witness rotation control case pin mismatch", "$.witnessRoster.transitionPins.mandatoryRotationCase")
    initial = require_object(transition_pins.get("initial"), "$.witnessRoster.transitionPins.initial")
    require_exact_keys(initial, {"policy", "roster", "epoch"}, "$.witnessRoster.transitionPins.initial")
    if (initial.get("policy"), initial.get("roster"), initial.get("epoch")) != ("POL-A-001", "ROSTER-A-000", 0):
        fail(ERR_MANIFEST, "initial witness roster pin mismatch", "$.witnessRoster.transitionPins.initial")
    epoch1 = require_object(transition_pins.get("epoch1"), "$.witnessRoster.transitionPins.epoch1")
    require_exact_keys(epoch1, {"policy", "roster", "epoch", "replacedNoteKeyOperator", "unchangedPins"}, "$.witnessRoster.transitionPins.epoch1")
    require_string(epoch1.get("unchangedPins"), "$.witnessRoster.transitionPins.epoch1.unchangedPins")
    if (epoch1.get("policy"), epoch1.get("roster"), epoch1.get("epoch"), epoch1.get("replacedNoteKeyOperator")) != ("POL-A-002", "ROSTER-A-001", 1, "WIT-A-04"):
        fail(ERR_MANIFEST, "epoch-one witness rotation pin mismatch", "$.witnessRoster.transitionPins.epoch1")
    for key in ("epoch2Requirement", "rollbackProhibition", "historicalReplay"):
        require_string(transition_pins.get(key), f"$.witnessRoster.transitionPins.{key}")
    require_string(witness_roster.get("digestRule"), "$.witnessRoster.digestRule")
    require_string(witness_roster.get("independenceRule"), "$.witnessRoster.independenceRule")

    clocks = require_array(root["clocks"], "$.clocks")
    clock_map: dict[str, dict[str, Any]] = {}
    for clock in clocks:
        clock_obj = require_object(clock, "$.clocks[]")
        require_exact_keys(clock_obj, {"alias", "lane", "ms", "after", "offsetMs", "use"}, "$.clocks[]")
        alias = require_string(clock_obj.get("alias"), "$.clocks[].alias")
        if alias in clock_map:
            fail(ERR_MANIFEST, "duplicate clock alias", f"$.clocks.{alias}")
        require_int(clock_obj.get("ms"), f"$.clocks.{alias}.ms", 0)
        require_string(clock_obj.get("lane"), f"$.clocks.{alias}.lane")
        require_string(clock_obj.get("use"), f"$.clocks.{alias}.use")
        clock_map[alias] = clock_obj
    if set(clock_map) != REQUIRED_CLOCKS:
        fail(ERR_MANIFEST, "clock alias set must exactly match the frozen schedule", "$.clocks")
    for alias, clock_obj in clock_map.items():
        after = clock_obj.get("after")
        offset = clock_obj.get("offsetMs")
        if after is not None:
            if after not in clock_map:
                fail(ERR_MANIFEST, "clock relative base is unknown", f"$.clocks.{alias}.after")
            require_int(offset, f"$.clocks.{alias}.offsetMs", 0)
            if clock_map[after]["ms"] + offset != clock_obj["ms"]:
                fail(ERR_MANIFEST, "clock arithmetic does not match its pinned millisecond value", f"$.clocks.{alias}.ms")

    revocation_ids = set()
    revocations = require_array(root["revocations"], "$.revocations")
    for revocation in revocations:
        revocation_obj = require_object(revocation, "$.revocations[]")
        require_exact_keys(revocation_obj, {"id", "subject", "tenant", "role", "effectiveClock", "expectedEffect", "invariant", "rechecks"}, "$.revocations[]")
        revocation_id = require_string(revocation_obj.get("id"), "$.revocations[].id")
        if revocation_id in revocation_ids:
            fail(ERR_MANIFEST, "duplicate revocation id", f"$.revocations.{revocation_id}")
        revocation_ids.add(revocation_id)
        subject = require_string(revocation_obj.get("subject"), f"$.revocations.{revocation_id}.subject")
        effective_clock = require_string(revocation_obj.get("effectiveClock"), f"$.revocations.{revocation_id}.effectiveClock")
        if effective_clock not in clock_map:
            fail(ERR_MANIFEST, "revocation references an unknown clock", f"$.revocations.{revocation_id}.effectiveClock")
        require_array(revocation_obj.get("rechecks"), f"$.revocations.{revocation_id}.rechecks")
        if subject not in all_clients and subject not in operator_aliases:
            fail(ERR_MANIFEST, "revocation references an unknown client or witness operator", f"$.revocations.{revocation_id}.subject")
        if revocation_obj.get("tenant") not in {"TEAM-ALPHA", "TEAM-BETA"}:
            fail(ERR_MANIFEST, "revocation references an unknown tenant", f"$.revocations.{revocation_id}.tenant")
        if revocation_obj.get("role") not in required_roles:
            fail(ERR_MANIFEST, "revocation references an unknown role", f"$.revocations.{revocation_id}.role")
        if revocation_obj.get("expectedEffect") not in SERVICE_OUTCOMES:
            fail(ERR_MANIFEST, "revocation expected effect must use the service outcome vocabulary", f"$.revocations.{revocation_id}.expectedEffect")
        require_string(revocation_obj.get("invariant"), f"$.revocations.{revocation_id}.invariant")
    if revocation_ids != REQUIRED_FIXTURE_SETS["revocations"]:
        fail(ERR_MANIFEST, "revocation pin set must exactly match the frozen matrix", "$.revocations")

    capacity_ids = set()
    for edge in require_array(root["capacityEdges"], "$.capacityEdges"):
        edge_obj = require_object(edge, "$.capacityEdges[]")
        require_exact_keys(edge_obj, {"id", "scope", "unit", "limit", "atLimit", "oneOver", "charging", "expectedAtLimit", "expectedOneOver"}, "$.capacityEdges[]")
        edge_id = require_string(edge_obj.get("id"), "$.capacityEdges[].id")
        if edge_id in capacity_ids:
            fail(ERR_MANIFEST, "duplicate capacity edge id", f"$.capacityEdges.{edge_id}")
        capacity_ids.add(edge_id)
        limit = require_int(edge_obj.get("limit"), f"$.capacityEdges.{edge_id}.limit", 1)
        at_limit = require_int(edge_obj.get("atLimit"), f"$.capacityEdges.{edge_id}.atLimit", 1)
        one_over = require_int(edge_obj.get("oneOver"), f"$.capacityEdges.{edge_id}.oneOver", 2)
        if at_limit != limit or one_over != limit + 1:
            fail(ERR_MANIFEST, "capacity edge must pin exact limit and limit+1", f"$.capacityEdges.{edge_id}")
        if EXACT_CAPACITY_LIMITS.get(edge_id) != limit:
            fail(ERR_MANIFEST, "capacity limit differs from the frozen qualification profile", f"$.capacityEdges.{edge_id}.limit")
        require_string(edge_obj.get("scope"), f"$.capacityEdges.{edge_id}.scope")
        require_string(edge_obj.get("unit"), f"$.capacityEdges.{edge_id}.unit")
        require_string(edge_obj.get("charging"), f"$.capacityEdges.{edge_id}.charging")
        require_string(edge_obj.get("expectedAtLimit"), f"$.capacityEdges.{edge_id}.expectedAtLimit")
        require_string(edge_obj.get("expectedOneOver"), f"$.capacityEdges.{edge_id}.expectedOneOver")
    if capacity_ids != REQUIRED_CAPACITY_EDGES:
        fail(ERR_MANIFEST, "capacity edge set must exactly match the frozen qualification profile", "$.capacityEdges")

    workload = require_object(root["workload"], "$.workload")
    require_exact_keys(
        workload,
        {"durationMs", "minEligibleOperations", "tenants", "clientsPerTenant", "operationMix", "sampleIntervalMs", "availabilityTargetRatio", "latencyPercentiles", "alertAfterMissingSamples", "clearAfterHealthyWindows", "saturationWarningRatio", "timeouts", "hardwareClass", "versionPins", "deliberateFaultWindows"},
        "$.workload",
    )
    if workload.get("durationMs") != 1_800_000:
        fail(ERR_MANIFEST, "qualification workload must be exactly 30 minutes", "$.workload.durationMs")
    if workload.get("minEligibleOperations") != 1000:
        fail(ERR_MANIFEST, "qualification workload must pin at least 1,000 eligible operations", "$.workload.minEligibleOperations")
    if workload.get("tenants") != 2 or workload.get("clientsPerTenant") != 2:
        fail(ERR_MANIFEST, "workload must use two tenants with two clients each", "$.workload")
    operation_mix = require_array(workload.get("operationMix"), "$.workload.operationMix")
    mix_total = 0
    families = set()
    for entry in operation_mix:
        entry_obj = require_object(entry, "$.workload.operationMix[]")
        require_exact_keys(entry_obj, {"family", "plannedOperations"}, "$.workload.operationMix[]")
        family = require_string(entry_obj.get("family"), "$.workload.operationMix[].family")
        if family in families:
            fail(ERR_MANIFEST, "duplicate workload operation family", f"$.workload.operationMix.{family}")
        families.add(family)
        mix_total += require_int(entry_obj.get("plannedOperations"), f"$.workload.operationMix.{family}.plannedOperations", 1)
    required_families = {"enroll", "policy", "witness", "archive", "review", "export", "download", "lifecycle", "audit"}
    if families != required_families:
        fail(ERR_MANIFEST, "workload operation family set mismatch", "$.workload.operationMix")
    if mix_total != 1000:
        fail(ERR_MANIFEST, "workload operation mix must plan exactly the pinned 1,000-operation denominator", "$.workload.operationMix")
    if workload.get("sampleIntervalMs") != 15_000:
        fail(ERR_MANIFEST, "measurement sample interval pin mismatch", "$.workload.sampleIntervalMs")
    if workload.get("availabilityTargetRatio") != "0.99":
        fail(ERR_MANIFEST, "availability target must be the exact decimal string 0.99", "$.workload.availabilityTargetRatio")
    if workload.get("latencyPercentiles") != [50, 95, 99]:
        fail(ERR_MANIFEST, "latency percentile pins must be [50, 95, 99]", "$.workload.latencyPercentiles")
    if workload.get("alertAfterMissingSamples") != 2 or workload.get("clearAfterHealthyWindows") != 2:
        fail(ERR_MANIFEST, "alert and clear window pins mismatch", "$.workload")
    if workload.get("saturationWarningRatio") != "0.80":
        fail(ERR_MANIFEST, "saturation warning threshold must be the exact decimal string 0.80", "$.workload.saturationWarningRatio")
    timeouts = require_object(workload.get("timeouts"), "$.workload.timeouts")
    expected_timeouts = {"connectionMs": 5_000, "idleMs": 15_000, "operationMs": 30_000, "retryBudget": 2, "retryBackoffMs": [100, 200]}
    require_exact_keys(timeouts, set(expected_timeouts), "$.workload.timeouts")
    for key, expected in expected_timeouts.items():
        if timeouts.get(key) != expected:
            fail(ERR_MANIFEST, "finite qualification timeout or retry budget mismatch", f"$.workload.timeouts.{key}")
    hardware = require_object(workload.get("hardwareClass"), "$.workload.hardwareClass")
    require_exact_keys(hardware, {"name", "hostedService", "postgres", "witnessOperator"}, "$.workload.hardwareClass")
    if hardware.get("name") != "m7q-small-fixed":
        fail(ERR_MANIFEST, "qualification hardware class pin mismatch", "$.workload.hardwareClass.name")
    expected_hardware = {
        "hostedService": {"vcpu": 4, "memoryMiB": 8192},
        "postgres": {"vcpu": 2, "memoryMiB": 4096, "storageGiB": 20},
        "witnessOperator": {"vcpu": 1, "memoryMiB": 1024},
    }
    for component, expected in expected_hardware.items():
        component_obj = require_object(hardware.get(component), f"$.workload.hardwareClass.{component}")
        require_exact_keys(component_obj, set(expected), f"$.workload.hardwareClass.{component}")
        if component_obj != expected:
            fail(ERR_MANIFEST, "qualification hardware resource pin mismatch", f"$.workload.hardwareClass.{component}")
    version_pins = require_object(workload.get("versionPins"), "$.workload.versionPins")
    version_pin_keys = {"candidateSource", "postgresqlServer", "hostedService", "client"}
    require_exact_keys(version_pins, version_pin_keys, "$.workload.versionPins")
    for key in sorted(version_pin_keys):
        require_string(version_pins.get(key), f"$.workload.versionPins.{key}")
    require_string(workload.get("deliberateFaultWindows"), "$.workload.deliberateFaultWindows")

    backend = require_object(root["backendIdentity"], "$.backendIdentity")
    require_exact_keys(backend, {"services"}, "$.backendIdentity")
    backend_services = require_array(backend.get("services"), "$.backendIdentity.services")
    service_ids = set()
    for service in backend_services:
        service_obj = require_object(service, "$.backendIdentity.services[]")
        service_allowed = {"logicalId", "kind", "deployment", "endpointKind", "identityPin", "adapter", "engine", "transport", "schemaNamespace"}
        require_keys(service_obj, {"logicalId", "kind", "deployment", "endpointKind", "identityPin"}, "$.backendIdentity.services[]")
        reject_unknown_keys(service_obj, service_allowed, "$.backendIdentity.services[]")
        service_id = require_string(service_obj.get("logicalId"), "$.backendIdentity.services[].logicalId")
        if service_id in service_ids:
            fail(ERR_MANIFEST, "duplicate backend service identity", f"$.backendIdentity.services.{service_id}")
        service_ids.add(service_id)
        require_string(service_obj.get("kind"), f"$.backendIdentity.services.{service_id}.kind")
        require_string(service_obj.get("deployment"), f"$.backendIdentity.services.{service_id}.deployment")
        require_string(service_obj.get("identityPin"), f"$.backendIdentity.services.{service_id}.identityPin")
    if service_ids != REQUIRED_BACKEND_SERVICES:
        fail(ERR_MANIFEST, "backend identity set mismatch", "$.backendIdentity.services")
    store = next((service for service in backend_services if service.get("logicalId") == "STORE-PG-01"), None)
    if not isinstance(store, dict) or store.get("engine") != "postgresql" or store.get("transport") != "tls-1.3":
        fail(ERR_MANIFEST, "reference store must be PostgreSQL over TLS 1.3", "$.backendIdentity.services.STORE-PG-01")
    if store.get("endpointKind") != "postgresql" or "no embedded database" not in str(store.get("deployment")):
        fail(ERR_MANIFEST, "reference store must be a separate non-embedded PostgreSQL endpoint", "$.backendIdentity.services.STORE-PG-01")
    expected_endpoint_kinds = {
        "SVC-HOSTED-01": "https",
        "STORE-PG-01": "postgresql",
        "BACKUP-CUSTODY-01": "https",
        "WITNESS-OP-01": "https",
        "WITNESS-OP-02": "https",
        "WITNESS-OP-03": "https",
        "WITNESS-OP-04": "https",
        "TELEMETRY-01": "https",
    }
    for service in backend_services:
        service_id = service.get("logicalId")
        if service.get("endpointKind") != expected_endpoint_kinds.get(service_id):
            fail(ERR_MANIFEST, "backend endpoint kind pin mismatch", f"$.backendIdentity.services.{service_id}.endpointKind")
    for witness_id in WITNESS_ENDPOINT_IDS:
        witness_service = next((service for service in backend_services if service.get("logicalId") == witness_id), None)
        if not isinstance(witness_service, dict) or "independent operator process" not in str(witness_service.get("deployment")):
            fail(ERR_MANIFEST, "witness backend must be an independent operator process", f"$.backendIdentity.services.{witness_id}.deployment")

    fault_ids = set()
    for fault_point in require_array(root["faultPoints"], "$.faultPoints"):
        fault_obj = require_object(fault_point, "$.faultPoints[]")
        require_exact_keys(fault_obj, {"id", "layer", "injection", "expected", "prohibited"}, "$.faultPoints[]")
        fault_id = require_string(fault_obj.get("id"), "$.faultPoints[].id")
        if fault_id in fault_ids:
            fail(ERR_MANIFEST, "duplicate fault point id", f"$.faultPoints.{fault_id}")
        fault_ids.add(fault_id)
        require_string(fault_obj.get("layer"), f"$.faultPoints.{fault_id}.layer")
        require_string(fault_obj.get("injection"), f"$.faultPoints.{fault_id}.injection")
        require_string(fault_obj.get("expected"), f"$.faultPoints.{fault_id}.expected")
        require_string(fault_obj.get("prohibited"), f"$.faultPoints.{fault_id}.prohibited")
    if fault_ids != REQUIRED_FAULT_POINTS:
        fail(ERR_MANIFEST, "fault point set must exactly match the frozen failure matrix", "$.faultPoints")

    suites = require_object(root["suites"], "$.suites")
    if set(suites) != set(SUITE_MODES):
        fail(ERR_MANIFEST, "suite registry does not match the M7 verification commands", "$.suites")
    for suite, expected_mode in SUITE_MODES.items():
        suite_obj = require_object(suites.get(suite), f"$.suites.{suite}")
        require_exact_keys(suite_obj, {"mode", "ownerTask", "purpose"}, f"$.suites.{suite}")
        require_string(suite_obj.get("purpose"), f"$.suites.{suite}.purpose")
        if suite_obj.get("mode") != expected_mode:
            fail(ERR_MANIFEST, "suite mode mismatch", f"$.suites.{suite}.mode")
        if suite_obj.get("ownerTask") != SUITE_OWNERS[suite]:
            fail(ERR_MANIFEST, "suite owner mismatch", f"$.suites.{suite}.ownerTask")

    cases = require_array(root["cases"], "$.cases")
    if not cases:
        fail(ERR_ZERO_CASES, "case manifest contains zero cases", "$.cases")
    case_ids = set()
    all_capacity_refs: set[str] = set()
    all_fault_refs: set[str] = set()
    all_revocation_refs: set[str] = set()
    all_backend_refs: set[str] = set()
    for case in cases:
        case_obj = require_object(case, "$.cases[]")
        case_allowed = {
            "caseId",
            "suite",
            "mode",
            "ownerTask",
            "status",
            "title",
            "acceptanceCriteria",
            "tenants",
            "clients",
            "roles",
            "clockLane",
            "clocks",
            "revocations",
            "capacityEdges",
            "faultPoints",
            "backendIdentity",
            "expectedOutcome",
            "assertions",
            "evidenceRequirements",
            "mutationBudget",
        }
        require_keys(case_obj, case_allowed, "$.cases[]")
        reject_unknown_keys(case_obj, case_allowed, "$.cases[]")
        case_id = require_string(case_obj.get("caseId"), "$.cases[].caseId")
        if not CASE_ID_RE.fullmatch(case_id):
            fail(ERR_MANIFEST, "case id does not match the M7Q format", "$.cases[].caseId")
        if case_id in case_ids:
            fail(ERR_MANIFEST, "duplicate case id", f"$.cases.{case_id}")
        case_ids.add(case_id)
        suite = require_string(case_obj.get("suite"), f"$.cases.{case_id}.suite")
        if suite not in SUITE_MODES:
            fail(ERR_MANIFEST, "case references an unknown suite", f"$.cases.{case_id}.suite")
        case_mode = case_obj.get("mode")
        if case_mode != SUITE_MODES[suite]:
            fail(ERR_MANIFEST, "case mode does not match its suite", f"$.cases.{case_id}.mode")
        if case_obj.get("ownerTask") != SUITE_OWNERS[suite]:
            fail(ERR_MANIFEST, "case owner does not match its suite owner", f"$.cases.{case_id}.ownerTask")
        if case_obj.get("status") != CASE_STATUS_BY_MODE[case_mode]:
            fail(ERR_MANIFEST, "case freeze status does not match its mode", f"$.cases.{case_id}.status")
        require_string(case_obj.get("title"), f"$.cases.{case_id}.title")
        if not require_array(case_obj.get("acceptanceCriteria"), f"$.cases.{case_id}.acceptanceCriteria"):
            fail(ERR_MANIFEST, "case must pin at least one acceptance criterion", f"$.cases.{case_id}.acceptanceCriteria")
        clock_lane = require_string(case_obj.get("clockLane"), f"$.cases.{case_id}.clockLane")
        if clock_lane not in {clock["lane"] for clock in clock_map.values()}:
            fail(ERR_MANIFEST, "case references an unknown clock lane", f"$.cases.{case_id}.clockLane")
        validate_outcome_token(case_obj.get("expectedOutcome"), f"$.cases.{case_id}.expectedOutcome")
        for tenant in require_array(case_obj.get("tenants"), f"$.cases.{case_id}.tenants"):
            if tenant not in {"TEAM-ALPHA", "TEAM-BETA"}:
                fail(ERR_MANIFEST, "case references an unknown tenant", f"$.cases.{case_id}.tenants")
        for client in require_array(case_obj.get("clients"), f"$.cases.{case_id}.clients"):
            if client not in all_clients:
                fail(ERR_MANIFEST, "case references an unknown client", f"$.cases.{case_id}.clients")
        for role in require_array(case_obj.get("roles"), f"$.cases.{case_id}.roles"):
            if role not in required_roles:
                fail(ERR_MANIFEST, "case references an unknown role", f"$.cases.{case_id}.roles")
        for clock in require_array(case_obj.get("clocks"), f"$.cases.{case_id}.clocks"):
            if clock not in clock_map:
                fail(ERR_MANIFEST, "case references an unknown clock", f"$.cases.{case_id}.clocks")
        for revocation in require_array(case_obj.get("revocations"), f"$.cases.{case_id}.revocations"):
            if revocation not in revocation_ids:
                fail(ERR_MANIFEST, "case references an unknown revocation", f"$.cases.{case_id}.revocations")
            all_revocation_refs.add(revocation)
        for edge in require_array(case_obj.get("capacityEdges"), f"$.cases.{case_id}.capacityEdges"):
            if edge not in capacity_ids:
                fail(ERR_MANIFEST, "case references an unknown capacity edge", f"$.cases.{case_id}.capacityEdges")
            all_capacity_refs.add(edge)
        for fault_point in require_array(case_obj.get("faultPoints"), f"$.cases.{case_id}.faultPoints"):
            if fault_point not in fault_ids:
                fail(ERR_MANIFEST, "case references an unknown fault point", f"$.cases.{case_id}.faultPoints")
            all_fault_refs.add(fault_point)
        for service_id in require_array(case_obj.get("backendIdentity"), f"$.cases.{case_id}.backendIdentity"):
            if service_id not in service_ids:
                fail(ERR_MANIFEST, "case references an unknown backend service", f"$.cases.{case_id}.backendIdentity")
            all_backend_refs.add(service_id)
        assertions = require_array(case_obj.get("assertions"), f"$.cases.{case_id}.assertions")
        if not assertions:
            fail(ERR_MANIFEST, "case must pin at least one assertion", f"$.cases.{case_id}.assertions")
        assertion_ids = set()
        for assertion in assertions:
            assertion_obj = require_object(assertion, f"$.cases.{case_id}.assertions[]")
            require_exact_keys(assertion_obj, {"id", "expect"}, f"$.cases.{case_id}.assertions[]")
            assertion_id = require_string(assertion_obj.get("id"), f"$.cases.{case_id}.assertions[].id")
            if assertion_id in assertion_ids:
                fail(ERR_MANIFEST, "duplicate assertion id", f"$.cases.{case_id}.assertions.{assertion_id}")
            assertion_ids.add(assertion_id)
            require_string(assertion_obj.get("expect"), f"$.cases.{case_id}.assertions.{assertion_id}.expect")
        require_array(case_obj.get("evidenceRequirements"), f"$.cases.{case_id}.evidenceRequirements")
        require_string(case_obj.get("mutationBudget"), f"$.cases.{case_id}.mutationBudget")

    rollout_cases = [case for case in root["cases"] if case.get("suite") == "rollout"]
    expected_rollout_ids = [f"M7Q-ROLLOUT-{index:03d}" for index in range(1, 5)]
    if [case["caseId"] for case in rollout_cases] != expected_rollout_ids:
        fail(ERR_MANIFEST, "rollout suite must pin exactly M7Q-ROLLOUT-001 through M7Q-ROLLOUT-004", "$.cases")
    rollout_assertions = {
        "M7Q-ROLLOUT-001": {
            "readers-first-order",
            "shadow-reads-side-effect-free",
            "synthetic-canary-pass",
            "manual-approval-only",
        },
        "M7Q-ROLLOUT-002": {
            "operation-denominator",
            "exclusions-separated",
            "percentiles-and-ceilings",
            "availability-target",
        },
        "M7Q-ROLLOUT-003": {
            "canary-failure-halts",
            "compatible-rollback-before-commit",
            "no-history-or-data-rollback",
            "manual-recovery-evidence",
        },
        "M7Q-ROLLOUT-004": {
            "authorized-rotation",
            "rollback-after-cutover-prohibited",
            "legacy-writer-fenced",
            "forward-exit-replay",
        },
    }
    for case in rollout_cases:
        case_id = case["caseId"]
        if {assertion["id"] for assertion in case["assertions"]} != rollout_assertions[case_id]:
            fail(ERR_MANIFEST, "rollout case assertion set drifted", f"$.cases.{case_id}.assertions")
        if case["tenants"] != ["TEAM-ALPHA", "TEAM-BETA"]:
            fail(ERR_MANIFEST, "rollout case must cover both synthetic tenants", f"$.cases.{case_id}.tenants")
        if case["clients"] != ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"]:
            fail(ERR_MANIFEST, "rollout case must cover both clients per tenant", f"$.cases.{case_id}.clients")
        if "exact operation denominator and exclusion ledger" not in case["evidenceRequirements"]:
            fail(ERR_MANIFEST, "rollout case must require exact measurement accounting", f"$.cases.{case_id}.evidenceRequirements")
    if "REV-WIT-A-04-NOTE-KEY" not in rollout_cases[3]["revocations"] or "FP-STALE-WRITER" not in rollout_cases[3]["faultPoints"]:
        fail(ERR_MANIFEST, "post-rotation rollout case must pin witness revocation and stale-writer faults", "$.cases.M7Q-ROLLOUT-004")

    native_cases = [case for case in root["cases"] if case.get("suite") == "native"]
    if native_cases:
        expected_native_ids = [f"M7Q-NATIVE-LINUX-{index:03d}" for index in range(1, 5)] + [
            f"M7Q-NATIVE-WINDOWS-{index:03d}" for index in range(1, 6)
        ]
        if [case["caseId"] for case in native_cases] != expected_native_ids:
            fail(ERR_MANIFEST, "native suite must pin the Linux 001-004 and Windows 001-005 lane cases in order", "$.cases")
        first_linux = native_cases[0]
        first_windows = native_cases[4]
        if "linux-unshare-user-net backend identity" not in first_linux["evidenceRequirements"]:
            fail(ERR_MANIFEST, "native Linux probe case must pin linux-unshare-user-net evidence", "$.cases.M7Q-NATIVE-LINUX-001")
        if "windows-appcontainer backend identity" not in first_windows["evidenceRequirements"]:
            fail(ERR_MANIFEST, "native Windows probe case must pin windows-appcontainer evidence", "$.cases.M7Q-NATIVE-WINDOWS-001")

    if all_revocation_refs != revocation_ids:
        fail(ERR_MANIFEST, "not every pinned revocation is covered by a fixture case", "$.cases")
    if all_capacity_refs != capacity_ids:
        fail(ERR_MANIFEST, "not every pinned capacity edge is covered by a fixture case", "$.cases")
    if all_fault_refs != fault_ids:
        fail(ERR_MANIFEST, "not every pinned fault point is covered by a fixture case", "$.cases")
    if all_backend_refs != service_ids:
        fail(ERR_MANIFEST, "not every backend identity is covered by a fixture case", "$.cases")

    harness = require_object(root["harness"], "$.harness")
    expected_harness = {
        "runner": "scripts/m7-qualify.py",
        "manifest": "docs/m7/qualification-case-manifest.json",
        "evidenceSchema": "docs/m7/qualification-evidence-schema.json",
        "documentation": "docs/m7/service-fixture-contract.md",
        "tests": "docs/m7/test_m7_qualify.py",
    }
    require_exact_keys(harness, set(expected_harness), "$.harness")
    for key, expected in expected_harness.items():
        if harness.get(key) != expected:
            fail(ERR_MANIFEST, "harness artifact path mismatch", f"$.harness.{key}")
    return root


def validate_evidence_schema_document(schema_doc: Any) -> dict[str, Any]:
    scan_for_secrets(schema_doc, "$")
    root = require_object(schema_doc, "$", ERR_SCHEMA)
    if root.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        fail(ERR_SCHEMA, "evidence schema must use JSON Schema 2020-12", "$.$schema")
    if root.get("$id") != "https://ordinality.invalid/schemas/pqvcs/m7-qualification-evidence/v1":
        fail(ERR_SCHEMA, "evidence schema id mismatch", "$.$id")
    if root.get("type") != "object" or root.get("additionalProperties") is not False:
        fail(ERR_SCHEMA, "evidence schema root must be a closed object", "$")
    required = set(require_array(root.get("required"), "$.required", ERR_SCHEMA))
    expected = {
        "schema",
        "runId",
        "suite",
        "mode",
        "task",
        "generatedAtMs",
        "candidate",
        "profile",
        "fixture",
        "execution",
        "summary",
        "cases",
        "redaction",
    }
    if required != expected:
        fail(ERR_SCHEMA, "evidence schema required-field set mismatch", "$.required")
    properties = require_object(root.get("properties"), "$.properties", ERR_SCHEMA)
    if set(properties) != expected:
        fail(ERR_SCHEMA, "evidence schema property set mismatch", "$.properties")
    schema_property = require_object(properties.get("schema"), "$.properties.schema", ERR_SCHEMA)
    if schema_property.get("const") != EVIDENCE_SCHEMA:
        fail(ERR_SCHEMA, "evidence schema const mismatch", "$.properties.schema.const")
    mode_property = require_object(properties.get("mode"), "$.properties.mode", ERR_SCHEMA)
    if mode_property.get("enum") != ["contract", "real", "evidence"]:
        fail(ERR_SCHEMA, "evidence schema mode enum mismatch", "$.properties.mode.enum")
    task_property = require_object(properties.get("task"), "$.properties.task", ERR_SCHEMA)
    if task_property.get("pattern") != TASK_ID_RE.pattern:
        fail(ERR_SCHEMA, "evidence schema task pattern does not match the M7 task boundary", "$.properties.task.pattern")
    profile_schema = require_object(properties.get("profile"), "$.properties.profile", ERR_SCHEMA)
    profile_properties = require_object(profile_schema.get("properties"), "$.properties.profile.properties", ERR_SCHEMA)
    endpoint_pins_schema = require_object(profile_properties.get("endpointPins"), "$.properties.profile.properties.endpointPins", ERR_SCHEMA)
    endpoint_pin_schema = require_object(endpoint_pins_schema.get("items"), "$.properties.profile.properties.endpointPins.items", ERR_SCHEMA)
    if set(require_array(endpoint_pin_schema.get("required"), "$.properties.profile.properties.endpointPins.items.required", ERR_SCHEMA)) != {"service", "logicalId", "identityDigest", "hostClass"}:
        fail(ERR_SCHEMA, "evidence schema endpoint identity pin required set mismatch", "$.properties.profile.properties.endpointPins.items.required")
    cases_schema = require_object(properties.get("cases"), "$.properties.cases", ERR_SCHEMA)
    evidence_case_schema = require_object(cases_schema.get("items"), "$.properties.cases.items", ERR_SCHEMA)
    evidence_case_properties = require_object(evidence_case_schema.get("properties"), "$.properties.cases.items.properties", ERR_SCHEMA)
    evidence_case_id_schema = require_object(evidence_case_properties.get("caseId"), "$.properties.cases.items.properties.caseId", ERR_SCHEMA)
    if evidence_case_id_schema.get("pattern") != CASE_ID_RE.pattern:
        fail(ERR_SCHEMA, "evidence schema case id pattern does not match the M7Q boundary", "$.properties.cases.items.properties.caseId.pattern")
    summary_schema = require_object(properties.get("summary"), "$.properties.summary", ERR_SCHEMA)
    if "blocked" not in require_array(summary_schema.get("required"), "$.properties.summary.required", ERR_SCHEMA):
        fail(ERR_SCHEMA, "evidence schema summary must account for blocked cases", "$.properties.summary.required")
    candidate_schema = require_object(properties.get("candidate"), "$.properties.candidate", ERR_SCHEMA)
    candidate_properties = require_object(candidate_schema.get("properties"), "$.properties.candidate.properties", ERR_SCHEMA)
    binary_schema = require_object(candidate_properties.get("binaryDigests"), "$.properties.candidate.properties.binaryDigests", ERR_SCHEMA)
    if require_object(binary_schema.get("propertyNames"), "$.properties.candidate.properties.binaryDigests.propertyNames", ERR_SCHEMA).get("minLength") != 1:
        fail(ERR_SCHEMA, "evidence schema binary digest names must be non-empty", "$.properties.candidate.properties.binaryDigests.propertyNames")
    fixture_schema = require_object(properties.get("fixture"), "$.properties.fixture", ERR_SCHEMA)
    fixture_properties = require_object(fixture_schema.get("properties"), "$.properties.fixture.properties", ERR_SCHEMA)
    for fixture_list in ("tenants", "clients"):
        list_schema = require_object(fixture_properties.get(fixture_list), f"$.properties.fixture.properties.{fixture_list}", ERR_SCHEMA)
        if list_schema.get("uniqueItems") is not True:
            fail(ERR_SCHEMA, "evidence schema fixture aliases must be unique", f"$.properties.fixture.properties.{fixture_list}.uniqueItems")
    execution_schema = require_object(properties.get("execution"), "$.properties.execution", ERR_SCHEMA)
    execution_properties = require_object(execution_schema.get("properties"), "$.properties.execution.properties", ERR_SCHEMA)
    service_instances_schema = require_object(execution_properties.get("serviceInstances"), "$.properties.execution.properties.serviceInstances", ERR_SCHEMA)
    service_instance_schema = require_object(service_instances_schema.get("items"), "$.properties.execution.properties.serviceInstances.items", ERR_SCHEMA)
    service_instance_properties = require_object(service_instance_schema.get("properties"), "$.properties.execution.properties.serviceInstances.items.properties", ERR_SCHEMA)
    if require_object(service_instance_properties.get("processCount"), "$.properties.execution.properties.serviceInstances.items.properties.processCount", ERR_SCHEMA).get("minimum") != 1:
        fail(ERR_SCHEMA, "evidence schema process count minimum must match runtime validation", "$.properties.execution.properties.serviceInstances.items.properties.processCount.minimum")
    adapter_schema = require_object(execution_properties.get("adapterKind"), "$.properties.execution.properties.adapterKind", ERR_SCHEMA)
    for adapter in ("contract-oracle", "production-adapter", "evidence-review", "simulator", "mock", "in-process"):
        if adapter not in adapter_schema.get("enum", []):
            fail(ERR_SCHEMA, "evidence schema omits a required adapterKind enum", "$.properties.execution.properties.adapterKind.enum")
    return root


def _validate_credential_ref(value: Any, path: str) -> str:
    text = require_string(value, path, ERR_PROFILE)
    if not CREDENTIAL_REF_RE.fullmatch(text):
        fail(ERR_PROFILE, "credential reference must be a nonsecret scoped secretref URI", path)
    return text


def _production_label(text: str) -> bool:
    labels = [label for label in re.split(r"[^a-z0-9]+", text.lower()) if label]
    return "prod" in labels or "production" in labels or any(label.startswith("prod-") or label.endswith("-prod") for label in labels)


def _valid_dns_hostname(normalized: str) -> bool:
    if len(normalized) > 253:
        return False
    labels = normalized.split(".")
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    return all(label_re.fullmatch(label) is not None for label in labels)


def _host_disposition(host: str) -> str:
    normalized = host.strip().strip("[]").rstrip(".").lower()
    if not normalized:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host is empty", "$.endpoint")
    if "%" in normalized:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host must not carry a zone or percent-encoded interface scope", "$.endpoint")
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        if not _valid_dns_hostname(normalized):
            fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host is not valid DNS syntax", "$.endpoint")
        if normalized == "localhost":
            return "loopback"
        disposable_suffixes = (".test", ".invalid", ".local", ".internal", ".lan", ".home.arpa")
        if normalized.endswith(disposable_suffixes) or (normalized.startswith("m7q-") and "." not in normalized):
            return "synthetic-dns"
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host is not a pinned disposable loopback/private/synthetic name", "$.endpoint")
    if address.is_loopback:
        return "loopback"
    private_networks = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    )
    if any(address in network for network in private_networks):
        return "private-ip"
    fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint IP is not loopback, private, link-local, or unique-local", "$.endpoint")


def _endpoint_comparison_key(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    host = (parsed.hostname or "").lower().rstrip(".")
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    path = parsed.path or ""
    if parsed.scheme == "https" and path == "/":
        path = ""
    return f"{parsed.scheme}://{host}:{parsed.port}{path}"


def validate_endpoint(endpoint_obj: Any, expected_scheme: str, path: str) -> dict[str, str]:
    obj = require_object(endpoint_obj, path, ERR_PROFILE)
    allowed = {"logicalId", "endpoint", "identityDigest", "credentialRef"}
    require_keys(obj, allowed, path, ERR_PROFILE)
    reject_unknown_keys(obj, allowed, path, ERR_PROFILE)
    logical_id = require_string(obj["logicalId"], f"{path}.logicalId", ERR_PROFILE)
    if _production_label(logical_id):
        fail(ERR_PRODUCTION_TARGET, "production-labelled service identity is refused", f"{path}.logicalId")
    endpoint = require_string(obj["endpoint"], f"{path}.endpoint", ERR_PROFILE)
    try:
        parsed = urlparse(endpoint)
    except ValueError:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint URL is malformed", f"{path}.endpoint")
    if parsed.scheme != expected_scheme:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint scheme does not match the pinned service kind", f"{path}.endpoint")
    if parsed.username is not None or parsed.password is not None:
        fail(ERR_SECRET_IN_OUTPUT, "endpoint must not embed credentials", f"{path}.endpoint")
    if parsed.query or parsed.fragment:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint must not carry query or fragment data", f"{path}.endpoint")
    try:
        parsed_host = parsed.hostname
    except ValueError:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host is malformed", f"{path}.endpoint")
    if parsed_host is None:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint host is missing", f"{path}.endpoint")
    try:
        port = parsed.port
    except ValueError:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint port is invalid", f"{path}.endpoint")
    if port is None:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "endpoint port must be explicitly pinned", f"{path}.endpoint")
    if parsed.path not in ("", "/") and expected_scheme in {"https"}:
        fail(ERR_ENDPOINT_NOT_DISPOSABLE, "HTTPS endpoint pin must not contain an operation path", f"{path}.endpoint")
    host = parsed_host
    if _production_label(host):
        fail(ERR_PRODUCTION_TARGET, "production-labelled endpoint is refused", f"{path}.endpoint")
    disposition = _host_disposition(host)
    identity_digest = require_digest(obj["identityDigest"], f"{path}.identityDigest", ERR_PROFILE)
    credential_ref = _validate_credential_ref(obj["credentialRef"], f"{path}.credentialRef")
    return {
        "logicalId": logical_id,
        "hostClass": disposition,
        "identityDigest": identity_digest,
        "credentialRef": credential_ref,
    }


def validate_test_profile(profile: Any, manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    scan_for_secrets(profile, "$")
    root = require_object(profile, "$", ERR_PROFILE)
    allowed = {
        "schema",
        "environment",
        "production",
        "externalRoute",
        "destructionAuthorized",
        "authorizationRef",
        "services",
        "fixtureIds",
        "runners",
        "credentialRefs",
    }
    require_keys(root, allowed, "$", ERR_PROFILE)
    reject_unknown_keys(root, allowed, "$", ERR_PROFILE)
    if root["schema"] != PROFILE_SCHEMA:
        fail(ERR_PROFILE, "test profile schema mismatch", "$.schema")
    if root["environment"] != DISPOSABLE_ENVIRONMENT:
        fail(ERR_PRODUCTION_TARGET, "test profile is not the pinned disposable qualification environment", "$.environment")
    if root["production"] is not False:
        fail(ERR_PRODUCTION_TARGET, "production targets are refused", "$.production")
    if root["externalRoute"] != "none":
        fail(ERR_PRODUCTION_TARGET, "qualification endpoints must not have an external route", "$.externalRoute")
    if root["destructionAuthorized"] is not True:
        fail(ERR_PRODUCTION_TARGET, "qualification requires explicit disposable-environment destruction authority", "$.destructionAuthorized")
    require_string(root["authorizationRef"], "$.authorizationRef", ERR_PROFILE)
    if _production_label(str(root["authorizationRef"])):
        fail(ERR_PRODUCTION_TARGET, "production-labelled authorization reference is refused", "$.authorizationRef")

    services = require_object(root["services"], "$.services", ERR_PROFILE)
    reject_unknown_keys(services, set(REQUIRED_PROFILE_SERVICES), "$.services", ERR_PROFILE)
    for required in REQUIRED_PROFILE_SERVICES:
        if required not in services:
            fail(ERR_MISSING_SERVICE, "required service endpoint is missing", f"$.services.{required}")
    endpoint_pins = []
    endpoint_specs = {
        "hostedService": "https",
        "postgres": "postgresql",
        "backupCustody": "https",
        "telemetry": "https",
    }
    endpoint_values: set[str] = set()
    for service_key, scheme in endpoint_specs.items():
        pin = validate_endpoint(services[service_key], scheme, f"$.services.{service_key}")
        if pin["logicalId"] != PROFILE_LOGICAL_IDS[service_key]:
            fail(ERR_PROFILE, "service endpoint logical identity does not match the frozen backend", f"$.services.{service_key}.logicalId")
        endpoint_text = _endpoint_comparison_key(require_string(services[service_key].get("endpoint"), f"$.services.{service_key}.endpoint", ERR_PROFILE))
        if endpoint_text in endpoint_values:
            fail(ERR_PROFILE, "independent services must not share one endpoint", f"$.services.{service_key}.endpoint")
        endpoint_values.add(endpoint_text)
        pin["service"] = service_key
        endpoint_pins.append(pin)
    operators = require_array(services["witnessOperators"], "$.services.witnessOperators", ERR_PROFILE)
    if len(operators) != len(WITNESS_ENDPOINT_IDS):
        fail(ERR_MISSING_SERVICE, "exactly four independent witness operator endpoints are required", "$.services.witnessOperators")
    for index, operator in enumerate(operators):
        pin = validate_endpoint(operator, "https", f"$.services.witnessOperators[{index}]")
        if pin["logicalId"] != WITNESS_ENDPOINT_IDS[index]:
            fail(ERR_PROFILE, "witness operator logical identity does not match the frozen backend", f"$.services.witnessOperators[{index}].logicalId")
        endpoint_text = _endpoint_comparison_key(require_string(operator.get("endpoint"), f"$.services.witnessOperators[{index}].endpoint", ERR_PROFILE))
        if endpoint_text in endpoint_values:
            fail(ERR_PROFILE, "independent witness operators must not share an endpoint", f"$.services.witnessOperators[{index}].endpoint")
        endpoint_values.add(endpoint_text)
        pin["service"] = "witnessOperators"
        endpoint_pins.append(pin)
    for field in ("logicalId", "identityDigest", "credentialRef"):
        values = [pin[field] for pin in endpoint_pins]
        if len(values) != len(set(values)):
            fail(ERR_PROFILE, "endpoint identities and scoped credential references must be distinct", f"$.services.{field}")

    fixture_ids = require_object(root["fixtureIds"], "$.fixtureIds", ERR_PROFILE)
    expected_fixture_keys = {"tenants", "clients", "repositories", "targets"}
    require_keys(fixture_ids, expected_fixture_keys, "$.fixtureIds", ERR_PROFILE)
    reject_unknown_keys(fixture_ids, expected_fixture_keys, "$.fixtureIds", ERR_PROFILE)
    tenants = require_array(fixture_ids["tenants"], "$.fixtureIds.tenants", ERR_PROFILE)
    clients = require_array(fixture_ids["clients"], "$.fixtureIds.clients", ERR_PROFILE)
    repositories = require_array(fixture_ids["repositories"], "$.fixtureIds.repositories", ERR_PROFILE)
    targets = require_array(fixture_ids["targets"], "$.fixtureIds.targets", ERR_PROFILE)
    if sorted(tenants) != ["TEAM-ALPHA", "TEAM-BETA"]:
        fail(ERR_PROFILE, "profile fixture tenant aliases mismatch", "$.fixtureIds.tenants")
    if sorted(clients) != ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"]:
        fail(ERR_PROFILE, "profile fixture client aliases mismatch", "$.fixtureIds.clients")
    if sorted(repositories) != ["REPO-ALPHA", "REPO-BETA"]:
        fail(ERR_PROFILE, "profile fixture repository aliases mismatch", "$.fixtureIds.repositories")
    if sorted(targets) != ["TARGET-ALPHA", "TARGET-BETA"]:
        fail(ERR_PROFILE, "profile fixture target aliases mismatch", "$.fixtureIds.targets")

    runners = require_object(root["runners"], "$.runners", ERR_PROFILE)
    reject_unknown_keys(runners, {"linux", "windows"}, "$.runners", ERR_PROFILE)
    for platform in ("linux", "windows"):
        runner = require_string(runners.get(platform), f"$.runners.{platform}", ERR_PROFILE)
        parts = [part for part in re.split(r"[/\\]+", runner) if part]
        if (
            runner.startswith(("/", "\\"))
            or re.match(r"^[A-Za-z]:[/\\]", runner)
            or not parts
            or any(part in {".", ".."} for part in parts)
        ):
            fail(ERR_PROFILE, "runner path must be repository-relative and non-escaping", f"$.runners.{platform}")

    credential_refs = require_object(root["credentialRefs"], "$.credentialRefs", ERR_PROFILE)
    credential_ref_keys = {"CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2", "hostedService", "postgres", "backupCustody", "telemetry"}
    require_keys(credential_refs, credential_ref_keys, "$.credentialRefs", ERR_PROFILE)
    reject_unknown_keys(credential_refs, credential_ref_keys, "$.credentialRefs", ERR_PROFILE)
    client_credential_refs = []
    for client in ("CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"):
        client_credential_refs.append(_validate_credential_ref(credential_refs.get(client), f"$.credentialRefs.{client}"))
    if len(client_credential_refs) != len(set(client_credential_refs)):
        fail(ERR_PROFILE, "client scoped credential references must be distinct", "$.credentialRefs")
    endpoint_credential_refs = {pin["credentialRef"] for pin in endpoint_pins}
    if set(client_credential_refs) & endpoint_credential_refs:
        fail(ERR_PROFILE, "client and service scoped credential references must not be shared", "$.credentialRefs")
    for service in ("hostedService", "postgres", "backupCustody", "telemetry"):
        credential_ref = _validate_credential_ref(credential_refs.get(service), f"$.credentialRefs.{service}")
        if services[service].get("credentialRef") != credential_ref:
            fail(ERR_PROFILE, "endpoint credential reference does not match its scoped top-level reference", f"$.credentialRefs.{service}")

    return {
        "environment": root["environment"],
        "endpointPins": endpoint_pins,
        "profileDigest": sha384_json(profile),
    }


def validate_run_evidence(
    evidence: Any,
    *,
    expected_mode: str | None = None,
    expected_suite: str | None = None,
    expected_case_ids: set[str] | None = None,
    require_pass: bool = True,
) -> dict[str, Any]:
    scan_for_secrets(evidence, "$")
    root = require_object(evidence, "$", ERR_EVIDENCE)
    allowed = {
        "schema",
        "runId",
        "suite",
        "mode",
        "task",
        "generatedAtMs",
        "candidate",
        "profile",
        "fixture",
        "execution",
        "summary",
        "cases",
        "redaction",
    }
    require_keys(root, allowed, "$", ERR_EVIDENCE)
    reject_unknown_keys(root, allowed, "$", ERR_EVIDENCE)
    if root["schema"] != EVIDENCE_SCHEMA:
        fail(ERR_EVIDENCE, "run evidence schema mismatch", "$.schema")
    suite = require_string(root["suite"], "$.suite", ERR_EVIDENCE)
    if suite not in SUITE_MODES:
        fail(ERR_EVIDENCE, "run evidence suite is unknown", "$.suite")
    mode = require_string(root["mode"], "$.mode", ERR_EVIDENCE)
    if mode not in {"contract", "real", "evidence"}:
        fail(ERR_EVIDENCE, "run evidence mode is unknown", "$.mode")
    if expected_mode is not None and mode != expected_mode:
        fail(ERR_EVIDENCE, "run evidence mode does not match the requested mode", "$.mode")
    if expected_suite is not None and suite != expected_suite:
        fail(ERR_EVIDENCE, "run evidence suite does not match the requested suite", "$.suite")
    if mode != SUITE_MODES[suite]:
        fail(ERR_EVIDENCE, "run evidence suite/mode combination is not registered", "$.mode")
    run_id = require_string(root["runId"], "$.runId", ERR_EVIDENCE)
    if len(run_id) > 128:
        fail(ERR_EVIDENCE, "run evidence run id exceeds the schema length bound", "$.runId")
    task = require_string(root["task"], "$.task", ERR_EVIDENCE)
    if not TASK_ID_RE.fullmatch(task):
        fail(ERR_EVIDENCE, "run evidence task id is not a valid M7 task", "$.task")
    if task != SUITE_OWNERS[suite]:
        fail(ERR_EVIDENCE, "run evidence task does not own the selected suite", "$.task")
    require_int(root["generatedAtMs"], "$.generatedAtMs", 0, ERR_EVIDENCE)

    candidate = require_object(root["candidate"], "$.candidate", ERR_EVIDENCE)
    candidate_allowed = {"sourceRevision", "sourceDirty", "inputDigest", "configurationDigest", "binaryDigests"}
    require_keys(candidate, candidate_allowed - {"binaryDigests"}, "$.candidate", ERR_EVIDENCE)
    reject_unknown_keys(candidate, candidate_allowed, "$.candidate", ERR_EVIDENCE)
    source_revision = require_string(candidate.get("sourceRevision"), "$.candidate.sourceRevision", ERR_EVIDENCE)
    if not GIT_REVISION_RE.fullmatch(source_revision):
        fail(ERR_EVIDENCE, "candidate source revision must be exact lowercase git hex", "$.candidate.sourceRevision")
    require_bool(candidate.get("sourceDirty"), "$.candidate.sourceDirty", ERR_EVIDENCE)
    require_digest(candidate.get("inputDigest"), "$.candidate.inputDigest", ERR_EVIDENCE)
    require_digest(candidate.get("configurationDigest"), "$.candidate.configurationDigest", ERR_EVIDENCE)
    if "binaryDigests" in candidate:
        binary_digests = require_object(candidate.get("binaryDigests"), "$.candidate.binaryDigests", ERR_EVIDENCE)
        for binary_name, binary_digest in binary_digests.items():
            if not binary_name:
                fail(ERR_EVIDENCE, "binary digest name is empty", "$.candidate.binaryDigests")
            require_digest(binary_digest, f"$.candidate.binaryDigests.{binary_name}", ERR_EVIDENCE)

    def validate_profile_object(profile_obj: dict[str, Any], path: str) -> None:
        profile_allowed = {"profileDigest", "environment", "endpointPins"}
        require_keys(profile_obj, profile_allowed, path, ERR_EVIDENCE)
        reject_unknown_keys(profile_obj, profile_allowed, path, ERR_EVIDENCE)
        require_digest(profile_obj.get("profileDigest"), f"{path}.profileDigest", ERR_EVIDENCE)
        if profile_obj.get("environment") != DISPOSABLE_ENVIRONMENT:
            fail(ERR_PRODUCTION_TARGET, "evidence profile is not bound to the disposable environment", f"{path}.environment")
        pins = require_array(profile_obj.get("endpointPins"), f"{path}.endpointPins", ERR_EVIDENCE)
        logical_ids: set[str] = set()
        identity_digests: set[str] = set()
        for index, pin in enumerate(pins):
            pin_path = f"{path}.endpointPins[{index}]"
            pin_obj = require_object(pin, pin_path, ERR_EVIDENCE)
            pin_allowed = {"service", "logicalId", "identityDigest", "hostClass"}
            require_keys(pin_obj, pin_allowed, pin_path, ERR_EVIDENCE)
            reject_unknown_keys(pin_obj, pin_allowed, pin_path, ERR_EVIDENCE)
            require_string(pin_obj.get("service"), f"{pin_path}.service", ERR_EVIDENCE)
            logical_id = require_string(pin_obj.get("logicalId"), f"{pin_path}.logicalId", ERR_EVIDENCE)
            identity_digest = require_digest(pin_obj.get("identityDigest"), f"{pin_path}.identityDigest", ERR_EVIDENCE)
            host_class = require_string(pin_obj.get("hostClass"), f"{pin_path}.hostClass", ERR_EVIDENCE)
            if host_class not in {"loopback", "private-ip", "synthetic-dns"}:
                fail(ERR_ENDPOINT_NOT_DISPOSABLE, "evidence endpoint pin is not a disposable host class", f"{pin_path}.hostClass")
            if logical_id in logical_ids or identity_digest in identity_digests:
                fail(ERR_EVIDENCE, "evidence endpoint identities are not distinct", pin_path)
            logical_ids.add(logical_id)
            identity_digests.add(identity_digest)

    profile = root["profile"]
    if mode == "real":
        profile_obj = require_object(profile, "$.profile", ERR_EVIDENCE)
        validate_profile_object(profile_obj, "$.profile")
        if not profile_obj["endpointPins"]:
            fail(ERR_MISSING_SERVICE, "real evidence has no endpoint identity pins", "$.profile.endpointPins")
    elif profile is not None:
        profile_obj = require_object(profile, "$.profile", ERR_EVIDENCE)
        validate_profile_object(profile_obj, "$.profile")
        if not profile_obj["endpointPins"]:
            fail(ERR_MISSING_SERVICE, "evidence profile has no endpoint identity pins", "$.profile.endpointPins")

    fixture = require_object(root["fixture"], "$.fixture", ERR_EVIDENCE)
    fixture_allowed = {"manifestDigest", "tenants", "clients", "clockLanes"}
    require_keys(fixture, fixture_allowed - {"clockLanes"}, "$.fixture", ERR_EVIDENCE)
    reject_unknown_keys(fixture, fixture_allowed, "$.fixture", ERR_EVIDENCE)
    require_digest(fixture.get("manifestDigest"), "$.fixture.manifestDigest", ERR_EVIDENCE)
    if sorted(require_array(fixture.get("tenants"), "$.fixture.tenants", ERR_EVIDENCE)) != ["TEAM-ALPHA", "TEAM-BETA"]:
        fail(ERR_EVIDENCE, "evidence fixture tenants mismatch", "$.fixture.tenants")
    if sorted(require_array(fixture.get("clients"), "$.fixture.clients", ERR_EVIDENCE)) != ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"]:
        fail(ERR_EVIDENCE, "evidence fixture clients mismatch", "$.fixture.clients")
    if "clockLanes" in fixture:
        clock_lanes = require_array(fixture.get("clockLanes"), "$.fixture.clockLanes", ERR_EVIDENCE)
        if len(clock_lanes) != len(set(clock_lanes)) or any(not isinstance(lane, str) or not lane for lane in clock_lanes):
            fail(ERR_EVIDENCE, "evidence clock lanes must be unique non-empty strings", "$.fixture.clockLanes")

    execution = require_object(root["execution"], "$.execution", ERR_EVIDENCE)
    execution_allowed = {
        "adapterKind",
        "independentProcesses",
        "actualNetwork",
        "serviceInstances",
        "networkEvents",
        "authoritativeRereads",
        "faultsInjected",
    }
    require_keys(execution, execution_allowed, "$.execution", ERR_EVIDENCE)
    reject_unknown_keys(execution, execution_allowed, "$.execution", ERR_EVIDENCE)
    adapter = require_string(execution.get("adapterKind"), "$.execution.adapterKind", ERR_EVIDENCE)
    if adapter not in {"contract-oracle", "production-adapter", "evidence-review", "simulator", "mock", "in-process"}:
        fail(ERR_EVIDENCE, "execution adapterKind is unknown", "$.execution.adapterKind")
    require_bool(execution.get("independentProcesses"), "$.execution.independentProcesses", ERR_EVIDENCE)
    require_bool(execution.get("actualNetwork"), "$.execution.actualNetwork", ERR_EVIDENCE)
    service_instances = require_array(execution.get("serviceInstances"), "$.execution.serviceInstances", ERR_EVIDENCE)
    network_events = require_array(execution.get("networkEvents"), "$.execution.networkEvents", ERR_EVIDENCE)
    authoritative_rereads = require_array(execution.get("authoritativeRereads"), "$.execution.authoritativeRereads", ERR_EVIDENCE)
    faults_injected = require_array(execution.get("faultsInjected"), "$.execution.faultsInjected", ERR_EVIDENCE)
    if len(faults_injected) != len(set(faults_injected)) or any(not isinstance(fault, str) or not fault for fault in faults_injected):
        fail(ERR_EVIDENCE, "execution fault ids must be unique non-empty strings", "$.execution.faultsInjected")
    for index, instance in enumerate(service_instances):
        instance_path = f"$.execution.serviceInstances[{index}]"
        instance_obj = require_object(instance, instance_path, ERR_EVIDENCE)
        instance_allowed = {"service", "processCount", "independent", "simulated"}
        require_keys(instance_obj, instance_allowed - {"simulated"}, instance_path, ERR_EVIDENCE)
        reject_unknown_keys(instance_obj, instance_allowed, instance_path, ERR_EVIDENCE)
        require_string(instance_obj.get("service"), f"{instance_path}.service", ERR_EVIDENCE)
        require_int(instance_obj.get("processCount"), f"{instance_path}.processCount", 1, ERR_EVIDENCE)
        require_bool(instance_obj.get("independent"), f"{instance_path}.independent", ERR_EVIDENCE)
        if "simulated" in instance_obj:
            require_bool(instance_obj.get("simulated"), f"{instance_path}.simulated", ERR_EVIDENCE)
    for index, event in enumerate(network_events):
        event_path = f"$.execution.networkEvents[{index}]"
        event_obj = require_object(event, event_path, ERR_EVIDENCE)
        event_allowed = {"kind", "digest"}
        require_keys(event_obj, event_allowed, event_path, ERR_EVIDENCE)
        reject_unknown_keys(event_obj, event_allowed, event_path, ERR_EVIDENCE)
        require_string(event_obj.get("kind"), f"{event_path}.kind", ERR_EVIDENCE)
        require_digest(event_obj.get("digest"), f"{event_path}.digest", ERR_EVIDENCE)
    for index, reread in enumerate(authoritative_rereads):
        reread_path = f"$.execution.authoritativeRereads[{index}]"
        reread_obj = require_object(reread, reread_path, ERR_EVIDENCE)
        reread_allowed = {"subjectDigest", "freshConnection"}
        require_keys(reread_obj, reread_allowed, reread_path, ERR_EVIDENCE)
        reject_unknown_keys(reread_obj, reread_allowed, reread_path, ERR_EVIDENCE)
        require_digest(reread_obj.get("subjectDigest"), f"{reread_path}.subjectDigest", ERR_EVIDENCE)
        require_bool(reread_obj.get("freshConnection"), f"{reread_path}.freshConnection", ERR_EVIDENCE)

    if mode == "real":
        if adapter != "production-adapter":
            fail(ERR_SIMULATED_REAL_MODE, "real mode requires production-adapter evidence", "$.execution.adapterKind")
        if execution.get("independentProcesses") is not True:
            fail(ERR_SIMULATED_REAL_MODE, "real mode lacks independent process evidence", "$.execution.independentProcesses")
        if execution.get("actualNetwork") is not True:
            fail(ERR_SIMULATED_REAL_MODE, "real mode lacks actual network event evidence", "$.execution.actualNetwork")
        if not service_instances or not network_events or not authoritative_rereads:
            fail(ERR_SIMULATED_REAL_MODE, "real mode lacks process, network, or authoritative-reread evidence", "$.execution")
        for index, instance in enumerate(service_instances):
            if instance.get("independent") is not True:
                fail(ERR_SIMULATED_REAL_MODE, "service instance is not independently evidenced", f"$.execution.serviceInstances[{index}].independent")
            if instance.get("simulated") is True:
                fail(ERR_SIMULATED_REAL_MODE, "simulated service instance is not real-mode evidence", f"$.execution.serviceInstances[{index}].simulated")
        for index, reread in enumerate(authoritative_rereads):
            if reread.get("freshConnection") is not True:
                fail(ERR_SIMULATED_REAL_MODE, "authoritative reread did not use a fresh connection", f"$.execution.authoritativeRereads[{index}].freshConnection")
    elif mode == "contract" and adapter != "contract-oracle":
        fail(ERR_EVIDENCE, "contract mode requires contract-oracle evidence", "$.execution.adapterKind")
    elif mode == "evidence" and adapter != "evidence-review":
        fail(ERR_EVIDENCE, "evidence mode requires evidence-review execution evidence", "$.execution.adapterKind")

    outcome_vocabulary = set(SERVICE_OUTCOMES + LOCAL_OUTCOMES + ORACLE_OUTCOMES)
    cases = require_array(root["cases"], "$.cases", ERR_EVIDENCE)
    if not cases:
        fail(ERR_ZERO_CASES, "run evidence contains zero cases", "$.cases")
    case_ids = set()
    status_counts = {"passed": 0, "failed": 0, "indeterminate": 0, "incomplete": 0, "refused": 0, "blocked": 0}
    for index, case in enumerate(cases):
        case_path = f"$.cases[{index}]"
        case_obj = require_object(case, case_path, ERR_EVIDENCE)
        case_allowed = {
            "caseId",
            "expectedOutcome",
            "actualOutcome",
            "status",
            "assertions",
            "beforeStateDigest",
            "afterStateDigest",
            "durableEffectCount",
            "faults",
            "evidenceRefs",
        }
        require_keys(case_obj, case_allowed, case_path, ERR_EVIDENCE)
        reject_unknown_keys(case_obj, case_allowed, case_path, ERR_EVIDENCE)
        case_id = require_string(case_obj.get("caseId"), f"{case_path}.caseId", ERR_EVIDENCE)
        if len(case_id) > 128:
            fail(ERR_EVIDENCE, "evidence case id exceeds the schema length bound", f"{case_path}.caseId")
        if not CASE_ID_RE.fullmatch(case_id):
            fail(ERR_EVIDENCE, "evidence case id does not match the registered M7Q format", f"{case_path}.caseId")
        if case_id in case_ids:
            fail(ERR_EVIDENCE, "duplicate case id in run evidence", f"{case_path}.caseId")
        case_ids.add(case_id)
        expected_outcome = require_string(case_obj.get("expectedOutcome"), f"{case_path}.expectedOutcome", ERR_EVIDENCE)
        actual_outcome = require_string(case_obj.get("actualOutcome"), f"{case_path}.actualOutcome", ERR_EVIDENCE)
        if expected_outcome not in outcome_vocabulary or actual_outcome not in outcome_vocabulary:
            fail(ERR_EVIDENCE, "case outcome is not in the frozen vocabulary", case_path)
        status = require_string(case_obj.get("status"), f"{case_path}.status", ERR_EVIDENCE)
        if status not in status_counts:
            fail(ERR_EVIDENCE, "case status is unknown", f"{case_path}.status")
        status_counts[status] += 1
        assertions = require_array(case_obj.get("assertions"), f"{case_path}.assertions", ERR_EVIDENCE)
        if not assertions:
            fail(ERR_EVIDENCE, "case evidence contains zero assertions", f"{case_path}.assertions")
        assertion_ids: set[str] = set()
        for assertion_index, assertion in enumerate(assertions):
            assertion_path = f"{case_path}.assertions[{assertion_index}]"
            assertion_obj = require_object(assertion, assertion_path, ERR_EVIDENCE)
            assertion_allowed = {"id", "result", "detailDigest"}
            require_keys(assertion_obj, assertion_allowed, assertion_path, ERR_EVIDENCE)
            reject_unknown_keys(assertion_obj, assertion_allowed, assertion_path, ERR_EVIDENCE)
            assertion_id = require_string(assertion_obj.get("id"), f"{assertion_path}.id", ERR_EVIDENCE)
            if assertion_id in assertion_ids:
                fail(ERR_EVIDENCE, "duplicate assertion id in case evidence", f"{assertion_path}.id")
            assertion_ids.add(assertion_id)
            if assertion_obj.get("result") not in {"passed", "failed", "not-evaluated"}:
                fail(ERR_EVIDENCE, "assertion result is unknown", f"{assertion_path}.result")
            require_digest(assertion_obj.get("detailDigest"), f"{assertion_path}.detailDigest", ERR_EVIDENCE)
        require_digest(case_obj.get("beforeStateDigest"), f"{case_path}.beforeStateDigest", ERR_EVIDENCE)
        require_digest(case_obj.get("afterStateDigest"), f"{case_path}.afterStateDigest", ERR_EVIDENCE)
        require_int(case_obj.get("durableEffectCount"), f"{case_path}.durableEffectCount", 0, ERR_EVIDENCE)
        faults = require_array(case_obj.get("faults"), f"{case_path}.faults", ERR_EVIDENCE)
        if len(faults) != len(set(faults)) or any(not isinstance(fault, str) or not fault for fault in faults):
            fail(ERR_EVIDENCE, "case faults must be unique non-empty strings", f"{case_path}.faults")
        evidence_refs = require_array(case_obj.get("evidenceRefs"), f"{case_path}.evidenceRefs", ERR_EVIDENCE)
        for ref_index, evidence_ref in enumerate(evidence_refs):
            ref_path = f"{case_path}.evidenceRefs[{ref_index}]"
            ref_obj = require_object(evidence_ref, ref_path, ERR_EVIDENCE)
            ref_allowed = {"kind", "digest"}
            require_keys(ref_obj, ref_allowed, ref_path, ERR_EVIDENCE)
            reject_unknown_keys(ref_obj, ref_allowed, ref_path, ERR_EVIDENCE)
            require_string(ref_obj.get("kind"), f"{ref_path}.kind", ERR_EVIDENCE)
            require_digest(ref_obj.get("digest"), f"{ref_path}.digest", ERR_EVIDENCE)
        if require_pass:
            if status != "passed":
                fail(ERR_EVIDENCE, "qualification evidence contains a non-passing case", f"{case_path}.status")
            if actual_outcome != expected_outcome:
                fail(ERR_EVIDENCE, "actual outcome does not match the frozen expected outcome", f"{case_path}.actualOutcome")
            for assertion_index, assertion in enumerate(assertions):
                if assertion.get("result") != "passed":
                    fail(ERR_EVIDENCE, "qualification evidence contains a non-passing assertion", f"{case_path}.assertions[{assertion_index}].result")

    if expected_case_ids is not None and case_ids != expected_case_ids:
        fail(ERR_EVIDENCE, "run evidence cases do not exactly match the immutable candidate case manifest", "$.cases")

    summary = require_object(root["summary"], "$.summary", ERR_EVIDENCE)
    summary_allowed = {"caseCount", "passed", "failed", "indeterminate", "incomplete", "refused", "blocked", "unexpectedCount"}
    require_keys(summary, summary_allowed, "$.summary", ERR_EVIDENCE)
    reject_unknown_keys(summary, summary_allowed, "$.summary", ERR_EVIDENCE)
    case_count = require_int(summary.get("caseCount"), "$.summary.caseCount", 0, ERR_EVIDENCE)
    if case_count == 0 or case_count != len(cases):
        fail(ERR_ZERO_CASES, "summary case count is zero or does not match the evidence cases", "$.summary.caseCount")
    for status, count in status_counts.items():
        if require_int(summary.get(status), f"$.summary.{status}", 0, ERR_EVIDENCE) != count:
            fail(ERR_EVIDENCE, "summary status count does not match case evidence", f"$.summary.{status}")
    if sum(status_counts.values()) != case_count:
        fail(ERR_EVIDENCE, "summary status counts do not add up to the case count", "$.summary")
    if require_int(summary.get("unexpectedCount"), "$.summary.unexpectedCount", 0, ERR_EVIDENCE) != 0 and require_pass:
        fail(ERR_EVIDENCE, "qualification evidence contains unexpected outcomes", "$.summary.unexpectedCount")

    redaction = require_object(root["redaction"], "$.redaction", ERR_EVIDENCE)
    redaction_allowed = {"scanner", "secretsFound", "omittedFields"}
    require_keys(redaction, redaction_allowed, "$.redaction", ERR_EVIDENCE)
    reject_unknown_keys(redaction, redaction_allowed, "$.redaction", ERR_EVIDENCE)
    if redaction.get("scanner") != SECRET_SCANNER:
        fail(ERR_EVIDENCE, "evidence was not scanned by the pinned redaction scanner", "$.redaction.scanner")
    if redaction.get("secretsFound") is not False:
        fail(ERR_SECRET_IN_OUTPUT, "evidence redaction scan did not complete cleanly", "$.redaction.secretsFound")
    omitted_fields = require_array(redaction.get("omittedFields"), "$.redaction.omittedFields", ERR_EVIDENCE)
    if len(omitted_fields) != len(set(omitted_fields)) or any(not isinstance(field, str) or not field for field in omitted_fields):
        fail(ERR_EVIDENCE, "redaction omitted fields must be unique non-empty strings", "$.redaction.omittedFields")
    return root

def minimal_valid_evidence(mode: str = "contract") -> dict[str, Any]:
    """Return deterministic minimal valid evidence used by contract oracle tests."""
    digest_a = "sha384:" + "a" * 96
    digest_b = "sha384:" + "b" * 96
    digest_c = "sha384:" + "c" * 96
    adapter = {"contract": "contract-oracle", "real": "production-adapter", "evidence": "evidence-review"}[mode]
    suite = {"contract": "fixtures", "real": "store", "evidence": "audit-m6"}[mode]
    execution: dict[str, Any] = {
        "adapterKind": adapter,
        "independentProcesses": mode == "real",
        "actualNetwork": mode == "real",
        "serviceInstances": [],
        "networkEvents": [],
        "authoritativeRereads": [],
        "faultsInjected": [],
    }
    if mode == "real":
        execution["serviceInstances"] = [{"service": "hostedService", "processCount": 1, "independent": True}]
        execution["networkEvents"] = [{"kind": "tls-1.3-exchange", "digest": digest_b}]
        execution["authoritativeRereads"] = [{"subjectDigest": digest_c, "freshConnection": True}]
    profile = None
    if mode == "real":
        profile = {
            "profileDigest": digest_a,
            "environment": DISPOSABLE_ENVIRONMENT,
            "endpointPins": [
                {"service": "hostedService", "logicalId": "SVC-HOSTED-01", "identityDigest": digest_b, "hostClass": "synthetic-dns"},
            ],
        }
    return {
        "schema": EVIDENCE_SCHEMA,
        "runId": f"contract-oracle-{mode}",
        "suite": suite,
        "mode": mode,
        "task": SUITE_OWNERS[suite],
        "generatedAtMs": 1_800_000_000_000,
        "candidate": {
            "sourceRevision": "0" * 40,
            "sourceDirty": False,
            "inputDigest": digest_a,
            "configurationDigest": digest_b,
        },
        "profile": profile,
        "fixture": {
            "manifestDigest": digest_c,
            "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
            "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
        },
        "execution": execution,
        "summary": {
            "caseCount": 1,
            "passed": 1,
            "failed": 0,
            "indeterminate": 0,
            "incomplete": 0,
            "refused": 0,
            "blocked": 0,
            "unexpectedCount": 0,
        },
        "cases": [
            {
                "caseId": "M7Q-FIX-001",
                "expectedOutcome": "oracle-passed",
                "actualOutcome": "oracle-passed",
                "status": "passed",
                "assertions": [{"id": "minimal", "result": "passed", "detailDigest": digest_a}],
                "beforeStateDigest": digest_b,
                "afterStateDigest": digest_b,
                "durableEffectCount": 0,
                "faults": [],
                "evidenceRefs": [{"kind": "case-manifest", "digest": digest_c}],
            }
        ],
        "redaction": {
            "scanner": SECRET_SCANNER,
            "secretsFound": False,
            "omittedFields": [],
        },
    }


def valid_profile_template() -> dict[str, Any]:
    def endpoint_digest(label: str) -> str:
        return "sha384:" + hashlib.sha384(f"m7q-endpoint/{label}".encode("utf-8")).hexdigest()

    return {
        "schema": PROFILE_SCHEMA,
        "environment": DISPOSABLE_ENVIRONMENT,
        "production": False,
        "externalRoute": "none",
        "destructionAuthorized": True,
        "authorizationRef": "authzref://m7q/disposable-environment-owner",
        "services": {
            "hostedService": {
                "logicalId": "SVC-HOSTED-01",
                "endpoint": "https://m7q-service.test:4443",
                "identityDigest": endpoint_digest("hosted-service"),
                "credentialRef": "secretref://m7q/hosted-service/client",
            },
            "postgres": {
                "logicalId": "STORE-PG-01",
                "endpoint": "postgresql://m7q-postgres.test:5432/m7q_qualification",
                "identityDigest": endpoint_digest("postgres"),
                "credentialRef": "secretref://m7q/postgres/service",
            },
            "backupCustody": {
                "logicalId": "BACKUP-CUSTODY-01",
                "endpoint": "https://m7q-backup.test:4443",
                "identityDigest": endpoint_digest("backup-custody"),
                "credentialRef": "secretref://m7q/backup/custody",
            },
            "telemetry": {
                "logicalId": "TELEMETRY-01",
                "endpoint": "https://m7q-telemetry.test:4443",
                "identityDigest": endpoint_digest("telemetry"),
                "credentialRef": "secretref://m7q/telemetry/writer",
            },
            "witnessOperators": [
                {
                    "logicalId": f"WITNESS-OP-0{index}",
                    "endpoint": f"https://m7q-witness-{index}.test:4443",
                    "identityDigest": endpoint_digest(f"witness-{index}"),
                    "credentialRef": f"secretref://m7q/witness/op-0{index}",
                }
                for index in range(1, 5)
            ],
        },
        "fixtureIds": {
            "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
            "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
            "repositories": ["REPO-ALPHA", "REPO-BETA"],
            "targets": ["TARGET-ALPHA", "TARGET-BETA"],
        },
        "runners": {
            "linux": "scripts/m7-offline.py",
            "windows": "scripts/m7-offline.py",
        },
        "credentialRefs": {
            "CLIENT-A1": "secretref://m7q/clients/a1",
            "CLIENT-A2": "secretref://m7q/clients/a2",
            "CLIENT-B1": "secretref://m7q/clients/b1",
            "CLIENT-B2": "secretref://m7q/clients/b2",
            "hostedService": "secretref://m7q/hosted-service/client",
            "postgres": "secretref://m7q/postgres/service",
            "backupCustody": "secretref://m7q/backup/custody",
            "telemetry": "secretref://m7q/telemetry/writer",
        },
    }


def _case_assertion_ids(case: dict[str, Any]) -> list[str]:
    return [assertion["id"] for assertion in case["assertions"]]


def oracle_topology(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    tenants = manifest["tenants"]
    if len(tenants) != 2 or any(len(tenant["clients"]) != 2 for tenant in tenants):
        fail(ERR_MANIFEST, "topology oracle lost the two-tenant/two-client boundary", "$.tenants")
    return _case_assertion_ids(case)


def oracle_clocks_revocations(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    return _case_assertion_ids(case)


def oracle_capacity_edges(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    return _case_assertion_ids(case)


def oracle_workload_backend(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    return _case_assertion_ids(case)


def oracle_faults_outcomes(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    for outcome in manifest["outcomeVocabulary"]["service"]:
        validate_outcome_token(outcome, "$.outcomeVocabulary.service[]")
    return _case_assertion_ids(case)


def _expect_validation_failure(code: str, fn: Any, *args: Any) -> None:
    try:
        fn(*args)
    except HarnessFailure as error:
        if error.code != code:
            fail(ERR_MANIFEST, f"negative oracle raised {error.code}, expected {code}", "$")
        return
    fail(ERR_MANIFEST, f"negative oracle did not raise expected {code}", "$")


def oracle_profile_safety(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    profile = valid_profile_template()
    validate_test_profile(profile, manifest)

    production = copy.deepcopy(profile)
    production["production"] = True
    _expect_validation_failure(ERR_PRODUCTION_TARGET, validate_test_profile, production, manifest)

    public_endpoint = copy.deepcopy(profile)
    public_endpoint["services"]["hostedService"]["endpoint"] = "https://203.0.113.10:443"
    _expect_validation_failure(ERR_ENDPOINT_NOT_DISPOSABLE, validate_test_profile, public_endpoint, manifest)

    missing = copy.deepcopy(profile)
    del missing["services"]["postgres"]
    _expect_validation_failure(ERR_MISSING_SERVICE, validate_test_profile, missing, manifest)

    embedded_secret = copy.deepcopy(profile)
    embedded_secret["services"]["hostedService"]["endpoint"] = "https://user:password@m7q-service.test:4443"
    _expect_validation_failure(ERR_SECRET_IN_OUTPUT, validate_test_profile, embedded_secret, manifest)
    return _case_assertion_ids(case)


def oracle_evidence_safety(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_run_evidence(minimal_valid_evidence("contract"), expected_mode="contract", expected_suite="fixtures")
    validate_run_evidence(minimal_valid_evidence("real"), expected_mode="real", expected_suite="store")

    simulated = minimal_valid_evidence("real")
    simulated["execution"]["adapterKind"] = "simulator"
    _expect_validation_failure(ERR_SIMULATED_REAL_MODE, validate_run_evidence, simulated)

    zero_cases = minimal_valid_evidence("contract")
    zero_cases["cases"] = []
    zero_cases["summary"]["caseCount"] = 0
    _expect_validation_failure(ERR_ZERO_CASES, validate_run_evidence, zero_cases)

    secret_evidence = minimal_valid_evidence("contract")
    secret_evidence["cases"][0]["evidenceRefs"].append({"kind": "leak", "token": "abcdef" + "0123456789"})
    _expect_validation_failure(ERR_SECRET_IN_OUTPUT, validate_run_evidence, secret_evidence)
    return _case_assertion_ids(case)


def oracle_artifact_coherence(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    schema_doc = load_json_file(EVIDENCE_SCHEMA_PATH, ERR_SCHEMA)
    validate_evidence_schema_document(schema_doc)
    for key, relative in (
        ("manifest", MANIFEST_PATH),
        ("evidenceSchema", EVIDENCE_SCHEMA_PATH),
        ("documentation", SERVICE_CONTRACT_PATH),
        ("tests", REPO / "docs" / "m7" / "test_m7_qualify.py"),
    ):
        if not relative.is_file():
            fail(ERR_PREREQUISITE, "harness artifact is missing", f"$.harness.{key}")
    return _case_assertion_ids(case)


def _load_signal_contract_validator() -> Any:
    if not OPERATIONS_ORACLE_PATH.is_file():
        fail(ERR_PREREQUISITE, "M7-1.6 operations contract oracle is missing", "$.harness.operationsOracle")
    spec = importlib.util.spec_from_file_location("m7_operations_contract", OPERATIONS_ORACLE_PATH)
    if spec is None or spec.loader is None:
        fail(ERR_PREREQUISITE, "M7-1.6 operations contract oracle cannot be loaded", "$.harness.operationsOracle")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        fail(ERR_PREREQUISITE, f"M7-1.6 operations contract oracle load failed: {error.__class__.__name__}", "$.harness.operationsOracle")
    validator = getattr(module, "validate_signal_case", None)
    if not callable(validator):
        fail(ERR_PREREQUISITE, "M7-1.6 operations contract validator entry point is missing", "$.harness.operationsOracle")
    return validator


def oracle_signals_contract(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    if not OPERATIONS_CONTRACT_PATH.is_file():
        fail(ERR_PREREQUISITE, "M7-1.6 operations contract is missing", "$.harness.operationsContract")
    validator = _load_signal_contract_validator()
    errors = validator(case["caseId"])
    if errors:
        detail = "; ".join(str(error) for error in errors[:8])
        fail(ERR_PREREQUISITE, f"M7-1.6 operations contract oracle failed: {detail}", f"$.cases.{case['caseId']}")
    return _case_assertion_ids(case)


def oracle_terms_contract(manifest: dict[str, Any], case: dict[str, Any]) -> list[str]:
    validate_case_manifest(manifest)
    identity = manifest["fixtureIdentity"]
    if not identity["syntheticOnly"] or identity["externalAdmission"] != "closed-pending-g1-g2-g3":
        fail(ERR_MANIFEST, "terms oracle lost the synthetic closed-external boundary", "$.fixtureIdentity")
    required_assertions = {
        "M7Q-TERMS-001": {"distinct-custodians", "external-boundary-closed", "exact-scope-revision"},
        "M7Q-TERMS-002": {"three-role-separation", "tenant-acknowledgement", "g2-and-rollout-separate"},
        "M7Q-TERMS-003": {"whole-interval-rule", "revoked-signer-denied", "unknown-time-denied"},
    }
    required = required_assertions.get(case["caseId"])
    if required is None or set(_case_assertion_ids(case)) != required:
        fail(ERR_MANIFEST, "terms case assertions drifted from the frozen G1 boundary matrix", f"$.cases.{case['caseId']}")
    if case["mutationBudget"] == "" or "zero" not in case["mutationBudget"]:
        fail(ERR_MANIFEST, "terms contract case does not pin a zero-mutation boundary", f"$.cases.{case['caseId']}")
    return _case_assertion_ids(case)


CONTRACT_ORACLES = {
    "M7Q-FIX-001": oracle_topology,
    "M7Q-FIX-002": oracle_clocks_revocations,
    "M7Q-FIX-003": oracle_capacity_edges,
    "M7Q-FIX-004": oracle_workload_backend,
    "M7Q-FIX-005": oracle_faults_outcomes,
    "M7Q-FIX-006": oracle_profile_safety,
    "M7Q-FIX-007": oracle_evidence_safety,
    "M7Q-FIX-008": oracle_artifact_coherence,
}
for _signal_index in range(1, 9):
    CONTRACT_ORACLES[f"M7Q-SIG-{_signal_index:03d}"] = oracle_signals_contract
for _terms_index in range(1, 4):
    CONTRACT_ORACLES[f"M7Q-TERMS-{_terms_index:03d}"] = oracle_terms_contract


def validate_suite_evidence_refs(suite: str, evidence: dict[str, Any]) -> None:
    """Require suite-specific durable artifact references in evidence mode."""
    required = EVIDENCE_SUITE_REQUIRED_REFS.get(suite, set())
    if not required:
        return
    present = {
        ref["kind"]
        for case in evidence["cases"]
        for ref in case["evidenceRefs"]
    }
    missing = sorted(required - present)
    if missing:
        fail(ERR_EVIDENCE, f"evidence lane omits required durable artifact references: {', '.join(missing)}", "$.cases.evidenceRefs")


def validate_evidence_matches_cases(evidence: dict[str, Any], cases: list[dict[str, Any]]) -> None:
    """Bind run evidence to the immutable expected outcomes and assertions."""
    expected_by_id = {case["caseId"]: case for case in cases}
    for evidence_case in evidence["cases"]:
        case_id = evidence_case["caseId"]
        manifest_case = expected_by_id.get(case_id)
        if manifest_case is None:
            fail(ERR_EVIDENCE, "run evidence case is not in the immutable candidate case manifest", f"$.cases.{case_id}")
        if evidence_case["expectedOutcome"] != manifest_case["expectedOutcome"]:
            fail(ERR_EVIDENCE, "run evidence redefines the frozen expected outcome", f"$.cases.{case_id}.expectedOutcome")
        evidence_assertion_ids = [assertion["id"] for assertion in evidence_case["assertions"]]
        manifest_assertion_ids = [assertion["id"] for assertion in manifest_case["assertions"]]
        if evidence_assertion_ids != manifest_assertion_ids:
            fail(ERR_EVIDENCE, "run evidence assertions do not exactly match the frozen case assertions", f"$.cases.{case_id}.assertions")


def select_cases(manifest: dict[str, Any], suite: str, mode: str) -> list[dict[str, Any]]:
    return [case for case in manifest["cases"] if case["suite"] == suite and case["mode"] == mode]


def host_native_lane() -> str:
    if os.name == "nt":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    fail(ERR_PREREQUISITE, "native qualification requires a native Linux or native Windows host", "$.harness.nativeRunner")


def select_native_cases_for_host(cases: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    lane = host_native_lane()
    prefix = f"M7Q-NATIVE-{lane.upper()}-"
    selected = [case for case in cases if case["caseId"].startswith(prefix)]
    if not selected:
        fail(ERR_ZERO_CASES, f"native suite has zero registered {lane} cases", "$.cases")
    if len(selected) != len(cases):
        non_host = [case["caseId"] for case in cases if not case["caseId"].startswith(prefix)]
        if any(not case_id.startswith("M7Q-NATIVE-") for case_id in non_host):
            fail(ERR_MANIFEST, "native suite contains a case outside the lane namespace", "$.cases")
    return lane, selected


def run_contract_cases(manifest: dict[str, Any], cases: list[dict[str, Any]]) -> tuple[list[str], int]:
    executed: list[str] = []
    assertion_count = 0
    for case in cases:
        oracle = CONTRACT_ORACLES.get(case["caseId"])
        if oracle is None:
            fail(ERR_PREREQUISITE, "no registered contract oracle exists for selected case", f"$.cases.{case['caseId']}")
        assertions = oracle(manifest, case)
        if len(assertions) != len(case["assertions"]):
            fail(ERR_EVIDENCE, "contract oracle did not evaluate every pinned assertion", f"$.cases.{case['caseId']}")
        executed.append(case["caseId"])
        assertion_count += len(assertions)
    return executed, assertion_count


def validate_native_source_provenance(summary: dict[str, Any]) -> dict[str, Any]:
    """Require native evidence to be bound to the exact clean checked-out source."""
    source_value = summary.get("source")
    if not isinstance(source_value, dict):
        fail(ERR_EVIDENCE, "native rehearsal result has no source provenance object", "$.source")
    source = source_value
    allowed = {
        "capturedAtMs",
        "gitRevision",
        "gitTree",
        "gitBranch",
        "gitDetachedHead",
        "gitDirty",
        "gitStatusEntryCount",
        "gitStatusSha384",
        "cargoLockSha384",
        "rustToolchainTomlSha384",
        "nativeRehearsalSha384",
        "offlineRunnerSha384",
    }
    require_exact_keys(source, allowed, "$.source", ERR_EVIDENCE)
    require_int(source.get("capturedAtMs"), "$.source.capturedAtMs", 0, ERR_EVIDENCE)
    revision = require_string(source.get("gitRevision"), "$.source.gitRevision", ERR_EVIDENCE)
    tree = require_string(source.get("gitTree"), "$.source.gitTree", ERR_EVIDENCE)
    if not GIT_REVISION_RE.fullmatch(revision):
        fail(ERR_EVIDENCE, "native source revision must be exact lowercase git hex", "$.source.gitRevision")
    if not GIT_REVISION_RE.fullmatch(tree):
        fail(ERR_EVIDENCE, "native source tree must be exact lowercase git hex", "$.source.gitTree")
    branch = source.get("gitBranch")
    detached = require_bool(source.get("gitDetachedHead"), "$.source.gitDetachedHead", ERR_EVIDENCE)
    if detached:
        if branch is not None:
            fail(ERR_EVIDENCE, "detached native source provenance must not name a branch", "$.source.gitBranch")
    elif not isinstance(branch, str) or not branch:
        fail(ERR_EVIDENCE, "native source provenance must name the checked-out branch", "$.source.gitBranch")
    if require_bool(source.get("gitDirty"), "$.source.gitDirty", ERR_EVIDENCE) is not False:
        fail(ERR_EVIDENCE, "native rehearsal source was not a clean git worktree", "$.source.gitDirty")
    if require_int(source.get("gitStatusEntryCount"), "$.source.gitStatusEntryCount", 0, ERR_EVIDENCE) != 0:
        fail(ERR_EVIDENCE, "native rehearsal source recorded uncommitted files", "$.source.gitStatusEntryCount")
    status_digest = require_digest(source.get("gitStatusSha384"), "$.source.gitStatusSha384", ERR_EVIDENCE)
    if status_digest != sha384_bytes(b""):
        fail(ERR_EVIDENCE, "native rehearsal source status digest is not the clean-empty digest", "$.source.gitStatusSha384")

    current_revision = current_git_text(["rev-parse", "HEAD"], "$.source.gitRevision")
    current_tree = current_git_text(["rev-parse", "HEAD^{tree}"], "$.source.gitTree")
    if revision != current_revision:
        fail(ERR_EVIDENCE, "native rehearsal source revision does not match the checked-out HEAD", "$.source.gitRevision")
    if tree != current_tree:
        fail(ERR_EVIDENCE, "native rehearsal source tree does not match the checked-out HEAD tree", "$.source.gitTree")
    for key, source_path in (
        ("cargoLockSha384", REPO / "Cargo.lock"),
        ("rustToolchainTomlSha384", REPO / "rust-toolchain.toml"),
        ("nativeRehearsalSha384", REPO / "scripts" / "m7-native-rehearsal.py"),
        ("offlineRunnerSha384", REPO / "scripts" / "m7-offline.py"),
    ):
        recorded = require_digest(source.get(key), f"$.source.{key}", ERR_EVIDENCE)
        if recorded != sha384_file(source_path):
            fail(ERR_EVIDENCE, "native rehearsal source digest does not match the checked-out input", f"$.source.{key}")
    return source


def run_native_cases(
    cases: list[dict[str, Any]],
    *,
    output_root: Path | None = None,
    run_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str], int]:
    """Execute the host-lane M7-3.5 native offline rehearsal adapter."""
    if not NATIVE_REHEARSAL_PATH.is_file():
        fail(ERR_PREREQUISITE, "native rehearsal runner is missing", "$.harness.nativeRunner")
    lane = host_native_lane()
    prefix = f"M7Q-NATIVE-{lane.upper()}-"
    if any(not case["caseId"].startswith(prefix) for case in cases):
        fail(ERR_MANIFEST, "native runner received cases outside the host lane", "$.cases")
    run_id = run_id or f"native-{int(time.time() * 1000)}"
    output_root = output_root or REPO / "target" / "m7-native-rehearsal"
    command = [
        sys.executable,
        str(NATIVE_REHEARSAL_PATH),
        "--output-dir",
        str(output_root),
        "--run-id",
        run_id,
        "--lane",
        lane,
        "--json",
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=REPO,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=3600,
        )
    except subprocess.TimeoutExpired:
        fail(ERR_PREREQUISITE, f"native {lane} rehearsal exceeded the one-hour harness budget", "$.harness.nativeRunner")
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / f"{run_id}.stdout").write_bytes(completed.stdout)
    (output_root / f"{run_id}.stderr").write_bytes(completed.stderr)
    try:
        summary = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(ERR_EVIDENCE, f"native rehearsal summary is not JSON: {error}", "$.harness.nativeRunner")
    if not isinstance(summary, dict) or summary.get("schema") != "pqvcs/m7-native-rehearsal/v1":
        fail(ERR_EVIDENCE, "native rehearsal result schema mismatch", "$.harness.nativeRunner")
    if completed.returncode != 0 or summary.get("ok") is not True or summary.get("status") != "passed":
        detail = ""
        if isinstance(summary.get("error"), dict):
            detail = str(summary["error"].get("message", ""))
        if not detail:
            detail = completed.stderr.decode("utf-8", "replace")[-800:] or completed.stdout.decode("utf-8", "replace")[-800:]
        fail(ERR_EVIDENCE, f"native {lane} rehearsal failed: {detail}", "$.harness.nativeRunner")
    if summary.get("lane") != lane or summary.get("hostLane") != lane:
        fail(ERR_EVIDENCE, "native rehearsal lane does not match the host lane", "$.harness.nativeRunner")
    expected_backend = "linux-unshare-user-net" if lane == "linux" else "windows-appcontainer"
    if summary.get("backend") != expected_backend:
        fail(ERR_EVIDENCE, f"native {lane} rehearsal did not use the {expected_backend} lane", "$.harness.nativeRunner")
    if summary.get("syntheticOnly") is not True or summary.get("externalTenantData") is not False or summary.get("g2ApprovalClaimed") is not False:
        fail(ERR_PRODUCTION_TARGET, "native rehearsal crossed the synthetic local-only boundary", "$.harness.nativeRunner")
    source = validate_native_source_provenance(summary)

    payload_cases = summary.get("cases")
    if not isinstance(payload_cases, list):
        fail(ERR_EVIDENCE, "native rehearsal result has no case array", "$.cases")
    expected_ids = [case["caseId"] for case in cases]
    actual_ids = [case.get("caseId") for case in payload_cases if isinstance(case, dict)]
    if actual_ids != expected_ids:
        fail(ERR_EVIDENCE, "native rehearsal cases do not exactly match the immutable host-lane manifest selection", "$.cases")
    assertion_count = 0
    for expected, actual in zip(cases, payload_cases):
        case_id = expected["caseId"]
        if actual.get("status") != "passed":
            fail(ERR_EVIDENCE, "native rehearsal contains a non-passing case", f"$.cases.{case_id}")
        actual_assertions = actual.get("assertions")
        if not isinstance(actual_assertions, list):
            fail(ERR_EVIDENCE, "native rehearsal case has no assertion array", f"$.cases.{case_id}")
        expected_assertion_ids = [assertion["id"] for assertion in expected["assertions"]]
        actual_assertion_ids = [assertion.get("id") for assertion in actual_assertions if isinstance(assertion, dict)]
        if actual_assertion_ids != expected_assertion_ids:
            fail(ERR_EVIDENCE, "native rehearsal assertions do not exactly match the frozen case assertions", f"$.cases.{case_id}.assertions")
        if any(not isinstance(assertion, dict) or assertion.get("result") != "passed" for assertion in actual_assertions):
            fail(ERR_EVIDENCE, "native rehearsal contains a non-passing assertion", f"$.cases.{case_id}.assertions")
        assertion_count += len(actual_assertions)

    run_dir = Path(summary.get("runDirectory", output_root / run_id))
    summary_path = run_dir / "native-summary.json"
    if not summary_path.is_file():
        fail(ERR_EVIDENCE, "native rehearsal summary artifact is missing", "$.harness.nativeRunner")
    scan_for_secrets(summary, "$")
    digest = sha384_json({"kind": "native-local-offline-rehearsal", "backend": summary.get("backend"), "lane": lane, "platform": summary.get("platform")})
    endpoint = "sha384:" + hashlib.sha384(f"native-offline-loopback-{lane}".encode("utf-8")).hexdigest()
    profile_summary = {
        "environment": DISPOSABLE_ENVIRONMENT,
        "endpointPins": [{"service": "offlineRunner", "logicalId": "SVC-HOSTED-01", "identityDigest": endpoint, "hostClass": "loopback"}],
        "profileDigest": digest,
    }
    evidence_summary = {
        "caseCount": len(actual_ids),
        "evidenceDigest": sha384_file(summary_path),
        "nativeSummaryDigest": sha384_file(summary_path),
        "nativeLane": lane,
        "offlineBackend": summary.get("backend"),
        "nativeSourceRevision": source["gitRevision"],
        "nativeSourceTree": source["gitTree"],
    }
    return profile_summary, evidence_summary, actual_ids, assertion_count

def _load_profile_for_real_mode(args: argparse.Namespace, manifest: dict[str, Any]) -> dict[str, Any]:
    profile_path_text = args.profile or os.environ.get("ORD_M7_TEST_PROFILE", "")
    if not profile_path_text:
        fail(ERR_PREREQUISITE, "real mode requires ORD_M7_TEST_PROFILE or --profile", "$.profile")
    profile_path = Path(profile_path_text)
    profile = load_json_file(profile_path, ERR_PROFILE)
    return validate_test_profile(profile, manifest)


def execute_qualification(args: argparse.Namespace) -> dict[str, Any]:
    manifest_path = Path(args.case_manifest) if args.case_manifest else MANIFEST_PATH
    schema_path = Path(args.evidence_schema) if args.evidence_schema else EVIDENCE_SCHEMA_PATH
    manifest = validate_case_manifest(load_json_file(manifest_path, ERR_MANIFEST), str(manifest_path))
    validate_evidence_schema_document(load_json_file(schema_path, ERR_SCHEMA))

    suite = args.suite
    mode = args.mode
    manifest_digest = sha384_file(manifest_path)
    operations_contract_digest = None
    incident_contract_digest = None
    if suite == "signals" and not args.case_manifest:
        operations_contract = load_json_file(OPERATIONS_CONTRACT_PATH, ERR_MANIFEST)
        scan_for_secrets(operations_contract, "$")
        signal_cases = operations_contract.get("qualificationCases") if isinstance(operations_contract, dict) else None
        if not isinstance(signal_cases, list):
            fail(ERR_MANIFEST, "M7-1.6 operations contract has no qualification case array", "$.qualificationCases")
        merged_manifest = copy.deepcopy(manifest)
        merged_manifest["cases"] = copy.deepcopy(manifest["cases"]) + copy.deepcopy(signal_cases)
        manifest = validate_case_manifest(merged_manifest, "M7-1.6 operations contract overlay")
        manifest_digest = sha384_json(manifest)
        operations_contract_digest = sha384_file(OPERATIONS_CONTRACT_PATH)
    if suite == "incident" and not args.case_manifest:
        incident_contract = load_json_file(INCIDENT_CONTRACT_PATH, ERR_MANIFEST)
        scan_for_secrets(incident_contract, "$")
        incident_cases = incident_contract.get("qualificationCases") if isinstance(incident_contract, dict) else None
        if not isinstance(incident_cases, list):
            fail(ERR_MANIFEST, "M7-2.6 incident contract has no qualification case array", "$.qualificationCases")
        merged_manifest = copy.deepcopy(manifest)
        merged_manifest["cases"] = copy.deepcopy(manifest["cases"]) + copy.deepcopy(incident_cases)
        manifest = validate_case_manifest(merged_manifest, "M7-2.6 incident contract overlay")
        manifest_digest = sha384_json(manifest)
        incident_contract_digest = sha384_file(INCIDENT_CONTRACT_PATH)
    if SUITE_MODES[suite] != mode:
        fail(ERR_MODE, f"suite {suite} is registered for --mode {SUITE_MODES[suite]}, not {mode}", "$.mode")
    cases = select_cases(manifest, suite, mode)
    if not cases:
        fail(ERR_ZERO_CASES, f"suite {suite} has zero registered {mode} cases", "$.cases")
    if suite == "native" and mode == "real":
        _native_lane, cases = select_native_cases_for_host(cases)

    profile_summary = None
    evidence_summary = None
    executed: list[str] = []
    assertion_count = 0
    if mode == "contract":
        executed, assertion_count = run_contract_cases(manifest, cases)
    elif mode == "real":
        if suite == "native":
            profile_summary, evidence_summary, executed, assertion_count = run_native_cases(cases)
        else:
            profile_summary = _load_profile_for_real_mode(args, manifest)
            fail(
                ERR_PREREQUISITE,
                "real qualification cases are reserved for their owning M7 rows; no production-adapter runner is registered yet",
                "$.cases",
            )
    else:
        evidence_path_text = args.evidence or os.environ.get("ORD_M7_EVIDENCE", "")
        if evidence_path_text:
            evidence_path = Path(evidence_path_text)
        else:
            evidence_path = REPO / "docs" / "m7" / f"{suite}-evidence.json"
            if not evidence_path.is_file():
                fail(ERR_PREREQUISITE, "evidence mode requires --evidence or ORD_M7_EVIDENCE", "$.evidence")
        evidence = load_json_file(evidence_path, ERR_EVIDENCE)
        validate_run_evidence(
            evidence,
            expected_mode=mode,
            expected_suite=suite,
            expected_case_ids={case["caseId"] for case in cases},
        )
        validate_evidence_matches_cases(evidence, cases)
        validate_suite_evidence_refs(suite, evidence)
        executed = [case["caseId"] for case in evidence["cases"]]
        assertion_count = sum(len(case["assertions"]) for case in evidence["cases"])
        evidence_summary = {"caseCount": len(evidence["cases"]), "evidenceDigest": sha384_file(evidence_path)}
    result = {
        "schema": RESULT_SCHEMA,
        "suite": suite,
        "mode": mode,
        "status": "passed",
        "caseCount": len(cases),
        "executedCases": executed,
        "assertionCount": assertion_count,
        "manifestDigest": manifest_digest,
        "operationsContractDigest": operations_contract_digest,
        "incidentContractDigest": incident_contract_digest,
        "evidenceSchemaDigest": sha384_file(schema_path),
        "profile": profile_summary,
        "evidence": evidence_summary,
        "oracleBoundary": "M7Q-FIX cases qualify only the frozen fixture harness; later service features require their own real or evidence cases",
        "generatedAtMs": int(time.time() * 1000),
    }
    scan_for_secrets(result, "$")
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate and run M7 qualification fixture suites.")
    parser.add_argument("suite", choices=list(SUITE_MODES), help="qualification suite")
    parser.add_argument("--mode", required=True, choices=["contract", "real", "evidence"], help="qualification mode")
    parser.add_argument("--profile", help="operator-supplied nonsecret disposable test profile for real mode")
    parser.add_argument("--evidence", help="run evidence JSON for evidence mode")
    parser.add_argument("--case-manifest", help=argparse.SUPPRESS)
    parser.add_argument("--evidence-schema", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_qualification(args)
    except HarnessFailure as error:
        print(json.dumps(safe_error_json(error), sort_keys=True, separators=(",", ":")), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
