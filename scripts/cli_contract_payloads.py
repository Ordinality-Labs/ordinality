#!/usr/bin/env python3
"""Inner payload schema validation and warranted proof flag checks for CLI contracts."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

PROOF_VERIFY_CONTRACT = "pqvcs/read-only-verifier-contract/v1"
PROOF_EVIDENCE_CATEGORIES: tuple[str, ...] = (
    "repository",
    "proposal",
    "policy",
    "warrant",
    "authorization",
    "integration",
    "durability",
    "publication",
)
PROOF_BUDGET_KEYS: tuple[str, ...] = (
    "max_bytes",
    "max_framed_items",
    "max_paths",
    "max_objects",
    "max_path_bytes",
    "max_path_segment_bytes",
    "max_nesting",
    "max_proof_path_nodes",
    "max_proof_work",
)
_FABRICATED_PROOF_VERIFY_KEYS = frozenset(
    {"bundle", "signature_profile", "run_id", "scope_match", "verified_offline"}
)

# Narrow rollout baseline for pre-existing drifted payloads tracked separately.
# Applied only when `strict=False` on the live repository directories; never
# applied to temporary test directories, new files, or `--strict` runs.
KNOWN_ROLLOUT_DRIFT: frozenset[tuple[str, str]] = frozenset(
    {
        ("site/workflow.html", "json_inner_data_schema"),
        ("site/site.js", "json_inner_data_schema"),
        ("site/site.js", "json_inner_error_schema"),
        ("docs/prototypes/HowItWorks.html", "json_inner_data_schema"),
        ("docs/prototypes/view-agent-ops.js", "json_envelope_invalid_command"),
        ("docs/prototypes/view-trust-hosted-cli.js", "json_envelope_invalid_command"),
        ("docs/prototypes/view-trust-hosted-events.js", "json_envelope_invalid_command"),
    }
)

_WARRANTED_PROOF_TARGET_RE = re.compile(r"(?:warrant|agent|\.acw\b)", re.IGNORECASE)


def is_warranted_proof_target(positionals: list[str], *, warranted: bool = False) -> bool:
    """Return True if a proof command targets a warranted proof bundle."""
    return warranted or any(_WARRANTED_PROOF_TARGET_RE.search(pos) for pos in positionals)


def check_warranted_proof_runtime_flags(
    path_tuple: tuple[str, ...],
    seen_flags: set[str],
    positionals: list[str],
    command: str,
    *,
    warranted: bool = False,
) -> str | None:
    """Enforce runtime flag constraints for warranted `ord proof verify` and `ord proof create`."""
    if path_tuple == ("proof", "verify"):
        if "--trust-anchors" not in seen_flags and "--repo" not in seen_flags:
            return f"runtime constraint: `ord proof verify` requires `--trust-anchors <PATH>` or `--repo <PATH>` in `{command}`"
        if is_warranted_proof_target(positionals, warranted=warranted) and "--evaluation-time" not in seen_flags:
            return f"runtime constraint: warranted `ord proof verify` requires `--evaluation-time <UNIX_SECONDS>` in `{command}`"
    elif path_tuple == ("proof", "create"):
        if warranted and "--warrant" not in seen_flags:
            return f"runtime constraint: warranted `ord proof create` requires `--warrant <PATH>` in `{command}`"
    return None


def is_valid_command_tag(cmd_val: str, contract: Any) -> bool:
    """Return True if `cmd_val` is a canonical command tag from `command_name.rs`."""
    if not contract.canonical_command_names:
        return True
    return cmd_val.strip() in contract.canonical_command_names


def _is_int_not_bool(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_inner_payload(
    command: str,
    ok: bool,
    payload: Any,
    contract: Any,
) -> list[tuple[str, str]]:
    """Validate inner `data` (when ok=True) or `error` (when ok=False) against Rust CLI schemas."""
    issues: list[tuple[str, str]] = []
    cmd = command.strip()

    if not ok:
        if not isinstance(payload, dict):
            return [("json_inner_error_schema", f"`ord {cmd}` error payload must be an object")]
        kind = payload.get("kind")
        if not isinstance(kind, str) or not kind.strip():
            issues.append(("json_inner_error_schema", f"`ord {cmd}` error.kind must be a non-empty string"))
        elif contract.valid_error_kinds and kind not in contract.valid_error_kinds:
            issues.append(
                (
                    "json_inner_error_schema",
                    f"`ord {cmd}` error.kind `{kind}` is not a canonical Rust CliError::stable_kind or proof_refused",
                )
            )
        msg = payload.get("message")
        if not isinstance(msg, str) or not msg.strip():
            issues.append(("json_inner_error_schema", f"`ord {cmd}` error.message must be a non-empty string"))
        code = payload.get("code")
        if code is not None:
            if not isinstance(code, str) or (
                contract.valid_refusal_codes and code not in contract.valid_refusal_codes
            ):
                issues.append(
                    (
                        "json_inner_error_schema",
                        f"`ord {cmd}` error.code `{code}` is not a canonical Rust RefusalCode",
                    )
                )
        if kind == "proof_refused":
            if payload.get("contract") != PROOF_VERIFY_CONTRACT:
                issues.append(
                    (
                        "json_inner_error_schema",
                        f"`ord {cmd}` proof_refused error.contract must be `{PROOF_VERIFY_CONTRACT}`",
                    )
                )
            if payload.get("accepted") is not False or payload.get("status") != "refused":
                issues.append(
                    (
                        "json_inner_error_schema",
                        f"`ord {cmd}` proof_refused error must have accepted=false and status='refused'",
                    )
                )
            for req_str in ("code", "field", "next_action"):
                if not isinstance(payload.get(req_str), str) or not str(payload.get(req_str)).strip():
                    issues.append(
                        ("json_inner_error_schema", f"`ord {cmd}` proof_refused error missing string `{req_str}`")
                    )
            ev = payload.get("evidence")
            if not isinstance(ev, dict):
                issues.append(("json_inner_error_schema", f"`ord {cmd}` proof_refused error missing `evidence` object"))
            else:
                for cat in PROOF_EVIDENCE_CATEGORIES:
                    cat_obj = ev.get(cat)
                    if not isinstance(cat_obj, dict) or not isinstance(cat_obj.get("status"), str):
                        issues.append(
                            (
                                "json_inner_error_schema",
                                f"`ord {cmd}` proof_refused error.evidence.{cat} must be {{ status: string }}",
                            )
                        )
            if not isinstance(payload.get("missing_dependencies"), list):
                issues.append(
                    ("json_inner_error_schema", f"`ord {cmd}` proof_refused error missing `missing_dependencies` list")
                )
            budget = payload.get("resource_budget")
            if not isinstance(budget, dict) or any(not _is_int_not_bool(budget.get(k)) for k in PROOF_BUDGET_KEYS):
                issues.append(
                    ("json_inner_error_schema", f"`ord {cmd}` proof_refused error missing canonical `resource_budget`")
                )
            inp = payload.get("input")
            if (
                not isinstance(inp, dict)
                or inp.get("format") not in contract.proof_schemas
                or inp.get("canonical") is not True
                or not isinstance(inp.get("digest_basis"), str)
            ):
                issues.append(
                    ("json_inner_error_schema", f"`ord {cmd}` proof_refused error missing canonical `input` object")
                )
        return issues

    if not isinstance(payload, dict):
        return [("json_inner_data_schema", f"`ord {cmd}` data payload must be an object")]

    if cmd == "proof verify":
        fabricated = sorted(_FABRICATED_PROOF_VERIFY_KEYS & set(payload.keys()))
        if fabricated:
            issues.append(
                (
                    "json_inner_data_schema",
                    f"`ord proof verify` data contains fabricated key(s): {', '.join(fabricated)}",
                )
            )
        if payload.get("contract") != PROOF_VERIFY_CONTRACT:
            issues.append(
                (
                    "json_inner_data_schema",
                    f"`ord proof verify` data.contract must be `{PROOF_VERIFY_CONTRACT}`, got {payload.get('contract')!r}",
                )
            )
        if payload.get("accepted") is not True or payload.get("status") != "accepted" or payload.get("code") != "OK":
            issues.append(
                (
                    "json_inner_data_schema",
                    "`ord proof verify` ok=true data must have accepted=true, status='accepted', code='OK'",
                )
            )
        for req_str in ("proof_digest", "capsule_digest"):
            if not isinstance(payload.get(req_str), str) or not payload[req_str].strip():
                issues.append(("json_inner_data_schema", f"`ord proof verify` data missing string `{req_str}`"))
        ev = payload.get("evidence")
        if not isinstance(ev, dict):
            issues.append(("json_inner_data_schema", "`ord proof verify` data missing `evidence` object"))
        else:
            for cat in PROOF_EVIDENCE_CATEGORIES:
                cat_obj = ev.get(cat)
                if not isinstance(cat_obj, dict) or not isinstance(cat_obj.get("status"), str):
                    issues.append(
                        (
                            "json_inner_data_schema",
                            f"`ord proof verify` data.evidence.{cat} must be {{ status: string }}",
                        )
                    )
        vs = payload.get("verifier_status")
        if not isinstance(vs, dict) or any(
            not isinstance(vs.get(k), str) for k in ("integrity", "authorization", "witness_quorum")
        ):
            issues.append(
                (
                    "json_inner_data_schema",
                    "`ord proof verify` data missing canonical `verifier_status` (integrity, authorization, witness_quorum)",
                )
            )
        if not isinstance(payload.get("missing_dependencies"), list):
            issues.append(("json_inner_data_schema", "`ord proof verify` data missing `missing_dependencies` list"))
        budget = payload.get("resource_budget")
        if not isinstance(budget, dict) or any(not _is_int_not_bool(budget.get(k)) for k in PROOF_BUDGET_KEYS):
            issues.append(("json_inner_data_schema", "`ord proof verify` data missing canonical `resource_budget`"))
        if "evaluation_time" not in payload or (
            payload["evaluation_time"] is not None and not _is_int_not_bool(payload["evaluation_time"])
        ):
            issues.append(
                ("json_inner_data_schema", "`ord proof verify` data missing `evaluation_time` (null or integer)")
            )
        inp = payload.get("input")
        if (
            not isinstance(inp, dict)
            or inp.get("format") not in contract.proof_schemas
            or inp.get("canonical") is not True
            or not isinstance(inp.get("digest_basis"), str)
        ):
            issues.append(("json_inner_data_schema", "`ord proof verify` data missing canonical `input` object"))
    elif cmd == "init":
        if payload.get("schema") != "pqvcs/init/v1":
            issues.append(("json_inner_data_schema", "`ord init` data.schema must be `pqvcs/init/v1`"))
        for req_str in ("root", "op_id", "git_colocation", "signing_profile", "hash", "device_key_id"):
            if not isinstance(payload.get(req_str), str):
                issues.append(("json_inner_data_schema", f"`ord init` data missing string `{req_str}`"))
        if not isinstance(payload.get("colocated"), bool):
            issues.append(("json_inner_data_schema", "`ord init` data missing boolean `colocated`"))
        if not _is_int_not_bool(payload.get("tracked_files")):
            issues.append(("json_inner_data_schema", "`ord init` data missing integer `tracked_files`"))
    elif cmd == "status":
        for req_str in ("working_copy", "working_copy_prefix"):
            if not isinstance(payload.get(req_str), str):
                issues.append(("json_inner_data_schema", f"`ord status` data missing string `{req_str}`"))
        for req_list in ("changes", "conflicts", "warnings"):
            if not isinstance(payload.get(req_list), list):
                issues.append(("json_inner_data_schema", f"`ord status` data missing list `{req_list}`"))
    elif cmd == "proof create":
        if not isinstance(payload.get("accepted"), bool):
            issues.append(("json_inner_data_schema", "`ord proof create` data missing boolean `accepted`"))
        for req_str in ("code", "proof_path", "proof_digest", "capsule_digest"):
            if not isinstance(payload.get(req_str), str):
                issues.append(("json_inner_data_schema", f"`ord proof create` data missing string `{req_str}`"))
        if not isinstance(payload.get("durable_receipt"), dict):
            issues.append(("json_inner_data_schema", "`ord proof create` data missing `durable_receipt` object"))
        if not isinstance(payload.get("evidence"), dict):
            issues.append(("json_inner_data_schema", "`ord proof create` data missing `evidence` object"))
    elif cmd == "proof show":
        if payload.get("diagnostic_only") is not True:
            issues.append(("json_inner_data_schema", "`ord proof show` data.diagnostic_only must be true"))
        if payload.get("schema") not in contract.proof_schemas:
            issues.append(("json_inner_data_schema", "`ord proof show` data.schema must be a canonical proof schema"))
        for req_obj in ("ids", "evidence_statuses", "warrant_scope", "publication"):
            if not isinstance(payload.get(req_obj), dict):
                issues.append(("json_inner_data_schema", f"`ord proof show` data missing `{req_obj}` object"))
    elif cmd == "version":
        for req_str in ("product", "binary", "version", "package", "commit"):
            if not isinstance(payload.get(req_str), str):
                issues.append(("json_inner_data_schema", f"`ord version` data missing string `{req_str}`"))
    elif cmd == "verify":
        if not _is_int_not_bool(payload.get("operations")):
            issues.append(("json_inner_data_schema", "`ord verify` data missing integer `operations`"))
        if not isinstance(payload.get("signers"), list):
            issues.append(("json_inner_data_schema", "`ord verify` data missing list `signers`"))
    elif cmd == "who":
        if payload.get("schema") != "pqvcs/who/v1":
            issues.append(("json_inner_data_schema", "`ord who` data.schema must be `pqvcs/who/v1`"))
        if not isinstance(payload.get("revisions"), list):
            issues.append(("json_inner_data_schema", "`ord who` data missing list `revisions`"))
    elif cmd == "log":
        if payload.get("schema") != "pqvcs/log/v1":
            issues.append(("json_inner_data_schema", "`ord log` data.schema must be `pqvcs/log/v1`"))
        if not isinstance(payload.get("revisions"), list):
            issues.append(("json_inner_data_schema", "`ord log` data missing list `revisions`"))
    elif cmd == "save":
        if payload.get("schema") != "pqvcs/save/v1":
            issues.append(("json_inner_data_schema", "`ord save` data.schema must be `pqvcs/save/v1`"))
        if not isinstance(payload.get("dry_run"), bool):
            issues.append(("json_inner_data_schema", "`ord save` data missing boolean `dry_run`"))
        if not isinstance(payload.get("summary"), dict):
            issues.append(("json_inner_data_schema", "`ord save` data missing object `summary`"))
    elif cmd == "undo":
        if payload.get("schema") != "pqvcs/undo/v1":
            issues.append(("json_inner_data_schema", "`ord undo` data.schema must be `pqvcs/undo/v1`"))
        if not isinstance(payload.get("dry_run"), bool):
            issues.append(("json_inner_data_schema", "`ord undo` data missing boolean `dry_run`"))
        if not isinstance(payload.get("plans"), list):
            issues.append(("json_inner_data_schema", "`ord undo` data missing list `plans`"))
    elif cmd == "resolve":
        if payload.get("schema") != "pqvcs/resolve/v1":
            issues.append(("json_inner_data_schema", "`ord resolve` data.schema must be `pqvcs/resolve/v1`"))
        if not isinstance(payload.get("conflicts"), list):
            issues.append(("json_inner_data_schema", "`ord resolve` data missing list `conflicts`"))
    elif cmd == "git colocate":
        if payload.get("schema") != "pqvcs/git-colocate/v1":
            issues.append(("json_inner_data_schema", "`ord git colocate` data.schema must be `pqvcs/git-colocate/v1`"))
        if not isinstance(payload.get("colocated"), bool):
            issues.append(("json_inner_data_schema", "`ord git colocate` data missing boolean `colocated`"))
    elif cmd == "git sync":
        if payload.get("schema") != "pqvcs/git-sync/v1":
            issues.append(("json_inner_data_schema", "`ord git sync` data.schema must be `pqvcs/git-sync/v1`"))
        if not isinstance(payload.get("changed"), bool):
            issues.append(("json_inner_data_schema", "`ord git sync` data missing boolean `changed`"))
    elif cmd == "git mapping":
        if not isinstance(payload.get("entries"), list):
            issues.append(("json_inner_data_schema", "`ord git mapping` data missing list `entries`"))
    elif cmd == "agent list":
        if not isinstance(payload.get("runs"), list):
            issues.append(("json_inner_data_schema", "`ord agent list` data missing list `runs`"))
    elif cmd == "agent show":
        for req_str in ("run_id", "status"):
            if not isinstance(payload.get(req_str), str):
                issues.append(("json_inner_data_schema", f"`ord agent show` data missing string `{req_str}`"))
        for req_list in ("scope", "changed_paths"):
            if not isinstance(payload.get(req_list), list):
                issues.append(("json_inner_data_schema", f"`ord agent show` data missing list `{req_list}`"))

    return issues


def filter_rollout_drift(
    base_dir: Path,
    errors: list[dict[str, object]],
    *,
    strict: bool,
) -> list[dict[str, object]]:
    """Filter pre-existing rollout baseline entries only on live repo directories when strict=False."""
    if strict:
        return errors
    live_dirs = {
        (REPO_ROOT / "site").resolve(),
        (REPO_ROOT / "docs" / "prototypes").resolve(),
    }
    if base_dir.resolve() not in live_dirs:
        return errors
    return [
        err
        for err in errors
        if (str(err.get("file", "")), str(err.get("rule", ""))) not in KNOWN_ROLLOUT_DRIFT
    ]
