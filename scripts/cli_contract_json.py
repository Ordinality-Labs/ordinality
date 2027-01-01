#!/usr/bin/env python3
"""Static JSON envelope, `--json` support, inner schema, and wire-limit verifier.

Grounded directly in:
  - `crates/pqvcs-cli-runtime/src/json.rs` (`SCHEMA = "ordinality.cli.v1"`)
  - `crates/pqvcs-cli/src/cli/command_name.rs` (`command_name`)
  - `crates/pqvcs-cli/src/cli/metadata.rs` (`supports_json`)
  - `crates/pqvcs-cli-core/src/error/format.rs` (`CliError::stable_kind`)
  - `crates/pqvcs-wire-proofs/src/change_proof/refusal.rs` (`RefusalCode::as_str`)
  - `crates/pqvcs-wire-proofs/src/change_proof/mod.rs` (proof schemas & `PCC_MAX_BYTES`)
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

_JSON_RS_REL = Path("crates/pqvcs-cli-runtime/src/json.rs")
_COMMAND_NAME_RS_REL = Path("crates/pqvcs-cli/src/cli/command_name.rs")
_METADATA_RS_REL = Path("crates/pqvcs-cli/src/cli/metadata.rs")
_ERROR_FORMAT_RS_REL = Path("crates/pqvcs-cli-core/src/error/format.rs")
_PROOF_OUTPUT_RS_REL = Path("crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs")
_REFUSAL_RS_REL = Path("crates/pqvcs-wire-proofs/src/change_proof/refusal.rs")
_CHANGE_PROOF_MOD_REL = Path("crates/pqvcs-wire-proofs/src/change_proof/mod.rs")

_SCHEMA_CONST_RE = re.compile(r'pub\s+const\s+SCHEMA\s*:\s*&str\s*=\s*"([^"]+)"\s*;')
_BYTE_CONST_RE = re.compile(r'pub\s+const\s+([A-Z0-9_]+)\s*:\s*&\[u8\]\s*=\s*b"([^"]+)"\s*;')
_USIZE_CONST_RE = re.compile(r"pub\s+const\s+([A-Z0-9_]+)\s*:\s*usize\s*=\s*([0-9_]+)\s*;")

_HTML_CODE_BLOCK_RE = re.compile(r"<pre\b[^>]*>\s*<code\b[^>]*>(.*?)</code>\s*</pre>", re.DOTALL | re.IGNORECASE)
_CLI_ENVELOPE_CALL_RE = re.compile(r"""\bcliEnvelope\s*\(\s*(['"])([^'"]+)\1\s*,""")
_OBSOLETE_PROOF_SCHEMA_RE = re.compile(r"""(['"])(ord/proof-show/[^'"]+)\1""")
_ENVELOPE_BYTES_CMP_RE = re.compile(r"\benvelopeBytes\s*<=\s*([0-9_]+)\b")
_ENVELOPE_BYTES_TEXT_RE = re.compile(r"\bbytes\s*<=\s*([0-9,]+)\s+limit\b")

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


@dataclass(frozen=True)
class JsonContract:
    envelope_schema: str
    canonical_command_names: frozenset[str]
    unsupported_json_commands: frozenset[str]
    key_json_allowed_subcommands: frozenset[str] | None
    split_patch_rejects_json: bool
    valid_error_kinds: frozenset[str]
    valid_refusal_codes: frozenset[str]
    proof_schemas: frozenset[str]
    warrant_schema: str
    pcc_max_bytes: int
    pcc_v2_max_bytes: int


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def _extract_brace_block(text: str, start_brace_idx: int) -> str:
    depth = 0
    for idx in range(start_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx + 1 : idx]
    return ""


def _parse_supports_json(metadata_rs: Path) -> tuple[frozenset[str], frozenset[str] | None, bool]:
    """Parse `supports_json` in crates/pqvcs-cli/src/cli/metadata.rs."""
    unsupported: set[str] = set()
    key_allowed: frozenset[str] | None = None
    split_patch_rejects = False
    if not metadata_rs.is_file():
        return frozenset(), None, True

    text = _strip_rust_comments(metadata_rs.read_text(encoding="utf-8"))
    fn_match = re.search(r"fn\s+supports_json\s*\([^)]*\)\s*->\s*bool\s*\{", text)
    if not fn_match:
        return frozenset(), None, True
    body = _extract_brace_block(text, fn_match.end() - 1)

    if re.search(r"Command::Split\([^)]*\)\s*=>\s*!\s*[a-zA-Z0-9_]+\.patch\b", body):
        split_patch_rejects = True

    if re.search(r"Command::Agent\([^)]*\)\s+if\s+[a-zA-Z0-9_]+\.subcommand\.is_none\(\)\s*=>\s*false", body):
        unsupported.add("agent")

    if re.search(r"Command::Completions\(_\)\s*=>\s*false", body) or re.search(
        r"\|\s*Command::Completions\(_\)\s*=>\s*false", body
    ):
        unsupported.add("completions")

    for fam, enum_name in (
        ("file", "FileCommand"),
        ("git", "GitCommand"),
        ("key", "KeyCommand"),
        ("proof", "ProofCommand"),
    ):
        for arm in re.finditer(
            rf"Command::{fam.capitalize()}\(([^\n=>]+)\)(?:\s*\|\s*[^=>]+)?\s*=>\s*false",
            body,
            flags=re.DOTALL,
        ):
            for variant in re.findall(rf"{enum_name}::([A-Z][A-Za-z0-9_]*)", arm.group(1)):
                unsupported.add(f"{fam} {_pascal_to_kebab(variant)}")

    hosted_match = re.search(r"Command::Hosted\([^)]*\)\s*=>\s*match\s+[^{]+\{", body)
    if hosted_match:
        hosted_body = _extract_brace_block(body, hosted_match.end() - 1)
        for arm in re.finditer(r"([^,{}]+)=>\s*false", hosted_body):
            for variant in re.findall(r"HostedCommand::([A-Z][A-Za-z0-9_]*)", arm.group(1)):
                unsupported.add(f"hosted {_pascal_to_kebab(variant)}")

    key_match = re.search(r"Command::Key\([^)]*\)\s*=>\s*matches!\([^,]+,\s*([^)]+)\)", body)
    if key_match:
        key_allowed = frozenset(
            _pascal_to_kebab(variant)
            for variant in re.findall(r"KeyCommand::([A-Z][A-Za-z0-9_]*)", key_match.group(1))
        )

    return frozenset(unsupported), key_allowed, split_patch_rejects


def _parse_command_names(command_name_rs: Path) -> frozenset[str]:
    """Parse canonical `command` tag strings from `crates/pqvcs-cli/src/cli/command_name.rs`."""
    if not command_name_rs.is_file():
        return frozenset()
    text = _strip_rust_comments(command_name_rs.read_text(encoding="utf-8"))
    fn_match = re.search(r"fn\s+command_name\s*\([^)]*\)\s*->\s*&'static\s+str\s*\{", text)
    if not fn_match:
        return frozenset()
    body = _extract_brace_block(text, fn_match.end() - 1)
    if not body:
        return frozenset()
    return frozenset(re.findall(r'=>\s*"([^"]+)"', body))


def _parse_error_kinds(error_format_rs: Path, proof_output_rs: Path) -> frozenset[str]:
    """Parse canonical `error.kind` values from Rust `CliError::stable_kind` and proof output."""
    kinds: set[str] = set()
    if error_format_rs.is_file():
        text = _strip_rust_comments(error_format_rs.read_text(encoding="utf-8"))
        fn_match = re.search(r"pub\s+fn\s+stable_kind\s*\([^)]*\)\s*->\s*&'static\s+str\s*\{", text)
        if fn_match:
            body = _extract_brace_block(text, fn_match.end() - 1)
            kinds.update(re.findall(r'=>\s*"([a-z0-9_]+)"', body))
    if proof_output_rs.is_file():
        proof_text = _strip_rust_comments(proof_output_rs.read_text(encoding="utf-8"))
        for m in re.finditer(r'error_with_fields\s*\([^;]*?"([a-z0-9_]+)"', proof_text, flags=re.DOTALL):
            if m.group(1) == "proof_refused":
                kinds.add("proof_refused")
        if '"proof_refused"' in proof_text:
            kinds.add("proof_refused")
    return frozenset(kinds)


def _parse_refusal_codes(refusal_rs: Path) -> frozenset[str]:
    """Parse canonical `RefusalCode::as_str` (`ERR_*`) values from Rust wire proofs."""
    if not refusal_rs.is_file():
        return frozenset()
    text = _strip_rust_comments(refusal_rs.read_text(encoding="utf-8"))
    fn_match = re.search(r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{", text)
    if not fn_match:
        return frozenset()
    body = _extract_brace_block(text, fn_match.end() - 1)
    if not body:
        return frozenset()
    return frozenset(re.findall(r'=>\s*"(ERR_[A-Z0-9_]+)"', body))


@lru_cache(maxsize=None)
def _load_json_contract_cached(repo_root: Path) -> JsonContract:
    json_rs = repo_root / _JSON_RS_REL
    envelope_schema = "ordinality.cli.v1"
    if json_rs.is_file():
        m = _SCHEMA_CONST_RE.search(json_rs.read_text(encoding="utf-8"))
        if m:
            envelope_schema = m.group(1)

    canonical_commands = _parse_command_names(repo_root / _COMMAND_NAME_RS_REL)
    unsupported, key_allowed, split_patch_rejects = _parse_supports_json(repo_root / _METADATA_RS_REL)
    error_kinds = _parse_error_kinds(repo_root / _ERROR_FORMAT_RS_REL, repo_root / _PROOF_OUTPUT_RS_REL)
    refusal_codes = _parse_refusal_codes(repo_root / _REFUSAL_RS_REL)

    proof_schemas: set[str] = set()
    warrant_schema = "pqvcs/agent-change-warrant/v1"
    pcc_max_bytes = 268_435_456
    pcc_v2_max_bytes = 16_777_216
    cp_mod = repo_root / _CHANGE_PROOF_MOD_REL
    if cp_mod.is_file():
        cp_text = cp_mod.read_text(encoding="utf-8")
        for name, val in _BYTE_CONST_RE.findall(cp_text):
            if name in ("CHANGE_PROOF_SCHEMA", "CHANGE_PROOF_SCHEMA_V2"):
                proof_schemas.add(val)
            elif name == "AGENT_CHANGE_WARRANT_SCHEMA":
                warrant_schema = val
        for name, raw_num in _USIZE_CONST_RE.findall(cp_text):
            val_int = int(raw_num.replace("_", ""))
            if name == "PCC_MAX_BYTES":
                pcc_max_bytes = val_int
            elif name == "PCC_V2_MAX_BYTES":
                pcc_v2_max_bytes = val_int
    if not proof_schemas:
        proof_schemas = {"pqvcs/change-proof/v1", "pqvcs/change-proof/v2"}

    return JsonContract(
        envelope_schema=envelope_schema,
        canonical_command_names=canonical_commands,
        unsupported_json_commands=unsupported,
        key_json_allowed_subcommands=key_allowed,
        split_patch_rejects_json=split_patch_rejects,
        valid_error_kinds=error_kinds,
        valid_refusal_codes=refusal_codes,
        proof_schemas=frozenset(proof_schemas),
        warrant_schema=warrant_schema,
        pcc_max_bytes=pcc_max_bytes,
        pcc_v2_max_bytes=pcc_v2_max_bytes,
    )


def load_json_contract(repo_root: Path = REPO_ROOT) -> JsonContract:
    return _load_json_contract_cached(repo_root.resolve())


def is_valid_command_tag(cmd_val: str, contract: JsonContract) -> bool:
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
    contract: JsonContract,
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


def command_supports_json(
    command_path: tuple[str, ...],
    flags: set[str],
    contract: JsonContract,
) -> bool:
    """Return True if the given command path and flags support `--json`."""
    if not command_path:
        return True
    full = " ".join(command_path)
    if full in contract.unsupported_json_commands:
        return False
    if command_path[0] == "split" and contract.split_patch_rejects_json:
        if "--patch" in flags or "-p" in flags:
            return False
    if command_path[0] == "key" and contract.key_json_allowed_subcommands is not None:
        if len(command_path) >= 2 and command_path[1] not in contract.key_json_allowed_subcommands:
            return False
    return True


def _extract_js_object_top_level_fields(obj_body: str) -> dict[str, str]:
    """Extract top-level key -> raw value snippet from a JS object literal body."""
    fields: dict[str, str] = {}
    depth = 0
    idx = 0
    n = len(obj_body)
    in_quote: str | None = None
    part_start = 0
    segments: list[str] = []

    while idx < n:
        ch = obj_body[idx]
        if in_quote:
            if ch == "\\" and idx + 1 < n:
                idx += 2
                continue
            if ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch in ("{", "[", "("):
            depth += 1
        elif ch in ("}", "]", ")"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            segments.append(obj_body[part_start:idx])
            part_start = idx + 1
        idx += 1
    segments.append(obj_body[part_start:])

    for seg in segments:
        stripped = seg.strip()
        if not stripped:
            continue
        m = re.match(r"""^(?:(['"])([^'"]+)\1|([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*(.*)$""", stripped, flags=re.DOTALL)
        if not m:
            continue
        key = m.group(2) if m.group(2) is not None else m.group(3)
        fields[key] = m.group(4).strip()
    return fields


def _unquote_js_scalar(raw: str) -> str | None:
    m = re.match(r"""^(['"])((?:[^'"\\]|\\.)*)\1$""", raw.strip())
    return m.group(2) if m else None


def _iter_js_envelope_objects(text: str) -> list[tuple[int, dict[str, str]]]:
    """Find JS object literals representing CLI JSON envelopes."""
    results: list[tuple[int, dict[str, str]]] = []
    marker_re = re.compile(r"""['"]?(?:schema_version|schema)['"]?\s*:\s*['"]ordinality\.cli\.v\d+['"]""")
    seen_starts: set[int] = set()
    for m in marker_re.finditer(text):
        # Walk backwards to find enclosing `{`
        pos = m.start() - 1
        depth = 0
        while pos >= 0:
            ch = text[pos]
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    break
                depth -= 1
            pos -= 1
        if pos < 0 or pos in seen_starts:
            continue
        seen_starts.add(pos)
        body = _extract_brace_block(text, pos)
        if not body:
            continue
        line_no = text.count("\n", 0, pos) + 1
        fields = _extract_js_object_top_level_fields(body)
        if "schema" in fields or "schema_version" in fields:
            results.append((line_no, fields))
    return results


def _parse_js_object_literal_shallow(raw: str) -> dict[str, Any] | None:
    """Best-effort parse of a JS object literal into a Python dict for inner schema validation."""
    stripped = raw.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    inner = stripped[1:-1]
    raw_fields = _extract_js_object_top_level_fields(inner)
    if not raw_fields:
        return {}
    parsed: dict[str, Any] = {}
    for k, v in raw_fields.items():
        val = v.strip()
        unquoted = _unquote_js_scalar(val)
        if unquoted is not None:
            parsed[k] = unquoted
        elif val == "true":
            parsed[k] = True
        elif val == "false":
            parsed[k] = False
        elif val == "null":
            parsed[k] = None
        elif re.fullmatch(r"-?\d+", val):
            parsed[k] = int(val)
        elif val.startswith("{") and val.endswith("}"):
            sub = _parse_js_object_literal_shallow(val)
            parsed[k] = sub if sub is not None else {}
        elif val.startswith("[") and val.endswith("]"):
            parsed[k] = []
        else:
            parsed[k] = val
    return parsed


def _validate_envelope_dict(
    rel: str,
    line_no: int,
    fields: dict[str, str],
    contract: JsonContract,
    *,
    is_json_parsed: bool = False,
    parsed_envelope: dict[str, Any] | None = None,
) -> list[dict[str, object]]:
    errors: list[dict[str, object]] = []

    def add(rule: str, msg: str) -> None:
        errors.append({"file": rel, "line": line_no, "rule": rule, "error": msg})

    if "schema_version" in fields:
        add(
            "json_envelope_schema_key",
            f'drifted JSON envelope key `"schema_version"` (canonical key is `"schema": "{contract.envelope_schema}"`)',
        )
    elif "schema" not in fields:
        add(
            "json_envelope_missing_schema",
            f'missing canonical `"schema": "{contract.envelope_schema}"` key in CLI JSON envelope',
        )
    else:
        schema_val = fields["schema"] if is_json_parsed else _unquote_js_scalar(fields["schema"])
        if schema_val is not None and schema_val != contract.envelope_schema:
            add(
                "json_envelope_schema_value",
                f'unexpected CLI JSON envelope schema `{schema_val}` (expected `{contract.envelope_schema}`)',
            )

    if "result" in fields:
        add(
            "json_envelope_result_key",
            'drifted JSON envelope key `"result"` (canonical payload key is `"data"`)',
        )

    cmd_val: str | None = None
    if "command" not in fields:
        add("json_envelope_missing_command", 'missing `"command"` key in CLI JSON envelope')
    else:
        cmd_val = fields["command"] if is_json_parsed else _unquote_js_scalar(fields["command"])
        if cmd_val:
            if not is_valid_command_tag(cmd_val, contract):
                add(
                    "json_envelope_invalid_command",
                    f"invalid CLI JSON envelope command tag `{cmd_val}` (not in crates/pqvcs-cli/src/cli/command_name.rs)",
                )
            cmd_parts = tuple(cmd_val.strip().replace(".", " ").split())
            if not command_supports_json(cmd_parts, set(), contract):
                add(
                    "json_unsupported_command",
                    f"`ord {cmd_val}` does not support `--json` (per crates/pqvcs-cli/src/cli/metadata.rs)",
                )

    if "ok" not in fields:
        add("json_envelope_missing_ok", 'missing `"ok"` boolean key in CLI JSON envelope')
        ok_is_false = False
    else:
        ok_raw = str(fields["ok"]).strip().lower()
        ok_is_false = ok_raw == "false"

    if ok_is_false:
        if "error" not in fields:
            add("json_envelope_missing_error", 'missing `"error"` object in CLI error JSON envelope')
        elif cmd_val:
            err_payload = (
                parsed_envelope.get("error")
                if parsed_envelope is not None
                else _parse_js_object_literal_shallow(fields["error"])
            )
            if err_payload is not None:
                for rule, msg in validate_inner_payload(cmd_val, False, err_payload, contract):
                    add(rule, msg)
    else:
        if "data" not in fields and "result" not in fields:
            add("json_envelope_missing_data", 'missing `"data"` payload key in CLI success JSON envelope')
        elif "data" in fields and cmd_val:
            data_payload = (
                parsed_envelope.get("data")
                if parsed_envelope is not None
                else _parse_js_object_literal_shallow(fields["data"])
            )
            if data_payload is not None:
                for rule, msg in validate_inner_payload(cmd_val, True, data_payload, contract):
                    add(rule, msg)

    return errors


def _filter_rollout_drift(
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


def audit_json_and_wire_contracts(
    base_dir: Path,
    files: list[Path],
    contract: JsonContract,
    *,
    rel_prefix: str = "",
    strict: bool = False,
) -> dict[str, object]:
    """Validate simulated JSON envelopes, inner proof schemas, and wire constants."""
    errors: list[dict[str, object]] = []
    checked_envelopes = 0
    checked_wire_limits = 0

    for path in files:
        rel = rel_prefix + path.relative_to(base_dir).as_posix()
        ext = path.suffix.lower()
        text = path.read_text(encoding="utf-8", errors="ignore")

        if ext == ".html":
            for m in _HTML_CODE_BLOCK_RE.finditer(text):
                raw_inner = re.sub(r"<[^>]+>", "", m.group(1)).strip()
                raw_inner = (
                    raw_inner.replace("&quot;", '"')
                    .replace("&amp;", "&")
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                )
                if not raw_inner.startswith("{") or not raw_inner.endswith("}"):
                    continue
                try:
                    parsed = json.loads(raw_inner)
                except json.JSONDecodeError:
                    continue
                if not isinstance(parsed, dict):
                    continue
                if not ({"schema", "schema_version"} & parsed.keys()):
                    continue
                checked_envelopes += 1
                line_no = text.count("\n", 0, m.start()) + 1
                str_fields = {
                    k: (v if isinstance(v, str) else json.dumps(v))
                    for k, v in parsed.items()
                }
                errors.extend(
                    _validate_envelope_dict(
                        rel,
                        line_no,
                        str_fields,
                        contract,
                        is_json_parsed=True,
                        parsed_envelope=parsed,
                    )
                )

        if ext == ".js":
            for line_no, fields in _iter_js_envelope_objects(text):
                # Skip helper function definition `function cliEnvelope(command, data) { return JSON.stringify({ schema: ..., command: command, ok: true, data: data }) }`
                if fields.get("command") == "command" and fields.get("data") == "data":
                    continue
                checked_envelopes += 1
                errors.extend(_validate_envelope_dict(rel, line_no, fields, contract))

            for m in _CLI_ENVELOPE_CALL_RE.finditer(text):
                cmd_val = m.group(2).strip()
                if not cmd_val:
                    continue
                checked_envelopes += 1
                line_no = text.count("\n", 0, m.start()) + 1
                # Allow explicit `cliEnvelope('split -p', null, ...)` error-envelope construction
                after_comma = text[m.end() : m.end() + 24].lstrip()
                is_split_patch_err = cmd_val in ("split -p", "split --patch") and after_comma.startswith("null")
                if not is_split_patch_err and not is_valid_command_tag(cmd_val, contract):
                    errors.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "rule": "json_envelope_invalid_command",
                            "error": f"invalid CLI JSON envelope command tag `{cmd_val}` (not in crates/pqvcs-cli/src/cli/command_name.rs)",
                        }
                    )
                cmd_parts = tuple(cmd_val.split())
                if not is_split_patch_err and not command_supports_json(cmd_parts, set(), contract):
                    errors.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "rule": "json_unsupported_command",
                            "error": f"`ord {cmd_val}` does not support `--json` (per crates/pqvcs-cli/src/cli/metadata.rs)",
                        }
                    )

        # Obsolete inner proof schema tags (e.g. ord/proof-show/v1-draft)
        for m in _OBSOLETE_PROOF_SCHEMA_RE.finditer(text):
            tag = m.group(2)
            if tag not in contract.proof_schemas:
                line_no = text.count("\n", 0, m.start()) + 1
                allowed = ", ".join(sorted(contract.proof_schemas))
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule": "obsolete_proof_schema",
                        "error": f"obsolete proof schema tag `{tag}` (canonical Rust schemas: {allowed})",
                    }
                )

        # Wire-constant parity for .ocp envelope byte limits (PCC_MAX_BYTES / PCC_V2_MAX_BYTES)
        allowed_limits = {contract.pcc_max_bytes, contract.pcc_v2_max_bytes}
        for line_no, line in enumerate(text.splitlines(), start=1):
            for cm in _ENVELOPE_BYTES_CMP_RE.finditer(line):
                checked_wire_limits += 1
                val = int(cm.group(1).replace("_", ""))
                if val not in allowed_limits:
                    errors.append(
                        {
                            "file": rel,
                            "line": line_no,
                            "rule": "wire_constant_pcc_max_bytes",
                            "error": (
                                f"proof envelope byte limit `{val:,}` does not match Rust "
                                f"`PCC_MAX_BYTES` ({contract.pcc_max_bytes:,}) or "
                                f"`PCC_V2_MAX_BYTES` ({contract.pcc_v2_max_bytes:,})"
                            ),
                        }
                    )
            if "envelope" in line.lower() or ".ocp" in line.lower():
                for tm in _ENVELOPE_BYTES_TEXT_RE.finditer(line):
                    checked_wire_limits += 1
                    val = int(tm.group(1).replace(",", ""))
                    if val not in allowed_limits:
                        errors.append(
                            {
                                "file": rel,
                                "line": line_no,
                                "rule": "wire_constant_pcc_max_bytes",
                                "error": (
                                    f"proof envelope byte limit `{val:,}` does not match Rust "
                                    f"`PCC_MAX_BYTES` ({contract.pcc_max_bytes:,}) or "
                                    f"`PCC_V2_MAX_BYTES` ({contract.pcc_v2_max_bytes:,})"
                                ),
                            }
                        )

    errors = _filter_rollout_drift(base_dir, errors, strict=strict)
    return {
        "passed": len(errors) == 0,
        "checked_envelope_count": checked_envelopes,
        "checked_wire_limit_count": checked_wire_limits,
        "error_count": len(errors),
        "errors": errors,
    }
