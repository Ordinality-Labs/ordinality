#!/usr/bin/env python3
"""Static JSON envelope, `--json` support, inner schema, and wire-limit verifier.

Grounded directly in:
  - `crates/pqvcs-cli-runtime/src/json.rs` (`SCHEMA = "ordinality.cli.v1"`)
  - `crates/pqvcs-cli/src/cli/metadata.rs` (`supports_json`)
  - `crates/pqvcs-wire-proofs/src/change_proof/mod.rs` (proof schemas & `PCC_MAX_BYTES`)
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent

_JSON_RS_REL = Path("crates/pqvcs-cli-runtime/src/json.rs")
_METADATA_RS_REL = Path("crates/pqvcs-cli/src/cli/metadata.rs")
_CHANGE_PROOF_MOD_REL = Path("crates/pqvcs-wire-proofs/src/change_proof/mod.rs")

_SCHEMA_CONST_RE = re.compile(r'pub\s+const\s+SCHEMA\s*:\s*&str\s*=\s*"([^"]+)"\s*;')
_BYTE_CONST_RE = re.compile(r'pub\s+const\s+([A-Z0-9_]+)\s*:\s*&\[u8\]\s*=\s*b"([^"]+)"\s*;')
_USIZE_CONST_RE = re.compile(r"pub\s+const\s+([A-Z0-9_]+)\s*:\s*usize\s*=\s*([0-9_]+)\s*;")

_HTML_CODE_BLOCK_RE = re.compile(r"<pre\b[^>]*>\s*<code\b[^>]*>(.*?)</code>\s*</pre>", re.DOTALL | re.IGNORECASE)
_CLI_ENVELOPE_CALL_RE = re.compile(r"""\bcliEnvelope\s*\(\s*(['"])([^'"]+)\1\s*,""")
_OBSOLETE_PROOF_SCHEMA_RE = re.compile(r"""(['"])(ord/proof-show/[^'"]+)\1""")
_ENVELOPE_BYTES_CMP_RE = re.compile(r"\benvelopeBytes\s*<=\s*([0-9_]+)\b")
_ENVELOPE_BYTES_TEXT_RE = re.compile(r"\bbytes\s*<=\s*([0-9,]+)\s+limit\b")


@dataclass(frozen=True)
class JsonContract:
    envelope_schema: str
    unsupported_json_commands: frozenset[str]
    key_json_allowed_subcommands: frozenset[str] | None
    split_patch_rejects_json: bool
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


@lru_cache(maxsize=None)
def _load_json_contract_cached(repo_root: Path) -> JsonContract:
    json_rs = repo_root / _JSON_RS_REL
    envelope_schema = "ordinality.cli.v1"
    if json_rs.is_file():
        m = _SCHEMA_CONST_RE.search(json_rs.read_text(encoding="utf-8"))
        if m:
            envelope_schema = m.group(1)

    unsupported, key_allowed, split_patch_rejects = _parse_supports_json(repo_root / _METADATA_RS_REL)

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
        unsupported_json_commands=unsupported,
        key_json_allowed_subcommands=key_allowed,
        split_patch_rejects_json=split_patch_rejects,
        proof_schemas=frozenset(proof_schemas),
        warrant_schema=warrant_schema,
        pcc_max_bytes=pcc_max_bytes,
        pcc_v2_max_bytes=pcc_v2_max_bytes,
    )


def load_json_contract(repo_root: Path = REPO_ROOT) -> JsonContract:
    return _load_json_contract_cached(repo_root.resolve())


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


_PROOF_VERIFY_CONTRACT = "pqvcs/read-only-verifier-contract/v1"
_PROOF_VERIFY_FABRICATED_KEYS = ("bundle", "signature_profile", "run_id", "scope_match", "verified_offline")
_PROOF_VERIFY_EVIDENCE_KEYS = (
    "repository", "proposal", "policy", "warrant",
    "authorization", "integration", "durability", "publication",
)
_PROOF_VERIFY_REFUSAL_CODE_RE = re.compile(r"^ERR_(?:PCC|ACW)_[A-Z0-9_]+$")
_PASCAL_REFUSAL_CODE_RE = re.compile(r"""['"](?:(?:Pcc|Acw)[A-Z][A-Za-z0-9]+|NeedsYes)['"]""")


def _validate_proof_verify_inner(
    rel: str,
    line_no: int,
    fields: dict[str, str],
    ok_is_false: bool,
    *,
    is_json_parsed: bool,
    raw_obj: dict[str, object] | None,
) -> list[dict[str, object]]:
    errors: list[dict[str, object]] = []

    def add(rule: str, msg: str) -> None:
        errors.append({"file": rel, "line": line_no, "rule": rule, "error": msg})

    if is_json_parsed and isinstance(raw_obj, dict):
        body = raw_obj.get("error") if ok_is_false else raw_obj.get("data")
        if not isinstance(body, dict):
            return errors
        for bad_key in _PROOF_VERIFY_FABRICATED_KEYS:
            if bad_key in body:
                add("proof_verify_fabricated_key", f"fabricated proof verify key `{bad_key}`")
        if body.get("contract") != _PROOF_VERIFY_CONTRACT:
            add("proof_verify_inner_schema", f"proof verify contract must be `{_PROOF_VERIFY_CONTRACT}`")
        ev = body.get("evidence")
        if not isinstance(ev, dict) or any(
            not isinstance(ev.get(k), dict) or not isinstance(ev[k].get("status"), str)
            for k in _PROOF_VERIFY_EVIDENCE_KEYS
        ):
            add("proof_verify_inner_schema", "proof verify evidence must include all 8 canonical status objects")
        if not isinstance(body.get("missing_dependencies"), list) or not isinstance(body.get("resource_budget"), dict) or not isinstance(body.get("input"), dict) or "evaluation_time" not in body:
            add("proof_verify_inner_schema", "proof verify missing missing_dependencies, resource_budget, evaluation_time, or input")
        if not ok_is_false:
            if body.get("accepted") is not True or body.get("status") != "accepted" or body.get("code") != "OK":
                add("proof_verify_inner_schema", "accepted proof verify must set accepted=true, status='accepted', code='OK'")
            if not isinstance(body.get("proof_digest"), str) or not isinstance(body.get("capsule_digest"), str) or not isinstance(body.get("verifier_status"), dict):
                add("proof_verify_inner_schema", "accepted proof verify missing proof_digest, capsule_digest, or verifier_status")
        else:
            if body.get("kind") != "proof_refused":
                add("proof_verify_error_kind", f"proof verify refusal error.kind must be `proof_refused`, got `{body.get('kind')}`")
            code = body.get("code")
            if not isinstance(code, str) or not _PROOF_VERIFY_REFUSAL_CODE_RE.match(code):
                add("proof_verify_refusal_code", f"proof verify refusal code must be canonical ERR_PCC_*/ERR_ACW_*, got `{code}`")
            if body.get("accepted") is not False or body.get("status") != "refused" or not isinstance(body.get("field"), str) or not isinstance(body.get("next_action"), str):
                add("proof_verify_inner_schema", "proof verify refusal missing accepted=false, status='refused', field, or next_action")
            if "expected_scope" in body or code == "ERR_ACW_SCOPE":
                exp = body.get("expected_scope")
                if not isinstance(exp, list) or not all(isinstance(p, str) for p in exp):
                    add("proof_verify_expected_scope_type", "proof verify expected_scope must be a JSON array of strings")
        return errors

    raw_body = fields.get("error" if ok_is_false else "data", "")
    if raw_body.startswith("{"):
        inner = _extract_js_object_top_level_fields(raw_body)
        for bad_key in _PROOF_VERIFY_FABRICATED_KEYS:
            if bad_key in inner:
                add("proof_verify_fabricated_key", f"fabricated proof verify key `{bad_key}`")
        if ok_is_false:
            kind_val = _unquote_js_scalar(inner.get("kind", "")) if "kind" in inner else None
            if kind_val is not None and kind_val != "proof_refused":
                add("proof_verify_error_kind", f"proof verify refusal error.kind must be `proof_refused`, got `{kind_val}`")
            if "expected_scope" in inner and not inner["expected_scope"].lstrip().startswith("["):
                add("proof_verify_expected_scope_type", "proof verify expected_scope must be a JSON array")
    return errors


def _validate_envelope_dict(
    rel: str,
    line_no: int,
    fields: dict[str, str],
    contract: JsonContract,
    *,
    is_json_parsed: bool = False,
    raw_obj: dict[str, object] | None = None,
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

    if "command" not in fields:
        add("json_envelope_missing_command", 'missing `"command"` key in CLI JSON envelope')
    else:
        cmd_val = fields["command"] if is_json_parsed else _unquote_js_scalar(fields["command"])
        if cmd_val:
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

    status_val = None
    if "status" in fields:
        status_val = fields["status"] if is_json_parsed else _unquote_js_scalar(fields["status"])

    if ok_is_false:
        if status_val == "pending":
            verified_raw = str(fields.get("verified_offline", "")).strip().lower()
            if verified_raw != "false":
                add(
                    "json_envelope_pending_verified",
                    'pending CLI JSON envelope must set `"verified_offline": false`',
                )
        elif "error" not in fields:
            add("json_envelope_missing_error", 'missing `"error"` object in CLI error JSON envelope')
    else:
        if "data" not in fields and "result" not in fields:
            add("json_envelope_missing_data", 'missing `"data"` payload key in CLI success JSON envelope')

    cmd_val_norm = (
        (fields["command"] if is_json_parsed else _unquote_js_scalar(fields["command"]))
        if "command" in fields
        else None
    )
    if cmd_val_norm == "proof verify":
        errors.extend(
            _validate_proof_verify_inner(
                rel, line_no, fields, ok_is_false, is_json_parsed=is_json_parsed, raw_obj=raw_obj
            )
        )

    return errors


def audit_json_and_wire_contracts(
    base_dir: Path,
    files: list[Path],
    contract: JsonContract,
    *,
    rel_prefix: str = "",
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
                        rel, line_no, str_fields, contract, is_json_parsed=True, raw_obj=parsed
                    )
                )

        if ext == ".js":
            for line_no, fields in _iter_js_envelope_objects(text):
                # Skip helper function definition `function cliEnvelope(command, data) { return JSON.stringify({ schema: ..., command: command, ok: true, data: data }) }`
                if fields.get("command") == "command" and fields.get("data") == "data":
                    continue
                checked_envelopes += 1
                errors.extend(_validate_envelope_dict(rel, line_no, fields, contract))

        if ext in {".js", ".html"}:
            for m in _PASCAL_REFUSAL_CODE_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "rule": "pascal_case_refusal_code",
                        "error": f"PascalCase Rust refusal/error enum name {m.group(0)} (use canonical wire code)",
                    }
                )

            for m in _CLI_ENVELOPE_CALL_RE.finditer(text):
                cmd_val = m.group(2).strip()
                if not cmd_val:
                    continue
                checked_envelopes += 1
                cmd_parts = tuple(cmd_val.split())
                if not command_supports_json(cmd_parts, set(), contract):
                    line_no = text.count("\n", 0, m.start()) + 1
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

    return {
        "passed": len(errors) == 0,
        "checked_envelope_count": checked_envelopes,
        "checked_wire_limit_count": checked_wire_limits,
        "error_count": len(errors),
        "errors": errors,
    }


_JSON_STRING_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_JSON_PROSE_ORD_STOP_RE = re.compile(
    r"\s+(?:or|and|to|for|with|from|into|below|above|in|on|at|as|if|when|while|before|after|"
    r"without|instead|then|that|which|completed|finished|succeeded|failed|passing|failing|offline|"
    r"output|command|commands|Resolve|to\s+clear|does\s+not\s+support)\b"
    r"|\s+[\u2014(\u00b7]|\s+--\s+|`|(?<!\s)[.,;:?!)]+(?:\s|$)|[,;:?!)]+(?:\s|$)"
)


def _strip_json_cmd_trailing_punct(seg: str) -> str:
    """Trim trailing sentence punctuation while preserving standalone `.` path arguments."""
    out = seg.strip()
    while out:
        if out[-1] in ",;:)":
            out = out[:-1].rstrip()
        elif out[-1] == "." and (len(out) == 1 or not out[-2].isspace()):
            out = out[:-1].rstrip()
        else:
            break
    if out.endswith("'") and out.count("'") % 2 == 1:
        out = out[:-1].strip()
    if out.endswith('"') and out.count('"') % 2 == 1:
        out = out[:-1].strip()
    return out


def extract_ord_commands_from_json(
    text: str,
    non_command_second_tokens: frozenset[str],
) -> list[tuple[int, str]]:
    """Extract `ord ...` CLI invocations from string values in a JSON manifest."""
    try:
        json.loads(text)
    except json.JSONDecodeError:
        return []

    extracted: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(line_no: int, raw: str) -> None:
        cleaned = re.sub(r"^\$\s*", "", raw.strip())
        for segment in re.split(r"\s*(?:&&|;|\||\u00b7)\s*", cleaned):
            seg = re.sub(r"\s+#.*$", "", segment.strip()).strip()
            if not re.match(r"^ord\s+", seg):
                continue
            seg = _strip_json_cmd_trailing_punct(seg)
            parts = seg.split()
            if len(parts) < 2:
                continue
            second = parts[1].lower()
            if second in non_command_second_tokens:
                continue
            if re.search(r"\bexited\s+\d+\b", seg):
                continue
            if second.startswith(("<", "...")) or re.match(r"^\d+\.\d+", second):
                continue
            key = (line_no, seg)
            if key not in seen:
                seen.add(key)
                extracted.append(key)

    ord_prose_re = re.compile(r"(?<![A-Za-z0-9_.-])(?:\$\s*)?(ord\s+[a-z][a-z0-9-]*[^\n]*)")

    for match in _JSON_STRING_TOKEN_RE.finditer(text):
        # Skip JSON object keys (string literals immediately followed by `:`).
        if text[match.end() :].lstrip().startswith(":"):
            continue
        try:
            value = json.loads(match.group(0))
        except json.JSONDecodeError:
            continue
        if not isinstance(value, str) or "ord " not in value:
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        for line in value.splitlines():
            stripped = line.strip()
            if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                record(line_no, stripped)
                continue
            pos = 0
            while pos < len(line):
                pm = ord_prose_re.search(line, pos)
                if pm is None:
                    break
                frag = pm.group(1)
                stop = _JSON_PROSE_ORD_STOP_RE.search(frag)
                if stop is not None:
                    frag = frag[: stop.start()]
                frag = frag.strip()
                if frag and "[" not in frag:
                    record(line_no, frag)
                advance = pm.start(1) + max(len(frag), 3)
                pos = max(advance, pm.start(1) + 1)

    return extracted