#!/usr/bin/env python3
"""Static JS/HTML envelope & inner payload validators for prototype_json_envelope_audit.py."""

from __future__ import annotations

import html as html_lib
import json
import re
from typing import Any

_VAR_ASSIGN_OBJECT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*=\s*\{")
_UNWRAPPED_CLI_PAYLOAD_FIELD_RE = re.compile(r"\bcommand\s*:\s*['\"]ord\b|\bok\s*:\s*true\b")
_CLI_ENVELOPE_SCHEMA_RE = re.compile(r"ordinality\.cli\.v1")
_INLINE_ENVELOPE_OPEN_RE = re.compile(r"\{\s*(?:['\"]?schema['\"]?\s*:\s*['\"]ordinality\.cli\.v1['\"])")
_CLI_ENVELOPE_CALL_RE = re.compile(r"\bcliEnvelope\s*\(\s*")
_EMIT_OR_BUILD_PR_RE = re.compile(r"\b(?:emitPr|buildPr|buildRehearsePr)\s*\(\s*")
_HTML_CODE_BLOCK_RE = re.compile(r"<code\b([^>]*)>([\s\S]*?)</code>", re.IGNORECASE)

# Narrow rollout baseline for pre-existing drifted prototype payloads tracked in a separate PR.
# Never applied when strict=True or when auditing temporary/test directories.
KNOWN_LIVE_ROLLOUT_DRIFT: frozenset[tuple[str, str]] = frozenset(
    {
        ("HowItWorks.html", "html_json_envelope_schema"),
        ("pr-workbench.js", "passthrough_pr_payload_drift"),
        ("pr-workbench-cli.js", "passthrough_pr_payload_drift"),
        ("workbench-branches-history.js", "unvalidated_dynamic_cli_envelope"),
        ("workbench-branches-history.js", "unvalidated_inline_cli_v1_envelope"),
        ("resolver-receipt.js", "adhoc_cli_envelope_schema_drift"),
        ("view-rehearsal-matrix.js", "adhoc_cli_envelope_schema_drift"),
        ("view-agent-ops.js", "adhoc_cli_envelope_schema_drift"),
        ("view-agent-ops.js", "invalid_cli_envelope_command"),
        ("view-trust-hosted-cli.js", "invalid_cli_envelope_command"),
        ("view-trust-hosted-events.js", "invalid_cli_envelope_command"),
    }
)


def extract_brace_block(text: str, open_brace_idx: int, max_chars: int = 2000) -> str:
    depth = 0
    end_limit = min(len(text), open_brace_idx + max_chars)
    for idx in range(open_brace_idx, end_limit):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : idx + 1]
    return text[open_brace_idx:end_limit]


def extract_paren_block(text: str, open_paren_idx: int, max_chars: int = 2500) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    end_limit = min(len(text), open_paren_idx + max_chars)
    for idx in range(open_paren_idx, end_limit):
        ch = text[idx]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx : idx + 1]
    return text[open_paren_idx:end_limit]


def find_unwrapped_var_json_stringify(text: str) -> list[tuple[int, str]]:
    """Find variable-bound CLI payload objects serialized via JSON.stringify(var) without ordinality.cli.v1."""
    flagged_vars: set[str] = set()
    for match in _VAR_ASSIGN_OBJECT_RE.finditer(text):
        var_name = match.group(1)
        block = extract_brace_block(text, match.end() - 1)
        if _UNWRAPPED_CLI_PAYLOAD_FIELD_RE.search(block) and not _CLI_ENVELOPE_SCHEMA_RE.search(block):
            flagged_vars.add(var_name)

    findings: list[tuple[int, str]] = []
    for var_name in sorted(flagged_vars):
        call_re = re.compile(rf"(?<!JSON\.parse\()JSON\.stringify\(\s*{re.escape(var_name)}\b")
        for call_match in call_re.finditer(text):
            line_no = text.count("\n", 0, call_match.start()) + 1
            findings.append((line_no, call_match.group(0)))
    return findings


def audit_inline_cli_v1_objects(text: str, rel: str, ccj: Any, contract: Any) -> list[dict[str, object]]:
    """Validate inline JS object literals declaring schema: 'ordinality.cli.v1' instead of skipping them."""
    findings: list[dict[str, object]] = []
    for match in _INLINE_ENVELOPE_OPEN_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        block = extract_brace_block(text, match.start())
        cmd_lit = re.search(r"""\bcommand\s*:\s*(['"])([^'"]+)\1""", block)
        if cmd_lit:
            cmd = cmd_lit.group(2).strip()
            if not ccj.is_valid_command_tag(cmd, contract):
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "invalid_inline_cli_v1_command",
                    "error": f"inline ordinality.cli.v1 object uses invalid command tag {cmd!r} (not in command_name.rs)",
                })
        else:
            cmd_dyn = re.search(r"""\bcommand\s*:\s*([A-Za-z_$][\w$.]*)""", block)
            if cmd_dyn:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unvalidated_inline_cli_v1_envelope",
                    "error": (
                        f"inline ordinality.cli.v1 object uses dynamic command `{cmd_dyn.group(1)}` "
                        "without a typed builder or schema validation"
                    ),
                })
        if re.search(r"\bok\s*:\s*true\b", block) and re.search(r"\berror\s*:", block):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "invalid_inline_cli_v1_envelope",
                "error": "inline ordinality.cli.v1 object has ok: true with error field",
            })
        if re.search(r"\bok\s*:\s*false\b", block) and re.search(r"\bdata\s*:", block):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "invalid_inline_cli_v1_envelope",
                "error": "inline ordinality.cli.v1 object has ok: false with data field",
            })
    return findings


def audit_pr_and_adhoc_envelope_calls(text: str, rel: str, ccj: Any, contract: Any) -> list[dict[str, object]]:
    """Validate pass-through buildPr/emitPr/buildRehearsePr calls and ad-hoc cliEnvelope calls."""
    findings: list[dict[str, object]] = []

    for match in _EMIT_OR_BUILD_PR_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        call_text = extract_paren_block(text, match.end() - 1)
        fn_name = match.group(0).split("(")[0].strip()
        if fn_name in ("emitPr", "buildPr"):
            sub_m = (
                re.search(r"""^\(\s*[^,]+,\s*['"]([a-z0-9-]+)['"]\s*,\s*\{""", call_text)
                if fn_name == "emitPr"
                else re.search(r"""^\(\s*['"]([a-z0-9-]+)['"]\s*,\s*\{""", call_text)
            )
            if sub_m:
                subcmd = sub_m.group(1)
                full_cmd = f"pr {subcmd}"
                if not ccj.is_valid_command_tag(full_cmd, contract):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "passthrough_pr_payload_drift",
                        "error": f"{fn_name} uses invalid PR command tag {full_cmd!r} (not in command_name.rs)",
                    })
                drifted_keys: list[str] = []
                if re.search(r"""\baction\s*:\s*['"](?:merge_refused|merge_dry_run)['"]""", call_text):
                    drifted_keys.append("action=merge_refused/merge_dry_run")
                for bad_key in ("planned_requests", "objects_written"):
                    if re.search(rf"\b{bad_key}\s*:", call_text):
                        drifted_keys.append(bad_key)
                if drifted_keys:
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "passthrough_pr_payload_drift",
                        "error": (
                            f"{fn_name}('{subcmd}', ...) passes unvalidated/invented PR payload key(s): "
                            f"{', '.join(drifted_keys)}"
                        ),
                    })
        elif fn_name == "buildRehearsePr":
            drifted_keys = [
                k for k in ("planned_requests", "objects_written", "overlay_cap_mib")
                if re.search(rf"\b{k}\s*:", call_text)
            ]
            if drifted_keys:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "passthrough_pr_payload_drift",
                    "error": f"buildRehearsePr passes invented payload key(s): {', '.join(drifted_keys)}",
                })

    for match in _CLI_ENVELOPE_CALL_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        prefix_ctx = text[max(0, match.start() - 16) : match.start()]
        if re.search(r"\bfunction\s*$", prefix_ctx):
            continue
        call_text = extract_paren_block(text, match.end() - 1)
        arg_lit = re.match(r"""^\(\s*(['"])([^'"]+)\1""", call_text)
        if arg_lit:
            cmd = arg_lit.group(2).strip()
            if cmd and not ccj.is_valid_command_tag(cmd, contract):
                if cmd not in ("split -p", "split --patch"):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "invalid_cli_envelope_command",
                        "error": f"cliEnvelope({cmd!r}, ...) uses invalid command tag (not in command_name.rs)",
                    })
            if cmd == "op log":
                bad = [k for k in ("mutations_written", "read_only", "recent_ops") if re.search(rf"\b{k}\s*:", call_text)]
                if bad or not re.search(r"\boperations\s*:", call_text):
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "adhoc_cli_envelope_schema_drift",
                        "error": (
                            f"ad-hoc cliEnvelope('op log', ...) drifts from Rust op log schema "
                            f"(invented={bad or 'none'}, requires `operations`)"
                        ),
                    })
            elif cmd == "agent policy":
                bad = [k for k in ("warrant_scope", "bundle_id") if re.search(rf"\b{k}\s*:", call_text)]
                if bad:
                    findings.append({
                        "file": rel,
                        "line": line_no,
                        "rule": "adhoc_cli_envelope_schema_drift",
                        "error": (
                            f"ad-hoc cliEnvelope('agent policy', ...) passes invented key(s): {', '.join(bad)}"
                        ),
                    })
        else:
            dyn_m = re.match(r"""^\(\s*([A-Za-z_$][\w$.]*)\s*,\s*\{""", call_text)
            if dyn_m:
                findings.append({
                    "file": rel,
                    "line": line_no,
                    "rule": "unvalidated_dynamic_cli_envelope",
                    "error": (
                        f"ad-hoc cliEnvelope({dyn_m.group(1)}, {{...}}) uses dynamic command tag with unvalidated inline payload"
                    ),
                })

    return findings


def audit_html_json_envelopes(text: str, rel: str, ccj: Any, contract: Any) -> list[dict[str, object]]:
    """Validate JSON `ordinality.cli.v1` envelopes embedded in prototype HTML <code> blocks."""
    findings: list[dict[str, object]] = []
    for match in _HTML_CODE_BLOCK_RE.finditer(text):
        body = html_lib.unescape(re.sub(r"<[^>]+>", "", match.group(2))).strip()
        if "ordinality.cli.v1" not in body or not body.startswith("{"):
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": f"invalid JSON in HTML envelope block: {exc}",
            })
            continue
        if not isinstance(payload, dict):
            continue
        cmd = payload.get("command")
        if not isinstance(cmd, str) or not ccj.is_valid_command_tag(cmd, contract):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": f"HTML JSON envelope uses invalid command tag {cmd!r} (not in command_name.rs)",
            })
            continue
        ok = payload.get("ok")
        if not isinstance(ok, bool):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": "HTML JSON envelope 'ok' must be a boolean",
            })
            continue
        inner = payload.get("data") if ok else payload.get("error")
        for _rule, msg in ccj.validate_inner_payload(cmd, ok, inner, contract):
            findings.append({
                "file": rel,
                "line": line_no,
                "rule": "html_json_envelope_schema",
                "error": msg,
            })
    return findings
