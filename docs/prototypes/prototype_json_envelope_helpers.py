"""Helper validators and Rust metadata parsers for `prototype_json_envelope_audit.py`."""

from __future__ import annotations

import json
from pathlib import Path
import re

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
RUST_CLI_METADATA_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
RUST_CLI_ERROR_FORMAT_RS = REPO_ROOT / "crates" / "pqvcs-cli-core" / "src" / "error" / "format.rs"
RUST_LOG_CLI_ARGS_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "log" / "cli_args.rs"
)
RUST_DIFF_CLI_ARGS_RS = (
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands" / "diff" / "cli_args.rs"
)

try:
    from docs.prototypes.prototype_clap_manual import (
        collect_manual_clap_impls,
        strip_rust_comments as _strip_clap_comments,
    )
except ModuleNotFoundError:
    from prototype_clap_manual import (
        collect_manual_clap_impls,
        strip_rust_comments as _strip_clap_comments,
    )

_PROOF_VERIFY_CONTRACT = "pqvcs/read-only-verifier-contract/v1"
_PROOF_VERIFY_FABRICATED_KEYS = ("bundle", "signature_profile", "run_id", "scope_match", "verified_offline")
_PROOF_VERIFY_EVIDENCE_KEYS = (
    "repository", "proposal", "policy", "warrant",
    "authorization", "integration", "durability", "publication",
)
_PROOF_VERIFY_REFUSAL_CODE_RE = re.compile(r"^ERR_(?:PCC|ACW)_[A-Z0-9_]+$")
_HTML_JSON_CODE_RE = re.compile(r"<code\b[^>]*>([\s\S]*?)</code>", re.IGNORECASE)

_RUST_SUPPORTS_JSON_FN_RE = re.compile(r"\bfn\s+supports_json\s*\([^)]*\)\s*->\s*bool\s*\{")
_RUST_MATCH_RE = re.compile(r"\bmatch\s+[^{]+\{")
_RUST_COMMAND_VARIANT_RE = re.compile(r"^Command::([A-Za-z_]\w*)(?:\s*\((.*)\))?$")
_RUST_SUBCOMMAND_VARIANT_RE = re.compile(r"[A-Za-z_]\w*::([A-Za-z_]\w*)")
_RUST_NEGATED_PATCH_RE = re.compile(r"^!\s*[A-Za-z_]\w*\.patch$")


def _extract_brace_block(text: str, open_brace_idx: int, max_chars: int = 2000) -> str:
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


def _validate_html_proof_verify_blocks(rel: str, text: str) -> list[dict[str, object]]:
    errors: list[dict[str, object]] = []
    for match in _HTML_JSON_CODE_RE.finditer(text):
        raw = re.sub(r"<[^>]+>", "", match.group(1)).strip()
        raw = raw.replace("&quot;", '"').replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        if not raw.startswith("{") or not raw.endswith("}"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("command") != "proof verify":
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        ok = obj.get("ok")
        body = obj.get("data") if ok is True else obj.get("error")
        if not isinstance(body, dict):
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "proof verify envelope missing data/error object"})
            continue
        for bad_key in _PROOF_VERIFY_FABRICATED_KEYS:
            if bad_key in body:
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_fabricated_key", "error": f"fabricated proof verify key `{bad_key}`"})
        if body.get("contract") != _PROOF_VERIFY_CONTRACT:
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": f"proof verify contract must be `{_PROOF_VERIFY_CONTRACT}`"})
        ev = body.get("evidence")
        if not isinstance(ev, dict) or any(not isinstance(ev.get(k), dict) or not isinstance(ev[k].get("status"), str) for k in _PROOF_VERIFY_EVIDENCE_KEYS):
            errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "proof verify evidence must contain all 8 canonical status objects"})
        if ok is True:
            if body.get("accepted") is not True or body.get("status") != "accepted" or body.get("code") != "OK" or not isinstance(body.get("verifier_status"), dict) or not isinstance(body.get("resource_budget"), dict) or not isinstance(body.get("input"), dict):
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_inner_schema", "error": "accepted proof verify missing canonical verifier fields"})
        elif ok is False:
            if body.get("kind") != "proof_refused":
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_error_kind", "error": f"proof verify refusal error.kind must be `proof_refused`, got `{body.get('kind')}`"})
            code = body.get("code")
            if not isinstance(code, str) or not _PROOF_VERIFY_REFUSAL_CODE_RE.match(code):
                errors.append({"file": rel, "line": line_no, "rule": "proof_verify_refusal_code", "error": f"proof verify refusal code must be canonical ERR_PCC_*/ERR_ACW_*, got `{code}`"})
            if "expected_scope" in body or code == "ERR_ACW_SCOPE":
                exp = body.get("expected_scope")
                if not isinstance(exp, list) or not all(isinstance(p, str) for p in exp):
                    errors.append({"file": rel, "line": line_no, "rule": "proof_verify_expected_scope_type", "error": "proof verify expected_scope must be a JSON array of strings"})
    return errors


def _strip_rust_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def _pascal_to_kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _strip_match_guard(lhs: str) -> str:
    depth = 0
    i = 0
    n = len(lhs)
    while i < n:
        ch = lhs[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif depth == 0 and lhs[i : i + 2] == "if":
            before_ok = i == 0 or lhs[i - 1].isspace()
            after_ok = i + 2 < n and lhs[i + 2].isspace()
            if before_ok and after_ok:
                return lhs[:i].strip()
        i += 1
    return lhs.strip()


def _extract_commands_from_pattern(lhs: str) -> list[str]:
    pattern = _strip_match_guard(lhs)
    commands: list[str] = []
    for alt in _split_top_level(pattern, "|"):
        alt = alt.strip()
        if not alt:
            continue
        m = _RUST_COMMAND_VARIANT_RE.match(alt)
        if not m:
            raise ValueError(f"Unrecognized Command pattern in supports_json: {alt!r}")
        top_cmd = _pascal_to_kebab(m.group(1))
        inner = (m.group(2) or "").strip()
        sub_variants = _RUST_SUBCOMMAND_VARIANT_RE.findall(inner) if inner else []
        if sub_variants:
            for sub in sub_variants:
                commands.append(f"{top_cmd} {_pascal_to_kebab(sub)}")
        else:
            commands.append(top_cmd)
    return commands


def parse_rust_unsupported_json_commands(metadata_rs: Path = RUST_CLI_METADATA_RS) -> list[str]:
    """Parse `supports_json()` in `crates/pqvcs-cli/src/cli/metadata.rs` without Cargo."""
    if not metadata_rs.exists():
        raise FileNotFoundError(f"Rust CLI metadata file not found: {metadata_rs}")
    cleaned = _strip_rust_comments(metadata_rs.read_text(encoding="utf-8"))
    fn_match = _RUST_SUPPORTS_JSON_FN_RE.search(cleaned)
    if not fn_match:
        raise ValueError(f"Could not locate fn supports_json in {metadata_rs}")
    fn_body = _extract_brace_block(cleaned, fn_match.end() - 1, max_chars=8000)
    match_hdr = _RUST_MATCH_RE.search(fn_body)
    if not match_hdr:
        raise ValueError(f"Could not locate match expression inside supports_json in {metadata_rs}")
    match_block = _extract_brace_block(fn_body, match_hdr.end() - 1, max_chars=8000)
    match_inner = match_block[1:-1]

    unsupported: set[str] = set()
    for raw_arm in _split_top_level(match_inner, ","):
        arm = raw_arm.strip()
        if not arm:
            continue
        if "=>" not in arm:
            raise ValueError(f"Malformed match arm in supports_json: {arm!r}")
        lhs, rhs = (part.strip() for part in arm.split("=>", 1))
        if rhs == "true":
            continue
        if rhs == "false":
            for cmd in _extract_commands_from_pattern(lhs):
                unsupported.add(cmd)
        elif _RUST_NEGATED_PATCH_RE.match(rhs):
            for cmd in _extract_commands_from_pattern(lhs):
                unsupported.add(f"{cmd} -p")
                unsupported.add(f"{cmd} --patch")
        else:
            raise ValueError(f"Unsupported supports_json arm expression {rhs!r} for pattern {lhs!r}")
    return sorted(unsupported)


_RUST_STABLE_KIND_FN_RE = re.compile(
    r"\bfn\s+stable_kind\s*\([^)]*\)\s*->\s*&'static\s+str\s*\{"
)
_RUST_STABLE_KIND_ARM_RE = re.compile(r'=>\s*"([a-z][a-z0-9_]*)"')
_PROTO_ERROR_KIND_CALL_RE = re.compile(
    r"""(?:\bcliErrorEnvelope\s*\(\s*[^,]+,\s*|\bundoErr\s*\(\s*)['"]([A-Za-z0-9_-]+)['"]"""
)


def parse_rust_error_kinds(format_rs: Path = RUST_CLI_ERROR_FORMAT_RS) -> list[str]:
    """Parse canonical `CliError::stable_kind()` strings from `format.rs`."""
    if not format_rs.exists():
        raise FileNotFoundError(f"Rust CLI error format file not found: {format_rs}")
    cleaned = _strip_rust_comments(format_rs.read_text(encoding="utf-8"))
    fn_match = _RUST_STABLE_KIND_FN_RE.search(cleaned)
    if not fn_match:
        raise ValueError(f"Could not locate fn stable_kind in {format_rs}")
    fn_body = _extract_brace_block(cleaned, fn_match.end() - 1, max_chars=24000)
    kinds = sorted(set(_RUST_STABLE_KIND_ARM_RE.findall(fn_body)))
    if not kinds:
        raise ValueError(f"No error kinds extracted from fn stable_kind in {format_rs}")
    return kinds


def parse_rust_log_flags(
    log_cli_args_rs: Path = RUST_LOG_CLI_ARGS_RS,
    diff_cli_args_rs: Path = RUST_DIFF_CLI_ARGS_RS,
) -> dict[str, bool]:
    """Parse `LogArgs` (including flattened `DiffWhitespaceArgs`) flags via `prototype_clap_manual.py`."""
    for path in (log_cli_args_rs, diff_cli_args_rs):
        if not path.exists():
            raise FileNotFoundError(f"Rust clap args file not found: {path}")
    manual_structs: dict[str, object] = {}
    manual_enums: dict[str, dict[str, tuple[str | None, bool, bool]]] = {}

    def _make_spec(flags, has_pos, pos_req, sub_enum, flattened, req_flags, req_pos):
        return {"flags": flags, "flattened": flattened}

    for path in (log_cli_args_rs, diff_cli_args_rs):
        cleaned = _strip_clap_comments(path.read_text(encoding="utf-8"))
        collect_manual_clap_impls(cleaned, _make_spec, manual_structs, manual_enums)

    if "LogArgs" not in manual_structs:
        raise ValueError(f"Could not locate impl clap::Args for LogArgs in {log_cli_args_rs}")
    log_spec = manual_structs["LogArgs"]
    resolved: dict[str, bool] = dict(log_spec["flags"])  # type: ignore[index]
    for flat_name in log_spec["flattened"]:  # type: ignore[index]
        if flat_name not in manual_structs:
            raise ValueError(f"Flattened LogArgs struct {flat_name!r} not found")
        resolved.update(manual_structs[flat_name]["flags"])  # type: ignore[index]
    return dict(sorted(resolved.items()))


def _validate_prototype_error_kinds(
    rel: str, text: str, allowed_kinds: set[str]
) -> list[dict[str, object]]:
    """Flag any non-canonical error.kind string literal passed to cliErrorEnvelope/undoErr."""
    errors: list[dict[str, object]] = []
    for match in _PROTO_ERROR_KIND_CALL_RE.finditer(text):
        kind = match.group(1)
        if kind not in allowed_kinds:
            line_no = text.count("\n", 0, match.start()) + 1
            errors.append({
                "file": rel,
                "line": line_no,
                "rule": "non_canonical_error_kind",
                "error": f"non-canonical CLI error.kind `{kind}` (must be in CliError::stable_kind() or proof_refused)",
            })
    return errors
