"""Rust CLI JSON emitter field specs and manual clap flag helpers for site_audit."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from html import unescape
from pathlib import Path
from typing import Any

from site_audit_companions import (
    COMPANION_RUST_FIELD_SPECS,
    audit_companion_probe_contracts as _audit_companion_probe_contracts_impl,
)

_SITE_JS_PROOF_CODE_RE = re.compile(r"""\bcode:\s*(?:"([^"]+)"|'([^']+)')""")


def _parse_manual_clap_args_flags(
    rust_file: Path,
    text: str,
    struct_name: str,
    extract_brace_block: Callable[[str, int], str | None],
) -> set[str]:
    """Extract CLI long/short flags from a manual `impl clap::Args` block."""
    flags: set[str] = set()
    candidate_texts = [text]
    sibling_cli_args = (
        rust_file.parent / "cli_args.rs"
        if rust_file.name == "mod.rs"
        else rust_file.parent / rust_file.stem / "cli_args.rs"
    )
    if sibling_cli_args.is_file():
        candidate_texts.append(sibling_cli_args.read_text(encoding="utf-8"))
    impl_re = re.compile(rf"\bimpl\s+(?:clap::)?Args\s+for\s+{re.escape(struct_name)}\s*\{{")
    for cand_text in candidate_texts:
        impl_match = impl_re.search(cand_text)
        if not impl_match:
            continue
        impl_body = extract_brace_block(cand_text, impl_match.end() - 1) or ""
        for lm in re.finditer(r'\.long\s*\(\s*"([^"]+)"\s*\)', impl_body):
            flags.add(f"--{lm.group(1)}")
        for am in re.finditer(r'\.(?:visible_)?alias\s*\(\s*"([^"]+)"\s*\)', impl_body):
            alias = am.group(1)
            flags.add(alias if alias.startswith("-") else f"--{alias}")
        for sm in re.finditer(r"\.short\s*\(\s*'([^'])'\s*\)", impl_body):
            flags.add(f"-{sm.group(1)}")
        for sam in re.finditer(r"\.(?:visible_)?short_alias\s*\(\s*'([^'])'\s*\)", impl_body):
            flags.add(f"-{sam.group(1)}")
        if flags:
            break
    return flags


def _extract_json_object_fields(
    rust_block: str,
    receiver: str = "obj",
    *,
    include_helper_calls: bool = False,
) -> set[str]:
    """Extract top-level JSON field names written on a specific JsonObject receiver."""
    fields = set(
        re.findall(
            rf"\b{re.escape(receiver)}\.field_[a-z0-9_]+\(\s*\"([^\"]+)\"",
            rust_block,
        )
    )
    if include_helper_calls:
        fields.update(
            re.findall(
                rf"\bwrite_[a-z0-9_]+_field\(\s*{re.escape(receiver)}\s*,\s*\"([^\"]+)\"",
                rust_block,
            )
        )
    return fields


def _extract_rust_emitter_fields(
    repo_root: Path,
    fixture_name: str,
    sources: tuple[tuple[str, str, str, bool, bool], ...],
    extract_brace_block: Callable[[str, int], str | None],
) -> tuple[set[str], list[str]]:
    """Parse allowed top-level JSON `data` fields from Rust emitter functions.

    Each source tuple is `(rel_path, start_pattern, receiver, include_helpers, match_all)`.
    """
    fields: set[str] = set()
    errors: list[str] = []
    for rel_path, start_pattern, receiver, include_helpers, match_all in sources:
        rust_path = repo_root / rel_path
        if not rust_path.is_file():
            errors.append(f"{rust_path}: missing Rust CLI JSON emitter source for fixture '{fixture_name}'")
            continue
        text = rust_path.read_text(encoding="utf-8")
        matches = list(re.finditer(start_pattern, text))
        if not matches:
            errors.append(
                f"{rust_path}: could not locate JSON emitter block for fixture '{fixture_name}'"
            )
            continue
        selected = matches if match_all else matches[:1]
        extracted_here: set[str] = set()
        for match in selected:
            body = extract_brace_block(text, match.end() - 1)
            if body is None:
                errors.append(
                    f"{rust_path}: unterminated JSON emitter block for fixture '{fixture_name}'"
                )
                continue
            extracted_here.update(
                _extract_json_object_fields(
                    body,
                    receiver=receiver,
                    include_helper_calls=include_helpers,
                )
            )
        if not extracted_here:
            errors.append(
                f"{rust_path}: extracted zero JSON fields for fixture '{fixture_name}'"
            )
        fields.update(extracted_here)
    return fields, errors


_FIXTURE_RUST_FIELD_SPECS: dict[str, tuple[tuple[str, str, str, bool, bool], ...]] = {
    "init": (
        (
            "crates/pqvcs-cli-mutate/src/commands/init.rs",
            r'json::success_stream\(\s*"init"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "init-no-git": (
        (
            "crates/pqvcs-cli-mutate/src/commands/init.rs",
            r'json::success_stream\(\s*"init"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "status": (
        (
            "crates/pqvcs-cli-inspect/src/commands/status/status_json.rs",
            r"fn\s+write_status_data\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "save": (
        (
            "crates/pqvcs-cli-proof/src/commands/save/format.rs",
            r"fn\s+format_save_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "restore": (
        (
            "crates/pqvcs-cli-mutate/src/commands/restore.rs",
            r'json::success_stream\(\s*"restore"[^{]*\{',
            "obj",
            False,
            True,
        ),
        (
            "crates/pqvcs-cli-engine/src/commands/dry_run.rs",
            r"fn\s+write_wc_diff_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "log": (
        (
            "crates/pqvcs-cli-inspect/src/commands/log/json_output.rs",
            r"fn\s+render_revisions_json\b[^{]*\{",
            "data",
            False,
            False,
        ),
    ),
    "who": (
        (
            "crates/pqvcs-cli-inspect/src/commands/who.rs",
            r"fn\s+path_report_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "verify": (
        (
            "crates/pqvcs-cli-inspect/src/commands/verify_output.rs",
            r"fn\s+write_summary_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "agent-list": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent list"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "agent": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent/summary.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent"[^{]*\{',
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/summary.rs",
            r"fn\s+write_run_summary_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/metadata.rs",
            r"fn\s+write_metadata_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "agent-show": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent show"[^{]*\{',
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/summary.rs",
            r"fn\s+write_run_summary_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/metadata.rs",
            r"fn\s+write_metadata_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-engine/src/commands/agent_scope.rs",
            r"fn\s+write_scope_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/checkpoint.rs",
            r"fn\s+write_checkpoints_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "undo": (
        (
            "crates/pqvcs-cli-engine/src/commands/undo_engine.rs",
            r"fn\s+render_plan_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "resolve": (
        (
            "crates/pqvcs-cli-mutate/src/commands/resolve/json_output.rs",
            r"fn\s+format_list_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-warrant": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_warrant_created\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-create": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_create_accepted\b[\s\S]*?let\s+write_fields\s*=\s*\|obj[^|]*\|\s*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-verify": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_verify_accepted_styled\b[\s\S]*?let\s+write_fields\s*=\s*\|obj[^|]*\|\s*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-show": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_show.rs",
            r"fn\s+write_projection_json\b[^{]*\{",
            "w",
            True,
            False,
        ),
    ),
    "git-colocate": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+format_colocate_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "git-sync": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+format_sync_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "git-mapping": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+print_mapping_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    **COMPANION_RUST_FIELD_SPECS,
}


def audit_companion_probe_contracts(
    site_dir: Path,
    repo_root: Path,
    fixtures: dict[str, Any],
    extract_brace_block: Callable[[str, int], str | None],
) -> list[str]:
    """Enforce real CLI contracts for companion probes on /status/ and /docs/."""
    return _audit_companion_probe_contracts_impl(
        site_dir, repo_root, fixtures, extract_brace_block, _extract_rust_emitter_fields
    )


def audit_fixture_fields_and_refusal_codes(
    repo_root: Path,
    site_js_path: Path,
    fixtures: dict[str, Any],
    extract_brace_block: Callable[[str, int], str | None],
) -> list[str]:
    """Validate fixture data keys against Rust JSON emitters and proof refusal codes."""
    errors: list[str] = []

    refusal_rs = repo_root / "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs"
    valid_refusal_codes: set[str] = set()
    if not refusal_rs.is_file():
        errors.append(f"{refusal_rs}: missing Rust proof refusal source for site/site.js")
    else:
        refusal_text = refusal_rs.read_text(encoding="utf-8")
        refusal_match = re.search(
            r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{",
            refusal_text,
        )
        if not refusal_match:
            errors.append(f"{refusal_rs}: could not parse `RefusalCode::as_str` for site/site.js")
        else:
            refusal_body = extract_brace_block(refusal_text, refusal_match.end() - 1) or ""
            valid_refusal_codes = set(re.findall(r'Self::\w+\s*=>\s*"([^"]+)"', refusal_body))
            if not valid_refusal_codes:
                errors.append(f"{refusal_rs}: extracted zero refusal codes from `RefusalCode::as_str`")

    expected_fixture_fields: dict[str, set[str]] = {}
    for fx_name, fx_sources in _FIXTURE_RUST_FIELD_SPECS.items():
        fx_fields, fx_errs = _extract_rust_emitter_fields(
            repo_root, fx_name, fx_sources, extract_brace_block
        )
        errors.extend(fx_errs)
        if fx_fields:
            expected_fixture_fields[fx_name] = fx_fields

    for cmd, allowed_fields in expected_fixture_fields.items():
        fx = fixtures.get(cmd)
        if not isinstance(fx, dict):
            continue
        fx_json = fx.get("json")
        if not isinstance(fx_json, dict) or not isinstance(fx_json.get("data"), dict):
            continue
        for key in fx_json["data"]:
            if key not in allowed_fields:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' data key {key!r} "
                    "not emitted by Rust CLI --json handler"
                )

    if valid_refusal_codes and site_js_path.is_file():
        allowed_codes = valid_refusal_codes | {"OK"}
        site_js_text = site_js_path.read_text(encoding="utf-8")
        for match in _SITE_JS_PROOF_CODE_RE.finditer(site_js_text):
            code = match.group(1) or match.group(2)
            if code not in allowed_codes:
                errors.append(
                    f"site/site.js: unknown proof refusal code {code!r} "
                    "(not in RefusalCode::as_str or 'OK')"
                )

    errors.extend(
        audit_companion_probe_contracts(
            site_js_path.parent, repo_root, fixtures, extract_brace_block
        )
    )

    return errors


def _glob_matches(path: str, pattern: str) -> bool:
    """Match a POSIX repo path against a glob pattern supporting **, *, and ?."""
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.match("".join(parts), path) is not None


def _extract_js_object(text: str, key_pattern: str) -> str | None:
    """Return the brace-balanced JS object literal following key_pattern."""
    match = re.search(key_pattern + r"\s*\{", text)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    quote: str | None = None
    escaped = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return None


def _extract_js_string_list(block: str, field: str) -> list[str]:
    match = re.search(rf"""(?:['"]?{re.escape(field)}['"]?)\s*:\s*\[([^\]]*)\]""", block)
    if not match:
        return []
    return re.findall(r"""['"]([^'"]+)['"]""", match.group(1))


def _extract_scope_globs(cmd: str) -> list[str]:
    globs: list[str] = []
    for match in re.finditer(r"""--scope\s+(?:"([^"]+)"|'([^']+)'|(\S+))""", cmd):
        val = match.group(1) or match.group(2) or match.group(3)
        if val:
            globs.append(val)
    return globs


_WORKFLOW_PROOF_REFUSAL_SPEC: tuple[tuple[str, str, str, bool, bool], ...] = (
    (
        "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
        r"fn\s+format_verify_refusal_with_next_action_styled\b[\s\S]*?let\s+write_fields\s*=\s*\|obj[^|]*\|\s*\{",
        "obj",
        False,
        False,
    ),
)

_FORBIDDEN_WORKFLOW_PROOF_KEYS = (
    "bundle",
    "signature_profile",
    "run_id",
    "scope_match",
    "verified_offline",
)
_FORBIDDEN_WORKFLOW_ERROR_KINDS = ("DIGEST_MISMATCH", "SCOPE_VIOLATION")


def _extract_html_element_text(html_text: str, element_id: str) -> str | None:
    match = re.search(
        rf"""<([a-zA-Z0-9:-]+)\b[^>]*\bid=(?:"{re.escape(element_id)}"|'{re.escape(element_id)}')[^>]*>([\s\S]*?)</\1>""",
        html_text,
    )
    if not match:
        return None
    return unescape(re.sub(r"<[^>]+>", "", match.group(2))).strip()


def audit_workflow_proof_fixtures(
    site_dir: Path,
    repo_root: Path,
    extract_brace_block: Callable[[str, int], str | None],
) -> list[str]:
    """Validate /how-it-works/ proof fixtures against ord proof verify --json and pending gating."""
    errors: list[str] = []
    fixtures_path = site_dir / "workflow-proof-fixtures.generated.json"
    workflow_html_path = site_dir / "workflow.html"
    site_js_path = site_dir / "site.js"
    build_mjs_path = site_dir / "build.mjs"

    if workflow_html_path.is_file():
        workflow_html = workflow_html_path.read_text(encoding="utf-8")
        proof_json_text = _extract_html_element_text(workflow_html, "wf-proof-json")
        if not proof_json_text:
            errors.append("site/workflow.html: missing initial #wf-proof-json placeholder")
        else:
            if "Pending offline verification" not in proof_json_text:
                errors.append(
                    "site/workflow.html: initial #wf-proof-json must show pending offline verification placeholder"
                )
            compact = re.sub(r"\s+", "", proof_json_text)
            if '"ok":true' in compact or '"accepted":true' in compact:
                errors.append(
                    'site/workflow.html: initial #wf-proof-json must not contain "ok": true or "accepted": true while pending'
                )

    if site_js_path.is_file():
        site_js = site_js_path.read_text(encoding="utf-8")
        if "/*__WORKFLOW_PROOF_FIXTURES__*/ {}" not in site_js:
            errors.append(
                "site/site.js: missing /*__WORKFLOW_PROOF_FIXTURES__*/ {} injection placeholder"
            )
        for bad_kind in _FORBIDDEN_WORKFLOW_ERROR_KINDS:
            if f'"{bad_kind}"' in site_js or f"'{bad_kind}'" in site_js:
                errors.append(
                    f"site/site.js: contains invented proof error kind {bad_kind!r}"
                )
        for bad_key in ("signature_profile", "verified_offline", "scope_match"):
            if re.search(rf"""\b{re.escape(bad_key)}\b""", site_js):
                errors.append(
                    f"site/site.js: contains fabricated proof envelope key {bad_key!r}"
                )

    if build_mjs_path.is_file():
        build_mjs = build_mjs_path.read_text(encoding="utf-8")
        if "workflow-proof-fixtures.generated.json" not in build_mjs:
            errors.append(
                "site/build.mjs: must load and inject workflow-proof-fixtures.generated.json"
            )

    if not fixtures_path.is_file():
        errors.append(f"{fixtures_path}: missing generated workflow proof fixtures")
        return errors

    try:
        payload = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{fixtures_path}: invalid JSON: {exc}")
        return errors

    if not isinstance(payload, dict):
        errors.append(f"{fixtures_path}: top-level JSON must be an object")
        return errors

    accepted_fields, acc_errs = _extract_rust_emitter_fields(
        repo_root, "proof-verify", _FIXTURE_RUST_FIELD_SPECS["proof-verify"], extract_brace_block
    )
    errors.extend(acc_errs)
    refusal_fields, ref_errs = _extract_rust_emitter_fields(
        repo_root, "proof-verify-refusal", _WORKFLOW_PROOF_REFUSAL_SPEC, extract_brace_block
    )
    errors.extend(ref_errs)
    allowed_error_fields = refusal_fields | {"kind", "message"}

    for profile in ("composite", "strict"):
        prof_obj = payload.get(profile)
        if not isinstance(prof_obj, dict):
            errors.append(f"{fixtures_path}: missing profile {profile!r}")
            continue
        for mode, expected_ok, expected_code in (
            ("valid", True, "OK"),
            ("tamper", False, "ERR_PCC_DIGEST_MISMATCH"),
            ("scope", False, "ERR_ACW_SCOPE"),
        ):
            env = prof_obj.get(mode)
            label = f"site/workflow-proof-fixtures.generated.json[{profile}.{mode}]"
            if not isinstance(env, dict):
                errors.append(f"{label}: missing envelope object")
                continue
            if env.get("schema") != "ordinality.cli.v1":
                errors.append(f"{label}: schema must be 'ordinality.cli.v1'")
            if env.get("command") != "proof verify":
                errors.append(f"{label}: command must be 'proof verify'")
            if env.get("ok") is not expected_ok:
                errors.append(f"{label}: ok must be {expected_ok}")
            if expected_ok:
                data = env.get("data")
                if not isinstance(data, dict):
                    errors.append(f"{label}: missing data object")
                    continue
                if data.get("accepted") is not True or data.get("status") != "accepted" or data.get("code") != expected_code:
                    errors.append(f"{label}: valid data must have accepted=true, status='accepted', code='OK'")
                for req_key in ("contract", "evidence", "verifier_status"):
                    if req_key not in data:
                        errors.append(f"{label}: missing required data key {req_key!r}")
                for key in data:
                    if key in _FORBIDDEN_WORKFLOW_PROOF_KEYS:
                        errors.append(f"{label}: contains fabricated data key {key!r}")
                    elif accepted_fields and key not in accepted_fields:
                        errors.append(f"{label}: data key {key!r} not emitted by Rust proof verify handler")
            else:
                err = env.get("error")
                if not isinstance(err, dict):
                    errors.append(f"{label}: missing error object")
                    continue
                if err.get("kind") != "proof_refused":
                    errors.append(f"{label}: error.kind must be 'proof_refused' (got {err.get('kind')!r})")
                if err.get("accepted") is not False or err.get("status") != "refused" or err.get("code") != expected_code:
                    errors.append(
                        f"{label}: refusal error must have accepted=false, status='refused', code={expected_code!r}"
                    )
                for key in err:
                    if key in _FORBIDDEN_WORKFLOW_PROOF_KEYS:
                        errors.append(f"{label}: contains fabricated error key {key!r}")
                    elif refusal_fields and key not in allowed_error_fields:
                        errors.append(f"{label}: error key {key!r} not emitted by Rust proof verify refusal handler")

    return errors


COMPANION_FIXTURE_SCHEMAS: dict[str, str] = {
    "pqvcs-sign": "ordinality.sign.v1",
    "ord-tui": "ordinality.tui.v1",
    "ord-mcp": "ordinality.mcp.v1",
    "editors-vscode": "ordinality.cli.v1",
    "editors-neovim": "ordinality.cli.v1",
    "docs-prototypes": "ordinality.cli.v1",
}


def audit_try_fixtures(site_dir: Path) -> list[str]:
    """Verify generated CLI & companion fixtures cover all 23 /try/ buttons plus companion probes."""
    errors: list[str] = []
    try_html_path = site_dir / "try.html"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not try_html_path.is_file():
        return ["missing site/try.html"]
    if not fixtures_path.is_file():
        return ["missing site/try-fixtures.generated.json"]

    try_html = try_html_path.read_text(encoding="utf-8")
    button_cmds = re.findall(r'data-cmd="([^"]+)"', try_html)
    if not button_cmds:
        return ["site/try.html: no data-cmd buttons found"]

    try:
        fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(fixtures, dict):
        return ["site/try-fixtures.generated.json: top-level value must be a JSON object"]

    expected_keys = set(button_cmds) | set(COMPANION_FIXTURE_SCHEMAS.keys())
    actual_keys = set(fixtures.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    if missing:
        errors.append(f"site/try-fixtures.generated.json: missing button keys {missing}")
    if extra:
        errors.append(f"site/try-fixtures.generated.json: unexpected extra keys {extra}")

    non_json_cmds = {"restore", "proof-warrant", "proof-protect"}

    def _has_forbidden_key(obj: Any, forbidden: str) -> bool:
        if isinstance(obj, dict):
            if forbidden in obj:
                return True
            return any(_has_forbidden_key(v, forbidden) for v in obj.values())
        if isinstance(obj, list):
            return any(_has_forbidden_key(v, forbidden) for v in obj)
        return False

    all_keys = list(button_cmds) + [k for k in COMPANION_FIXTURE_SCHEMAS if k not in button_cmds]
    for key in all_keys:
        entry = fixtures.get(key)
        if not isinstance(entry, dict):
            continue
        for req_field in ("status", "diff", "json_pill"):
            if not isinstance(entry.get(req_field), str) or not entry[req_field].strip():
                errors.append(f"site/try-fixtures.generated.json[{key!r}]: missing non-empty {req_field}")
        payload = entry.get("json")
        if key in non_json_cmds:
            if payload is not None:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command must have json: null"
                )
            if "ok: true" in str(entry.get("json_pill", "")).lower():
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command must not show 'ok: true' pill"
                )
            if not isinstance(entry.get("json_text"), str) or not entry["json_text"].strip():
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command missing json_text"
                )
        else:
            if not isinstance(payload, dict):
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected JSON envelope object"
                )
                continue
            expected_env_keys = {"schema", "command", "ok", "data"}
            if set(payload.keys()) != expected_env_keys:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected envelope keys "
                    f"{sorted(expected_env_keys)}, got {sorted(payload.keys())}"
                )
            expected_schema = COMPANION_FIXTURE_SCHEMAS.get(key, "ordinality.cli.v1")
            if payload.get("schema") != expected_schema:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected schema {expected_schema!r}, "
                    f"got {payload.get('schema')!r}"
                )
            if payload.get("ok") is not True:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected ok: true"
                )
            if not isinstance(payload.get("data"), dict):
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected data object"
                )
            for forbidden in ("schema_version", "result"):
                if _has_forbidden_key(payload, forbidden):
                    errors.append(
                        f"site/try-fixtures.generated.json[{key!r}]: contains forbidden key {forbidden!r}"
                    )

    if '"schema_version"' in try_html or '"result"' in try_html:
        errors.append("site/try.html: contains drifted 'schema_version' or 'result' JSON keys")

    return errors