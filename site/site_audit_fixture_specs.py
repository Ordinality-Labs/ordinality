"""Rust CLI JSON emitter field specs and manual clap flag helpers for site_audit."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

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
    "agent-show": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent show"[^{]*\{',
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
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
}


_FIXTURE_REQUIRED_FIELDS: dict[str, frozenset[str]] = {
    "init": frozenset({"schema", "root", "op_id", "colocated", "git_colocation", "signing_profile", "hash", "device_key_id", "tracked_files"}),
    "init-no-git": frozenset({"schema", "root", "op_id", "colocated", "git_colocation", "signing_profile", "hash", "device_key_id", "tracked_files"}),
    "status": frozenset({"working_copy", "working_copy_prefix", "changes", "conflicts", "warnings"}),
    "save": frozenset({"schema", "dry_run", "change_id", "revision", "summary"}),
    "log": frozenset({"schema", "mode", "revisions"}),
    "who": frozenset({"schema", "mode", "path", "revisions"}),
    "verify": frozenset({"operations", "signers", "objects", "warnings"}),
    "agent-list": frozenset({"runs"}),
    "agent-show": frozenset({"run_id", "workload", "status", "scope", "changed_paths", "changes", "timeline"}),
    "undo": frozenset({"schema", "mode", "dry_run", "plans"}),
    "resolve": frozenset({"schema", "mode", "conflicts"}),
    "proof-create": frozenset({"accepted", "code", "proof_path", "proof_digest", "capsule_digest", "durable_receipt", "evidence"}),
    "proof-verify": frozenset({"contract", "accepted", "status", "code", "proof_digest", "capsule_digest", "evidence", "verifier_status", "missing_dependencies", "resource_budget", "evaluation_time", "input"}),
    "proof-show": frozenset({"diagnostic_only", "schema", "ids", "evidence_statuses", "warrant_scope", "publication"}),
    "git-colocate": frozenset({"schema", "already_colocated", "colocated"}),
    "git-sync": frozenset({"schema", "changed", "imported_commits", "exported_commits", "parked_refs", "updated_refs"}),
    "git-mapping": frozenset({"entries"}),
}

_PROOF_EVIDENCE_CATEGORIES: tuple[str, ...] = (
    "repository",
    "proposal",
    "policy",
    "warrant",
    "authorization",
    "integration",
    "durability",
    "publication",
)
_PROOF_BUDGET_KEYS: tuple[str, ...] = (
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


def _is_int_not_bool(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _extract_rust_error_kinds(repo_root: Path, extract_brace_block: Callable[[str, int], str | None]) -> set[str]:
    kinds: set[str] = set()
    err_rs = repo_root / "crates/pqvcs-cli-core/src/error/format.rs"
    if err_rs.is_file():
        text = err_rs.read_text(encoding="utf-8")
        m = re.search(r"pub\s+fn\s+stable_kind\s*\([^)]*\)\s*->\s*&'static\s+str\s*\{", text)
        if m:
            body = extract_brace_block(text, m.end() - 1) or ""
            kinds.update(re.findall(r'=>\s*"([a-z0-9_]+)"', body))
    proof_out_rs = repo_root / "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs"
    if proof_out_rs.is_file() and '"proof_refused"' in proof_out_rs.read_text(encoding="utf-8"):
        kinds.add("proof_refused")
    return kinds


def _validate_fixture_nested_types(cmd: str, data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    prefix = f"site/try-fixtures.generated.json: fixture '{cmd}'"

    if cmd == "status":
        changes = data.get("changes")
        if not isinstance(changes, list) or any(
            not isinstance(c, dict) or not isinstance(c.get("path"), str) or not isinstance(c.get("kind"), str)
            for c in changes
        ):
            errors.append(f"{prefix} data.changes must be a list of {{path: str, kind: str}}")
        git_obj = data.get("git")
        if git_obj is not None:
            if not isinstance(git_obj, dict) or not isinstance(git_obj.get("head"), dict) or not isinstance(git_obj["head"].get("branch"), str):
                errors.append(f"{prefix} data.git.head.branch must be a string")
    elif cmd == "save":
        summary = data.get("summary")
        if not isinstance(summary, dict) or any(not _is_int_not_bool(summary.get(k)) for k in ("added", "modified", "deleted")):
            errors.append(f"{prefix} data.summary must contain integer added/modified/deleted counts")
    elif cmd == "proof-verify":
        ev = data.get("evidence")
        if not isinstance(ev, dict) or any(
            not isinstance(ev.get(cat), dict) or not isinstance(ev[cat].get("status"), str)
            for cat in _PROOF_EVIDENCE_CATEGORIES
        ):
            errors.append(f"{prefix} data.evidence must include all 8 categories with string status")
        budget = data.get("resource_budget")
        if not isinstance(budget, dict) or any(not _is_int_not_bool(budget.get(k)) for k in _PROOF_BUDGET_KEYS):
            errors.append(f"{prefix} data.resource_budget must contain all 9 canonical integer limits")
        inp = data.get("input")
        if not isinstance(inp, dict) or not isinstance(inp.get("format"), str) or inp.get("canonical") is not True or not isinstance(inp.get("digest_basis"), str):
            errors.append(f"{prefix} data.input must contain format (str), canonical (true), and digest_basis (str)")
        vs = data.get("verifier_status")
        if not isinstance(vs, dict) or any(not isinstance(vs.get(k), str) for k in ("integrity", "authorization", "witness_quorum")):
            errors.append(f"{prefix} data.verifier_status must contain integrity, authorization, and witness_quorum strings")
    elif cmd == "proof-create":
        receipt = data.get("durable_receipt")
        if not isinstance(receipt, dict) or not isinstance(receipt.get("operation_id"), str) or not _is_int_not_bool(receipt.get("position")):
            errors.append(f"{prefix} data.durable_receipt must contain operation_id (str) and position (int)")
        ev = data.get("evidence")
        if not isinstance(ev, dict) or not isinstance(ev.get("warrant"), dict) or not isinstance(ev["warrant"].get("present"), bool):
            errors.append(f"{prefix} data.evidence.warrant.present must be a boolean")
    elif cmd == "proof-show":
        if data.get("diagnostic_only") is not True:
            errors.append(f"{prefix} data.diagnostic_only must be true")
        ws = data.get("warrant_scope")
        if not isinstance(ws, dict) or not isinstance(ws.get("present"), bool) or not isinstance(ws.get("paths"), list):
            errors.append(f"{prefix} data.warrant_scope must contain present (bool) and paths (list)")
    elif cmd == "git-mapping":
        entries = data.get("entries")
        if not isinstance(entries, list) or any(
            not isinstance(e, dict) or not isinstance(e.get("git"), str) or not isinstance(e.get("revision"), str)
            for e in entries
        ):
            errors.append(f"{prefix} data.entries must be a list of {{git: str, revision: str}}")
    elif cmd == "agent-list":
        runs = data.get("runs")
        if not isinstance(runs, list) or any(
            not isinstance(r, dict) or not isinstance(r.get("run_id"), str) or not isinstance(r.get("status"), str)
            for r in runs
        ):
            errors.append(f"{prefix} data.runs must be a list of objects with run_id and status strings")
    elif cmd == "agent-show":
        changes = data.get("changes")
        if not isinstance(changes, list) or any(
            not isinstance(c, dict) or not isinstance(c.get("path"), str)
            for c in changes
        ):
            errors.append(f"{prefix} data.changes must be a list of objects with string path")
    elif cmd in ("init", "init-no-git"):
        if not isinstance(data.get("colocated"), bool) or not _is_int_not_bool(data.get("tracked_files")):
            errors.append(f"{prefix} data.colocated (bool) and data.tracked_files (int) are required")
    return errors


def _validate_button_flag_parity(
    cmd: str,
    example: str,
    data: dict[str, Any],
    *,
    allow_rollout_proof_create: bool = False,
) -> list[str]:
    errors: list[str] = []
    prefix = f"site/try-fixtures.generated.json: fixture '{cmd}'"
    if "--no-git" in example and data.get("colocated") is not False:
        errors.append(f"{prefix} button passes --no-git but fixture data.colocated is {data.get('colocated')!r}")
    if "--dry-run" in example and "dry_run" in data and data.get("dry_run") is not True:
        errors.append(f"{prefix} button passes --dry-run but fixture data.dry_run is {data.get('dry_run')!r}")
    if cmd == "resolve" and "--list" in example and data.get("mode") != "list":
        errors.append(f"{prefix} button passes --list but fixture data.mode is {data.get('mode')!r}")
    if cmd == "proof-create" and "--warrant" in example and not (
        allow_rollout_proof_create and example.strip() == "ord proof create --warrant allowed.acw --json"
    ):
        warrant_ev = data.get("evidence", {}).get("warrant", {}) if isinstance(data.get("evidence"), dict) else {}
        if data.get("warrant_path") is None or data.get("warrant_id") is None or warrant_ev.get("present") is not True:
            errors.append(
                f"{prefix} button passes --warrant in {example!r} but fixture emits unwarranted output "
                f"(warrant_path={data.get('warrant_path')!r}, warrant.present={warrant_ev.get('present')!r})"
            )
    return errors


def audit_fixture_fields_and_refusal_codes(
    repo_root: Path,
    site_js_path: Path,
    fixtures: dict[str, Any],
    extract_brace_block: Callable[[str, int], str | None],
    *,
    button_examples: dict[str, str] | None = None,
    strict: bool = False,
) -> list[str]:
    """Validate fixture data keys, required fields, nested types, error kinds/codes, and button-flag parity."""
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

    valid_error_kinds = _extract_rust_error_kinds(repo_root, extract_brace_block)

    expected_fixture_fields: dict[str, set[str]] = {}
    for fx_name, fx_sources in _FIXTURE_RUST_FIELD_SPECS.items():
        fx_fields, fx_errs = _extract_rust_emitter_fields(
            repo_root, fx_name, fx_sources, extract_brace_block
        )
        errors.extend(fx_errs)
        if fx_fields:
            expected_fixture_fields[fx_name] = fx_fields

    is_live_repo_site = site_js_path.resolve() == (repo_root.resolve() / "site" / "site.js")

    for cmd, allowed_fields in expected_fixture_fields.items():
        fx = fixtures.get(cmd)
        if not isinstance(fx, dict):
            continue
        fx_json = fx.get("json")
        if not isinstance(fx_json, dict):
            continue
        if fx_json.get("ok") is False:
            err_obj = fx_json.get("error")
            if not isinstance(err_obj, dict):
                errors.append(f"site/try-fixtures.generated.json: fixture '{cmd}' ok=false missing error object")
            else:
                kind = err_obj.get("kind")
                if not isinstance(kind, str) or (valid_error_kinds and kind not in valid_error_kinds):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' error.kind {kind!r} "
                        "is not a canonical Rust CliError::stable_kind or 'proof_refused'"
                    )
                code = err_obj.get("code")
                if code is not None and (not isinstance(code, str) or (valid_refusal_codes and code not in valid_refusal_codes)):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' error.code {code!r} "
                        "is not a canonical Rust RefusalCode"
                    )
            continue

        data = fx_json.get("data")
        if not isinstance(data, dict):
            continue
        for key in data:
            if key not in allowed_fields:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' data key {key!r} "
                    "not emitted by Rust CLI --json handler"
                )
        req_fields = _FIXTURE_REQUIRED_FIELDS.get(cmd, frozenset())
        missing_req = sorted(req_fields - set(data.keys()))
        if missing_req:
            errors.append(
                f"site/try-fixtures.generated.json: fixture '{cmd}' missing required Rust data field(s): "
                f"{', '.join(missing_req)}"
            )
        errors.extend(_validate_fixture_nested_types(cmd, data))
        if button_examples and cmd in button_examples:
            errors.extend(
                _validate_button_flag_parity(
                    cmd,
                    button_examples[cmd],
                    data,
                    allow_rollout_proof_create=(not strict),
                )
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
