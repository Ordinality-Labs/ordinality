"""Warranted proof semantic audit helpers for site/site_audit.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def _has_cli_flag(cmd: str, *flags: str) -> bool:
    """Return True if any of `flags` appears as a CLI flag token in `cmd`."""
    return any(
        re.search(rf"(?:^|\s){re.escape(flag)}(?:=|\s|$)", cmd) is not None
        for flag in flags
    )


def _is_nonzero_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and bool(value.strip().strip("0"))


def audit_warranted_proof_semantics(
    site_dir: Path,
    fixtures: dict[str, Any],
    buttons: dict[str, dict[str, str]],
) -> list[str]:
    """Enforce flag-to-fixture semantics for warranted proof commands across site/."""
    errors: list[str] = []

    proof_create_cmd = buttons.get("proof-create", {}).get("example", "")
    proof_verify_cmd = buttons.get("proof-verify", {}).get("example", "")
    proof_create_fx = fixtures.get("proof-create")
    proof_show_fx = fixtures.get("proof-show")
    proof_verify_fx = fixtures.get("proof-verify")

    create_data = (
        proof_create_fx.get("json", {}).get("data")
        if isinstance(proof_create_fx, dict) and isinstance(proof_create_fx.get("json"), dict)
        else None
    )
    show_data = (
        proof_show_fx.get("json", {}).get("data")
        if isinstance(proof_show_fx, dict) and isinstance(proof_show_fx.get("json"), dict)
        else None
    )
    verify_data = (
        proof_verify_fx.get("json", {}).get("data")
        if isinstance(proof_verify_fx, dict) and isinstance(proof_verify_fx.get("json"), dict)
        else None
    )

    create_references_change_ocp = (
        isinstance(proof_create_fx, dict)
        and (
            "change.ocp" in str(proof_create_fx.get("diff", ""))
            or (isinstance(create_data, dict) and create_data.get("proof_path") == "change.ocp")
        )
    )
    if create_references_change_ocp and proof_create_cmd and not _has_cli_flag(proof_create_cmd, "--output", "-o"):
        errors.append(
            "site/try.html: button 'proof-create' references change.ocp in fixture output but omits --output/-o"
        )

    is_warranted_create = _has_cli_flag(proof_create_cmd, "--warrant")
    if is_warranted_create:
        if not isinstance(create_data, dict):
            errors.append("site/try-fixtures.generated.json: warranted 'proof-create' fixture missing JSON data")
        else:
            if not _is_nonzero_id(create_data.get("warrant_id")):
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-create' fixture must have non-null, non-zero warrant_id"
                )
            warrant_path = create_data.get("warrant_path")
            if not isinstance(warrant_path, str) or not warrant_path.strip():
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-create' fixture must have non-null warrant_path"
                )
            evidence = create_data.get("evidence")
            warrant_ev = evidence.get("warrant") if isinstance(evidence, dict) else None
            if not isinstance(warrant_ev, dict) or warrant_ev.get("status") != "verified":
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-create' fixture must have verified evidence.warrant"
                )
            elif warrant_ev.get("present") is False or "absence" in warrant_ev:
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-create' fixture contradicts --warrant "
                    "(evidence.warrant marks warrant absent)"
                )

        if not isinstance(show_data, dict):
            errors.append("site/try-fixtures.generated.json: warranted 'proof-show' fixture missing JSON data")
        else:
            show_ids = show_data.get("ids")
            show_warrant_id = show_ids.get("warrant_id") if isinstance(show_ids, dict) else None
            if not _is_nonzero_id(show_warrant_id):
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-show' fixture must have non-zero ids.warrant_id"
                )
            warrant_scope = show_data.get("warrant_scope")
            if not isinstance(warrant_scope, dict) or warrant_scope.get("present") is not True:
                errors.append(
                    "site/try-fixtures.generated.json: warranted 'proof-show' fixture must have warrant_scope.present == true"
                )

        if not isinstance(verify_data, dict) or not (
            isinstance(verify_data.get("evaluation_time"), int) and verify_data["evaluation_time"] > 0
        ):
            errors.append(
                "site/try-fixtures.generated.json: warranted 'proof-verify' fixture must record a positive integer evaluation_time"
            )

        if proof_verify_cmd and not _has_cli_flag(proof_verify_cmd, "--evaluation-time"):
            errors.append(
                "site/try.html: warranted 'proof-verify' button command must pass --evaluation-time"
            )

        docs_html_path = site_dir / "docs.html"
        if docs_html_path.is_file():
            docs_text = docs_html_path.read_text(encoding="utf-8")
            docs_verify_match = re.search(
                r'<code\b[^>]*\bid=["\']docs-cmd-proof-verify["\'][^>]*>(.*?)</code>',
                docs_text,
                flags=re.IGNORECASE | re.DOTALL,
            )
            if docs_verify_match:
                docs_verify_cmd = re.sub(r"<[^>]+>", "", docs_verify_match.group(1)).strip()
                if not _has_cli_flag(docs_verify_cmd, "--evaluation-time"):
                    errors.append(
                        "site/docs.html: #docs-cmd-proof-verify paired with warranted 'proof-verify' fixture must pass --evaluation-time"
                    )

    # Check workflow.html and site.js warranted `ord proof create` invocations.
    workflow_path = site_dir / "workflow.html"
    if workflow_path.is_file():
        workflow_text = workflow_path.read_text(encoding="utf-8")
        for match in re.finditer(r"ord\s+proof\s+create\b[^<\"'\n)]*", workflow_text):
            cmd = match.group(0).strip()
            if not _has_cli_flag(cmd, "--warrant"):
                errors.append(
                    f"site/workflow.html: warranted agent workflow `ord proof create` missing --warrant ({cmd!r})"
                )
            if "change.ocp" in workflow_text and not _has_cli_flag(cmd, "--output", "-o"):
                errors.append(
                    f"site/workflow.html: `ord proof create` paired with change.ocp missing --output/-o ({cmd!r})"
                )

    site_js_path = site_dir / "site.js"
    if site_js_path.is_file():
        site_js_text = site_js_path.read_text(encoding="utf-8")
        for match in re.finditer(r"change\.ocp\s*\(\s*(ord\s+proof\s+create\b[^)'\"\n]*)\)", site_js_text):
            cmd = match.group(1).strip()
            if not _has_cli_flag(cmd, "--warrant"):
                errors.append(
                    f"site/site.js: warranted `ord proof create` paired with change.ocp missing --warrant ({cmd!r})"
                )
            if not _has_cli_flag(cmd, "--output", "-o"):
                errors.append(
                    f"site/site.js: `ord proof create` paired with change.ocp missing --output/-o ({cmd!r})"
                )

    # Check `who` status pill count matches payload revisions length.
    who_fx = fixtures.get("who")
    if isinstance(who_fx, dict) and isinstance(who_fx.get("json"), dict):
        who_data = who_fx["json"].get("data")
        if isinstance(who_data, dict) and isinstance(who_data.get("revisions"), list):
            rev_count = len(who_data["revisions"])
            status_text = str(who_fx.get("status", ""))
            expected_prefix = f"{rev_count} {'revision' if rev_count == 1 else 'revisions'}"
            if not status_text.startswith(expected_prefix):
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'who' status {status_text!r} "
                    f"does not match payload revision count ({expected_prefix!r})"
                )

    return errors
