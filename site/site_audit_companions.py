"""Offline companion probe contract audits for /status/ and /docs/."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

COMPANION_RUST_FIELD_SPECS: dict[str, tuple[tuple[str, str, str, bool, bool], ...]] = {
    "pqvcs-sign": (
        (
            "crates/pqvcs-sign/src/verify_output.rs",
            r"fn\s+write_verified_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "editors-vscode": (
        (
            "crates/pqvcs-cli-inspect/src/commands/status/status_json.rs",
            r"fn\s+write_status_data\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "editors-neovim": (
        (
            "crates/pqvcs-cli-inspect/src/commands/status/status_json.rs",
            r"fn\s+write_status_data\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
}

_PQVCS_SIGN_CLAIMS_SPEC: tuple[tuple[str, str, str, bool, bool], ...] = (
    (
        "crates/pqvcs-sign/src/verify_output.rs",
        r"fn\s+write_claims_fields\b[^{]*\{",
        "obj",
        False,
        False,
    ),
)

_PQVCS_SIGN_KEY_CMD_RE = re.compile(r"pqvcs-sign\s+verify\b[^\"'<>\n]*?--key(?:=|\s+)([^\s\"'<>]+)")
_HEX_96_KEY_ID_RE = re.compile(r"^[0-9a-fA-F]{96}$")


def audit_companion_probe_contracts(
    site_dir: Path,
    repo_root: Path,
    fixtures: dict[str, Any],
    extract_brace_block: Callable[[str, int], str | None],
    extract_rust_emitter_fields: Callable[
        [Path, str, tuple[tuple[str, str, str, bool, bool], ...], Callable[[str, int], str | None]],
        tuple[set[str], list[str]],
    ],
) -> list[str]:
    """Enforce real CLI contracts for companion probes on /status/ and /docs/."""
    errors: list[str] = []

    # 1. Verify pqvcs-sign claims keys against write_claims_fields in verify_output.rs.
    claims_fields, claims_errs = extract_rust_emitter_fields(
        repo_root, "pqvcs-sign-claims", _PQVCS_SIGN_CLAIMS_SPEC, extract_brace_block
    )
    errors.extend(claims_errs)
    sign_fx = fixtures.get("pqvcs-sign")
    if isinstance(sign_fx, dict) and isinstance(sign_fx.get("json"), dict):
        sign_json = sign_fx["json"]
        if sign_json.get("command") != "verify":
            errors.append(
                f"site/try-fixtures.generated.json['pqvcs-sign']: expected command 'verify', got {sign_json.get('command')!r}"
            )
        sign_data = sign_json.get("data")
        claims = sign_data.get("claims") if isinstance(sign_data, dict) else None
        if not isinstance(claims, dict):
            errors.append("site/try-fixtures.generated.json['pqvcs-sign']: data.claims must be an object")
        elif claims_fields:
            actual_claims = set(claims.keys())
            extra_claims = sorted(actual_claims - claims_fields)
            missing_claims = sorted(claims_fields - actual_claims)
            if extra_claims:
                errors.append(
                    f"site/try-fixtures.generated.json['pqvcs-sign']: invented data.claims keys {extra_claims} "
                    f"(not emitted by write_claims_fields)"
                )
            if missing_claims:
                errors.append(
                    f"site/try-fixtures.generated.json['pqvcs-sign']: missing data.claims keys {missing_claims} "
                    f"(emitted by write_claims_fields)"
                )

    # 2. Verify pqvcs-sign --key arguments in site/status.html and site/docs.html are 96-char hex Key_IDs.
    for page_name in ("status.html", "docs.html"):
        page_path = site_dir / page_name
        if not page_path.is_file():
            continue
        page_text = page_path.read_text(encoding="utf-8")
        key_matches = list(_PQVCS_SIGN_KEY_CMD_RE.finditer(page_text))
        if not key_matches:
            errors.append(f"site/{page_name}: missing pqvcs-sign verify --key command")
            continue
        for match in key_matches:
            key_val = match.group(1)
            if not _HEX_96_KEY_ID_RE.match(key_val):
                errors.append(
                    f"site/{page_name}: pqvcs-sign verify --key {key_val!r} must be a 96-hex-character Key_ID "
                    f"(got {len(key_val)} chars)"
                )

    # 3. Verify editors-vscode and editors-neovim emit real `ord status --no-snapshot --json` (`command: "status"`).
    for editor_key in ("editors-vscode", "editors-neovim"):
        ed_fx = fixtures.get(editor_key)
        if not isinstance(ed_fx, dict) or not isinstance(ed_fx.get("json"), dict):
            continue
        ed_cmd = ed_fx["json"].get("command")
        if ed_cmd != "status":
            errors.append(
                f"site/try-fixtures.generated.json[{editor_key!r}]: expected command 'status', got {ed_cmd!r}"
            )

    # 4. Verify ord-tui and ord-mcp emit real `--version` / `--version --json` envelopes.
    for sidecar_key in ("ord-tui", "ord-mcp"):
        sc_fx = fixtures.get(sidecar_key)
        if not isinstance(sc_fx, dict) or not isinstance(sc_fx.get("json"), dict):
            continue
        sc_json = sc_fx["json"]
        if sc_json.get("command") != "version":
            errors.append(
                f"site/try-fixtures.generated.json[{sidecar_key!r}]: expected command 'version', got {sc_json.get('command')!r}"
            )
        sc_data = sc_json.get("data")
        if not isinstance(sc_data, dict) or set(sc_data.keys()) != {"product", "version"}:
            errors.append(
                f"site/try-fixtures.generated.json[{sidecar_key!r}]: expected data keys ['product', 'version'], "
                f"got {sorted(sc_data.keys()) if isinstance(sc_data, dict) else type(sc_data).__name__}"
            )
        else:
            if sc_data.get("product") != sidecar_key:
                errors.append(
                    f"site/try-fixtures.generated.json[{sidecar_key!r}]: expected data.product={sidecar_key!r}, "
                    f"got {sc_data.get('product')!r}"
                )
            expected_diff = f"{sidecar_key} {sc_data.get('version')}"
            if sc_fx.get("diff") != expected_diff:
                errors.append(
                    f"site/try-fixtures.generated.json[{sidecar_key!r}]: expected plain-text diff {expected_diff!r}, "
                    f"got {sc_fx.get('diff')!r}"
                )

    return errors
