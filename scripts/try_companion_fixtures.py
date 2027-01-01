"""Companion tool and prototype probe fixtures surfaced on /docs/ and /status/.

Emitted deterministically by `scripts/generate_try_fixtures.py` after the 23
`/try/` CLI fixtures so `--check` verifies the full
`site/try-fixtures.generated.json` payload byte-for-byte.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

FIXED_TIMESTAMP_ISO = "2026-01-15T12:00:00Z"
FIXED_TIMESTAMP_MS = 1768478400000

PQVCS_SIGN_FIXTURE_ARTIFACT = "ord-v0.1.0-preview.1-x86_64-unknown-linux-gnu.tar.gz"
PQVCS_SIGN_FIXTURE_KEY_ID = (
    "a1b2c3d40090000000000000000000000000000000000000000000000000000000000000000000000000000000000090"
)
PQVCS_SIGN_FIXTURE_DIGEST = (
    "sha384:a1b2c3d40091000000000000000000000000000000000000000000000000000000000000000000000000000000000091"
)
PQVCS_SIGN_FIXTURE_LENGTH = 14829568
PQVCS_SIGN_FIXTURE_STATEMENT_ID = "d0c0b0a0009100000000000000000091"

COMPANION_PROBE_FIXTURES: dict[str, dict[str, Any]] = {
    "pqvcs-sign": {
        "status": "verified · composite ML-DSA-87 + P-384",
        "diff": (
            f"verified {PQVCS_SIGN_FIXTURE_ARTIFACT}\n"
            f"  digest     {PQVCS_SIGN_FIXTURE_DIGEST}\n"
            f"  length     {PQVCS_SIGN_FIXTURE_LENGTH}\n"
            f"  key        {PQVCS_SIGN_FIXTURE_KEY_ID}\n"
            "  profile    default (id-MLDSA87-ECDSA-P384-SHA512)\n"
            f"  statement  {PQVCS_SIGN_FIXTURE_STATEMENT_ID}\n"
            "claims checked (matched against your inputs; not attested by a third-party log):\n"
            f'  name       "{PQVCS_SIGN_FIXTURE_ARTIFACT}"\n'
            "unchecked signer claims (not checked by anyone):\n"
            '  repository "Ordinality-Labs/ordinality"\n'
            '  revision   "f1e2d3c400010000000000000000000000000001"\n'
            '  tag        "v0.1.0-preview.1"\n'
            "  run        (none)\n"
            "  signed at  2026-01-15T12:00:00Z (UTC)\n"
            "Pin the digest and the key, not the .pqsig file."
        ),
        "json": {
            "schema": "ordinality.sign.v1",
            "command": "verify",
            "ok": True,
            "data": {
                "verified": True,
                "file": PQVCS_SIGN_FIXTURE_ARTIFACT,
                "signature": f"{PQVCS_SIGN_FIXTURE_ARTIFACT}.pqsig",
                "digest": PQVCS_SIGN_FIXTURE_DIGEST,
                "length": PQVCS_SIGN_FIXTURE_LENGTH,
                "key_id": PQVCS_SIGN_FIXTURE_KEY_ID,
                "profile": "default",
                "algorithm": "id-MLDSA87-ECDSA-P384-SHA512",
                "statement_id": PQVCS_SIGN_FIXTURE_STATEMENT_ID,
                "claims": {
                    "name": PQVCS_SIGN_FIXTURE_ARTIFACT,
                    "repository": "Ordinality-Labs/ordinality",
                    "revision": "f1e2d3c400010000000000000000000000000001",
                    "tag": "v0.1.0-preview.1",
                    "run": None,
                    "signed_at_utc": "2026-01-15T12:00:00Z",
                    "signed_at_ms": 1768478400000,
                },
            },
        },
        "json_pill": "ok: true",
    },
    "ord-tui": {
        "status": "ready · Ratatui TUI",
        "diff": "ord-tui 0.1.0",
        "json": {
            "schema": "ordinality.tui.v1",
            "command": "version",
            "ok": True,
            "data": {
                "product": "ord-tui",
                "version": "0.1.0",
            },
        },
        "json_pill": "ok: true",
    },
    "ord-mcp": {
        "status": "stdio · JSON-RPC 2.0",
        "diff": "ord-mcp 0.1.0",
        "json": {
            "schema": "ordinality.mcp.v1",
            "command": "version",
            "ok": True,
            "data": {
                "product": "ord-mcp",
                "version": "0.1.0",
            },
        },
        "json_pill": "ok: true",
    },
    "docs-prototypes": {
        "status": "offline · 12 workbench views",
        "diff": (
            "docs/prototypes/ (built-in browser workbench)\n"
            "  mode       100% static client-side fixtures (0 network requests)\n"
            "  route      /workbench/#working-copy\n"
            "  views      12 interactive workflows + persistent CLI command drawer"
        ),
        "json": {
            "schema": "ordinality.cli.v1",
            "command": "docs-prototypes",
            "ok": True,
            "data": {
                "source_dir": "docs/prototypes/",
                "entry_route": "/workbench/#working-copy",
                "views_count": 12,
                "offline": True,
                "network_requests": 0,
                "command_drawer": True,
            },
        },
        "json_pill": "ok: true",
    },
}


def capture_version_companion(
    binary: Path,
    *,
    label: str,
    expected_schema: str,
    status: str,
    cwd: Path,
    env: dict[str, str],
    run_cmd: Callable[..., Any],
    parse_cli_json: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Capture `<binary> --version` and `<binary> --version --json` for a sidecar probe."""
    bin_str = str(binary)
    payload = parse_cli_json(
        run_cmd([bin_str, "--version", "--json"], cwd, env).stdout,
        label,
        expected_schema=expected_schema,
    )
    if payload.get("command") != "version":
        raise RuntimeError(f"{label}: expected command='version', got {payload.get('command')!r}")
    diff_txt = run_cmd([bin_str, "--version"], cwd, env).stdout.rstrip("\n")
    return {
        "status": status,
        "diff": diff_txt,
        "json": payload,
        "json_pill": "ok: true",
    }


def capture_pqvcs_sign_companion(
    pqvcs_sign_bin: Path,
    *,
    tmp_path: Path,
    env: dict[str, str],
    run_cmd: Callable[..., Any],
    parse_cli_json: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Capture and normalize real `pqvcs-sign verify` output for the companion probe."""
    sign_dir = tmp_path / "pqvcs-sign-probe"
    sign_dir.mkdir(parents=True, exist_ok=True)
    bin_str = str(pqvcs_sign_bin)

    key_json = parse_cli_json(
        run_cmd([bin_str, "key", "--json"], sign_dir, env).stdout,
        "pqvcs-sign key",
        expected_schema="ordinality.sign.v1",
    )
    raw_key_id = str(key_json["data"]["key_id"])

    artifact = sign_dir / PQVCS_SIGN_FIXTURE_ARTIFACT
    artifact.write_bytes(b"ordinality release archive fixture\n")
    run_cmd(
        [
            bin_str,
            "sign",
            PQVCS_SIGN_FIXTURE_ARTIFACT,
            "--repo",
            "Ordinality-Labs/ordinality",
            "--revision",
            "f1e2d3c400010000000000000000000000000001",
            "--tag",
            "v0.1.0-preview.1",
        ],
        sign_dir,
        env,
    )

    verify_json = parse_cli_json(
        run_cmd(
            [bin_str, "verify", PQVCS_SIGN_FIXTURE_ARTIFACT, "--key", raw_key_id, "--json"],
            sign_dir,
            env,
        ).stdout,
        "pqvcs-sign",
        expected_schema="ordinality.sign.v1",
    )
    verify_txt = run_cmd(
        [bin_str, "verify", PQVCS_SIGN_FIXTURE_ARTIFACT, "--key", raw_key_id],
        sign_dir,
        env,
    ).stdout.rstrip("\n")

    data = verify_json["data"]
    raw_digest = str(data["digest"])
    raw_length = int(data["length"])
    raw_statement_id = str(data["statement_id"])
    claims = data["claims"]
    raw_signed_at_utc = str(claims["signed_at_utc"])

    data["digest"] = PQVCS_SIGN_FIXTURE_DIGEST
    data["length"] = PQVCS_SIGN_FIXTURE_LENGTH
    data["key_id"] = PQVCS_SIGN_FIXTURE_KEY_ID
    data["statement_id"] = PQVCS_SIGN_FIXTURE_STATEMENT_ID
    claims["signed_at_utc"] = FIXED_TIMESTAMP_ISO
    claims["signed_at_ms"] = FIXED_TIMESTAMP_MS

    norm_txt = (
        verify_txt.replace(raw_digest, PQVCS_SIGN_FIXTURE_DIGEST)
        .replace(f"length     {raw_length}", f"length     {PQVCS_SIGN_FIXTURE_LENGTH}")
        .replace(raw_key_id, PQVCS_SIGN_FIXTURE_KEY_ID)
        .replace(raw_statement_id, PQVCS_SIGN_FIXTURE_STATEMENT_ID)
        .replace(raw_signed_at_utc, FIXED_TIMESTAMP_ISO)
    )
    return {
        "status": COMPANION_PROBE_FIXTURES["pqvcs-sign"]["status"],
        "diff": norm_txt,
        "json": verify_json,
        "json_pill": "ok: true",
    }


def build_companion_fixtures(
    *,
    editor_status_diff: str,
    editor_status_json: dict[str, Any],
    tmp_path: Path,
    env: dict[str, str],
    run_cmd: Callable[..., Any],
    parse_cli_json: Callable[..., dict[str, Any]],
    pqvcs_sign_bin: Path | None = None,
    ord_tui_bin: Path | None = None,
    ord_mcp_bin: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Build all companion probe fixtures from live binaries or deterministic fallbacks."""
    pqvcs_sign_entry = (
        capture_pqvcs_sign_companion(
            pqvcs_sign_bin, tmp_path=tmp_path, env=env, run_cmd=run_cmd, parse_cli_json=parse_cli_json
        )
        if pqvcs_sign_bin is not None
        else COMPANION_PROBE_FIXTURES["pqvcs-sign"]
    )
    ord_tui_entry = (
        capture_version_companion(
            ord_tui_bin,
            label="ord-tui",
            expected_schema="ordinality.tui.v1",
            status=COMPANION_PROBE_FIXTURES["ord-tui"]["status"],
            cwd=tmp_path,
            env=env,
            run_cmd=run_cmd,
            parse_cli_json=parse_cli_json,
        )
        if ord_tui_bin is not None
        else COMPANION_PROBE_FIXTURES["ord-tui"]
    )
    ord_mcp_entry = (
        capture_version_companion(
            ord_mcp_bin,
            label="ord-mcp",
            expected_schema="ordinality.mcp.v1",
            status=COMPANION_PROBE_FIXTURES["ord-mcp"]["status"],
            cwd=tmp_path,
            env=env,
            run_cmd=run_cmd,
            parse_cli_json=parse_cli_json,
        )
        if ord_mcp_bin is not None
        else COMPANION_PROBE_FIXTURES["ord-mcp"]
    )
    return {
        "pqvcs-sign": pqvcs_sign_entry,
        "ord-tui": ord_tui_entry,
        "ord-mcp": ord_mcp_entry,
        "editors-vscode": {
            "status": "SCM active · multi-root",
            "diff": editor_status_diff,
            "json": editor_status_json,
            "json_pill": "ok: true",
        },
        "editors-neovim": {
            "status": "Neovim 0.10+ · Lua plugin",
            "diff": editor_status_diff,
            "json": editor_status_json,
            "json_pill": "ok: true",
        },
        "docs-prototypes": COMPANION_PROBE_FIXTURES["docs-prototypes"],
    }
