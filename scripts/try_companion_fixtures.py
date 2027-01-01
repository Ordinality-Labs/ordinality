"""Companion tool and prototype probe fixtures surfaced on /docs/ and /status/.

Emitted deterministically by `scripts/generate_try_fixtures.py` after the 23
`/try/` CLI fixtures so `--check` verifies the full
`site/try-fixtures.generated.json` payload byte-for-byte.
"""

from __future__ import annotations

from typing import Any

COMPANION_PROBE_FIXTURES: dict[str, dict[str, Any]] = {
    "pqvcs-sign": {
        "status": "verified · composite ML-DSA-87 + P-384",
        "diff": (
            "verified ord-v0.1.0-preview.1-x86_64-unknown-linux-gnu.tar.gz\n"
            "  digest     sha384:a1b2c3d40091000000000000000000000000000000000000000000000000000000000000000000000000000000000091\n"
            "  length     14829568\n"
            "  key        a1b2c3d40090000000000000000000000000000000000000000000000000000000000000000000000000000000000090\n"
            "  profile    default (id-MLDSA87-ECDSA-P384-SHA512)\n"
            "  statement  d0c0b0a0009100000000000000000091\n"
            "Pin the digest and the key, not the .pqsig file."
        ),
        "json": {
            "schema": "ordinality.sign.v1",
            "command": "verify",
            "ok": True,
            "data": {
                "verified": True,
                "file": "ord-v0.1.0-preview.1-x86_64-unknown-linux-gnu.tar.gz",
                "signature": "ord-v0.1.0-preview.1-x86_64-unknown-linux-gnu.tar.gz.pqsig",
                "digest": "sha384:a1b2c3d40091000000000000000000000000000000000000000000000000000000000000000000000000000000000091",
                "length": 14829568,
                "key_id": "a1b2c3d40090000000000000000000000000000000000000000000000000000000000000000000000000000000000090",
                "profile": "default",
                "algorithm": "id-MLDSA87-ECDSA-P384-SHA512",
                "statement_id": "d0c0b0a0009100000000000000000091",
                "claims": {
                    "release": "v0.1.0-preview.1",
                    "target": "x86_64-unknown-linux-gnu",
                },
            },
        },
        "json_pill": "ok: true",
    },
    "ord-tui": {
        "status": "ready · Ratatui TUI (4 panes)",
        "diff": (
            "ord-tui 0.1.0 (dev, Ordinality)\n"
            "  backend    ord --json (local subprocess, zero daemon)\n"
            "  panes      Status · Log · Agent Runs · Diff\n"
            "  repo       /workspace/repo (colocated .git + .ord)\n"
            "  keys       j/k navigate · d diff · u undo dry-run · q quit"
        ),
        "json": {
            "schema": "ordinality.cli.v1",
            "command": "ord-tui",
            "ok": True,
            "data": {
                "version": "0.1.0",
                "commit": "dev",
                "backend": "ord --json",
                "daemon": False,
                "panes": ["status", "log", "agent-runs", "diff"],
                "workspace": "/workspace/repo",
                "git_colocated": True,
            },
        },
        "json_pill": "ok: true",
    },
    "ord-mcp": {
        "status": "stdio · JSON-RPC 2.0 (7 tools)",
        "diff": (
            "ord-mcp 0.1.0 (dev, Ordinality)\n"
            "  transport  stdio (JSON-RPC 2.0, local-first)\n"
            "  backend    ord --json (zero hosted calls)\n"
            "  tools      ord_status, ord_save, ord_log, ord_who, ord_verify, ord_undo_dry_run, ord_proof_verify"
        ),
        "json": {
            "schema": "ordinality.cli.v1",
            "command": "ord-mcp",
            "ok": True,
            "data": {
                "version": "0.1.0",
                "commit": "dev",
                "protocol": "jsonrpc-2.0",
                "transport": "stdio",
                "backend": "ord --json",
                "network_calls": False,
                "tools": [
                    "ord_status",
                    "ord_save",
                    "ord_log",
                    "ord_who",
                    "ord_verify",
                    "ord_undo_dry_run",
                    "ord_proof_verify",
                ],
            },
        },
        "json_pill": "ok: true",
    },
    "editors-vscode": {
        "status": "SCM active · multi-root",
        "diff": (
            "ordinality-vscode 0.1.0 (editors/vscode)\n"
            "  provider   VS Code Source Control (multi-root)\n"
            "  backend    ord --json (local CLI, no background daemon)\n"
            "  features   inline diffs · agent run grouping · selective undo · proof inspect"
        ),
        "json": {
            "schema": "ordinality.cli.v1",
            "command": "editors-vscode",
            "ok": True,
            "data": {
                "extension": "ordinality-vscode",
                "version": "0.1.0",
                "source_dir": "editors/vscode",
                "multi_root": True,
                "backend": "ord --json",
                "features": [
                    "source-control-provider",
                    "inline-diffs",
                    "agent-run-grouping",
                    "selective-undo",
                    "proof-inspect",
                ],
            },
        },
        "json_pill": "ok: true",
    },
    "editors-neovim": {
        "status": "Neovim 0.10+ · Lua plugin",
        "diff": (
            "ordinality.nvim 0.1.0 (editors/neovim)\n"
            "  runtime    Neovim 0.10+ (vim.system + vim.json, zero daemon)\n"
            "  backend    ord --json (ordinality.cli.v1)\n"
            "  features   status/diff · revision pickers · inline blame · selective undo"
        ),
        "json": {
            "schema": "ordinality.cli.v1",
            "command": "editors-neovim",
            "ok": True,
            "data": {
                "plugin": "ordinality.nvim",
                "version": "0.1.0",
                "source_dir": "editors/neovim",
                "neovim_min": "0.10",
                "backend": "ord --json",
                "features": [
                    "status-diff",
                    "revision-pickers",
                    "inline-blame",
                    "selective-undo",
                ],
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
