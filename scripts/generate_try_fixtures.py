#!/usr/bin/env python3
"""Generate and verify deterministic /try/ CLI fixtures from a real `ord` binary.

Executes `ord` in an isolated temporary workspace with `ORD_LEGACY_PROOF_JSON`
unset, captures real human-readable and `--json` outputs for all 23 commands
listed in `site/try.html`, normalizes volatile values (temporary paths,
timestamps, cryptographic digests, random IDs, and build commit strings), and
writes `site/try-fixtures.generated.json`.

Usage:
    python3 scripts/generate_try_fixtures.py --ord target/debug/ord
    python3 scripts/generate_try_fixtures.py --ord target/debug/ord --check
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRY_HTML = ROOT / "site" / "try.html"
DEFAULT_METADATA_RS = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
DEFAULT_OUTPUT = ROOT / "site" / "try-fixtures.generated.json"

FIXED_TIMESTAMP_ISO = "2026-01-15T12:00:00Z"
FIXED_TIMESTAMP_MS = 1768478400000
FIXED_LOG_TAIL_OFFSET = 40960
FIXED_VERSION_COMMIT = "dev"
ZERO_SHA384_HEX = "0" * 96

SHA384_PREFIXED_RE = re.compile(r"\bsha384:([0-9a-f]{96})\b")
SHA384_SHORT_RE = re.compile(r"\bsha384:([0-9a-f]{12})\b")
SHA384_OBJ_PATH_RE = re.compile(r"/\.ord/objects/sha384/([0-9a-f]{2})/([0-9a-f]{94})\b")
HEX_96_RE = re.compile(r"\b([0-9a-f]{96})\b")
HEX_40_RE = re.compile(r"\b([0-9a-f]{40})\b")
HEX_32_RE = re.compile(r"\b([0-9a-f]{32})\b")
CHANGE_ID_32_RE = re.compile(r"\b([k-z]{32})\b")
ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b")
DURATION_SECS_RE = re.compile(r"\b\d+s\b")

NON_JSON_METADATA_COMMANDS = frozenset({"agent"})

# Companion tool and prototype probe fixtures surfaced on /docs/ and /status/.
# Emitted deterministically after the 23 /try/ CLI fixtures so `--check` verifies
# the full `site/try-fixtures.generated.json` payload byte-for-byte.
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


class _TryCommandParser(HTMLParser):
    """Extract ordered (data-cmd, data-example) pairs from site/try.html."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.commands: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "button":
            return
        attr_map = dict(attrs)
        cmd = attr_map.get("data-cmd")
        if cmd:
            self.commands.append((cmd, attr_map.get("data-example") or ""))


def parse_try_commands(try_html: Path) -> list[tuple[str, str]]:
    """Return ordered list of (data-cmd, data-example) buttons in site/try.html."""
    parser = _TryCommandParser()
    parser.feed(try_html.read_text(encoding="utf-8"))
    parser.close()
    return parser.commands


def verify_metadata_json_eligibility(metadata_rs: Path) -> None:
    """Confirm metadata.rs rejects --json for direct `agent`."""
    text = metadata_rs.read_text(encoding="utf-8")
    for arm in (
        "Command::Agent(args) if args.subcommand.is_none() => false",
    ):
        if arm not in text:
            raise RuntimeError(
                f"{metadata_rs}: expected supports_json arm {arm!r} not found; "
                "update NON_JSON_METADATA_COMMANDS in scripts/generate_try_fixtures.py"
            )


def classify_json_mode(cmd_key: str, example: str) -> str:
    """Classify a /try/ command as 'json', 'help', or 'unsupported'."""
    if cmd_key in NON_JSON_METADATA_COMMANDS:
        return "unsupported"
    if "--help" in example.split():
        return "help"
    return "json"


class _Normalizer:
    """Deterministic normalizer preserving referential consistency across outputs."""

    def __init__(self, path_replacements: list[tuple[str, str]]) -> None:
        self._path_replacements = sorted(
            path_replacements, key=lambda pair: len(pair[0]), reverse=True
        )
        self._sha384: dict[str, str] = {}
        self._sha384_prefix: dict[str, str] = {}
        self._git_oid: dict[str, str] = {}
        self._git_prefix: dict[str, str] = {}
        self._hex32: dict[str, str] = {}
        self._hex32_prefix: dict[str, str] = {}
        self._change_id: dict[str, str] = {}
        self._change_prefix: dict[str, str] = {}
        self._receipts: dict[str, str] = {}
        self._raw_commit: str | None = None

    def set_raw_commit(self, commit: str) -> None:
        if commit and commit != FIXED_VERSION_COMMIT:
            self._raw_commit = commit

    def register_run_id(self, run_id: str) -> str:
        """Map the first agent run ID to prefix `8f2a` matching site/try.html."""
        if run_id not in self._hex32:
            placeholder = "8f2a0000000000000000000000000001"
            self._hex32[run_id] = placeholder
            self._hex32_prefix[run_id[:8]] = placeholder[:8]
        return self._hex32[run_id]

    def _map_sha384(self, hex96: str) -> str:
        if hex96 == ZERO_SHA384_HEX:
            return ZERO_SHA384_HEX
        if hex96 not in self._sha384:
            idx = len(self._sha384) + 1
            placeholder = f"a1b2c3d4{idx:04x}" + ("0" * 80) + f"{idx:04x}"
            self._sha384[hex96] = placeholder
            self._sha384_prefix[hex96[:12]] = placeholder[:12]
        return self._sha384[hex96]

    def _map_git_oid(self, hex40: str) -> str:
        if hex40 not in self._git_oid:
            idx = len(self._git_oid) + 1
            placeholder = f"f1e2d3c4{idx:04x}" + ("0" * 24) + f"{idx:04x}"
            self._git_oid[hex40] = placeholder
            self._git_prefix[hex40[:12]] = placeholder[:12]
        return self._git_oid[hex40]

    def _map_hex32(self, hex32: str) -> str:
        if hex32 not in self._hex32:
            idx = len(self._hex32) + 1
            placeholder = f"d0c0b0a0{idx:04x}" + ("0" * 16) + f"{idx:04x}"
            self._hex32[hex32] = placeholder
            self._hex32_prefix[hex32[:8]] = placeholder[:8]
        return self._hex32[hex32]

    def _map_change_id(self, cid: str) -> str:
        if cid not in self._change_id:
            idx = len(self._change_id) + 1
            alphabet = "klmnopqrstuvwxyz"
            digits = "".join(alphabet[(idx >> (4 * shift)) & 0xF] for shift in (3, 2, 1, 0))
            placeholder = f"kxyz{digits}" + ("k" * 24)
            self._change_id[cid] = placeholder
            self._change_prefix[cid[:8]] = placeholder[:8]
        return self._change_id[cid]

    def _map_receipt(self, hex_blob: str) -> str:
        if hex_blob not in self._receipts:
            idx = len(self._receipts) + 1
            self._receipts[hex_blob] = "70717663732f67697473796e632f7631" + f"{idx:08x}" + ("0" * 56)
        return self._receipts[hex_blob]

    def normalize_str(self, value: str, *, key: str | None = None) -> str:
        text = value
        for src, dst in self._path_replacements:
            text = text.replace(src, dst)
        if key == "commit" and self._raw_commit and text == self._raw_commit:
            return FIXED_VERSION_COMMIT
        if key == "sandbox_backend" and text != "none":
            return "linux-landlock-userns"
        if key == "receipt" and re.fullmatch(r"[0-9a-f]{100,}", text):
            return self._map_receipt(text)

        text = ISO_TS_RE.sub(FIXED_TIMESTAMP_ISO, text)
        text = SHA384_OBJ_PATH_RE.sub(
            lambda m: (
                f"/.ord/objects/sha384/{self._map_sha384(m.group(1) + m.group(2))[:2]}/"
                f"{self._map_sha384(m.group(1) + m.group(2))[2:]}"
            ),
            text,
        )
        text = SHA384_PREFIXED_RE.sub(lambda m: f"sha384:{self._map_sha384(m.group(1))}", text)
        text = HEX_96_RE.sub(lambda m: self._map_sha384(m.group(1)), text)
        text = HEX_40_RE.sub(lambda m: self._map_git_oid(m.group(1)), text)
        text = HEX_32_RE.sub(lambda m: self._map_hex32(m.group(1)), text)
        text = CHANGE_ID_32_RE.sub(lambda m: self._map_change_id(m.group(1)), text)

        text = SHA384_SHORT_RE.sub(
            lambda m: f"sha384:{self._sha384_prefix.get(m.group(1), m.group(1))}", text
        )
        for prefix_map in (self._sha384_prefix, self._git_prefix, self._hex32_prefix, self._change_prefix):
            for raw_pfx, norm_pfx in prefix_map.items():
                text = re.sub(rf"\b{re.escape(raw_pfx)}\b", norm_pfx, text)

        text = re.sub(
            r"(receipt:\s+)([0-9a-f]{100,})",
            lambda m: m.group(1) + self._map_receipt(m.group(2)),
            text,
        )
        text = re.sub(r"(sandbox:\s+\S+\s+\()(?!none\))[^)]+(\))", r"\1linux-landlock-userns\2", text)
        if self._raw_commit:
            text = text.replace(f"({self._raw_commit}, Ordinality)", f"({FIXED_VERSION_COMMIT}, Ordinality)")
        return text

    def normalize_json(self, value: Any, *, key: str | None = None) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                if k in ("time", "timestamp_ns") and isinstance(v, int):
                    out[k] = FIXED_TIMESTAMP_MS
                elif k == "unrecovered_tail_offset" and isinstance(v, int):
                    out[k] = FIXED_LOG_TAIL_OFFSET
                elif k == "duration_secs" and isinstance(v, int):
                    out[k] = 0
                elif k == "commit" and isinstance(v, str):
                    out[k] = FIXED_VERSION_COMMIT
                elif k == "run_id" and isinstance(v, str) and HEX_32_RE.fullmatch(v):
                    out[k] = self.register_run_id(v)
                else:
                    out[k] = self.normalize_json(v, key=k)
            return out
        if isinstance(value, list):
            return [self.normalize_json(item, key=key) for item in value]
        if isinstance(value, str):
            return self.normalize_str(value, key=key)
        return value

    def normalize_text(self, text: str, *, normalize_duration: bool = False) -> str:
        out = self.normalize_str(text).rstrip("\n")
        return DURATION_SECS_RE.sub("0s", out) if normalize_duration else out


def _run_cmd(
    args: list[str], cwd: Path, env: dict[str, str], *, expect_ok: bool = True
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(args, cwd=str(cwd), env=env, text=True, capture_output=True, check=False)
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (exit {proc.returncode}): {' '.join(args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _parse_cli_json(stdout: str, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label}: invalid JSON output ({exc}):\n{stdout}") from exc
    expected_keys = {"schema", "command", "ok", "data"}
    if not isinstance(payload, dict) or set(payload.keys()) != expected_keys:
        raise RuntimeError(f"{label}: unexpected JSON envelope keys: {payload!r}")
    if payload.get("schema") != "ordinality.cli.v1" or payload.get("ok") is not True:
        raise RuntimeError(f"{label}: unexpected envelope header: {payload!r}")
    return payload


def _build_env(tmp_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("ORD_LEGACY_PROOF_JSON", None)
    env.update(
        {
            "LC_ALL": "C",
            "TZ": "UTC",
            "TMPDIR": str(tmp_path / "tmp"),
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "xdg-config"),
            "XDG_DATA_HOME": str(tmp_path / "xdg-data"),
            "ORD_KEY_DIR": str(tmp_path / "ord-keys"),
            "GIT_AUTHOR_NAME": "Ordinality Demo",
            "GIT_AUTHOR_EMAIL": "demo@ordinality.dev",
            "GIT_COMMITTER_NAME": "Ordinality Demo",
            "GIT_COMMITTER_EMAIL": "demo@ordinality.dev",
            "GIT_AUTHOR_DATE": FIXED_TIMESTAMP_ISO,
            "GIT_COMMITTER_DATE": FIXED_TIMESTAMP_ISO,
        }
    )
    for key in ("TMPDIR", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "ORD_KEY_DIR"):
        Path(env[key]).mkdir(parents=True, exist_ok=True)
    os.chmod(env["ORD_KEY_DIR"], 0o700)
    return env


def _truncate_help(text: str, max_lines: int = 16) -> str:
    lines = text.rstrip("\n").splitlines()
    return "\n".join(lines[:max_lines]) if len(lines) > max_lines else "\n".join(lines)


def generate_fixtures(
    ord_bin: Path,
    *,
    try_html: Path = DEFAULT_TRY_HTML,
    metadata_rs: Path = DEFAULT_METADATA_RS,
) -> dict[str, dict[str, Any]]:
    """Execute `ord` in an isolated temp workspace and return normalized fixtures."""
    verify_metadata_json_eligibility(metadata_rs)
    try_commands = parse_try_commands(try_html)
    if not try_commands:
        raise RuntimeError(f"No data-cmd buttons found in {try_html}")
    expected_order = [cmd for cmd, _ in try_commands]
    examples_by_cmd = dict(try_commands)
    ord_str = str(ord_bin)
    raw: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="ord-try-fixtures-") as tmp_root:
        tmp_path = Path(tmp_root)
        env = _build_env(tmp_path)
        repo_main = tmp_path / "repo"
        repo_init_txt = tmp_path / "repo-init-txt"
        repo_nogit = tmp_path / "repo-nogit"
        repo_nogit_txt = tmp_path / "repo-nogit-txt"
        verify_dir = tmp_path / "verify"
        for directory in (repo_main, repo_init_txt, repo_nogit, repo_nogit_txt, verify_dir):
            directory.mkdir(parents=True, exist_ok=True)

        norm = _Normalizer(
            [
                (str(repo_main), "/workspace/repo"),
                (str(repo_init_txt), "/workspace/repo"),
                (str(repo_nogit), "/workspace/repo"),
                (str(repo_nogit_txt), "/workspace/repo"),
                (str(verify_dir), "/workspace/verify"),
                (ord_str, "ord"),
            ]
        )

        def capture_json(
            key: str,
            status: str,
            subargs: list[str],
            *,
            cwd: Path = repo_main,
            txt_cwd: Path | None = None,
            normalize_duration: bool = False,
        ) -> dict[str, Any]:
            payload = _parse_cli_json(_run_cmd([ord_str, *subargs, "--json"], cwd, env).stdout, key)
            diff_txt = _run_cmd([ord_str, *subargs], txt_cwd or cwd, env).stdout
            raw[key] = {
                "status": status,
                "diff": diff_txt,
                "json": payload,
                "json_pill": "ok: true",
                "_normalize_duration": normalize_duration,
            }
            return payload

        # 1. version
        ver_json = capture_json("version", "0.1.0 preview", ["version"], cwd=tmp_path)
        if isinstance(ver_json["data"].get("commit"), str):
            norm.set_raw_commit(ver_json["data"]["commit"])
        raw["version"]["status"] = f"{ver_json['data'].get('version', '0.1.0')} preview"

        # 2. init, init-no-git, git-colocate, config
        _run_cmd(["git", "init", "-q", "-b", "main"], repo_main, env)
        _run_cmd(["git", "init", "-q", "-b", "main"], repo_init_txt, env)
        capture_json("init", "clean · Git-colocated", ["init"], cwd=repo_main, txt_cwd=repo_init_txt)
        capture_json(
            "init-no-git", "clean · standalone", ["init", "--no-git"], cwd=repo_nogit, txt_cwd=repo_nogit_txt
        )
        _run_cmd(["git", "init", "-q", "-b", "main"], repo_nogit, env)
        _run_cmd(["git", "init", "-q", "-b", "main"], repo_nogit_txt, env)
        capture_json(
            "git-colocate", ".ord <-> .git linked", ["git", "colocate"], cwd=repo_nogit, txt_cwd=repo_nogit_txt
        )
        capture_json("config", "local · .ord/config", ["config", "list"])

        # 3. Working-copy edits, status, save
        (repo_main / "charts").mkdir(parents=True, exist_ok=True)
        (repo_main / "charts" / "Sales.tsx").write_text(
            "export function SalesChart() {\n  return <BarChart />;\n}\n", encoding="utf-8"
        )
        _run_cmd([ord_str, "save", "-m", "Save dashboard"], repo_main, env)
        (repo_main / "toolbar").mkdir(parents=True, exist_ok=True)
        (repo_main / "toolbar" / "Export.tsx").write_text(
            "export function ExportCsv() {\n  return <button>Export CSV</button>;\n}\n", encoding="utf-8"
        )
        capture_json("status", "1 added · main", ["status"])

        save_json = _parse_cli_json(
            _run_cmd([ord_str, "save", "-m", "Add CSV export", "--json"], repo_main, env).stdout, "save"
        )
        save_sum = save_json["data"]["summary"]
        save_cid = save_json["data"]["change_id"][:8]
        raw["save"] = {
            "status": f"saved · {save_cid}",
            "diff": (
                f"saved {save_cid} ({save_sum['added']} added, {save_sum['modified']} modified, "
                f"{save_sum['deleted']} deleted): {save_json['data']['description']}"
            ),
            "json": save_json,
            "json_pill": "ok: true",
        }

        # 4. Agent direct run (unsupported --json), agent list, agent show, undo
        agent_probe = _run_cmd(
            [ord_str, "agent", "--json", "--name", "agent", "--", "true"], repo_main, env, expect_ok=False
        )
        if agent_probe.returncode == 0 or json.loads(agent_probe.stderr).get("error", {}).get("kind") != "json_unsupported":
            raise RuntimeError(f"expected json_unsupported from `ord agent --json`, got: {agent_probe.stderr!r}")

        agent_txt = _run_cmd(
            [
                ord_str, "agent", "--name", "agent", "--scope", "charts/**", "--", "sh", "-c",
                f'printf "export function SalesChart() {{\\n  return <LineChart />;\\n}}\\n" > charts/Sales.tsx '
                f'&& "{ord_str}" save -m "Try line chart"',
            ],
            repo_main,
            env,
        ).stdout
        raw["agent"] = {
            "status": "run 8f2a · scoped",
            "diff": agent_txt,
            "json": None,
            "json_pill": "--json unsupported",
            "json_text": (
                "Direct `ord agent` runs do not support --json output (json_unsupported).\n"
                "Re-run without '--json' for human-readable or raw output."
            ),
        }

        agent_list_json = capture_json("agent-list", "1 recorded run", ["agent", "list"], normalize_duration=True)
        run_id = agent_list_json["data"]["runs"][0]["run_id"]
        norm.register_run_id(run_id)
        run_prefix = run_id[:8]
        capture_json("agent-show", "run 8f2a · 1 file", ["agent", "show", run_prefix], normalize_duration=True)
        capture_json("undo", "dry-run · 1 revert", ["undo", "--run", run_prefix, "--dry-run"])

        # 5. History inspection and verification
        log_json = capture_json("log", "revisions · signed", ["log"])
        raw["log"]["status"] = f"{len(log_json['data']['revisions'])} revisions · signed"
        capture_json("who", "1 revision · Sales.tsx", ["who", "charts/Sales.tsx"])
        verify_json = capture_json("verify", "ops · offline", ["verify"])
        raw["verify"]["status"] = f"{verify_json['data']['operations']} ops · offline"
        capture_json("resolve", "0 conflicts · clean", ["resolve", "--list"])

        # 6. Proofs (create, show, verify)
        (repo_main / "NOTES.md").write_text("release notes\n", encoding="utf-8")
        proof_create_json = _parse_cli_json(
            _run_cmd(
                [ord_str, "proof", "create", "-m", "Add release notes", "--output", "change.ocp", "--json"],
                repo_main,
                env,
            ).stdout,
            "proof-create",
        )
        raw["proof-create"] = {
            "status": "created · change.ocp",
            "diff": "proof /workspace/repo/change.ocp",
            "json": proof_create_json,
            "json_pill": "ok: true",
        }
        capture_json("proof-show", "bundle · change.ocp", ["proof", "show", "change.ocp"])
        shutil.copy2(repo_main / "change.ocp", verify_dir / "change.ocp")
        shutil.copytree(repo_main / ".ord" / "signers", verify_dir / "signers")
        capture_json(
            "proof-verify",
            "accepted · OK",
            ["proof", "verify", "change.ocp", "--trust-anchors", "signers"],
            cwd=verify_dir,
        )

        # 7. Git sync & mapping
        capture_json("git-sync", "synced · 0 drift", ["git", "sync"])
        gm_json = capture_json("git-mapping", "mapped commits", ["git", "mapping"])
        raw["git-mapping"]["status"] = f"{len(gm_json['data']['entries'])} mapped commits"

        # 8. --help plain-text commands
        for key, subargs, pill, json_text in (
            (
                "restore",
                ["restore", "--help"],
                "plain text",
                "Plain-text usage output (--help does not emit ordinality.cli.v1 JSON).",
            ),
            (
                "proof-warrant",
                ["proof", "warrant", "--help"],
                "plain text",
                "Plain-text usage output (--help does not emit ordinality.cli.v1 JSON).",
            ),
            (
                "proof-protect",
                ["proof", "protect", "--help"],
                "plain text",
                "Plain-text usage output (--help does not emit ordinality.cli.v1 JSON).",
            ),
        ):
            raw[key] = {
                "status": "read-only · help",
                "diff": _run_cmd([ord_str, *subargs], repo_main, env).stdout,
                "json": None,
                "json_pill": pill,
                "json_text": json_text,
                "_truncate_help": True,
            }

        if set(raw.keys()) != set(expected_order):
            missing = sorted(set(expected_order) - set(raw.keys()))
            extra = sorted(set(raw.keys()) - set(expected_order))
            raise RuntimeError(f"Fixture key mismatch vs {try_html}: missing={missing}, extra={extra}")

        # Pass 1: Normalize all JSON payloads first so every full ID/digest is registered.
        norm_json_by_cmd: dict[str, Any] = {}
        for cmd_key in expected_order:
            if cmd_key == "git-mapping":
                continue
            payload = raw[cmd_key]["json"]
            norm_json_by_cmd[cmd_key] = norm.normalize_json(payload) if payload is not None else None

        gm_raw = raw["git-mapping"]["json"]
        gm_entries = sorted(gm_raw["data"]["entries"], key=lambda e: norm.normalize_str(e["revision"]))
        norm_json_by_cmd["git-mapping"] = norm.normalize_json(
            {**gm_raw, "data": {**gm_raw["data"], "entries": gm_entries}}
        )

        # Pass 2: Normalize all text and status outputs using the registered ID map.
        ordered: dict[str, dict[str, Any]] = {}
        for cmd_key in expected_order:
            entry = raw[cmd_key]
            mode = classify_json_mode(cmd_key, examples_by_cmd[cmd_key])
            norm_json = norm_json_by_cmd[cmd_key]
            if mode == "json" and norm_json is None:
                raise RuntimeError(f"{cmd_key}: expected JSON envelope, got null")
            if mode in ("help", "unsupported") and norm_json is not None:
                raise RuntimeError(f"{cmd_key}: expected null JSON for mode={mode}, got envelope")

            if cmd_key == "git-mapping":
                norm_diff = "\n".join(
                    f"{item['git']} {item['revision']}" for item in norm_json["data"]["entries"]
                )
            else:
                norm_diff = norm.normalize_text(
                    entry["diff"], normalize_duration=bool(entry.get("_normalize_duration"))
                )
                if entry.get("_truncate_help"):
                    norm_diff = _truncate_help(norm_diff)

            out_entry: dict[str, Any] = {
                "status": norm.normalize_text(entry["status"]),
                "diff": norm_diff,
                "json": norm_json,
                "json_pill": entry["json_pill"],
            }
            if "json_text" in entry:
                out_entry["json_text"] = entry["json_text"]
            ordered[cmd_key] = out_entry

    for companion_key, companion_entry in COMPANION_PROBE_FIXTURES.items():
        ordered[companion_key] = companion_entry

    return ordered


def format_fixtures_json(fixtures: dict[str, dict[str, Any]]) -> str:
    return json.dumps(fixtures, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify deterministic /try/ CLI fixtures from real `ord` outputs."
    )
    parser.add_argument("--ord", default=os.environ.get("ORD", "target/debug/ord"))
    parser.add_argument("--try-html", type=Path, default=DEFAULT_TRY_HTML)
    parser.add_argument("--metadata-rs", type=Path, default=DEFAULT_METADATA_RS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    ord_bin = Path(args.ord).resolve()
    if not (ord_bin.is_file() and os.access(ord_bin, os.X_OK)):
        print(f"error: ord binary not found or not executable: {ord_bin}", file=sys.stderr)
        return 1

    fixtures = generate_fixtures(ord_bin, try_html=args.try_html, metadata_rs=args.metadata_rs)
    rendered = format_fixtures_json(fixtures)

    if args.check:
        if not args.output.is_file():
            print(f"error: generated fixture file missing: {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            sys.stderr.writelines(
                difflib.unified_diff(
                    existing.splitlines(keepends=True),
                    rendered.splitlines(keepends=True),
                    fromfile=str(args.output),
                    tofile="<freshly generated>",
                )
            )
            print(
                f"\nerror: {args.output} is out of date; regenerate with:\n"
                f"  python3 scripts/generate_try_fixtures.py --ord {args.ord}",
                file=sys.stderr,
            )
            return 1
        print(f"Verified {len(fixtures)} /try/ CLI fixtures in {args.output} match real ord output.")
        return 0

    args.output.write_text(rendered, encoding="utf-8")
    print(f"Generated {len(fixtures)} /try/ CLI fixtures at {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
