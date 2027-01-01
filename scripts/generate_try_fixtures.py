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
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRY_HTML = ROOT / "site" / "try.html"
DEFAULT_METADATA_RS = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
DEFAULT_OUTPUT = ROOT / "site" / "try-fixtures.generated.json"
DEFAULT_WORKFLOW_OUTPUT = ROOT / "site" / "workflow-proof-fixtures.generated.json"

FIXED_TIMESTAMP_ISO = "2026-01-15T12:00:00Z"
FIXED_TIMESTAMP_MS = 1768478400000
FIXED_LOG_TAIL_OFFSET = 40960
FIXED_VERSION_COMMIT = "dev"
FIXED_WORKFLOW_TAMPER_OFFSETS = {"composite": 28068, "strict": 27389}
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

try:
    from scripts.try_companion_fixtures import COMPANION_PROBE_FIXTURES
except ImportError:
    from try_companion_fixtures import COMPANION_PROBE_FIXTURES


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


def _rewrite_scope_ocp(raw: bytes, new_paths: list[bytes]) -> bytes:
    """Narrow warrant.paths (record 5, field 13) in a v1 .ocp bundle and recompute digests."""
    tag = b"pqvcs/change-proof/v1\x00"
    if not raw.startswith(tag):
        raise RuntimeError("expected pqvcs/change-proof/v1 bundle")
    pos = len(tag)
    (rec_count,) = struct.unpack_from(">I", raw, pos)
    pos += 4
    if rec_count != 11:
        raise RuntimeError(f"expected 11 proof records, got {rec_count}")
    records: list[tuple[int, list[list[Any]]]] = []
    for _ in range(rec_count):
        (rlen,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        rbody = raw[pos : pos + rlen]
        pos += rlen
        (rkind,) = struct.unpack_from(">Q", rbody, 0)
        (flen,) = struct.unpack_from(">I", rbody, 8)
        fbytes = rbody[12 : 12 + flen]
        fpos = 0
        (fcount,) = struct.unpack_from(">I", fbytes, fpos)
        fpos += 4
        fields: list[list[Any]] = []
        for _ in range(fcount):
            fid, vtype = struct.unpack_from(">QQ", fbytes, fpos)
            fpos += 16
            (plen,) = struct.unpack_from(">I", fbytes, fpos)
            fpos += 4
            fields.append([fid, vtype, fbytes[fpos : fpos + plen]])
            fpos += plen
        records.append((rkind, fields))

    def _enc_record(rkind: int, fields: list[list[Any]]) -> bytes:
        fbuf = bytearray(struct.pack(">I", len(fields)))
        for fid, vtype, payload in fields:
            fbuf += struct.pack(">QQI", fid, vtype, len(payload)) + payload
        return struct.pack(">QI", rkind, len(fbuf)) + bytes(fbuf)

    encoded_paths = bytearray(struct.pack(">I", len(new_paths)))
    for item in new_paths:
        encoded_paths += struct.pack(">I", len(item)) + item
    for rkind, fields in records:
        if rkind == 5:
            for field in fields:
                if field[0] == 13:
                    field[2] = bytes(encoded_paths)

    prefix = bytearray(tag + struct.pack(">I", rec_count))
    for rkind, fields in records[:10]:
        body = _enc_record(rkind, fields)
        prefix += struct.pack(">I", len(body)) + body
    transport_digest = hashlib.sha384(prefix).digest()
    for field in records[10][1]:
        if field[0] == 6:
            field[2] = transport_digest
    res_body = _enc_record(records[10][0], records[10][1])
    return bytes(prefix) + struct.pack(">I", len(res_body)) + res_body + struct.pack(">I", 48) + transport_digest


def _run_warranted_agent(
    ord_str: str, repo: Path, env: dict[str, str], scopes: list[str], edit_sh: str, warrant_path: Path
) -> Path:
    agent_sh = f'{edit_sh} && printf "READY\\n" && read _go && "{ord_str}" proof create --warrant "{warrant_path}" --json'
    scope_args = [arg for scope in scopes for arg in ("--scope", scope)]
    proc = subprocess.Popen(
        [ord_str, "agent", "--name", "agent", *scope_args, "--", "sh", "-c", agent_sh],
        cwd=str(repo), env=env, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stdin is not None
    if proc.stdout.readline().strip() != "READY":
        out, err = proc.communicate(timeout=15)
        raise RuntimeError(f"warranted agent did not signal READY:\nstdout:\n{out}\nstderr:\n{err}")
    _run_cmd([ord_str, "proof", "warrant", "--latest", "--output", str(warrant_path), "--json"], repo, env)
    out, err = proc.communicate("go\n", timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"warranted agent failed (exit {proc.returncode}):\nstdout:\n{out}\nstderr:\n{err}")
    for line in reversed(out.splitlines()):
        if line.strip().startswith("{"):
            return repo / json.loads(line)["data"]["proof_path"]
    raise RuntimeError(f"missing proof_path JSON in agent stdout:\n{out}")


def _normalize_workflow_envelope(value: Any, norm: _Normalizer, tamper_offset: int) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k == "evaluation_time" and isinstance(v, int):
                out[k] = FIXED_TIMESTAMP_MS
            elif k == "offset" and isinstance(v, int):
                out[k] = tamper_offset
            else:
                out[k] = _normalize_workflow_envelope(v, norm, tamper_offset)
        return out
    if isinstance(value, list):
        return [_normalize_workflow_envelope(item, norm, tamper_offset) for item in value]
    if isinstance(value, str):
        return norm.normalize_str(value)
    return value


def generate_workflow_proof_fixtures(ord_bin: Path) -> dict[str, dict[str, Any]]:
    """Run real `ord proof verify --json` for /how-it-works/ valid, tamper, and scope scenarios."""
    ord_str = str(ord_bin)
    norm = _Normalizer([(ord_str, "ord")])
    out: dict[str, dict[str, Any]] = {}
    for profile in ("composite", "strict"):
        with tempfile.TemporaryDirectory(prefix=f"ord-wf-proof-{profile}-") as tmp_root:
            tp = Path(tmp_root)
            env = _build_env(tp)
            repo = tp / "repo"
            vdir = tp / "verify"
            repo.mkdir()
            vdir.mkdir()
            init_args = [ord_str, "init", "--no-git"] + (["--strict"] if profile == "strict" else [])
            _run_cmd(init_args, repo, env)
            (repo / "charts").mkdir()
            (repo / "charts" / "Sales.tsx").write_text("export const SalesChart = () => <BarChart />;\n", encoding="utf-8")
            _run_cmd([ord_str, "save", "-m", "Save dashboard"], repo, env)

            valid_ocp = _run_warranted_agent(
                ord_str, repo, env, ["charts/**"],
                'printf "export const SalesChart = () => <LineChart />;\\n" > charts/Sales.tsx',
                tp / "tmp" / "allowed.acw",
            )
            eval_ms = str(int(time.time() * 1000))
            shutil.copy2(valid_ocp, vdir / "change.ocp")
            shutil.copytree(repo / ".ord" / "signers", vdir / "signers")
            valid_env = _parse_cli_json(
                _run_cmd([ord_str, "proof", "verify", "change.ocp", "--trust-anchors", "signers", "--evaluation-time", eval_ms, "--json"], vdir, env).stdout,
                f"workflow-{profile}-valid",
            )

            tampered = bytearray((vdir / "change.ocp").read_bytes())
            tampered[-1] ^= 0x01
            (vdir / "tampered.ocp").write_bytes(tampered)
            tamper_proc = _run_cmd(
                [ord_str, "proof", "verify", "tampered.ocp", "--trust-anchors", "signers", "--evaluation-time", eval_ms, "--json"],
                vdir, env, expect_ok=False,
            )
            tamper_env = json.loads(tamper_proc.stderr)
            if tamper_proc.returncode != 1 or tamper_env.get("error", {}).get("code") != "ERR_PCC_DIGEST_MISMATCH":
                raise RuntimeError(f"{profile} tamper expected ERR_PCC_DIGEST_MISMATCH, got: {tamper_proc.stderr!r}")

            scope_base = _run_warranted_agent(
                ord_str, repo, env, ["charts/**", "toolbar/**"],
                'mkdir -p toolbar && printf "export const SalesChart = () => <LineChart v2 />;\\n" > charts/Sales.tsx && printf "export function ExportCsv() { return null; }\\n" > toolbar/Export.tsx',
                tp / "tmp" / "allowed-scope.acw",
            )
            eval_ms2 = str(int(time.time() * 1000))
            (vdir / "scope.ocp").write_bytes(_rewrite_scope_ocp(scope_base.read_bytes(), [b"charts/Sales.tsx"]))
            scope_proc = _run_cmd(
                [ord_str, "proof", "verify", "scope.ocp", "--trust-anchors", "signers", "--evaluation-time", eval_ms2, "--json"],
                vdir, env, expect_ok=False,
            )
            scope_env = json.loads(scope_proc.stderr)
            if scope_proc.returncode != 1 or scope_env.get("error", {}).get("code") != "ERR_ACW_SCOPE":
                raise RuntimeError(f"{profile} scope expected ERR_ACW_SCOPE, got: {scope_proc.stderr!r}")

            offset = FIXED_WORKFLOW_TAMPER_OFFSETS[profile]
            out[profile] = {
                "valid": _normalize_workflow_envelope(valid_env, norm, offset),
                "tamper": _normalize_workflow_envelope(tamper_env, norm, offset),
                "scope": _normalize_workflow_envelope(scope_env, norm, offset),
            }
    return out


def _write_or_check(path: Path, rendered: str, *, check: bool, ord_arg: str, label: str) -> int:
    if check:
        if not path.is_file():
            print(f"error: generated fixture file missing: {path}", file=sys.stderr)
            return 1
        existing = path.read_text(encoding="utf-8")
        if existing != rendered:
            sys.stderr.writelines(
                difflib.unified_diff(
                    existing.splitlines(keepends=True), rendered.splitlines(keepends=True),
                    fromfile=str(path), tofile="<freshly generated>",
                )
            )
            print(f"\nerror: {path} is out of date; regenerate with:\n  python3 scripts/generate_try_fixtures.py --ord {ord_arg}", file=sys.stderr)
            return 1
        print(f"Verified {label} in {path} match real ord output.")
        return 0
    path.write_text(rendered, encoding="utf-8")
    print(f"Generated {label} at {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify deterministic /try/ and /how-it-works/ CLI fixtures from real `ord` outputs."
    )
    parser.add_argument("--ord", default=os.environ.get("ORD", "target/debug/ord"))
    parser.add_argument("--try-html", type=Path, default=DEFAULT_TRY_HTML)
    parser.add_argument("--metadata-rs", type=Path, default=DEFAULT_METADATA_RS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--workflow-output", type=Path, default=DEFAULT_WORKFLOW_OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    ord_bin = Path(args.ord).resolve()
    if not (ord_bin.is_file() and os.access(ord_bin, os.X_OK)):
        print(f"error: ord binary not found or not executable: {ord_bin}", file=sys.stderr)
        return 1

    fixtures = generate_fixtures(ord_bin, try_html=args.try_html, metadata_rs=args.metadata_rs)
    rc_try = _write_or_check(
        args.output, format_fixtures_json(fixtures), check=args.check, ord_arg=args.ord, label=f"{len(fixtures)} /try/ CLI fixtures"
    )
    wf_fixtures = generate_workflow_proof_fixtures(ord_bin)
    rc_wf = _write_or_check(
        args.workflow_output, format_fixtures_json(wf_fixtures), check=args.check, ord_arg=args.ord, label="6 /how-it-works/ proof fixtures"
    )
    return 0 if (rc_try == 0 and rc_wf == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
