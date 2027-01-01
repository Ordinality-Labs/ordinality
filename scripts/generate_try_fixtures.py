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
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

try:
    from scripts.try_fixtures_workflow import (
        FIXED_WORKFLOW_TAMPER_OFFSETS,
        _rewrite_scope_ocp,
        generate_workflow_proof_fixtures as _generate_workflow_proof_fixtures_impl,
    )
except ImportError:
    from try_fixtures_workflow import (
        FIXED_WORKFLOW_TAMPER_OFFSETS,
        _rewrite_scope_ocp,
        generate_workflow_proof_fixtures as _generate_workflow_proof_fixtures_impl,
    )

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRY_HTML = ROOT / "site" / "try.html"
DEFAULT_METADATA_RS = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
DEFAULT_OUTPUT = ROOT / "site" / "try-fixtures.generated.json"
DEFAULT_WORKFLOW_OUTPUT = ROOT / "site" / "workflow-proof-fixtures.generated.json"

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

NON_JSON_METADATA_COMMANDS: frozenset[str] = frozenset()

try:
    from scripts.try_companion_fixtures import build_companion_fixtures
except ImportError:
    from try_companion_fixtures import build_companion_fixtures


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
    """Confirm metadata.rs allows --json for direct `agent`."""
    text = metadata_rs.read_text(encoding="utf-8")
    if "fn supports_json(" not in text:
        raise RuntimeError(f"{metadata_rs}: expected supports_json function not found")
    for forbidden_arm in (
        "Command::Agent(args) if args.subcommand.is_none() => false",
    ):
        if forbidden_arm in text:
            raise RuntimeError(
                f"{metadata_rs}: unexpected supports_json exclusion arm {forbidden_arm!r}; "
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
        self._raw_eval_time: str | None = None

    def set_raw_commit(self, commit: str) -> None:
        if commit and commit != FIXED_VERSION_COMMIT:
            self._raw_commit = commit

    def set_raw_eval_time(self, eval_time_ms: str) -> None:
        if eval_time_ms and eval_time_ms != str(FIXED_TIMESTAMP_MS):
            self._raw_eval_time = eval_time_ms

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
        if self._raw_eval_time:
            text = text.replace(self._raw_eval_time, str(FIXED_TIMESTAMP_MS))
        return text

    def normalize_json(self, value: Any, *, key: str | None = None) -> Any:
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in value.items():
                if k in ("time", "timestamp_ns", "evaluation_time") and isinstance(v, int):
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


def _parse_cli_json(stdout: str, label: str, *, expected_schema: str = "ordinality.cli.v1") -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label}: invalid JSON output ({exc}):\n{stdout}") from exc
    expected_keys = {"schema", "command", "ok", "data"}
    if not isinstance(payload, dict) or set(payload.keys()) != expected_keys:
        raise RuntimeError(f"{label}: unexpected JSON envelope keys: {payload!r}")
    if payload.get("schema") != expected_schema or payload.get("ok") is not True:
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


def _truncate_help(text: str) -> str:
    """Keep full command-specific help (up to Global Options) without splitting options."""
    cleaned = text.rstrip("\n")
    marker = "\n\nGlobal Options:\n"
    idx = cleaned.find(marker)
    return cleaned[:idx] if idx != -1 else cleaned


def generate_fixtures(
    ord_bin: Path,
    *,
    try_html: Path = DEFAULT_TRY_HTML,
    metadata_rs: Path = DEFAULT_METADATA_RS,
    pqvcs_sign_bin: Path | None = None,
    ord_tui_bin: Path | None = None,
    ord_mcp_bin: Path | None = None,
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
        art_dir = tmp_path / "proof-artifacts"
        for directory in (repo_main, repo_init_txt, repo_nogit, repo_nogit_txt, verify_dir, art_dir):
            directory.mkdir(parents=True, exist_ok=True)

        norm = _Normalizer(
            [
                (str(art_dir) + os.sep, ""),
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
        editor_status_json = _parse_cli_json(
            _run_cmd([ord_str, "status", "--no-snapshot", "--json"], repo_main, env).stdout,
            "editors-status",
        )
        editor_status_diff = _run_cmd([ord_str, "status", "--no-snapshot"], repo_main, env).stdout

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

        # 4. Agent direct run (--json supported), agent list, agent show, undo
        agent_proc = _run_cmd(
            [
                ord_str, "agent", "--json", "--name", "agent", "--scope", "charts/**", "--", "sh", "-c",
                f'printf "export function SalesChart() {{\\n  return <LineChart />;\\n}}\\n" > charts/Sales.tsx '
                f'&& "{ord_str}" save -m "Try line chart"',
            ],
            repo_main,
            env,
        )
        agent_json = _parse_cli_json(agent_proc.stdout, "agent")
        run_id = agent_json["data"]["run_id"]
        norm.register_run_id(run_id)
        run_prefix = agent_json["data"]["run_prefix"]
        next_cmds = agent_json["data"]["next_commands"]
        child_out = agent_proc.stderr.strip()
        agent_summary_lines = [
            f"agent run {run_prefix} ({agent_json['data']['status']})",
            f"  next: {next_cmds['show']} | {next_cmds['diff']} | {next_cmds['undo']}",
        ]
        agent_txt = f"{child_out}\n" + "\n".join(agent_summary_lines) if child_out else "\n".join(agent_summary_lines)
        raw["agent"] = {
            "status": "run 8f2a · scoped",
            "diff": agent_txt,
            "json": agent_json,
            "json_pill": "ok: true",
            "_normalize_duration": True,
        }

        capture_json("agent-list", "1 recorded run", ["agent", "list"], normalize_duration=True)
        capture_json("agent-show", "run 8f2a · 1 file", ["agent", "show", run_prefix], normalize_duration=True)
        capture_json("undo", "dry-run · 1 revert", ["undo", "--run", run_prefix, "--dry-run"])

        # 5. History inspection and verification
        log_json = capture_json("log", "revisions · signed", ["log"])
        raw["log"]["status"] = f"{len(log_json['data']['revisions'])} revisions · signed"
        who_json = capture_json("who", "revisions · Sales.tsx", ["who", "charts/Sales.tsx"])
        who_count = len(who_json["data"]["revisions"])
        raw["who"]["status"] = f"{who_count} {'revision' if who_count == 1 else 'revisions'} · Sales.tsx"
        verify_json = capture_json("verify", "ops · offline", ["verify"])
        raw["verify"]["status"] = f"{verify_json['data']['operations']} ops · offline"
        capture_json("resolve", "0 conflicts · clean", ["resolve", "--list"])

        # 6. Warranted proofs (delegated agent run + host-issued warrant + create, show, verify)
        ready_path = art_dir / "agent.ready"
        warrant_tmp = art_dir / "allowed.acw.tmp"
        warrant_path = art_dir / "allowed.acw"
        proof_path = art_dir / "change.ocp"
        proof_create_json_path = art_dir / "proof-create.json"
        helper_script = art_dir / "warranted_proof_agent.py"
        helper_script.write_text(
            f"#!/usr/bin/env python3\n"
            f"import subprocess, sys, time\n"
            f"from pathlib import Path\n"
            f'Path("charts/Sales.tsx").write_text('
            f'"export function SalesChart() {{\\n  return <LineChart variant=\\"warranted\\" />;\\n}}\\n", '
            f'encoding="utf-8")\n'
            f"Path({str(ready_path)!r}).write_text('ready\\n', encoding='utf-8')\n"
            f"warrant, deadline = Path({str(warrant_path)!r}), time.monotonic() + 30.0\n"
            f"while not warrant.exists():\n"
            f"    if time.monotonic() > deadline:\n"
            f"        sys.exit('timed out waiting for host warrant')\n"
            f"    time.sleep(0.02)\n"
            f"proc = subprocess.run(\n"
            f"    [{ord_str!r}, 'proof', 'create', '--warrant', str(warrant), '--output', {str(proof_path)!r}, '--json'],\n"
            f"    text=True, capture_output=True, check=False,\n"
            f")\n"
            f"if proc.returncode != 0:\n"
            f"    print(proc.stdout, proc.stderr, file=sys.stderr)\n"
            f"    sys.exit(proc.returncode)\n"
            f"Path({str(proof_create_json_path)!r}).write_text(proc.stdout, encoding='utf-8')\n",
            encoding="utf-8",
        )
        helper_script.chmod(0o755)
        agent_cmd = [
            ord_str,
            "agent",
            "--name",
            "agent",
            "--scope",
            "charts/**",
            "--allow-write",
            str(art_dir),
            "--",
            sys.executable,
            str(helper_script),
        ]
        agent_proc = subprocess.Popen(
            agent_cmd,
            cwd=str(repo_main),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 30.0
            while not ready_path.exists() and agent_proc.poll() is None:
                if time.monotonic() > deadline:
                    raise RuntimeError("timed out waiting for sandboxed ord agent to become ready")
                time.sleep(0.02)
            if agent_proc.poll() is None:
                _run_cmd([ord_str, "proof", "warrant", "--latest", "--output", str(warrant_tmp)], repo_main, env)
                warrant_tmp.replace(warrant_path)
            stdout, stderr = agent_proc.communicate(timeout=60)
            if agent_proc.returncode != 0:
                raise RuntimeError(
                    f"command failed (exit {agent_proc.returncode}): {' '.join(agent_cmd)}\n"
                    f"stdout:\n{stdout}\nstderr:\n{stderr}"
                )
        finally:
            if agent_proc.poll() is None:
                agent_proc.terminate()
                agent_proc.wait(timeout=5)

        proof_create_json = _parse_cli_json(
            proof_create_json_path.read_text(encoding="utf-8"),
            "proof-create",
        )
        raw["proof-create"] = {
            "status": "created · change.ocp",
            "diff": "proof /workspace/repo/change.ocp",
            "json": proof_create_json,
            "json_pill": "ok: true",
        }
        capture_json("proof-show", "bundle · change.ocp", ["proof", "show", str(proof_path)])
        shutil.copy2(proof_path, verify_dir / "change.ocp")
        shutil.copytree(repo_main / ".ord" / "signers", verify_dir / "signers")
        now_ms = str(int(time.time() * 1000))
        norm.set_raw_eval_time(now_ms)
        capture_json(
            "proof-verify",
            "accepted · OK",
            ["proof", "verify", "change.ocp", "--trust-anchors", "signers", "--evaluation-time", now_ms],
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

        # Normalize editor status probe after Pass 1/2 so /try/ placeholder indices stay untouched.
        ordered.update(
            build_companion_fixtures(
                editor_status_diff=norm.normalize_text(editor_status_diff),
                editor_status_json=norm.normalize_json(editor_status_json),
                tmp_path=tmp_path,
                env=env,
                run_cmd=_run_cmd,
                parse_cli_json=_parse_cli_json,
                pqvcs_sign_bin=pqvcs_sign_bin,
                ord_tui_bin=ord_tui_bin,
                ord_mcp_bin=ord_mcp_bin,
            )
        )

    return ordered


def format_fixtures_json(fixtures: dict[str, dict[str, Any]]) -> str:
    return json.dumps(fixtures, indent=2, ensure_ascii=False) + "\n"


def generate_workflow_proof_fixtures(ord_bin: Path) -> dict[str, dict[str, Any]]:
    """Run real `ord proof verify --json` for /how-it-works/ valid, tamper, and scope scenarios."""
    return _generate_workflow_proof_fixtures_impl(
        ord_bin,
        normalizer_cls=_Normalizer,
        build_env=_build_env,
        parse_cli_json=_parse_cli_json,
        run_cmd=_run_cmd,
        fixed_timestamp_ms=FIXED_TIMESTAMP_MS,
    )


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
    parser.add_argument("--pqvcs-sign", default=None, help="Optional path to pqvcs-sign binary for live verify fixture capture.")
    parser.add_argument("--ord-tui", default=None, help="Optional path to ord-tui binary for live --version fixture capture.")
    parser.add_argument("--ord-mcp", default=None, help="Optional path to ord-mcp binary for live --version fixture capture.")
    parser.add_argument("--try-html", type=Path, default=DEFAULT_TRY_HTML)
    parser.add_argument("--metadata-rs", type=Path, default=DEFAULT_METADATA_RS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--workflow-output", type=Path, default=DEFAULT_WORKFLOW_OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    def _resolve_optional_bin(raw_path: str | None, label: str) -> Path | None:
        if raw_path is None:
            return None
        resolved = Path(raw_path).resolve()
        if not (resolved.is_file() and os.access(resolved, os.X_OK)):
            print(f"error: {label} binary not found or not executable: {resolved}", file=sys.stderr)
            raise SystemExit(1)
        return resolved

    ord_bin = Path(args.ord).resolve()
    if not (ord_bin.is_file() and os.access(ord_bin, os.X_OK)):
        print(f"error: ord binary not found or not executable: {ord_bin}", file=sys.stderr)
        return 1
    pqvcs_sign_bin = _resolve_optional_bin(args.pqvcs_sign, "pqvcs-sign")
    ord_tui_bin = _resolve_optional_bin(args.ord_tui, "ord-tui")
    ord_mcp_bin = _resolve_optional_bin(args.ord_mcp, "ord-mcp")

    fixtures = generate_fixtures(
        ord_bin,
        try_html=args.try_html,
        metadata_rs=args.metadata_rs,
        pqvcs_sign_bin=pqvcs_sign_bin,
        ord_tui_bin=ord_tui_bin,
        ord_mcp_bin=ord_mcp_bin,
    )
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
