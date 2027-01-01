#!/usr/bin/env python3
"""Generate and verify site/cli-fixtures.json from the compiled ord binary.

Runs `ord` offline against seeded temporary repositories, captures real
`ordinality.cli.v1` JSON envelopes for every JSON-capable command in
`site/try.html`, emits `json: null` with a plain-text `jsonNotice` for
non-JSON commands and `--help` invocations, and normalizes dynamic values
(temp paths, timestamps, random hashes, durations) deterministically.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = ROOT / "site" / "cli-fixtures.json"
DEFAULT_TRY_HTML = ROOT / "site" / "try.html"
DEFAULT_METADATA_RS = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"

_SHA384_RE = re.compile(r"^sha384:[0-9a-f]{96}$")
_SHA384_PREFIX_RE = re.compile(r"^sha384:[0-9a-f]{12}$")
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX12_RE = re.compile(r"^[0-9a-f]{12}$")
_CHANGE_ID_RE = re.compile(r"^[k-z]{32}$")
_CHANGE_PREFIX_RE = re.compile(r"^[k-z]{8}$")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_WARRANT_PATH_RE = re.compile(r"^\.ord/proofs/warrants/[0-9a-f]{96}\.acw$")
_LONG_HEX_RE = re.compile(r"^[0-9a-f]{100,}$")
_SIGNER_YOU_RE = re.compile(r"^you ([0-9a-f]{12})$")
_SIGNER_AGENT_RE = re.compile(r"^agent ([0-9a-f]{8}) (.+)$")

_FIXED_TIMESTAMP = "2026-01-15T10:00:00Z"
_FIXED_EPOCH_MS = 1768471200000
_FIXED_RUN_ID = "8f2a9c41000000000000000000000001"
_FIXED_REPO_ID = "0123456789abcdef0123456789abcdef"

_FIXTURE_DISPLAY: dict[str, dict[str, str]] = {
    "init": {
        "status": "clean · Git-colocated",
        "diff": (
            "Initialized Git-colocated repository in .ord/ beside .git/\n"
            "Working copy: clean (0 modified, 0 conflicted)\n"
            "HEAD: rev_4091 (composite ML-DSA-87 + ECDSA P-384)"
        ),
    },
    "init-no-git": {
        "status": "clean · standalone",
        "diff": (
            "Initialized standalone repository in .ord/\n"
            "Working copy: clean (0 modified, 0 conflicted)\n"
            "HEAD: rev_4091 (composite ML-DSA-87 + ECDSA P-384)"
        ),
    },
    "status": {
        "status": "2 modified · rev_4092",
        "diff": (
            "On branch main (HEAD rev_4092)\n"
            " M charts/Sales.tsx   (+1 -1, run 8f2a)\n"
            " A toolbar/Export.tsx (+24 -0, human)\n\n"
            "@@ -14,3 +14,3 @@ export function SalesChart()\n"
            "-  return <BarChart data={monthlySales} />;\n"
            "+  return <LineChart data={monthlySales} />;"
        ),
    },
    "save": {
        "status": "saved · rev_4093",
        "diff": (
            'Recorded signed revision rev_4093 ("Add CSV export")\n'
            "  A toolbar/Export.tsx (+24 -0)\n"
            "Signer: device-key-01 (ML-DSA-87 + ECDSA P-384)"
        ),
    },
    "restore": {
        "status": "read-only · help",
        "diff": (
            "Usage: ord restore [--from <REV>] [--dry-run] [--force] [--patch] [<PATH>...]\n"
            "Preview or restore working-copy files from a signed revision "
            "(default --from @-) without losing history."
        ),
        "jsonNotice": (
            "Plain-text output only: `ord restore --help` prints command usage as plain text.\n"
            "Run `ord restore --dry-run --json` to preview a restore as `ordinality.cli.v1` JSON."
        ),
    },
    "log": {
        "status": "3 revisions · signed",
        "diff": (
            "rev_4093  You          Add CSV export         (toolbar/Export.tsx)\n"
            "rev_4092  Agent [8f2a] Try line chart         (charts/Sales.tsx)\n"
            "rev_4091  You          Save dashboard         (charts/Sales.tsx)"
        ),
    },
    "who": {
        "status": "2 signers · Sales.tsx",
        "diff": (
            "charts/Sales.tsx\n"
            "  rev_4092  agent-runner-04  run 8f2a  ✓ composite sig\n"
            "  rev_4091  device-key-01    human     ✓ composite sig"
        ),
    },
    "verify": {
        "status": "3/3 intact · offline",
        "diff": (
            "Checked 3 signed revisions and 3 SHA-384 tree digests offline.\n"
            "All signatures valid under local trust store."
        ),
    },
    "agent": {
        "status": "run 8f2a · scoped",
        "diff": (
            "Started delegated run 8f2a (agent-runner-04, scope: charts/**)\n"
            "Captured working-copy edit:\n"
            "  M charts/Sales.tsx (+1 -1)"
        ),
        "jsonNotice": (
            "Plain-text output only: `ord agent` does not support `--json`.\n"
            "Use `ord agent list --json` or `ord agent show <run-id> --json` "
            "for machine-readable output."
        ),
    },
    "agent-list": {
        "status": "1 recorded run",
        "diff": (
            "RUN ID  STATUS  ACTOR            PATHS\n"
            "8f2a    ended   agent-runner-04  charts/Sales.tsx"
        ),
    },
    "agent-show": {
        "status": "run 8f2a · 1 file",
        "diff": (
            "Run 8f2a (agent-runner-04)\n"
            "  M charts/Sales.tsx (+1 -1)\n"
            "Warrant: allowed.acw (scope: charts/**)"
        ),
    },
    "undo": {
        "status": "dry-run · 1 revert",
        "diff": (
            "Selective undo plan for run 8f2a (dry-run):\n"
            "  Reverts:   charts/Sales.tsx (LineChart -> BarChart)\n"
            "  Preserves: toolbar/Export.tsx (human rev_4093)"
        ),
    },
    "resolve": {
        "status": "1 conflict · token.rs",
        "diff": (
            "Conflicted paths:\n"
            "  src/auth/token.rs  (1 hunk: Ours vs Theirs)\n"
            "Run `ord resolve --show src/auth/token.rs` or open Conflict Resolver."
        ),
    },
    "proof-verify": {
        "status": "accepted · OK",
        "diff": (
            "Offline verification of change.ocp:\n"
            "  Allowed: charts/Sales.tsx\n"
            "  Changed: charts/Sales.tsx\n"
            "  Result:  ✓ Verified (ML-DSA-87 + ECDSA P-384, SHA-384 PASS)"
        ),
    },
    "proof-warrant": {
        "status": "read-only · help",
        "diff": (
            "Usage: ord proof warrant [--run <RUN_ID> | --latest] [-o <PATH> | --output <PATH>]\n"
            "Issues a device-signed capability warrant authorizing an agent run."
        ),
        "jsonNotice": (
            "Plain-text output only: `ord proof warrant --help` prints command usage as plain text.\n"
            "Run `ord proof warrant --latest --output allowed.acw --json` outside the active agent run "
            "for machine-readable output."
        ),
    },
    "proof-create": {
        "status": "created · change.ocp",
        "diff": (
            "Composed portable proof bundle change.ocp from run 8f2a + allowed.acw\n"
            "  SHA-384 tree digest attached · offline-verifiable"
        ),
    },
    "proof-show": {
        "status": "bundle · change.ocp",
        "diff": (
            "Bundle: change.ocp (pqvcs/change-proof/v1)\n"
            "  Scope:  charts/Sales.tsx\n"
            "  Target: refs/heads/main (git-colocation)"
        ),
    },
    "proof-protect": {
        "status": "read-only · help",
        "diff": (
            "Usage: ord proof protect <PROOF> --descriptor <PATH> --reconciliation <PATH> "
            "--evaluation-time <MS> --trust-anchors <PATH> --output <PATH>\n"
            "Composes an offline protected v2 proof from local witness evidence."
        ),
        "jsonNotice": (
            "Plain-text output only: `ord proof protect --help` prints command usage as plain text.\n"
            "Run `ord proof protect <PROOF> ... --output <PATH> --json` with local witness evidence "
            "for machine-readable output."
        ),
    },
    "config": {
        "status": "local · .ord/config",
        "diff": (
            "format                  = 1\n"
            "hash                    = sha384\n"
            "profile                 = default\n"
            "git_provenance_trailers = false"
        ),
    },
    "version": {
        "status": "ord 0.1.0",
        "diff": (
            "ord 0.1.0 (dev, Ordinality)\n"
            "Local-first CLI · early developer preview · draft unfrozen formats · no daemon"
        ),
    },
    "git-colocate": {
        "status": ".ord <-> .git linked",
        "diff": (
            "Colocated .ord/ with existing .git/ repository.\n"
            "Tracked refs/heads/main (divergent imports park under refs/ord/parked/<branch>/<n>)"
        ),
    },
    "git-sync": {
        "status": "synced · 0 drift",
        "diff": (
            "Synced .ord/ <-> .git/ on local machine.\n"
            "  refs/heads/main (fast-forward)\n"
            "  Parked refs: 0 · Uncommitted drift: 0 files"
        ),
    },
    "git-mapping": {
        "status": "2 mapped refs",
        "diff": (
            "GIT REF                 ORD REVISION  STATE\n"
            "refs/heads/main         rev_4093      synced\n"
            "refs/ord/parked/main/1  rev_4092      parked"
        ),
    },
}


class _TryCommandParser(HTMLParser):
    """Extract ordered (data-cmd, data-example) pairs from site/try.html."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.commands: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "button":
            return
        attr_map = dict(attrs)
        cmd = attr_map.get("data-cmd")
        example = attr_map.get("data-example")
        if cmd and example:
            self.commands.append((cmd.strip(), example.strip()))


def parse_try_commands(try_html_text: str) -> list[tuple[str, str]]:
    """Return ordered (data-cmd, data-example) entries from site/try.html."""
    parser = _TryCommandParser()
    parser.feed(try_html_text)
    parser.close()
    return parser.commands


def is_help_invocation(example: str) -> bool:
    """Return True if a CLI example string invokes --help or -h."""
    try:
        tokens = shlex.split(example)
    except ValueError:
        tokens = example.split()
    return "--help" in tokens or "-h" in tokens


def parse_non_json_commands(metadata_rs_text: str) -> set[str]:
    """Parse non-JSON command identifiers from crates/pqvcs-cli/src/cli/metadata.rs."""
    non_json: set[str] = set()
    if re.search(
        r"Command::Agent\([^)]*\)\s+if\s+[^=]*subcommand\.is_none\(\)\s*=>\s*false",
        metadata_rs_text,
    ):
        non_json.add("agent")
    if re.search(r"Command::Proof\(ProofCommand::Protect\(_\)\)\s*=>\s*false", metadata_rs_text):
        non_json.add("proof-protect")
    return non_json


class _Normalizer:
    """Deterministically normalize dynamic values in ord --json payloads."""

    def __init__(self, temp_root: Path, helper_script: Path, proof_path: Path) -> None:
        self._temp_root = str(temp_root)
        self._helper_script = str(helper_script)
        self._proof_path = str(proof_path)
        self._sha384: dict[str, str] = {}
        self._hex96: dict[str, str] = {}
        self._hex40: dict[str, str] = {}
        self._change_ids: dict[str, str] = {}
        self._run_ids: dict[str, str] = {}
        self._timestamps: dict[str, str] = {}

    def _map_sha384(self, value: str) -> str:
        raw_hex = value.split(":", 1)[1]
        mapped_hex = self._map_hex96(raw_hex)
        return f"sha384:{mapped_hex}"

    def _map_hex96(self, value: str) -> str:
        if value not in self._hex96:
            idx = len(self._hex96) + 1
            self._hex96[value] = f"{idx:04x}" + ("0" * 88) + f"{idx:04x}"
        return self._hex96[value]

    def _map_hex40(self, value: str) -> str:
        if value not in self._hex40:
            idx = len(self._hex40) + 1
            self._hex40[value] = f"{idx:04x}" + ("0" * 32) + f"{idx:04x}"
        return self._hex40[value]

    def _map_change_id(self, value: str) -> str:
        if value not in self._change_ids:
            idx = len(self._change_ids)
            alphabet = "klmnopqrstuvwxyz"
            ch = alphabet[idx % len(alphabet)]
            suffix = alphabet[(idx + 1) % len(alphabet)]
            self._change_ids[value] = (ch * 30) + suffix + ch
        return self._change_ids[value]

    def _map_run_id(self, value: str) -> str:
        if value not in self._run_ids:
            idx = len(self._run_ids) + 1
            self._run_ids[value] = f"8f2a9c41{'0' * 20}{idx:04x}"
        return self._run_ids[value]

    def _map_timestamp(self, _value: str) -> str:
        return _FIXED_TIMESTAMP

    def _lookup_hex96_prefix(self, prefix: str) -> str:
        for orig, mapped in self._hex96.items():
            if orig.startswith(prefix):
                return mapped[: len(prefix)]
        return ("0" * (len(prefix) - 4)) + "0001"

    def _lookup_hex40_prefix(self, prefix: str) -> str:
        for orig, mapped in self._hex40.items():
            if orig.startswith(prefix):
                return mapped[: len(prefix)]
        return ("0" * (len(prefix) - 4)) + "0001"

    def _lookup_change_prefix(self, prefix: str) -> str:
        for orig, mapped in self._change_ids.items():
            if orig.startswith(prefix):
                return mapped[: len(prefix)]
        return "k" * len(prefix)

    def _lookup_run_prefix(self, prefix: str) -> str:
        for orig, mapped in self._run_ids.items():
            if orig.startswith(prefix):
                return mapped[: len(prefix)]
        return _FIXED_RUN_ID[: len(prefix)]

    def normalize(self, cmd_id: str, obj: Any, key: str | None = None) -> Any:
        if isinstance(obj, dict):
            # Pre-register full IDs in this object before normalizing prefixes/signers.
            for k, v in obj.items():
                if isinstance(v, str):
                    if _SHA384_RE.match(v):
                        self._map_sha384(v)
                    elif _HEX96_RE.match(v):
                        self._map_hex96(v)
                    elif _HEX40_RE.match(v):
                        self._map_hex40(v)
                    elif _CHANGE_ID_RE.match(v):
                        self._map_change_id(v)
                    elif k in ("run_id", "agent_run", "run") and _HEX32_RE.match(v):
                        self._map_run_id(v)
            return {k: self.normalize(cmd_id, v, k) for k, v in obj.items()}

        if isinstance(obj, list):
            if key == "command" and any(self._temp_root in str(x) for x in obj):
                return ["./update-chart"]
            if cmd_id == "git-mapping" and key == "entries":
                ordered = sorted(
                    obj,
                    key=lambda item: self._map_sha384(item["revision"])
                    if isinstance(item, dict) and isinstance(item.get("revision"), str) and _SHA384_RE.match(item["revision"])
                    else str(item),
                )
                return [self.normalize(cmd_id, item, key) for item in ordered]
            return [self.normalize(cmd_id, item, key) for item in obj]

        if isinstance(obj, bool) or obj is None:
            if key == "case_insensitive":
                return False
            return obj

        if isinstance(obj, int):
            if key in ("time", "timestamp_ns", "evaluation_time"):
                return _FIXED_EPOCH_MS
            if key == "duration_secs":
                return 0
            if key == "unrecovered_tail_offset":
                return 48000
            return obj

        if not isinstance(obj, str):
            return obj

        if key == "root" and obj.startswith(self._temp_root):
            return "/workspace/dashboard"
        if key == "proof_path" and obj == self._proof_path:
            return "change.ocp"
        if cmd_id == "version" and key == "commit":
            return "dev"
        if key == "normalization":
            return "none"
        if key == "sandbox_backend" and obj != "none":
            return "linux-landlock-userns"
        if key in ("repository", "repository_id") and _HEX32_RE.match(obj):
            return _FIXED_REPO_ID
        if key == "value" and _HEX32_RE.match(obj):
            return _FIXED_REPO_ID
        if key in ("run_id", "agent_run", "run") and _HEX32_RE.match(obj):
            return self._map_run_id(obj)
        if _WARRANT_PATH_RE.match(obj):
            digest = obj.rsplit("/", 1)[1].removesuffix(".acw")
            return f".ord/proofs/warrants/{self._map_hex96(digest)}.acw"
        if _SHA384_RE.match(obj):
            return self._map_sha384(obj)
        if _SHA384_PREFIX_RE.match(obj):
            return f"sha384:{self._lookup_hex96_prefix(obj.split(':', 1)[1])}"
        if _HEX96_RE.match(obj):
            return self._map_hex96(obj)
        if _HEX40_RE.match(obj):
            return self._map_hex40(obj)
        if key == "oid_prefix" and _HEX12_RE.match(obj):
            return self._lookup_hex40_prefix(obj)
        if _CHANGE_ID_RE.match(obj):
            return self._map_change_id(obj)
        if key == "working_copy_prefix" and _CHANGE_PREFIX_RE.match(obj):
            return self._lookup_change_prefix(obj)
        if _ISO_TS_RE.match(obj):
            return self._map_timestamp(obj)
        if key == "receipt" and _LONG_HEX_RE.match(obj):
            return "70717663732f67697473796e632f7631" + ("0" * 64)
        you_match = _SIGNER_YOU_RE.match(obj)
        if you_match:
            return f"you {self._lookup_hex96_prefix(you_match.group(1))}"
        agent_match = _SIGNER_AGENT_RE.match(obj)
        if agent_match:
            return f"agent {self._lookup_run_prefix(agent_match.group(1))} {agent_match.group(2)}"
        if self._temp_root in obj:
            return obj.replace(self._temp_root, "/workspace")
        return obj


def _run(
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(args)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _run_json(args: list[str], cwd: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = _run(args, cwd, env, check=True)
    payload = json.loads(proc.stdout)
    if not isinstance(payload, dict) or payload.get("schema") != "ordinality.cli.v1":
        raise RuntimeError(f"unexpected JSON output from {' '.join(args)}: {proc.stdout!r}")
    return payload


def _make_isolated_env(tmp: Path) -> dict[str, str]:
    key_dir = tmp / "keys"
    cfg_dir = tmp / "cfg"
    home_dir = tmp / "home"
    key_dir.mkdir(mode=0o700)
    cfg_dir.mkdir(mode=0o700)
    home_dir.mkdir(mode=0o700)
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(cfg_dir),
            "ORD_CONFIG_HOME": str(cfg_dir),
            "ORD_KEY_DIR": str(key_dir),
            "PQVCS_KEY_DIR": str(key_dir),
            "PQVCS_SIGN_KEY_DIR": str(key_dir),
            "ORD_ALLOW_UNENCRYPTED_KEY": "1",
            "LC_ALL": "C",
            "NO_COLOR": "1",
        }
    )
    for k in list(env):
        if k.startswith("ORD_AGENT") or k.startswith("PQVCS_AGENT"):
            env.pop(k, None)
    return env


def _git_init_repo(repo_dir: Path, env: dict[str, str]) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run(["git", "init", "-b", "main"], repo_dir, env)
    _run(["git", "config", "user.name", "Demo Developer"], repo_dir, env)
    _run(["git", "config", "user.email", "dev@ordinality.dev"], repo_dir, env)


def _maybe_allow_unprivileged_userns() -> None:
    """Best-effort Ubuntu 24.04 CI runner AppArmor userns relaxation for ord agent."""
    p = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    sudo = shutil.which("sudo") if os.environ.get("CI") and p.is_file() else None
    if not sudo:
        return
    try:
        if p.read_text(encoding="utf-8").strip() != "0":
            subprocess.run(
                [sudo, "-n", "sysctl", "-w", "kernel.apparmor_restrict_unprivileged_userns=0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
    except OSError:
        pass


def _capture_raw_outputs(ord_bin: Path, tmp: Path) -> tuple[dict[str, dict[str, Any]], _Normalizer]:
    _maybe_allow_unprivileged_userns()
    ord_str = str(ord_bin)
    env = _make_isolated_env(tmp)
    art_dir = tmp / "artifacts"
    art_dir.mkdir()
    warrant_path = art_dir / "allowed.acw"
    proof_path = art_dir / "change.ocp"
    proof_create_json_path = art_dir / "proof_create.json"
    helper_script = art_dir / "update-chart.py"

    raw_json: dict[str, dict[str, Any]] = {}

    # 1. Standalone repo: init --no-git, then add git and run git colocate.
    standalone_repo = tmp / "standalone"
    standalone_repo.mkdir()
    raw_json["init-no-git"] = _run_json([ord_str, "init", "--no-git", "--json"], standalone_repo, env)
    _git_init_repo(standalone_repo, env)
    (standalone_repo / "README.md").write_text("# Dashboard\n", encoding="utf-8")
    _run(["git", "add", "README.md"], standalone_repo, env)
    _run(["git", "commit", "-m", "Initial commit"], standalone_repo, env)
    raw_json["git-colocate"] = _run_json([ord_str, "git", "colocate", "--json"], standalone_repo, env)

    # 2. Git-colocated walkthrough repo.
    repo = tmp / "dashboard"
    _git_init_repo(repo, env)
    (repo / "charts").mkdir()
    (repo / "charts" / "Sales.tsx").write_text(
        "export function SalesChart() {\n  return <BarChart data={monthlySales} />;\n}\n",
        encoding="utf-8",
    )
    (repo / "src" / "auth").mkdir(parents=True)
    (repo / "src" / "auth" / "token.rs").write_text("pub const TTL_SECS: u64 = 900;\n", encoding="utf-8")
    _run(["git", "add", "."], repo, env)
    _run(["git", "commit", "-m", "Save dashboard"], repo, env)

    raw_json["init"] = _run_json([ord_str, "init", "--json"], repo, env)
    raw_json["config"] = _run_json([ord_str, "config", "list", "--json"], repo, env)
    raw_json["version"] = _run_json([ord_str, "version", "--json"], repo, env)

    # Verify --help commands succeed offline.
    for help_args in (["restore", "--help"], ["proof", "warrant", "--help"], ["proof", "protect", "--help"]):
        _run([ord_str, *help_args], repo, env)

    # Dirty working copy for status: modified charts/Sales.tsx + added toolbar/Export.tsx.
    (repo / "charts" / "Sales.tsx").write_text(
        "export function SalesChart() {\n  return <LineChart data={monthlySales} />;\n}\n",
        encoding="utf-8",
    )
    (repo / "toolbar").mkdir()
    (repo / "toolbar" / "Export.tsx").write_text(
        "export function ExportCsv() {\n  return <button>Export CSV</button>;\n}\n",
        encoding="utf-8",
    )
    raw_json["status"] = _run_json([ord_str, "status", "--json"], repo, env)

    # Restore charts/Sales.tsx so save records only toolbar/Export.tsx as human change.
    (repo / "charts" / "Sales.tsx").write_text(
        "export function SalesChart() {\n  return <BarChart data={monthlySales} />;\n}\n",
        encoding="utf-8",
    )
    raw_json["save"] = _run_json([ord_str, "save", "-m", "Add CSV export", "--json"], repo, env)

    # Delegated agent run that modifies charts/Sales.tsx, receives a host-issued warrant, and creates a proof.
    ready_path, warrant_tmp = art_dir / "agent.ready", art_dir / "allowed.acw.tmp"
    helper_script.write_text(
        f"#!/usr/bin/env python3\nimport subprocess, sys, time\nfrom pathlib import Path\n"
        f'Path("charts/Sales.tsx").write_text("export function SalesChart() {{\\n  return <LineChart data={{monthlySales}} />;\\n}}\\n", encoding="utf-8")\n'
        f"Path({str(ready_path)!r}).write_text('ready\\n', encoding='utf-8')\n"
        f"warrant, deadline = Path({str(warrant_path)!r}), time.monotonic() + 30.0\n"
        f"while not warrant.exists():\n"
        f"    if time.monotonic() > deadline: sys.exit('timed out waiting for host warrant')\n"
        f"    time.sleep(0.02)\n"
        f"proc = subprocess.run([{ord_str!r}, 'proof', 'create', '--warrant', str(warrant), '--output', {str(proof_path)!r}, '--json'], text=True, capture_output=True, check=False)\n"
        f"if proc.returncode != 0: print(proc.stdout, proc.stderr, file=sys.stderr); sys.exit(proc.returncode)\n"
        f"Path({str(proof_create_json_path)!r}).write_text(proc.stdout, encoding='utf-8')\n",
        encoding="utf-8",
    )
    helper_script.chmod(0o755)
    agent_cmd = [ord_str, "agent", "--name", "agent", "--scope", "charts/**", "--allow-write", str(art_dir), "--", sys.executable, str(helper_script)]
    agent_proc = subprocess.Popen(agent_cmd, cwd=repo, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 30.0
        while not ready_path.exists() and agent_proc.poll() is None:
            if time.monotonic() > deadline:
                raise RuntimeError("timed out waiting for sandboxed ord agent to become ready")
            time.sleep(0.02)
        if agent_proc.poll() is None:
            _run([ord_str, "proof", "warrant", "--latest", "--output", str(warrant_tmp)], repo, env)
            warrant_tmp.replace(warrant_path)
        stdout, stderr = agent_proc.communicate(timeout=60)
        if agent_proc.returncode != 0:
            raise RuntimeError(f"command failed ({agent_proc.returncode}): {' '.join(agent_cmd)}\nstdout:\n{stdout}\nstderr:\n{stderr}")
    finally:
        if agent_proc.poll() is None:
            agent_proc.terminate()
            agent_proc.wait(timeout=5)

    raw_json["proof-create"] = json.loads(proof_create_json_path.read_text(encoding="utf-8"))
    raw_json["agent-list"] = _run_json([ord_str, "agent", "list", "--json"], repo, env)
    run_id = raw_json["agent-list"]["data"]["runs"][0]["run_id"]
    raw_json["agent-show"] = _run_json([ord_str, "agent", "show", run_id[:8], "--json"], repo, env)
    raw_json["log"] = _run_json([ord_str, "log", "--json"], repo, env)
    raw_json["who"] = _run_json([ord_str, "who", "charts/Sales.tsx", "--json"], repo, env)
    raw_json["verify"] = _run_json([ord_str, "verify", "--json"], repo, env)
    raw_json["undo"] = _run_json([ord_str, "undo", "--run", run_id[:8], "--dry-run", "--json"], repo, env)
    raw_json["proof-show"] = _run_json([ord_str, "proof", "show", str(proof_path), "--json"], repo, env)

    verify_dir = tmp / "verify"
    verify_dir.mkdir()
    shutil.copy2(proof_path, verify_dir / "change.ocp")
    shutil.copytree(repo / ".ord" / "signers", verify_dir / "signers")
    now_ms = str(int(time.time() * 1000))
    raw_json["proof-verify"] = _run_json(
        [ord_str, "proof", "verify", "change.ocp", "--trust-anchors", "signers", "--evaluation-time", now_ms, "--json"],
        verify_dir,
        env,
    )

    raw_json["git-sync"] = _run_json([ord_str, "git", "sync", "--json"], repo, env)
    raw_json["git-mapping"] = _run_json([ord_str, "git", "mapping", "--json"], repo, env)

    # 3. Conflict state for `ord resolve --list --json`.
    _run([ord_str, "branch", "create", "feature"], repo, env)
    (repo / "src" / "auth" / "token.rs").write_text(
        "pub const TTL_SECS: u64 = 1800;\n", encoding="utf-8"
    )
    _run([ord_str, "save", "-m", "Update token TTL on main"], repo, env)
    _run([ord_str, "switch", "feature"], repo, env)
    (repo / "src" / "auth" / "token.rs").write_text(
        "pub const TTL_SECS: u64 = 3600;\n", encoding="utf-8"
    )
    _run([ord_str, "save", "-m", "Update token TTL on feature"], repo, env)
    _run([ord_str, "merge", "main"], repo, env, check=False)
    raw_json["resolve"] = _run_json([ord_str, "resolve", "--list", "--json"], repo, env)

    return raw_json, _Normalizer(tmp, helper_script, proof_path)


def generate_fixtures(
    ord_bin: Path,
    *,
    try_html_path: Path = DEFAULT_TRY_HTML,
    metadata_rs_path: Path = DEFAULT_METADATA_RS,
) -> dict[str, dict[str, Any]]:
    """Run the compiled ord binary and return normalized fixtures for all try.html commands."""
    commands = parse_try_commands(try_html_path.read_text(encoding="utf-8"))
    if not commands:
        raise RuntimeError(f"no data-cmd buttons found in {try_html_path}")
    non_json_cmds = parse_non_json_commands(metadata_rs_path.read_text(encoding="utf-8"))

    with tempfile.TemporaryDirectory(prefix="ord-cli-fixtures-") as tmp_root:
        raw_json, normalizer = _capture_raw_outputs(ord_bin, Path(tmp_root))

    fixtures: dict[str, dict[str, Any]] = {}
    for cmd_id, example in commands:
        if cmd_id not in _FIXTURE_DISPLAY:
            raise RuntimeError(f"missing display metadata for try.html command {cmd_id!r}")
        meta = _FIXTURE_DISPLAY[cmd_id]
        entry: dict[str, Any] = {
            "status": meta["status"],
            "diff": meta["diff"],
        }
        if cmd_id in non_json_cmds or is_help_invocation(example):
            entry["json"] = None
            entry["jsonNotice"] = meta.get(
                "jsonNotice",
                f"Plain-text output only: `{example}` does not emit `ordinality.cli.v1` JSON.",
            )
        else:
            if cmd_id not in raw_json:
                raise RuntimeError(f"missing captured ord --json output for command {cmd_id!r}")
            entry["json"] = normalizer.normalize(cmd_id, raw_json[cmd_id])
        fixtures[cmd_id] = entry

    return fixtures


def render_fixtures_json(fixtures: dict[str, dict[str, Any]]) -> str:
    """Serialize fixtures with stable formatting and trailing newline."""
    return json.dumps(fixtures, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify site/cli-fixtures.json from the compiled ord binary."
    )
    parser.add_argument("--ord", default=os.environ.get("ORD", "target/debug/ord"), help="Path to compiled ord binary.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Path to site/cli-fixtures.json.")
    parser.add_argument("--try-html", type=Path, default=DEFAULT_TRY_HTML, help="Path to site/try.html.")
    parser.add_argument("--metadata-rs", type=Path, default=DEFAULT_METADATA_RS, help="Path to metadata.rs.")
    parser.add_argument("--check", action="store_true", help="Verify --output matches generated fixtures.")
    args = parser.parse_args(argv)

    ord_bin = Path(args.ord).resolve()
    if not (ord_bin.is_file() and os.access(ord_bin, os.X_OK)):
        print(f"error: ord binary not found or not executable: {ord_bin}", file=sys.stderr)
        return 1

    fixtures = generate_fixtures(
        ord_bin,
        try_html_path=args.try_html,
        metadata_rs_path=args.metadata_rs,
    )
    rendered = render_fixtures_json(fixtures)

    if args.check:
        if not args.output.is_file():
            print(f"error: missing fixture file: {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            diff = difflib.unified_diff(
                existing.splitlines(keepends=True),
                rendered.splitlines(keepends=True),
                fromfile=str(args.output),
                tofile="generated",
            )
            sys.stderr.writelines(diff)
            print(
                "\nerror: site/cli-fixtures.json is out of date with the ord binary.\n"
                "Regenerate with: python3 scripts/generate_cli_fixtures.py --ord target/debug/ord",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {args.output} matches ord binary ({len(fixtures)} commands verified).")
        return 0

    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote {args.output} ({len(fixtures)} commands).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
