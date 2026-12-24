import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
# Resolve bash through PATH: on Windows a bare "bash" resolves to System32 (WSL), which cannot read C:/ paths.
BASH = shutil.which("bash") or "bash"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CODEQL_WORKFLOW = ROOT / ".github" / "workflows" / "codeql.yml"
CODEQL_CONFIG = ROOT / ".github" / "codeql" / "codeql-config.yml"
ZERO_OID = "0" * 40


def write_executable(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def expected_check_outputs(
    rust: bool,
    actions: bool,
    *,
    linux_rust: bool | None = None,
    windows_rust: bool | None = None,
    cache_pruning: bool = False,
    sign_action: bool | None = None,
    fault: bool | None = None,
    no_default: bool | None = None,
    e5: bool | None = None,
) -> dict[str, str]:
    linux_rust = rust if linux_rust is None else linux_rust
    windows_rust = rust if windows_rust is None else windows_rust
    sign_action = actions if sign_action is None else sign_action
    if not rust:
        fault = False if fault is None else fault
        no_default = False if no_default is None else no_default
        e5 = False if e5 is None else e5
    else:
        fault = True if fault is None else fault
        no_default = True if no_default is None else no_default
        e5 = True if e5 is None else e5
    linux_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultBackend", no_default),
            ("FaultInjection", fault),
            ("E5", e5),
        )
        if enabled
    ]
    windows_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultTests", no_default),
            ("FaultTests", fault),
            ("E5", e5),
        )
        if enabled
    ]
    return {
        "rust": "true" if rust else "false",
        "linux_rust": "true" if linux_rust else "false",
        "windows_rust": "true" if windows_rust else "false",
        "actions": "true" if actions else "false",
        "cache_pruning": "true" if cache_pruning else "false",
        "sign_action": "true" if sign_action else "false",
        "fault": "true" if fault else "false",
        "no_default": "true" if no_default else "false",
        "e5": "true" if e5 else "false",
        "linux_secondary_lanes": json.dumps(linux_lanes, separators=(",", ":")),
        "windows_secondary_lanes": json.dumps(windows_lanes, separators=(",", ":")),
    }



@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTestBase(unittest.TestCase):
    _template_tmp: tempfile.TemporaryDirectory[str]
    _template_repo: Path
    _template_head_sha: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._template_tmp = tempfile.TemporaryDirectory()
        cls._template_repo = Path(cls._template_tmp.name) / "repo"
        cls._template_repo.mkdir()
        git(cls._template_repo, "init")
        git(cls._template_repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(cls._template_repo, "config", "user.name", "Scope Test")
        git(cls._template_repo, "config", "user.email", "scope-test@example.invalid")
        git(cls._template_repo, "config", "commit.gpgsign", "false")
        (cls._template_repo / "README.md").write_text("init\n", encoding="utf-8")
        git(cls._template_repo, "add", "README.md")
        git(cls._template_repo, "commit", "-m", "initial")
        cls._template_head_sha = git(cls._template_repo, "rev-parse", "HEAD")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._template_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_classify_stdin(
        self,
        paths: str,
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> dict[str, str]:
        cmd = [BASH, SCRIPT.as_posix()]
        if mode is not None:
            cmd.extend(["--mode", mode])
        cmd.append("--classify-stdin")
        result = subprocess.run(
            cmd,
            input=paths,
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = parse_kv(result.stdout)
        if include_metadata:
            return parsed
        return {
            key: value
            for key, value in parsed.items()
            if key in {"rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action"}
        }

    def run_gha_mode(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
        mode: str = "codeql",
        include_metadata: bool = False,
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        env.update(env_overrides)
        result = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--mode", mode],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = parse_kv(output_file.read_text(encoding="utf-8"))
        if include_metadata:
            return parsed
        return {
            key: value
            for key, value in parsed.items()
            if key
            in {
                "rust",
                "linux_rust",
                "windows_rust",
                "deps",
                "actions",
                "action_pins",
                "automation",
                "cache_pruning",
                "sign_action",
                "fault",
                "no_default",
                "e5",
                "linux_secondary_lanes",
                "windows_secondary_lanes",
            }
        }

    def init_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        shutil.copytree(self._template_repo, repo)
        return repo, self._template_head_sha

    def install_gh_json_stub(self) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / f"gh_bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        config_path = bin_dir / "config.json"
        log_path = bin_dir / "calls.log"
        jq_bin = shutil.which("jq")
        if jq_bin and shutil.which("sh"):
            write_executable(
                bin_dir / "gh",
                f"""#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "api" ]; then
    exit 2
fi
endpoint="$2"
shift 2
jq_expr=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--jq" ] && [ "$#" -ge 2 ]; then
        jq_expr="$2"
        shift 2
    else
        shift
    fi
done
if [ -n "${{GH_API_LOG:-}}" ]; then
    printf '%s\\n' "$endpoint" >> "$GH_API_LOG"
fi
entry_json="$("{jq_bin}" -c --arg ep "$endpoint" '(to_entries | map(select(.key as $k | $ep | startswith($k))) | .[0].value) // null' "$GH_API_CONFIG")"
if [ "$entry_json" = "null" ] || [ -z "$entry_json" ]; then
    exit 1
fi
case "$entry_json" in
    *'"exit_code"'*)
        exit_code="$(printf '%s' "$entry_json" | "{jq_bin}" -r '.exit_code // 0')"
        if [ "$exit_code" != "0" ]; then
            exit "$exit_code"
        fi
        ;;
esac
if [ -n "$jq_expr" ]; then
    printf '%s' "$entry_json" | "{jq_bin}" -r "(.json // {{}}) | ($jq_expr)"
else
    printf '%s' "$entry_json" | "{jq_bin}" -r '.json // {{}}'
fi
""",
            )
            return bin_dir, config_path, log_path

        stub_py = bin_dir / "gh_stub.py"
        stub_py.write_text(
            """import json
import os
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
log_path = os.environ.get("GH_API_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(endpoint + "\\n")

with open(os.environ["GH_API_CONFIG"], "r", encoding="utf-8") as handle:
    config = json.load(handle)

entry = None
for key, value in config.items():
    if endpoint.startswith(key):
        entry = value
        break

if entry is None:
    sys.exit(1)

exit_code = entry.get("exit_code", 0)
if exit_code != 0:
    sys.exit(exit_code)

payload = entry.get("json", {})
if "workflow_runs" in payload:
    run_id = os.environ.get("CURRENT_RUN_ID", "")
    selected = ""
    for run in payload.get("workflow_runs") or []:
        if (
            run.get("conclusion") == "success"
            and run.get("event") != "pull_request"
            and str(run.get("id", "")) != run_id
            and run.get("head_sha")
        ):
            selected = run["head_sha"]
            break
    sys.stdout.write(selected + "\\n")
elif "files" in payload:
    if endpoint.startswith("repos/") and "/compare/" in endpoint:
        if os.environ.get("EVENT_NAME") == "push" and payload.get("status") != "ahead":
            sys.exit(0)
        for item in payload.get("files") or []:
            sys.stdout.write(
                f"{item.get('filename') or ''}\\t{item.get('previous_filename') or ''}\\n"
            )
""",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
        )
        return bin_dir, config_path, log_path

    def init_workspace_repo(self) -> tuple[Path, str]:
        repo, _ = self.init_repo()
        shutil.copy2(ROOT.joinpath("Cargo.toml"), repo / "Cargo.toml")
        for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
            rel_dir = manifest.parent.relative_to(ROOT)
            dest_dir = repo / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, dest_dir / "Cargo.toml")
            if (manifest.parent / "src" / "lib.rs").is_file():
                src_dir = dest_dir / "src"
                src_dir.mkdir(parents=True, exist_ok=True)
                (src_dir / "lib.rs").write_text("// stub\n", encoding="utf-8")
        git(repo, "add", "Cargo.toml", "crates")
        git(repo, "commit", "-m", "workspace manifests")
        return repo, git(repo, "rev-parse", "HEAD")
