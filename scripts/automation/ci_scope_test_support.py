import ast
import atexit
import json
import multiprocessing.util
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

try:
    from scripts.automation.ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from scripts.automation.ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from scripts.automation.ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from scripts.automation.ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from scripts.automation.harness_helpers import (
        extract_workflow_job_body,
        git as _harness_git,
        parse_kv,
        write_executable,
    )
except ModuleNotFoundError:
    from ci_scope_conformance_test import (
        BASE_LINUX_GATE_ENV,
        CiScopeConformanceMixin,
        assert_docs_static_workflow_contract,
        docs_static_linux_gate_cases,
    )
    from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV, PulumiCiScopeMixin
    from ci_scope_worker_plan_test import CiScopeWorkerPlanMixin
    from ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from harness_helpers import (
        extract_workflow_job_body,
        git as _harness_git,
        parse_kv,
        write_executable,
    )
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
# Resolve bash through PATH: on Windows a bare "bash" resolves to System32 (WSL), which cannot read C:/ paths.
BASH = shutil.which("bash") or "bash"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CODEQL_WORKFLOW = ROOT / ".github" / "workflows" / "codeql.yml"
CODEQL_CONFIG = ROOT / ".github" / "codeql" / "codeql-config.yml"
ZERO_OID = "0" * 40


from scripts import ci_scope_graph as _ci_scope_graph


def is_repo_root_subscript(node: ast.AST) -> bool:
    if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == 2):
        return False
    parents = node.value
    if not (isinstance(parents, ast.Attribute) and parents.attr == "parents"):
        return False
    resolve_call = parents.value
    if not (isinstance(resolve_call, ast.Call) and not resolve_call.args and isinstance(resolve_call.func, ast.Attribute) and resolve_call.func.attr == "resolve"):
        return False
    path_call = resolve_call.func.value
    if not (isinstance(path_call, ast.Call) and len(path_call.args) == 1 and isinstance(path_call.args[0], ast.Name) and path_call.args[0].id == "__file__"):
        return False
    func = path_call.func
    return (isinstance(func, ast.Name) and func.id == "Path") or (isinstance(func, ast.Attribute) and func.attr == "Path")


def _load_ci_scope_graph_module() -> Any:
    return _ci_scope_graph


_CLASSIFY_WORKER_FIELDS: tuple[str, ...] = (
    "rust", "rust_compile", "linux_rust", "linux_rust_static", "cli_smoke",
    "windows_rust", "macos_rust", "macos_specific", "rust_workspace",
    "local_rust", "local_rust_workspace", "static_scripts", "conformance_static",
    "docs_static", "prototype_browser", "binary_replay", "deps", "actions",
    "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
    "verify_proof_action", "verify_provenance_action", "action_cold", "sentry_sidecar", "ord_tui", "ord_mcp",
    "vscode_extension", "pulumi", "site", "appliance_container", "tier", "affected_crates",
)
_CLASSIFY_FILTER_KEYS = frozenset({
    "rust", "linux_rust", "windows_rust", "deps", "actions",
    "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
})
_CLASSIFY_BATCH_CHUNK_SIZE = 128

_CLASSIFY_WORKER_SCRIPT = (
    'source "$1"\n'
    "while IFS=' ' read -r _req_mode _req_n; do\n"
    '  _req_n="${_req_n%$\'\\r\'}"\n'
    '  mode="$_req_mode"; _input=""; _i=0\n'
    '  while (( _i < _req_n )); do IFS= read -r _line; _line="${_line%$\'\\r\'}"; (( _i == 0 )) && _input="$_line" || _input+=$'"'"'\\n'"'"'"$_line"; _i=$(( _i + 1 )); done\n'
    '  classify_paths "$_input"\n'
    '  printf "' + "\\t".join("%s" for _ in _CLASSIFY_WORKER_FIELDS) + '\\n" '
    + " ".join(f'"${field}"' for field in _CLASSIFY_WORKER_FIELDS)
    + "\n"
    "done\n"
)


def git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    if env is None and args == ("rev-parse", "HEAD"):
        head_file = repo / ".git" / "HEAD"
        if head_file.is_file():
            head_text = head_file.read_text(encoding="utf-8").strip()
            if head_text.startswith("ref: "):
                ref_file = repo / ".git" / head_text[5:].strip()
                if ref_file.is_file():
                    return ref_file.read_text(encoding="utf-8").strip()
            elif len(head_text) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in head_text):
                return head_text
    return _harness_git(repo, *args, env=env)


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
    doctest: bool | None = None,
) -> dict[str, str]:
    linux_rust = rust if linux_rust is None else linux_rust
    windows_rust = rust if windows_rust is None else windows_rust
    sign_action = (True if rust else actions) if sign_action is None else sign_action
    if not rust:
        fault = False if fault is None else fault
        no_default = False if no_default is None else no_default
        e5 = False if e5 is None else e5
        doctest = False if doctest is None else doctest
    else:
        fault = True if fault is None else fault
        no_default = True if no_default is None else no_default
        e5 = True if e5 is None else e5
        doctest = True if doctest is None else doctest
    linux_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultBackend", no_default and linux_rust),
            ("FaultInjection", fault and linux_rust),
        )
        if enabled
    ]
    windows_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultTests", no_default and windows_rust),
            ("FaultTests", fault and windows_rust),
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
        "doctest": "true" if doctest else "false",
        "linux_secondary_lanes": json.dumps(linux_lanes, separators=(",", ":")),
        "windows_secondary_lanes": json.dumps(windows_lanes, separators=(",", ":")),
    }



_WORKSPACE_PR_FIXTURES: tuple[tuple[str, dict[str, str]], ...] = (
    ("sim_tests_only", {"crates/pqvcs-server-sim/tests/pr545.rs": "// change sim_tests_only\n"}),
    ("sim_tests_plus_ci_scope_fails_closed", {"crates/pqvcs-server-sim/tests/pr545.rs": "// fc\n", "scripts/ci_scope_graph.py": "# fc\n"}),
    ("root_cargo_toml", {}),  # populated dynamically with root_cargo + "\n# touch\n"
    ("static_only", {"scripts/file-size-ratchet-baseline.json": "{}\n"}),
    ("static_plus_crate", {"scripts/file-size-ratchet-baseline.json": "{}\n", "crates/pqvcs-bench/src/lib.rs": "// bench\n"}),
    ("sidecar_cargo", {"sidecars/sentry-telemetry/Cargo.toml": '[package]\nname = "sentry-telemetry"\n'}),
    ("kernel_src", {"crates/pqvcs-kernel/src/lib.rs": "// kernel\n"}),
    ("proof_verifier_src", {"crates/pqvcs-proof-verifier/src/lib.rs": "// verifier\n"}),
    ("kernel_tests_only", {"crates/pqvcs-kernel/tests/example.rs": "// kernel test\n"}),
    ("cli_tests_only", {"crates/pqvcs-cli/tests/smoke.rs": "// cli test\n"}),
    ("bench_plus_fetch_release", {"crates/pqvcs-bench/src/lib.rs": "// bench\n", "scripts/fetch-release-binary.sh": "#!/bin/sh\n"}),
)


class _SharedCiScopeFixtures:
    """Lazy, process-wide, fork-safe shared fixtures for CiScopeTestBase subclasses."""

    def __init__(self) -> None:
        self._owner_pid: int = os.getpid()
        self._workspace_graph: Any = None
        self._root_cargo_bytes: bytes | None = None
        self._reset_process_local()
        multiprocessing.util.Finalize(None, self.cleanup, exitpriority=10)

    def _reset_process_local(self) -> None:
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._graph_cache_path: Path | None = None
        self._classify_worker: subprocess.Popen[bytes] | None = None
        self._helper_worker: subprocess.Popen[bytes] | None = None
        self._helper_addr: str | None = None
        self._helper_token: str | None = None
        self._tracked_non_crate_check_scopes: dict[str, dict[str, str]] | None = None
        self._referenced_repo_paths_cache: dict[Path, frozenset[str]] = {}
        self._template_repo: Path | None = None
        self._template_head_sha: str | None = None
        self._workspace_template_repo: Path | None = None
        self._workspace_base_sha: str | None = None
        self._workspace_pr_shas: dict[str, str] | None = None
        self._check_workflow_template_repo: Path | None = None
        self._check_workflow_base_sha: str | None = None
        self._check_workflow_text: str | None = None
        self._check_workflow_pr_shas: dict[str, str] | None = None
        self._workspace_docs_template_repo: Path | None = None
        self._workspace_docs_failed_sha: str | None = None
        self._workspace_docs_head_sha: str | None = None

    def _ensure_pid(self) -> None:
        pid = os.getpid()
        if pid != self._owner_pid:
            # Forked child process: never reuse or clean up parent's temp dir or pipes.
            if self._tmp is not None:
                self._tmp._finalizer.detach()
            self._owner_pid = pid
            self._reset_process_local()
            multiprocessing.util.Finalize(None, self.cleanup, exitpriority=10)

    def _ensure_tmp_dir(self) -> Path:
        self._ensure_pid()
        if self._tmp is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="ci_scope_shared_")
        return Path(self._tmp.name)

    def get_workspace_graph(self) -> Any:
        self._ensure_pid()
        if self._workspace_graph is None:
            self._workspace_graph = _load_ci_scope_graph_module().load_workspace_graph(ROOT)
        return self._workspace_graph

    def get_root_cargo_bytes(self) -> bytes:
        self._ensure_pid()
        if self._root_cargo_bytes is None:
            self._root_cargo_bytes = (ROOT / "Cargo.toml").read_bytes()
        return self._root_cargo_bytes

    def get_graph_cache_path(self) -> Path:
        self._ensure_pid()
        if self._graph_cache_path is None:
            graph = self.get_workspace_graph()
            payload = _load_ci_scope_graph_module().serialize_workspace_graph(ROOT, graph)
            cache_path = self._ensure_tmp_dir() / "workspace_graph_cache.json"
            cache_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
            self._graph_cache_path = cache_path
        return self._graph_cache_path

    def get_classify_worker(self) -> subprocess.Popen[bytes]:
        self._ensure_pid()
        if self._classify_worker is None or self._classify_worker.poll() is not None:
            env = os.environ.copy()
            env["CI_SCOPE_PYTHON"] = sys.executable
            self._classify_worker = subprocess.Popen(
                [BASH, "-euo", "pipefail", "-c", _CLASSIFY_WORKER_SCRIPT, "--", SCRIPT.as_posix()],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
        return self._classify_worker

    def run_classify_stdin_batch(
        self,
        items: Sequence[str],
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> list[dict[str, str]]:
        if not items:
            return []
        effective_mode = mode or "check"
        w = self.get_classify_worker()
        assert w.stdin is not None and w.stdout is not None
        results: list[dict[str, str]] = []
        field_count = len(_CLASSIFY_WORKER_FIELDS)
        for start in range(0, len(items), _CLASSIFY_BATCH_CHUNK_SIZE):
            chunk = items[start : start + _CLASSIFY_BATCH_CHUNK_SIZE]
            payload_parts: list[str] = []
            for paths in chunk:
                lines = paths.splitlines()
                payload_parts.append(f"{effective_mode} {len(lines)}\n")
                for ln in lines:
                    payload_parts.append(f"{ln}\n")
            w.stdin.write("".join(payload_parts).encode("utf-8"))
            w.stdin.flush()
            for _ in range(len(chunk)):
                raw_ln = w.stdout.readline()
                if not raw_ln:
                    err_txt = w.stderr.read().decode("utf-8", errors="replace") if w.stderr else ""
                    raise RuntimeError(f"classify worker exited unexpectedly: {err_txt}")
                values = raw_ln.decode("utf-8", errors="replace").rstrip("\r\n").split("\t")
                if len(values) != field_count:
                    raise RuntimeError(
                        f"classify worker returned {len(values)} fields, expected {field_count}: {values!r}"
                    )
                parsed = dict(zip(_CLASSIFY_WORKER_FIELDS, values))
                if include_metadata:
                    results.append(parsed)
                else:
                    results.append({k: parsed[k] for k in _CLASSIFY_FILTER_KEYS})
        return results

    def get_helper_worker(self) -> tuple[str, str]:
        self._ensure_pid()
        if (
            self._helper_worker is None
            or self._helper_worker.poll() is not None
            or self._helper_addr is None
            or self._helper_token is None
        ):
            token = secrets.token_hex(16)
            proc = subprocess.Popen(
                [sys.executable, str(GRAPH_HELPER), "--serve-tcp", "127.0.0.1:0", "--auth-token", token],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert proc.stdout is not None
            ready_line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
            if not ready_line.startswith("READY "):
                err_txt = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                proc.kill()
                proc.wait()
                raise RuntimeError(f"ci-scope helper worker failed to start: {ready_line!r} {err_txt}")
            self._helper_worker = proc
            self._helper_addr = ready_line.split(" ", 1)[1].strip()
            self._helper_token = token
        return self._helper_addr, self._helper_token

    def get_tracked_non_crate_check_scopes(self) -> dict[str, dict[str, str]]:
        self._ensure_pid()
        if self._tracked_non_crate_check_scopes is None:
            tracked = [p for p in git(ROOT, "ls-files").splitlines() if p and not p.startswith("crates/")]
            results = self.run_classify_stdin_batch(
                [f"{p}\n" for p in tracked], mode="check", include_metadata=True
            )
            self._tracked_non_crate_check_scopes = dict(zip(tracked, results))
        return self._tracked_non_crate_check_scopes

    def get_referenced_repo_paths_cache(self) -> dict[Path, frozenset[str]]:
        self._ensure_pid()
        return self._referenced_repo_paths_cache

    def get_template_repo(self) -> tuple[Path, str]:
        self._ensure_pid()
        if self._template_repo is None or self._template_head_sha is None:
            repo = self._ensure_tmp_dir() / "repo"
            repo.mkdir()
            git(repo, "init")
            (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            with (repo / ".git" / "config").open("a", encoding="utf-8") as cfg:
                cfg.write(
                    "\n[user]\n\tname = Scope Test\n\temail = scope-test@example.invalid\n"
                    "[commit]\n\tgpgsign = false\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n"
                )
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            git(repo, "add", "README.md")
            git(repo, "commit", "-m", "initial")
            self._template_repo = repo
            self._template_head_sha = git(repo, "rev-parse", "HEAD")
        return self._template_repo, self._template_head_sha

    def get_workspace_template_repo(self) -> tuple[Path, str]:
        self._ensure_pid()
        if self._workspace_template_repo is None or self._workspace_base_sha is None:
            base_repo, _ = self.get_template_repo()
            ws_repo = self._ensure_tmp_dir() / "workspace_repo"
            shutil.copytree(base_repo, ws_repo, ignore=shutil.ignore_patterns("*.lock"))
            (ws_repo / "Cargo.toml").write_bytes(self.get_root_cargo_bytes())
            for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
                dest_dir = ws_repo / manifest.parent.relative_to(ROOT)
                dest_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(manifest, dest_dir / "Cargo.toml")
                if (manifest.parent / "src" / "lib.rs").is_file():
                    (dest_dir / "src").mkdir(parents=True, exist_ok=True)
                    (dest_dir / "src" / "lib.rs").write_text("// stub\n", encoding="utf-8")
            git(ws_repo, "add", "Cargo.toml", "crates")
            git(ws_repo, "commit", "-m", "workspace manifests")
            self._workspace_template_repo = ws_repo
            self._workspace_base_sha = git(ws_repo, "rev-parse", "HEAD")
        return self._workspace_template_repo, self._workspace_base_sha

    def get_workspace_pr_shas(self) -> dict[str, str]:
        self._ensure_pid()
        if self._workspace_pr_shas is None:
            ws_repo, base_sha = self.get_workspace_template_repo()
            root_cargo = self.get_root_cargo_bytes().decode("utf-8")
            pr_shas: dict[str, str] = {}
            for label, files in _WORKSPACE_PR_FIXTURES:
                effective_files = (
                    {"Cargo.toml": root_cargo + "\n# touch\n"} if label == "root_cargo_toml" else files
                )
                git(ws_repo, "checkout", "-B", f"pr-{label}", base_sha)
                for rel_path, content in effective_files.items():
                    target = ws_repo / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                git(ws_repo, "add", *effective_files.keys())
                git(ws_repo, "commit", "-m", label)
                pr_shas[label] = git(ws_repo, "rev-parse", "HEAD")
            git(ws_repo, "checkout", "main")
            self._workspace_pr_shas = pr_shas
        return self._workspace_pr_shas

    def get_check_workflow_template_repo(self) -> tuple[Path, str, str]:
        self._ensure_pid()
        if self._check_workflow_template_repo is None or self._check_workflow_base_sha is None or self._check_workflow_text is None:
            ws_repo, _ = self.get_workspace_template_repo()
            wf_repo = self._ensure_tmp_dir() / "check_workflow_repo"
            shutil.copytree(ws_repo, wf_repo, ignore=shutil.ignore_patterns("*.lock"))
            wf_path = wf_repo / ".github" / "workflows" / "check.yml"
            wf_path.parent.mkdir(parents=True, exist_ok=True)
            workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
            wf_path.write_text(workflow_text, encoding="utf-8")
            git(wf_repo, "add", ".github/workflows/check.yml")
            git(wf_repo, "commit", "-m", "add check.yml")
            self._check_workflow_template_repo = wf_repo
            self._check_workflow_base_sha = git(wf_repo, "rev-parse", "HEAD")
            self._check_workflow_text = workflow_text
        return self._check_workflow_template_repo, self._check_workflow_base_sha, self._check_workflow_text

    def get_check_workflow_pr_shas(self) -> dict[str, str]:
        self._ensure_pid()
        if self._check_workflow_pr_shas is None:
            wf_repo, base_sha, workflow_text = self.get_check_workflow_template_repo()
            self._check_workflow_pr_shas = build_check_workflow_pr_shas(wf_repo, base_sha, workflow_text, git)
        return self._check_workflow_pr_shas

    def get_workspace_docs_template_repo(self) -> tuple[Path, str, str]:
        self._ensure_pid()
        if self._workspace_docs_template_repo is None or self._workspace_docs_failed_sha is None or self._workspace_docs_head_sha is None:
            ws_repo, _ = self.get_workspace_template_repo()
            docs_repo = self._ensure_tmp_dir() / "workspace_docs_repo"
            shutil.copytree(ws_repo, docs_repo, ignore=shutil.ignore_patterns("*.lock"))
            (docs_repo / "docs").mkdir(parents=True, exist_ok=True)
            (docs_repo / "docs" / "v1.md").write_text("v1\n", encoding="utf-8")
            git(docs_repo, "add", "docs/v1.md")
            git(docs_repo, "commit", "-m", "v1")
            failed_sha = git(docs_repo, "rev-parse", "HEAD")
            (docs_repo / "docs" / "v2.md").write_text("v2\n", encoding="utf-8")
            git(docs_repo, "add", "docs/v2.md")
            git(docs_repo, "commit", "-m", "v2")
            head_sha = git(docs_repo, "rev-parse", "HEAD")
            self._workspace_docs_template_repo = docs_repo
            self._workspace_docs_failed_sha = failed_sha
            self._workspace_docs_head_sha = head_sha
        return self._workspace_docs_template_repo, self._workspace_docs_failed_sha, self._workspace_docs_head_sha

    @staticmethod
    def _close_worker(worker: subprocess.Popen[bytes] | None) -> None:
        if worker is None:
            return
        if worker.stdin is not None:
            try:
                worker.stdin.close()
            except OSError:
                pass
        try:
            worker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()
        for stream in (worker.stdout, worker.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def cleanup(self) -> None:
        if os.getpid() != self._owner_pid:
            return
        worker = self._classify_worker
        self._classify_worker = None
        self._close_worker(worker)
        helper = self._helper_worker
        self._helper_worker = None
        self._helper_addr = None
        self._helper_token = None
        self._close_worker(helper)
        tmp = self._tmp
        self._tmp = None
        if tmp is not None:
            tmp.cleanup()


_SHARED_FIXTURES = _SharedCiScopeFixtures()
atexit.register(_SHARED_FIXTURES.cleanup)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTestBase(unittest.TestCase):
    _ci_scope_graph: Any

    def _extract_check_workflow_job_body(self, workflow_text: str, job_name: str) -> str:
        return extract_workflow_job_body(workflow_text, job_name)

    @classmethod
    def setUpClass(cls) -> None:
        cls._ci_scope_graph = _load_ci_scope_graph_module()

    @classmethod
    def tearDownClass(cls) -> None:
        pass

    @property
    def _referenced_repo_paths_cache(self) -> dict[Path, frozenset[str]]:
        return _SHARED_FIXTURES.get_referenced_repo_paths_cache()

    @property
    def _workspace_graph(self) -> Any:
        return _SHARED_FIXTURES.get_workspace_graph()

    @property
    def _classify_worker(self) -> subprocess.Popen[bytes]:
        return _SHARED_FIXTURES.get_classify_worker()

    @property
    def _template_repo(self) -> Path:
        return _SHARED_FIXTURES.get_template_repo()[0]

    @property
    def _template_head_sha(self) -> str:
        return _SHARED_FIXTURES.get_template_repo()[1]

    @property
    def _workspace_template_repo(self) -> Path:
        return _SHARED_FIXTURES.get_workspace_template_repo()[0]

    @property
    def _workspace_base_sha(self) -> str:
        return _SHARED_FIXTURES.get_workspace_template_repo()[1]

    @property
    def _workspace_pr_shas(self) -> dict[str, str]:
        return _SHARED_FIXTURES.get_workspace_pr_shas()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def classify_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("fault", "no_default", "e5", "doctest")}

    def classify_action_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_action_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("sign_action", "verify_proof_action", "verify_provenance_action")}

    def classify_visual_tool_graph_in_process(self, paths: list[str]) -> dict[str, str]:
        lanes = self._ci_scope_graph.classify_visual_tool_lanes_for_graph(self._workspace_graph, paths)
        return {k: ("true" if lanes[k] else "false") for k in ("ord_tui", "ord_mcp", "vscode_extension")}

    def classify_appliance_container_in_process(self, paths: list[str]) -> dict[str, str]:
        enabled = self._ci_scope_graph.classify_appliance_container_for_graph(self._workspace_graph, paths)
        return {"appliance_container": "true" if enabled else "false"}

    def evaluate_check_pr_in_process(self, rel_paths: list[str]) -> dict[str, str]:
        s = self.run_classify_stdin("\n".join(rel_paths) + "\n", mode="check", include_metadata=True)
        deps_on = s["deps"] == "true"
        gha_rust = s["rust"] == "true" or deps_on
        lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(self._workspace_graph, rel_paths) if gha_rust else {"fault": False, "no_default": False, "e5": False, "doctest": False}
        action_lanes = self._ci_scope_graph.classify_action_lanes_for_graph(self._workspace_graph, rel_paths) if gha_rust else {"sign_action": False, "verify_proof_action": False, "verify_provenance_action": False}
        return expected_check_outputs(
            gha_rust, s["actions"] == "true",
            linux_rust=True if deps_on else s["linux_rust"] == "true",
            windows_rust=True if deps_on else s["windows_rust"] == "true",
            cache_pruning=s["cache_pruning"] == "true",
            sign_action=(s["sign_action"] == "true") or action_lanes["sign_action"],
            fault=lanes["fault"], no_default=lanes["no_default"], e5=lanes["e5"], doctest=lanes["doctest"],
        )

    def extract_linux_gate_script(self, linux_body: str) -> str:
        gate_run_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_run_match, "missing Require Linux checks to pass run script")
        assert gate_run_match is not None
        return "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_run_match.group(1).splitlines()
        )

    def linux_gate_non_rust_env(self, **overrides: str) -> dict[str, str]:
        env = {
            "EVENT_NAME": "pull_request",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_AUTOMATION": "false",
            "SCOPE_M8_LAB": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_VERIFY_PROOF_ACTION": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "LINUX_AUTOMATION_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
        }
        env.update(overrides)
        return env

    def linux_gate_rust_env(self, **overrides: str) -> dict[str, str]:
        env = self.linux_gate_non_rust_env(
            SCOPE_LINUX_RUST="true",
            SCOPE_FAULT="true",
            SCOPE_NO_DEFAULT="true",
            SCOPE_E5="true",
            LINUX_SECONDARY_LANES='["NoDefaultBackend","FaultInjection"]',
            LINUX_AUTOMATION_RESULT="success",
            LINUX_BUILD_RESULT="success",
            LINUX_STATIC_RESULT="success",
            LINUX_SECONDARY_RESULT="success",
            LINUX_SHARD_RESULT="success",
            LINUX_E5_RESULT="success",
            LINUX_CLI_SMOKE_RESULT="success",
        )
        env.update(overrides)
        return env

    def run_gate_script_cases(
        self, gate_script: str, cases: list[tuple[str, dict[str, str], int, str | None]],
        *, base_env: dict[str, str] | None = None, use_github_output: bool = True, subtest_key: str = "case",
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            gate_file = tp / "gate.sh"
            gate_file.write_text(gate_script + "\n", encoding="utf-8")
            driver = ["set +e"]
            for i, (_lbl, env_ov, _rc, _ver) in enumerate(cases):
                env = dict(base_env or {}, **env_ov)
                if use_github_output:
                    (tp / f"{i}.gh").write_text("", encoding="utf-8")
                    env["GITHUB_OUTPUT"] = str(tp / f"{i}.gh")
                exports = " ".join(f"{k}={shlex.quote(v)}" for k, v in env.items())
                driver.append(
                    f"( set -e; export {exports}; source {shlex.quote(str(gate_file))} ) >{shlex.quote(str(tp / f'{i}.out'))} 2>{shlex.quote(str(tp / f'{i}.err'))}\n"
                    f"printf '%s\\n' \"$?\" >{shlex.quote(str(tp / f'{i}.rc'))}"
                )
            (tp / "driver.sh").write_text("\n".join(driver) + "\n", encoding="utf-8")
            subprocess.run([BASH, str(tp / "driver.sh")], check=True, capture_output=True, text=True)
            for i, (label, _env_ov, expected_rc, expected_verify) in enumerate(cases):
                with self.subTest(**{subtest_key: label}):
                    rc = int((tp / f"{i}.rc").read_text(encoding="utf-8").strip())
                    out_s = (tp / f"{i}.out").read_text(encoding="utf-8")
                    err_s = (tp / f"{i}.err").read_text(encoding="utf-8")
                    self.assertEqual(rc, expected_rc, f"{label}: stdout={out_s!r} stderr={err_s!r}")
                    if use_github_output:
                        gh_txt = (tp / f"{i}.gh").read_text(encoding="utf-8").strip()
                        self.assertEqual(gh_txt, "" if expected_verify is None else expected_verify)

    def run_classify_stdin_batch(
        self,
        items: Sequence[str],
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> list[dict[str, str]]:
        return _SHARED_FIXTURES.run_classify_stdin_batch(items, mode=mode, include_metadata=include_metadata)

    def get_tracked_non_crate_check_scopes(self) -> dict[str, dict[str, str]]:
        return _SHARED_FIXTURES.get_tracked_non_crate_check_scopes()

    def get_check_workflow_shared_repo(self) -> tuple[Path, str, dict[str, str]]:
        repo, base_sha, _ = _SHARED_FIXTURES.get_check_workflow_template_repo()
        return repo, base_sha, _SHARED_FIXTURES.get_check_workflow_pr_shas()

    def init_check_workflow_workspace_repo(self) -> tuple[Path, str, str]:
        template_repo, base_sha, workflow_text = _SHARED_FIXTURES.get_check_workflow_template_repo()
        repo = self.tmp_root / f"check_workflow_repo_{len(list(self.tmp_root.iterdir()))}"
        shutil.copytree(template_repo, repo)
        return repo, base_sha, workflow_text

    def get_workspace_docs_template_repo(self) -> tuple[Path, str, str]:
        return _SHARED_FIXTURES.get_workspace_docs_template_repo()

    def run_classify_stdin(
        self, paths: str, mode: str | None = None, include_metadata: bool = False, *,
        use_subprocess: bool = False, cwd: Path | None = None, extra_args: Sequence[str] = (),
        env_overrides: dict[str, str] | None = None, use_persistent_helper: bool = True,
    ) -> dict[str, str]:
        if use_subprocess or extra_args:
            cmd = [BASH, SCRIPT.as_posix(), *(["--mode", mode] if mode is not None else []), "--classify-stdin", *extra_args]
            env, overrides = os.environ.copy(), (env_overrides or {})
            if "CI_SCOPE_PYTHON" not in overrides:
                env["CI_SCOPE_PYTHON"] = sys.executable
            if use_persistent_helper and extra_args and mode in (None, "check") and "CI_SCOPE_HELPER_ADDR" not in overrides:
                env["CI_SCOPE_HELPER_ADDR"], env["CI_SCOPE_HELPER_TOKEN"] = _SHARED_FIXTURES.get_helper_worker()
            elif not use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in overrides:
                env.pop("CI_SCOPE_HELPER_ADDR", None); env.pop("CI_SCOPE_HELPER_TOKEN", None)
            env.update(overrides)
            parsed = parse_kv(subprocess.run(cmd, cwd=cwd, env=env, input=paths, capture_output=True, text=True, check=True).stdout)
            return parsed if include_metadata else {k: v for k, v in parsed.items() if k in _CLASSIFY_FILTER_KEYS}
        return self.run_classify_stdin_batch([paths], mode=mode, include_metadata=include_metadata)[0]

    def run_gha_mode(
        self, cwd: Path, env_overrides: dict[str, str], mode: str = "codeql",
        include_metadata: bool = False, *, use_persistent_helper: bool = True, extra_keys: Sequence[str] = (),
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        if "CI_SCOPE_PYTHON" not in env_overrides:
            env["CI_SCOPE_PYTHON"] = sys.executable
        if mode == "check" and use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in env_overrides:
            env["CI_SCOPE_HELPER_ADDR"], env["CI_SCOPE_HELPER_TOKEN"] = _SHARED_FIXTURES.get_helper_worker()
        elif not use_persistent_helper and "CI_SCOPE_HELPER_ADDR" not in env_overrides:
            env.pop("CI_SCOPE_HELPER_ADDR", None); env.pop("CI_SCOPE_HELPER_TOKEN", None)
        cache_env_key = self._ci_scope_graph.CI_SCOPE_GRAPH_CACHE_ENV
        if cache_env_key not in env_overrides:
            cargo_toml = cwd / "Cargo.toml"
            try:
                if cargo_toml.is_file() and cargo_toml.read_bytes() == _SHARED_FIXTURES.get_root_cargo_bytes():
                    env[cache_env_key] = str(_SHARED_FIXTURES.get_graph_cache_path())
                else:
                    env.pop(cache_env_key, None)
            except OSError:
                env.pop(cache_env_key, None)
        env.update(env_overrides)
        result = subprocess.run([BASH, SCRIPT.as_posix(), "--mode", mode], cwd=cwd, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = parse_kv(output_file.read_text(encoding="utf-8"))
        if include_metadata:
            return parsed
        allowed_keys = {
            "rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "cache_pruning",
            "sign_action", "fault", "no_default", "e5", "doctest", "linux_secondary_lanes", "windows_secondary_lanes",
            *extra_keys,
        }
        return {key: value for key, value in parsed.items() if key in allowed_keys}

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
entry_json="$("{jq_bin}" -c --arg ep "$endpoint" '(to_entries | map(select(.key as $k | $ep | startswith($k))) | sort_by(.key | length) | reverse | .[0].value) // null' "$GH_API_CONFIG")"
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
for key, value in sorted(config.items(), key=lambda kv: len(kv[0]), reverse=True):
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
    eligible = [
        run
        for run in (payload.get("workflow_runs") or [])
        if run.get("event") != "pull_request"
        and str(run.get("id", "")) != run_id
        and run.get("head_sha")
        and run.get("conclusion") != "cancelled"
    ]
    latest = eligible[0] if eligible else {}
    green = next((r["head_sha"] for r in eligible if r.get("conclusion") == "success"), "")
    sys.stdout.write(
        f"{latest.get('id', '')}|{latest.get('conclusion') or ''}|{latest.get('head_sha') or ''}|{green}\\n"
    )
elif "jobs" in payload:
    jobs = payload.get("jobs") or []
    total_count = payload.get("total_count", len(jobs))
    sys.stdout.write(f"__META__|{len(jobs)}|{total_count}\\n")
    for job in jobs:
        if (job.get("status") or "") != "completed" or job.get("conclusion") not in ("success", "skipped", "neutral"):
            sys.stdout.write(f"{job.get('name') or ''}\\n")
elif endpoint.startswith("repos/") and "/compare/" in endpoint:
    status, files, commits = payload.get("status") or "", payload.get("files") or [], payload.get("commits") or []
    bkey = "base_commit" if os.environ.get("EVENT_NAME") == "push" else "merge_base_commit"
    btree = (((payload.get(bkey) or {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    htree = (((commits[-1] if commits else {}).get("commit") or {}).get("tree") or {}).get("sha") or ""
    sys.stdout.write(f"__META__|{status}|{len(files)}|{btree}|{htree}\\n")
    if os.environ.get("EVENT_NAME") != "push" or status == "ahead":
        sys.stdout.writelines(f"{i.get('filename') or ''}\\t{i.get('previous_filename') or ''}\\n" for i in files)
""",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
        )
        return bin_dir, config_path, log_path

    def init_workspace_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / f"workspace_repo_{len(list(self.tmp_root.iterdir()))}"
        shutil.copytree(self._workspace_template_repo, repo)
        return repo, self._workspace_base_sha


def static_scripts_windows_gate_cases() -> tuple[tuple[str, dict[str, str], int], ...]:
    base = {
        "SCOPE_RESULT": "success", "SCOPE_SKIP": "false", "SCOPE_WINDOWS_RUST": "false",
        "SCOPE_STATIC_SCRIPTS": "true", "SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false",
        "SCOPE_E5": "false", "WINDOWS_SECONDARY_LANES": "[]", "WINDOWS_BUILD_RESULT": "skipped",
        "WINDOWS_SECONDARY_RESULT": "skipped", "WINDOWS_SHARD_RESULT": "skipped",
    }
    return (
        ("static_scripts_only_with_windows_static_success_passes", {**base, "WINDOWS_STATIC_RESULT": "success"}, 0),
        ("static_scripts_only_with_windows_static_skipped_passes", {**base, "WINDOWS_STATIC_RESULT": "skipped"}, 0),
        ("static_scripts_only_with_windows_static_failure_fails", {**base, "WINDOWS_STATIC_RESULT": "failure"}, 1),
    )
