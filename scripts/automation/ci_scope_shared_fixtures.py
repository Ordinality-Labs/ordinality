"""Shared read-only and process-local CI scope test fixtures.

Supports parent-side precomputation into a single shared temporary directory
exported via ``ORD_AUTOMATION_CI_SCOPE_FIXTURES_DIR`` so parallel ``fork`` and
``spawn`` workers reuse immutable git templates, PR SHAs, graph cache, and
tracked non-crate classifications without rebuilding them per worker.
"""

from __future__ import annotations

import atexit
import concurrent.futures
import json
import multiprocessing.util
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

try:
    from scripts.automation.ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from scripts.automation.harness_helpers import git as _harness_git
except ModuleNotFoundError:
    from ci_scope_workflow_fixtures import build_check_workflow_pr_shas
    from harness_helpers import git as _harness_git

from scripts import ci_scope_graph as _ci_scope_graph

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
# Resolve bash through PATH: on Windows a bare "bash" resolves to System32 (WSL), which cannot read C:/ paths.
BASH = shutil.which("bash") or "bash"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"

CI_SCOPE_FIXTURES_ENV_VAR = "ORD_AUTOMATION_CI_SCOPE_FIXTURES_DIR"
SHARED_FIXTURES_MANIFEST_FILENAME = "manifest.json"
SHARED_FIXTURES_MANIFEST_VERSION = 1

_CLASSIFY_WORKER_FIELDS: tuple[str, ...] = (
    "rust", "rust_compile", "linux_rust", "linux_rust_static", "cli_smoke",
    "windows_rust", "macos_rust", "macos_specific", "rust_workspace",
    "local_rust", "local_rust_workspace", "static_scripts", "conformance_static",
    "docs_static", "prototype_browser", "binary_replay", "deps", "actions",
    "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
    "verify_proof_action", "verify_provenance_action", "action_cold", "sentry_sidecar", "ord_tui", "ord_mcp",
    "vscode_extension", "neovim_plugin", "pulumi", "site", "appliance_container", "tier", "affected_crates",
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

_MANIFEST_STR_KEYS: tuple[str, ...] = (
    "template_head_sha", "workspace_base_sha", "check_workflow_base_sha",
    "check_workflow_text", "workspace_docs_failed_sha", "workspace_docs_head_sha",
)
_MANIFEST_DICT_KEYS: tuple[str, ...] = ("workspace_pr_shas", "check_workflow_pr_shas")
_REQUIRED_REPO_DIRS: tuple[str, ...] = ("repo", "workspace_repo", "check_workflow_repo", "workspace_docs_repo")
_REQUIRED_DATA_FILES: tuple[str, ...] = ("workspace_graph_cache.json",)
REFERENCED_REPO_PATHS_FILENAME = "referenced_repo_paths.json"


def _decode_referenced_repo_paths(raw: Any) -> dict[Path, frozenset[str]] | None:
    if not isinstance(raw, dict) or not raw:
        return None
    decoded: dict[Path, frozenset[str]] = {}
    for key, values in raw.items():
        if not isinstance(key, str) or not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return None
        decoded[ROOT / key if not Path(key).is_absolute() else Path(key)] = frozenset(values)
    return decoded


def _extract_referenced_repo_paths_map() -> dict[str, list[str]]:
    try:
        from scripts.automation.ci_scope_test_support import extract_all_referenced_repo_paths
    except ModuleNotFoundError:
        from ci_scope_test_support import extract_all_referenced_repo_paths
    return extract_all_referenced_repo_paths(ROOT / "scripts" / "automation", repo_root=ROOT)


def _load_ci_scope_graph_module() -> Any:
    return _ci_scope_graph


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


def load_shared_ci_scope_fixtures_manifest(fixtures_dir: Path) -> dict[str, Any] | None:
    """Validate a parent-precomputed shared CI scope fixtures directory and return its manifest."""
    if not fixtures_dir.is_dir():
        return None
    manifest_path = fixtures_dir / SHARED_FIXTURES_MANIFEST_FILENAME
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(manifest, dict) or manifest.get("version") != SHARED_FIXTURES_MANIFEST_VERSION:
        return None
    for key in _MANIFEST_STR_KEYS:
        val = manifest.get(key)
        if not isinstance(val, str) or not val:
            return None
    for key in _MANIFEST_DICT_KEYS:
        val = manifest.get(key)
        if (
            not isinstance(val, dict)
            or not val
            or not all(isinstance(k, str) and isinstance(v, str) and k and v for k, v in val.items())
        ):
            return None
    for repo_name in _REQUIRED_REPO_DIRS:
        if not (fixtures_dir / repo_name / ".git").is_dir():
            return None
    for file_name in _REQUIRED_DATA_FILES:
        if not (fixtures_dir / file_name).is_file():
            return None
    return manifest


def _build_template_repo(dest: Path) -> tuple[Path, str]:
    dest.mkdir()
    git(dest, "init")
    (dest / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    with (dest / ".git" / "config").open("a", encoding="utf-8") as cfg:
        cfg.write(
            "\n[user]\n\tname = Scope Test\n\temail = scope-test@example.invalid\n"
            "[commit]\n\tgpgsign = false\n[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n"
        )
    (dest / "README.md").write_text("init\n", encoding="utf-8")
    git(dest, "add", "README.md")
    git(dest, "commit", "-m", "initial")
    return dest, git(dest, "rev-parse", "HEAD")


def _build_workspace_template_repo(base_repo: Path, dest: Path, root_cargo_bytes: bytes) -> tuple[Path, str]:
    shutil.copytree(base_repo, dest, ignore=shutil.ignore_patterns("*.lock"))
    (dest / "Cargo.toml").write_bytes(root_cargo_bytes)
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        dest_dir = dest / manifest.parent.relative_to(ROOT)
        dest_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, dest_dir / "Cargo.toml")
        if (manifest.parent / "src" / "lib.rs").is_file():
            (dest_dir / "src").mkdir(parents=True, exist_ok=True)
            (dest_dir / "src" / "lib.rs").write_text("// stub\n", encoding="utf-8")
    git(dest, "add", "Cargo.toml", "crates")
    git(dest, "commit", "-m", "workspace manifests")
    return dest, git(dest, "rev-parse", "HEAD")


def _build_workspace_pr_shas(ws_repo: Path, base_sha: str, root_cargo_bytes: bytes) -> dict[str, str]:
    root_cargo = root_cargo_bytes.decode("utf-8")
    stream: list[bytes] = []
    labels: list[str] = []
    for label, files in _WORKSPACE_PR_FIXTURES:
        effective_files = (
            {"Cargo.toml": root_cargo + "\n# touch\n"} if label == "root_cargo_toml" else files
        )
        labels.append(label)
        msg = f"{label}\n".encode("utf-8")
        stream.extend(
            [
                f"commit refs/heads/pr-{label}\n".encode("utf-8"),
                b"committer Scope Test <scope-test@example.invalid> 1700000000 +0000\n",
                f"data {len(msg)}\n".encode("utf-8"),
                msg,
                f"from {base_sha}\n".encode("utf-8"),
            ]
        )
        for rel_path, content in effective_files.items():
            file_bytes = content.encode("utf-8")
            stream.extend(
                [f"M 100644 inline {rel_path}\ndata {len(file_bytes)}\n".encode("utf-8"), file_bytes, b"\n"]
            )
    stream.append(b"done\n")
    proc = subprocess.run(
        ["git", "fast-import", "--quiet", "--done"],
        cwd=ws_repo,
        input=b"".join(stream),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git fast-import failed: {proc.stderr.decode('utf-8', errors='replace')}")
    resolved = git(ws_repo, "rev-parse", *(f"refs/heads/pr-{label}" for label in labels)).splitlines()
    return dict(zip(labels, resolved, strict=True))


def _copy_repo_tree(src: Path, dest: Path) -> Path:
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("*.lock"))
    return dest


def _populate_check_workflow_template_repo(dest: Path) -> tuple[Path, str, str]:
    wf_path = dest / ".github" / "workflows" / "check.yml"
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
    wf_path.write_text(workflow_text, encoding="utf-8")
    git(dest, "add", ".github/workflows/check.yml")
    git(dest, "commit", "-m", "add check.yml")
    return dest, git(dest, "rev-parse", "HEAD"), workflow_text


def _build_check_workflow_template_repo(ws_repo: Path, dest: Path) -> tuple[Path, str, str]:
    return _populate_check_workflow_template_repo(_copy_repo_tree(ws_repo, dest))


def _populate_workspace_docs_template_repo(dest: Path) -> tuple[Path, str, str]:
    (dest / "docs").mkdir(parents=True, exist_ok=True)
    (dest / "docs" / "v1.md").write_text("v1\n", encoding="utf-8")
    git(dest, "add", "docs/v1.md")
    git(dest, "commit", "-m", "v1")
    failed_sha = git(dest, "rev-parse", "HEAD")
    (dest / "docs" / "v2.md").write_text("v2\n", encoding="utf-8")
    git(dest, "add", "docs/v2.md")
    git(dest, "commit", "-m", "v2")
    head_sha = git(dest, "rev-parse", "HEAD")
    return dest, failed_sha, head_sha


def _build_workspace_docs_template_repo(ws_repo: Path, dest: Path) -> tuple[Path, str, str]:
    return _populate_workspace_docs_template_repo(_copy_repo_tree(ws_repo, dest))


def _spawn_classify_worker() -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["CI_SCOPE_PYTHON"] = sys.executable
    return subprocess.Popen(
        [BASH, "-euo", "pipefail", "-c", _CLASSIFY_WORKER_SCRIPT, "--", SCRIPT.as_posix()],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )


def _run_classify_stdin_batch_on_worker(
    worker: subprocess.Popen[bytes],
    items: Sequence[str],
    *,
    mode: str | None = None,
    include_metadata: bool = False,
) -> list[dict[str, str]]:
    if not items:
        return []
    effective_mode = mode or "check"
    assert worker.stdin is not None and worker.stdout is not None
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
        worker.stdin.write("".join(payload_parts).encode("utf-8"))
        worker.stdin.flush()
        for _ in range(len(chunk)):
            raw_ln = worker.stdout.readline()
            if not raw_ln:
                err_txt = worker.stderr.read().decode("utf-8", errors="replace") if worker.stderr else ""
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


def _split_classify_shards(items: Sequence[str], shard_count: int) -> list[Sequence[str]]:
    if not items or shard_count <= 0:
        return []
    n = min(shard_count, len(items))
    q, r = divmod(len(items), n)
    shards: list[Sequence[str]] = []
    start = 0
    for idx in range(n):
        end = start + q + (1 if idx < r else 0)
        shards.append(items[start:end])
        start = end
    return shards


def _classify_shard_with_temp_worker(
    shard: Sequence[str], *, mode: str = "check", include_metadata: bool = True
) -> list[dict[str, str]]:
    worker = _spawn_classify_worker()
    try:
        return _run_classify_stdin_batch_on_worker(worker, shard, mode=mode, include_metadata=include_metadata)
    finally:
        _SharedCiScopeFixtures._close_worker(worker)


def _classify_stdin_batch_sharded(
    items: Sequence[str], *, mode: str = "check", include_metadata: bool = True, workers: int = 1
) -> list[dict[str, str]]:
    if not items:
        return []
    shard_count = min(max(workers, 1), 4, len(items))
    if shard_count <= 1:
        return _classify_shard_with_temp_worker(items, mode=mode, include_metadata=include_metadata)
    shards = _split_classify_shards(items, shard_count)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(shards)) as executor:
        futures = [
            executor.submit(_classify_shard_with_temp_worker, s, mode=mode, include_metadata=include_metadata)
            for s in shards
        ]
        return [row for fut in futures for row in fut.result()]


class _SharedCiScopeFixtures:
    """Lazy, process-wide, fork-safe shared fixtures for CiScopeTestBase subclasses."""

    def __init__(self) -> None:
        self._owner_pid: int = os.getpid()
        # Immutable read-only in-memory caches preserved across fork().
        self._workspace_graph: Any = None
        self._root_cargo_bytes: bytes | None = None
        self._tracked_non_crate_check_scopes: dict[str, dict[str, str]] | None = None
        self._referenced_repo_paths_cache: dict[Path, frozenset[str]] = {}
        # Immutable read-only fixture paths/SHAs (shared-dir-backed or process-local).
        self._shared_dir_env: str | None = None
        self._shared_dir_path: Path | None = None
        self._shared_manifest: dict[str, Any] | None = None
        self._paths_from_shared_dir: bool = False
        self._reset_path_caches()
        # Strictly process-local subprocess handles and temporary directory.
        self._reset_process_local()
        multiprocessing.util.Finalize(None, self.cleanup, exitpriority=10)

    def _reset_path_caches(self) -> None:
        self._graph_cache_path: Path | None = None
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
        self._paths_from_shared_dir = False

    def _reset_process_local(self) -> None:
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._classify_worker: subprocess.Popen[bytes] | None = None
        self._helper_worker: subprocess.Popen[bytes] | None = None
        self._helper_addr: str | None = None
        self._helper_token: str | None = None

    def _ensure_pid(self) -> None:
        pid = os.getpid()
        if pid != self._owner_pid:
            # Forked child: never reuse/clean up parent's temp dir or pipes; preserve read-only caches & shared paths.
            if self._tmp is not None:
                self._tmp._finalizer.detach()
            self._owner_pid = pid
            self._reset_process_local()
            if not self._paths_from_shared_dir:
                self._reset_path_caches()
            multiprocessing.util.Finalize(None, self.cleanup, exitpriority=10)

    def _get_shared_dir_and_manifest(self) -> tuple[Path, dict[str, Any]] | None:
        env_val = os.environ.get(CI_SCOPE_FIXTURES_ENV_VAR)
        if not env_val:
            if self._shared_dir_env is not None:
                self._shared_dir_env = None
                self._shared_dir_path = None
                self._shared_manifest = None
                if self._paths_from_shared_dir:
                    self._reset_path_caches()
            return None
        if env_val != self._shared_dir_env:
            candidate = Path(env_val)
            manifest = load_shared_ci_scope_fixtures_manifest(candidate)
            self._shared_dir_env = env_val
            if manifest is not None:
                self._shared_dir_path = candidate
                self._shared_manifest = manifest
            else:
                self._shared_dir_path = None
                self._shared_manifest = None
            if self._paths_from_shared_dir:
                self._reset_path_caches()
        if self._shared_dir_path is None or self._shared_manifest is None:
            return None
        return self._shared_dir_path, self._shared_manifest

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
        shared = self._get_shared_dir_and_manifest()
        if self._graph_cache_path is None:
            if shared is not None:
                self._graph_cache_path = shared[0] / "workspace_graph_cache.json"
                self._paths_from_shared_dir = True
            else:
                graph = self.get_workspace_graph()
                payload = _load_ci_scope_graph_module().serialize_workspace_graph(ROOT, graph)
                cache_path = self._ensure_tmp_dir() / "workspace_graph_cache.json"
                cache_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
                self._graph_cache_path = cache_path
        return self._graph_cache_path

    def get_classify_worker(self) -> subprocess.Popen[bytes]:
        self._ensure_pid()
        if self._classify_worker is None or self._classify_worker.poll() is not None:
            self._classify_worker = _spawn_classify_worker()
        return self._classify_worker

    def run_classify_stdin_batch(
        self,
        items: Sequence[str],
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> list[dict[str, str]]:
        if not items:
            return []
        return _run_classify_stdin_batch_on_worker(
            self.get_classify_worker(), items, mode=mode, include_metadata=include_metadata
        )

    def get_helper_worker(self) -> tuple[str, str]:
        self._ensure_pid()
        if self._helper_worker is None or self._helper_worker.poll() is not None or self._helper_addr is None or self._helper_token is None:
            token = secrets.token_hex(16)
            proc = subprocess.Popen(
                [sys.executable, str(GRAPH_HELPER), "--serve-tcp", "127.0.0.1:0", "--auth-token", token],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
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
            shared = self._get_shared_dir_and_manifest()
            if shared is not None:
                scopes_path = shared[0] / "tracked_non_crate_check_scopes.json"
                try:
                    loaded = json.loads(scopes_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError, ValueError):
                    loaded = None
                if isinstance(loaded, dict) and loaded and all(
                    isinstance(k, str) and isinstance(v, dict) for k, v in loaded.items()
                ):
                    self._tracked_non_crate_check_scopes = loaded
                    return self._tracked_non_crate_check_scopes
            tracked = [p for p in git(ROOT, "ls-files").splitlines() if p and not p.startswith("crates/")]
            results = self.run_classify_stdin_batch(
                [f"{p}\n" for p in tracked], mode="check", include_metadata=True
            )
            self._tracked_non_crate_check_scopes = dict(zip(tracked, results))
        return self._tracked_non_crate_check_scopes

    def get_referenced_repo_paths_cache(self) -> dict[Path, frozenset[str]]:
        self._ensure_pid()
        if not self._referenced_repo_paths_cache:
            shared = self._get_shared_dir_and_manifest()
            if shared is not None:
                try:
                    loaded = json.loads((shared[0] / REFERENCED_REPO_PATHS_FILENAME).read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError, ValueError):
                    loaded = None
                decoded = _decode_referenced_repo_paths(loaded)
                if decoded is not None:
                    self._referenced_repo_paths_cache = decoded
        return self._referenced_repo_paths_cache

    def get_template_repo(self) -> tuple[Path, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if self._template_repo is None or self._template_head_sha is None:
            if shared is not None:
                self._template_repo = shared[0] / "repo"
                self._template_head_sha = shared[1]["template_head_sha"]
                self._paths_from_shared_dir = True
            else:
                self._template_repo, self._template_head_sha = _build_template_repo(
                    self._ensure_tmp_dir() / "repo"
                )
        return self._template_repo, self._template_head_sha

    def get_workspace_template_repo(self) -> tuple[Path, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if self._workspace_template_repo is None or self._workspace_base_sha is None:
            if shared is not None:
                self._workspace_template_repo = shared[0] / "workspace_repo"
                self._workspace_base_sha = shared[1]["workspace_base_sha"]
                self._paths_from_shared_dir = True
            else:
                base_repo, _ = self.get_template_repo()
                self._workspace_template_repo, self._workspace_base_sha = _build_workspace_template_repo(
                    base_repo, self._ensure_tmp_dir() / "workspace_repo", self.get_root_cargo_bytes()
                )
        return self._workspace_template_repo, self._workspace_base_sha

    def get_workspace_pr_shas(self) -> dict[str, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if self._workspace_pr_shas is None:
            if shared is not None:
                self._workspace_pr_shas = dict(shared[1]["workspace_pr_shas"])
                self._paths_from_shared_dir = True
            else:
                ws_repo, base_sha = self.get_workspace_template_repo()
                self._workspace_pr_shas = _build_workspace_pr_shas(
                    ws_repo, base_sha, self.get_root_cargo_bytes()
                )
        return self._workspace_pr_shas

    def get_check_workflow_template_repo(self) -> tuple[Path, str, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if (
            self._check_workflow_template_repo is None
            or self._check_workflow_base_sha is None
            or self._check_workflow_text is None
        ):
            if shared is not None:
                self._check_workflow_template_repo = shared[0] / "check_workflow_repo"
                self._check_workflow_base_sha = shared[1]["check_workflow_base_sha"]
                self._check_workflow_text = shared[1]["check_workflow_text"]
                self._paths_from_shared_dir = True
            else:
                ws_repo, _ = self.get_workspace_template_repo()
                self._check_workflow_template_repo, self._check_workflow_base_sha, self._check_workflow_text = (
                    _build_check_workflow_template_repo(ws_repo, self._ensure_tmp_dir() / "check_workflow_repo")
                )
        return self._check_workflow_template_repo, self._check_workflow_base_sha, self._check_workflow_text

    def get_check_workflow_pr_shas(self) -> dict[str, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if self._check_workflow_pr_shas is None:
            if shared is not None:
                self._check_workflow_pr_shas = dict(shared[1]["check_workflow_pr_shas"])
                self._paths_from_shared_dir = True
            else:
                wf_repo, base_sha, workflow_text = self.get_check_workflow_template_repo()
                self._check_workflow_pr_shas = build_check_workflow_pr_shas(
                    wf_repo, base_sha, workflow_text, git
                )
        return self._check_workflow_pr_shas

    def get_workspace_docs_template_repo(self) -> tuple[Path, str, str]:
        self._ensure_pid()
        shared = self._get_shared_dir_and_manifest()
        if (
            self._workspace_docs_template_repo is None
            or self._workspace_docs_failed_sha is None
            or self._workspace_docs_head_sha is None
        ):
            if shared is not None:
                self._workspace_docs_template_repo = shared[0] / "workspace_docs_repo"
                self._workspace_docs_failed_sha = shared[1]["workspace_docs_failed_sha"]
                self._workspace_docs_head_sha = shared[1]["workspace_docs_head_sha"]
                self._paths_from_shared_dir = True
            else:
                ws_repo, _ = self.get_workspace_template_repo()
                self._workspace_docs_template_repo, self._workspace_docs_failed_sha, self._workspace_docs_head_sha = (
                    _build_workspace_docs_template_repo(ws_repo, self._ensure_tmp_dir() / "workspace_docs_repo")
                )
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


def precompute_shared_ci_scope_fixtures(
    *, workers: int = 1, include_tracked_non_crate_scopes: bool = True, include_referenced_repo_paths: bool = True
) -> Path | None:
    """Precompute immutable CI scope fixtures into a shared temp dir for parallel workers."""
    if not (shutil.which("git") and shutil.which("bash")):
        return None
    if not (SCRIPT.is_file() and CHECK_WORKFLOW.is_file() and (ROOT / "Cargo.toml").is_file()):
        return None

    target_dir = Path(tempfile.mkdtemp(prefix="ci_scope_shared_"))
    try:
        root_cargo_bytes = (ROOT / "Cargo.toml").read_bytes()
        classify_workers = min(max(workers, 1), 4)
        tracked: list[str] = []
        classify_shards: list[Sequence[str]] = []
        if include_tracked_non_crate_scopes:
            tracked = [p for p in git(ROOT, "ls-files").splitlines() if p and not p.startswith("crates/")]
            classify_shards = _split_classify_shards([f"{p}\n" for p in tracked], classify_workers)

        def _build_graph_cache() -> Any:
            graph_mod = _load_ci_scope_graph_module()
            graph = graph_mod.load_workspace_graph(ROOT)
            payload = graph_mod.serialize_workspace_graph(ROOT, graph)
            (target_dir / "workspace_graph_cache.json").write_text(
                json.dumps(payload, separators=(",", ":")), encoding="utf-8"
            )
            return graph

        def _build_check_workflow_repo_and_pr_shas(wf_repo: Path) -> tuple[str, str, dict[str, str]]:
            _, base_sha, wf_text = _populate_check_workflow_template_repo(wf_repo)
            return base_sha, wf_text, build_check_workflow_pr_shas(wf_repo, base_sha, wf_text, git)

        pool_size = max(4, len(classify_shards) + (4 if include_referenced_repo_paths else 3))
        with concurrent.futures.ThreadPoolExecutor(max_workers=pool_size) as executor:
            graph_future = executor.submit(_build_graph_cache)
            ref_paths_future = executor.submit(_extract_referenced_repo_paths_map) if include_referenced_repo_paths else None
            shard_futures = [
                executor.submit(_classify_shard_with_temp_worker, s, mode="check", include_metadata=True)
                for s in classify_shards
            ]
            base_repo, template_head_sha = _build_template_repo(target_dir / "repo")
            ws_repo, workspace_base_sha = _build_workspace_template_repo(
                base_repo, target_dir / "workspace_repo", root_cargo_bytes
            )
            # Copy workspace_repo before adding PR branches so derived repos stay compact
            # and never race with git fast-import mutating workspace_repo/.git.
            wf_copy_fut = executor.submit(_copy_repo_tree, ws_repo, target_dir / "check_workflow_repo")
            docs_copy_fut = executor.submit(_copy_repo_tree, ws_repo, target_dir / "workspace_docs_repo")
            wf_repo, docs_repo = wf_copy_fut.result(), docs_copy_fut.result()

            ws_pr_fut = executor.submit(_build_workspace_pr_shas, ws_repo, workspace_base_sha, root_cargo_bytes)
            wf_fut = executor.submit(_build_check_workflow_repo_and_pr_shas, wf_repo)
            docs_fut = executor.submit(_populate_workspace_docs_template_repo, docs_repo)

            graph = graph_future.result()
            workspace_pr_shas = ws_pr_fut.result()
            check_workflow_base_sha, check_workflow_text, check_workflow_pr_shas = wf_fut.result()
            _, workspace_docs_failed_sha, workspace_docs_head_sha = docs_fut.result()
            tracked_scopes: dict[str, dict[str, str]] | None = None
            if include_tracked_non_crate_scopes:
                classified = [row for fut in shard_futures for row in fut.result()]
                tracked_scopes = dict(zip(tracked, classified, strict=True))
            referenced_paths_raw = ref_paths_future.result() if ref_paths_future is not None else None

        if tracked_scopes is not None:
            (target_dir / "tracked_non_crate_check_scopes.json").write_text(
                json.dumps(tracked_scopes, separators=(",", ":")), encoding="utf-8"
            )
        if referenced_paths_raw is not None:
            (target_dir / REFERENCED_REPO_PATHS_FILENAME).write_text(
                json.dumps(referenced_paths_raw, separators=(",", ":")), encoding="utf-8"
            )

        manifest = {
            "version": SHARED_FIXTURES_MANIFEST_VERSION, "template_head_sha": template_head_sha,
            "workspace_base_sha": workspace_base_sha, "workspace_pr_shas": workspace_pr_shas,
            "check_workflow_base_sha": check_workflow_base_sha, "check_workflow_text": check_workflow_text,
            "check_workflow_pr_shas": check_workflow_pr_shas,
            "workspace_docs_failed_sha": workspace_docs_failed_sha, "workspace_docs_head_sha": workspace_docs_head_sha,
        }
        (target_dir / SHARED_FIXTURES_MANIFEST_FILENAME).write_text(
            json.dumps(manifest, separators=(",", ":")), encoding="utf-8"
        )

        # Populate pure read-only in-memory caches in the parent so forked workers
        # inherit them without re-reading JSON from disk.
        _SHARED_FIXTURES._ensure_pid()
        _SHARED_FIXTURES._workspace_graph = graph
        _SHARED_FIXTURES._root_cargo_bytes = root_cargo_bytes
        if tracked_scopes is not None:
            _SHARED_FIXTURES._tracked_non_crate_check_scopes = tracked_scopes
        if referenced_paths_raw is not None:
            decoded_refs = _decode_referenced_repo_paths(referenced_paths_raw)
            if decoded_refs is not None:
                _SHARED_FIXTURES._referenced_repo_paths_cache = decoded_refs
        return target_dir
    except Exception:
        shutil.rmtree(target_dir, ignore_errors=True)
        return None
