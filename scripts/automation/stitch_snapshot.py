#!/usr/bin/env python3
"""Build and validate draft `ordinality.stitch.snapshot.v1` context snapshots
and detect `docs/agent-context/` drift.

Both `ordinality.stitch.snapshot.v1` and `ordinality.cli.v1` are draft preview
schemas and are not frozen wire formats.

Subcommands:
    check          Run offline repository invariant, doc-drift, and schema checks
                   (safe for CI; performs no network calls).
    workspace-map  Emit workspace member names, crate paths, and local path
                   dependencies as JSON offline without invoking cargo/rustup.
    build          Assemble a snapshot payload from the local checkout, `ord` CLI
                   JSON output, and a supplied SpannerCG status JSON document.
                   Fails fast if the working tree is dirty or `spannercg` data is
                   missing unless explicitly relaxed for local debugging.
    validate       Validate an existing snapshot JSON file.

Credentials and API tokens are never read from the repository, stored in
snapshots, or logged by this script.
"""

from __future__ import annotations

import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    import subprocess
    from typing import Any

WORKSPACE_MAP_SCHEMA = "ordinality.workspace-map.v1"

SNAPSHOT_SCHEMA = "ordinality.stitch.snapshot.v1"
CLI_SCHEMA = "ordinality.cli.v1"
DEFAULT_REPO_NAME = "ordinality"
DEFAULT_RECENT_COMMITS = 20
COMPACT_RECENT_COMMITS = 5
COMPACT_RECENT_COMMIT_MAX_CHARS = 80
SNAPSHOT_INDEX_DIRS: tuple[tuple[str, str], ...] = (
    ("docsIndex", "docs"), ("artifactsIndex", "artifacts"),
    ("workflowsIndex", ".github/workflows"), ("scriptsIndex", "scripts"),
)
CANONICAL_SPANNERCG_REPO = "Ordinality-Labs/ordinality"
RETIRED_SPANNERCG_REPOS = frozenset({"danielrwhitaker/ordinality"})
PULUMI_ESC_DEV_REL_PATH = "infra/pulumi/esc/ordinality-dev.yaml"
PLACEHOLDER_API_KEYS = frozenset({"PASTE_STITCH_API_KEY_HERE", "YOUR_STITCH_API_KEY"})
PLACEHOLDER_URL_HOSTS = frozenset({"example", "example.com", "example.net", "example.org"})
PLACEHOLDER_URL_HOST_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")
_RE_PATTERNS: dict[str, str] = {
    "spannercg_repo_id": r"^\s*SPANNERCG_REPO_ID\s*:\s*(.*?)\s*$",
    "spannercg_api_url": r"^\s*SPANNERCG_API_URL\s*:\s*(.*?)\s*$",
    "stitch_api_key": r"^\s*STITCH_API_KEY\s*:\s*(.*?)\s*$",
    "arch_crate": r"^\s*-\s+`crates/([A-Za-z0-9_-]+)/`",
    "arch_sidecar": r"^\s*-\s+`sidecars/([A-Za-z0-9_-]+)/`",
    "md_link": r"\[[^\]]*\]\(([^)]+)\)",
    "inline_code": r"(?<!`)`([^`\n]+)`(?!`)",
    "brace_group": r"\{([^{}]+,[^{}]+)\}",
    "crate_token": r"^pqvcs-[A-Za-z0-9_*?-]+/?$",
    "at_include": r"(?<![A-Za-z0-9_./-])@(\.?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]+)",
}
_RE_CACHE: dict[str, Any] = {}


def _rx(name: str) -> Any:
    compiled = _RE_CACHE.get(name)
    if compiled is None:
        import re

        compiled = re.compile(_RE_PATTERNS[name])
        _RE_CACHE[name] = compiled
    return compiled
REPO_PATH_ROOTS = frozenset({
    "crates", "docs", "scripts", "infra", "artifacts", "actions", "examples",
    "sidecars", "supply-chain", "src", ".github", ".githooks", ".cargo", ".config",
})
FORBIDDEN_SPANNERCG_KEYS = frozenset({"token", "api_key", "apikey", "secret", "password", "authorization", "credentials"})
UNHEALTHY_SPANNERCG_STATUSES = frozenset({"error", "failed", "missing", "unavailable"})
READY_SPANNERCG_STATUSES = frozenset({"ready", "ok", "indexed", "healthy", "complete", "completed"})
TOP_DOC_CANDIDATES = ("README.md", "AGENTS.md", "CLAUDE.md", "SECURITY.md", "M8_AUTONOMOUS_EXECUTION_PLAN.md")
REQUIRED_STATUS_DATA_KEYS = ("working_copy", "changes", "conflicts", "rescues", "portability_warnings")


def default_repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))


def _walk_files(base_dir: str, rel_prefix: str) -> list[tuple[str, str]]:
    """Recursively collect `(rel_posix, full_path)` for regular files under `base_dir`."""
    collected: list[tuple[str, str]] = []
    stack: list[tuple[str, str]] = [(base_dir, rel_prefix)]
    while stack:
        cur_dir, cur_rel = stack.pop()
        with os.scandir(cur_dir) as entries:
            for entry in entries:
                rel = f"{cur_rel}/{entry.name}" if cur_rel else entry.name
                if entry.is_dir(follow_symlinks=False):
                    stack.append((entry.path, rel))
                elif entry.is_file():
                    collected.append((rel, entry.path))
    collected.sort(key=lambda item: item[0])
    return collected


def _parse_workspace_members_fast(raw: str) -> list[str] | None:
    """Fast-path extraction of simple `[workspace].members = [...]` without importing tomllib."""
    in_ws, buf = False, None
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if buf is None:
            if s.startswith("["):
                in_ws = s == "[workspace]" or s.startswith(("[workspace] ", "[workspace]#"))
            elif in_ws and s.startswith("members") and "=" in s:
                key, rhs = s.split("=", 1)
                if key.strip() == "members":
                    rhs = rhs.strip()
                    if not rhs.startswith("["):
                        return None
                    buf = [rhs[1:]]
                    if "]" in rhs:
                        break
        else:
            buf.append(s)
            if "]" in s:
                break
    if buf is None:
        return None
    body = " ".join(buf)
    if "]" not in body or "\\" in body or "'" in body:
        return None
    members: list[str] = []
    for item in body.split("]", 1)[0].split(","):
        tok = item.strip()
        if not tok or tok.startswith("#"):
            continue
        if not (len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"' and '"' not in tok[1:-1]):
            return None
        members.append(tok[1:-1])
    return members


def parse_workspace_crates(repo_root: str | os.PathLike[str]) -> list[str]:
    """Parse all workspace member crate names from root `Cargo.toml`."""
    with open(os.path.join(os.fspath(repo_root), "Cargo.toml"), encoding="utf-8") as fh:
        raw = fh.read()
    members = _parse_workspace_members_fast(raw)
    if members is None:
        try:
            import tomllib
        except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
            tomllib = None  # type: ignore[assignment]
        if tomllib is not None:
            workspace = tomllib.loads(raw).get("workspace")
            if not isinstance(workspace, dict) or not isinstance(workspace.get("members"), list):
                raise ValueError("Cargo.toml missing [workspace].members array")
            members = [str(m) for m in workspace["members"]]
        else:  # pragma: no cover - Python < 3.11 fallback
            import re

            match = re.search(r"members\s*=\s*\[(.*?)\]", raw, re.DOTALL)
            if not match:
                raise ValueError("Cargo.toml missing [workspace].members array")
            members = re.findall(r'"([^"]+)"', match.group(1))
    crates = sorted(
        os.path.basename(member.strip().rstrip("/\\"))
        for member in members
        if member.strip()
    )
    if not crates:
        raise ValueError("Cargo.toml declared zero workspace members")
    return crates


def parse_workspace_sidecars(repo_root: str | os.PathLike[str]) -> list[str]:
    """Discover standalone sidecar directory names declaring `sidecars/<name>/Cargo.toml`."""
    sidecars_dir = os.path.join(os.fspath(repo_root), "sidecars")
    if not os.path.isdir(sidecars_dir):
        return []
    sidecars: list[str] = []
    with os.scandir(sidecars_dir) as entries:
        for entry in entries:
            if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "Cargo.toml")):
                sidecars.append(entry.name)
    return sorted(sidecars)


def parse_architecture_doc_crates(arch_doc: str | os.PathLike[str]) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    return _import_support().parse_architecture_doc_crates(arch_doc, rx_fn=_rx)


def parse_architecture_doc_sidecars(arch_doc: str | os.PathLike[str]) -> list[str]:
    """Extract sidecar directory names listed under `## Sidecars` in `docs/agent-context/architecture.md`."""
    return _import_support().parse_architecture_doc_sidecars(arch_doc, rx_fn=_rx)


def collect_doc_hashes(repo_root: str | os.PathLike[str]) -> dict[str, dict[str, Any]]:
    """Compute byte sizes and SHA-256 digests for `AGENTS.md` and `docs/agent-context/*`."""
    import hashlib

    root = os.fspath(repo_root)
    tracked: list[tuple[str, str]] = []
    agents_md = os.path.join(root, "AGENTS.md")
    if os.path.isfile(agents_md):
        tracked.append(("AGENTS.md", agents_md))
    context_dir = os.path.join(root, "docs", "agent-context")
    if os.path.isdir(context_dir):
        tracked.extend(_walk_files(context_dir, "docs/agent-context"))

    hashes: dict[str, dict[str, Any]] = {}
    for rel, full_path in tracked:
        with open(full_path, "rb") as fh:
            raw = fh.read()
        hashes[rel] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    return hashes


def check_context_doc_drift(
    repo_root: str | os.PathLike[str], expected_hashes: dict[str, dict[str, Any]] | None = None, *,
    workspace_crates: list[str] | None = None, actual_hashes: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    """Verify `docs/agent-context/architecture.md` crate coverage, doc links/paths, and hashes."""
    return _import_support().check_context_doc_drift(
        repo_root, expected_hashes=expected_hashes, workspace_crates=workspace_crates, actual_hashes=actual_hashes,
        parse_crates_fn=parse_workspace_crates, parse_sidecars_fn=parse_workspace_sidecars,
        collect_doc_hashes_fn=collect_doc_hashes, rx_fn=_rx, repo_path_roots=REPO_PATH_ROOTS,
    )


def validate_spannercg_block(spannercg: Any, *, expected_commit_sha: str | None = None) -> list[str]:
    """Validate the `spannercg` status block in a snapshot payload."""
    return _import_support().validate_spannercg_block(
        spannercg, expected_commit_sha=expected_commit_sha, forbidden_keys=FORBIDDEN_SPANNERCG_KEYS,
        canonical_repo=CANONICAL_SPANNERCG_REPO, retired_repos=RETIRED_SPANNERCG_REPOS,
        unhealthy_statuses=UNHEALTHY_SPANNERCG_STATUSES, ready_statuses=READY_SPANNERCG_STATUSES,
    )


def parse_cli_envelope(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    return _import_support().parse_cli_envelope(raw)


def validate_ord_cli_envelope(raw: Any, expected_command: str, *, allow_no_repo_error: bool = False) -> list[str]:
    """Validate an `ordinality.cli.v1` envelope from `ord <cmd> --json`."""
    return _import_support().validate_ord_cli_envelope(
        raw, expected_command, allow_no_repo_error=allow_no_repo_error,
        cli_schema=CLI_SCHEMA, required_status_data_keys=REQUIRED_STATUS_DATA_KEYS,
    )


def _is_called_process_error(exc: BaseException) -> bool:
    sub = sys.modules.get("subprocess")
    return sub is not None and isinstance(exc, sub.CalledProcessError)


class _SpawnedProc:
    __slots__ = ("pid", "out_fd", "err_fd", "returncode")

    def __init__(self, pid: int, out_fd: int, err_fd: int) -> None:
        self.pid = pid
        self.out_fd = out_fd
        self.err_fd = err_fd
        self.returncode: int | None = None


_GIT_BIN_CACHE: tuple[str, str | None] = ("", None)


def _find_git_binary() -> str | None:
    global _GIT_BIN_CACHE
    path_env = os.environ.get("PATH", "")
    if _GIT_BIN_CACHE[0] == path_env and _GIT_BIN_CACHE[1] is not None:
        return _GIT_BIN_CACHE[1]
    found = _find_on_path("git")
    _GIT_BIN_CACHE = (path_env, found)
    return found


def _close_fd(fd: int | None) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


def _cleanup_procs(*procs: Any) -> None:
    for proc in procs:
        if proc is None:
            continue
        if isinstance(proc, _SpawnedProc):
            _close_fd(proc.out_fd)
            _close_fd(proc.err_fd)
            proc.out_fd = proc.err_fd = None
            if proc.returncode is None:
                try:
                    pid, status = os.waitpid(proc.pid, os.WNOHANG)
                    if pid == 0:
                        os.kill(proc.pid, 9)
                        _, status = os.waitpid(proc.pid, 0)
                    proc.returncode = os.waitstatus_to_exitcode(status)
                except OSError:
                    proc.returncode = -1
            continue
        if proc.poll() is None:
            sub = sys.modules.get("subprocess")
            sub_err = (OSError, sub.SubprocessError) if sub is not None else (OSError,)
            for action in (proc.kill, lambda: proc.wait(timeout=5)):
                try:
                    action()
                except sub_err:
                    pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _start_git(repo_root: str | os.PathLike[str], *args: str) -> Any:
    root = os.fspath(repo_root)
    if os.name == "posix" and hasattr(os, "posix_spawn"):
        git_bin = _find_git_binary()
        if git_bin is None:
            raise FileNotFoundError(2, "No such file or directory", "git")
        out_r, out_w = os.pipe()
        try:
            err_r, err_w = os.pipe()
        except BaseException:
            _close_fd(out_r)
            _close_fd(out_w)
            raise
        try:
            file_actions: list[tuple[Any, ...]] = [
                (os.POSIX_SPAWN_DUP2, out_w, 1),
                (os.POSIX_SPAWN_DUP2, err_w, 2),
            ]
            for fd in (out_r, out_w, err_r, err_w):
                if fd not in (1, 2):
                    file_actions.append((os.POSIX_SPAWN_CLOSE, fd))
            pid = os.posix_spawn(git_bin, ["git", "-C", root, *args], os.environ, file_actions=file_actions)
        except BaseException:
            _close_fd(out_r)
            _close_fd(out_w)
            _close_fd(err_r)
            _close_fd(err_w)
            raise
        _close_fd(out_w)
        _close_fd(err_w)
        return _SpawnedProc(pid, out_r, err_r)
    import subprocess

    return subprocess.Popen(["git", *args], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _finish_git(proc: Any, args: tuple[str, ...], *, check: bool = True) -> str:
    if isinstance(proc, _SpawnedProc):
        import select

        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        out_fd, err_fd = proc.out_fd, proc.err_fd
        try:
            while out_fd is not None or err_fd is not None:
                watch = [fd for fd in (out_fd, err_fd) if fd is not None]
                ready, _, _ = select.select(watch, [], [])
                for fd in ready:
                    chunk = os.read(fd, 65536)
                    if fd == out_fd:
                        if chunk:
                            out_chunks.append(chunk)
                        else:
                            _close_fd(out_fd)
                            out_fd = proc.out_fd = None
                    elif fd == err_fd:
                        if chunk:
                            err_chunks.append(chunk)
                        else:
                            _close_fd(err_fd)
                            err_fd = proc.err_fd = None
        finally:
            _close_fd(out_fd)
            _close_fd(err_fd)
            proc.out_fd = proc.err_fd = None
        _, status = os.waitpid(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        stdout = b"".join(out_chunks).decode("utf-8", errors="replace")
        stderr = b"".join(err_chunks).decode("utf-8", errors="replace")
    else:
        stdout, stderr = proc.communicate()
    if check and proc.returncode != 0:
        import subprocess

        raise subprocess.CalledProcessError(proc.returncode, ["git", *args], output=stdout, stderr=stderr)
    return stdout


def _git(repo_root: str | os.PathLike[str], *args: str) -> str:
    proc = _start_git(repo_root, *args)
    try:
        return _finish_git(proc, args, check=True)
    finally:
        _cleanup_procs(proc)


def _assemble_git_state(status_proc: Any, log_proc: Any, log_args: tuple[str, ...]) -> dict[str, Any]:
    branch, head_full, porcelain = _import_support().parse_git_status_v2(_finish_git(status_proc, ("status", "--porcelain=v2", "--branch")))
    recent: list[str] = []
    if log_proc is not None:
        log_out = _finish_git(log_proc, log_args, check=bool(head_full))
        if head_full:
            recent = [line for line in log_out.splitlines() if line.strip()]
    return {"branch": branch, "head": head_full[:8], "head_full": head_full, "dirty_count": len(porcelain), "dirty_sample": porcelain[:40], "recent_commits": recent}


def collect_git_state(repo_root: str | os.PathLike[str], *, recent_commits: int = DEFAULT_RECENT_COMMITS) -> dict[str, Any]:
    if recent_commits < 0:
        raise ValueError("recent_commits must be a non-negative integer")
    log_args = ("log", "-n", str(recent_commits), "--oneline")
    status_proc, log_proc = _start_git(repo_root, "status", "--porcelain=v2", "--branch"), None
    try:
        if recent_commits > 0:
            log_proc = _start_git(repo_root, *log_args)
        return _assemble_git_state(status_proc, log_proc, log_args)
    finally:
        _cleanup_procs(status_proc, log_proc)


_DEFAULT_COLLECT_GIT_STATE = collect_git_state


def _build_dir_index(files: list[str], *, limit: int, include_sample: bool) -> dict[str, Any]:
    return {"count": len(files), "sample": files[:limit]} if include_sample else {"count": len(files)}


def _index_directory(repo_root: str | os.PathLike[str], rel_dir: str, limit: int = 20, *, include_sample: bool = True) -> dict[str, Any]:
    target = os.path.join(os.fspath(repo_root), rel_dir)
    if not os.path.isdir(target):
        return _build_dir_index([], limit=limit, include_sample=include_sample)
    prefix = rel_dir.replace("\\", "/").rstrip("/")
    files = [rel for rel, _ in _walk_files(target, prefix)]
    return _build_dir_index(files, limit=limit, include_sample=include_sample)


def _parse_ls_files_z(raw: str, rel_dirs: tuple[str, ...], *, limit: int, include_sample: bool) -> dict[str, dict[str, Any]]:
    buckets: dict[str, list[str]] = {rel_dir: [] for rel_dir in rel_dirs}
    prefixes = tuple((rel_dir, rel_dir.rstrip("/") + "/") for rel_dir in rel_dirs)
    for path in raw.split("\0"):
        if not path:
            continue
        for rel_dir, prefix in prefixes:
            if path.startswith(prefix):
                buckets[rel_dir].append(path)
                break
    return {rel_dir: _build_dir_index(sorted(buckets[rel_dir]), limit=limit, include_sample=include_sample) for rel_dir in rel_dirs}


def _index_directories(repo_root: str | os.PathLike[str], rel_dirs: tuple[str, ...], limit: int = 20, *, include_sample: bool = True) -> dict[str, dict[str, Any]]:
    """Index multiple repository directories using one batched `git ls-files` call when available."""
    root = os.fspath(repo_root)
    if os.path.exists(os.path.join(root, ".git")):
        try:
            raw = _git(root, "ls-files", "-z", "--", *rel_dirs)
        except Exception as exc:
            if not isinstance(exc, OSError) and not _is_called_process_error(exc):
                raise
            raw = None
        if raw is not None:
            return _parse_ls_files_z(raw, rel_dirs, limit=limit, include_sample=include_sample)
    return {rel_dir: _index_directory(root, rel_dir, limit=limit, include_sample=include_sample) for rel_dir in rel_dirs}


_DEFAULT_INDEX_DIRECTORIES = _index_directories


def _collect_top_docs(repo_root: str | os.PathLike[str]) -> list[dict[str, Any]]:
    root = os.fspath(repo_root)
    docs: list[dict[str, Any]] = []
    for name in TOP_DOC_CANDIDATES:
        candidate = os.path.join(root, name)
        if os.path.isfile(candidate):
            docs.append({"path": name, "bytes": os.path.getsize(candidate)})
    return docs


def _find_on_path(binary_name: str) -> str | None:
    path_env = os.environ.get("PATH", "")
    if not path_env:
        return None
    exts = ("", *(e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e)) if os.name == "nt" else ("",)
    for directory in path_env.split(os.pathsep):
        if directory:
            for ext in exts:
                candidate = os.path.join(directory, binary_name + ext)
                if os.path.isfile(candidate) and (os.name == "nt" or os.access(candidate, os.X_OK)):
                    return candidate
    return None


def resolve_ord_binary(repo_root: str | os.PathLike[str], ord_bin: str | None = None) -> str | None:
    if ord_bin:
        return ord_bin
    root = os.fspath(repo_root)
    for rel in ("target/debug/ord", "target/debug/ord.exe", "target/release/ord", "target/release/ord.exe"):
        candidate = os.path.join(root, rel)
        if os.path.isfile(candidate):
            return candidate
    return _find_on_path("ord")


def collect_ord_cli(repo_root: str | os.PathLike[str], ord_bin: str | None = None) -> dict[str, Any]:
    return _import_support().collect_ord_cli(repo_root, ord_bin, resolve_ord_fn=resolve_ord_binary, cleanup_procs_fn=_cleanup_procs)


def validate_snapshot(
    payload: Any, repo_root: str | os.PathLike[str] | None = None, *, require_clean: bool = True,
    require_spannercg: bool = True, allow_no_repo_status: bool = True,
    workspace_crates: list[str] | None = None, doc_hashes: dict[str, dict[str, Any]] | None = None,
    doc_drift_errors: list[str] | None = None,
) -> list[str]:
    """Validate an `ordinality.stitch.snapshot.v1` payload."""
    return _import_support().validate_snapshot(
        payload, repo_root=repo_root, require_clean=require_clean, require_spannercg=require_spannercg,
        allow_no_repo_status=allow_no_repo_status, workspace_crates=workspace_crates, doc_hashes=doc_hashes,
        doc_drift_errors=doc_drift_errors, snapshot_schema=SNAPSHOT_SCHEMA, parse_crates_fn=parse_workspace_crates,
        validate_spannercg_fn=validate_spannercg_block, validate_ord_cli_fn=validate_ord_cli_envelope,
        check_doc_drift_fn=check_context_doc_drift,
    )


def _summarize_crates(crates: list[str]) -> dict[str, Any]:
    import hashlib

    digest = hashlib.sha256("\n".join(sorted(crates)).encode("utf-8")).hexdigest()
    return {"count": len(crates), "sha256": digest}


def _compact_ord_cli(ord_cli: Any) -> Any:
    if not isinstance(ord_cli, dict) or ord_cli.get("available") is not True:
        return ord_cli
    status = ord_cli.get("status")
    if not isinstance(status, dict) or status.get("ok") is not True:
        return ord_cli
    data = status.get("data")
    if not isinstance(data, dict):
        return ord_cli
    required = frozenset(REQUIRED_STATUS_DATA_KEYS)
    pruned_data = {
        k: v for k, v in data.items() if k in required or (v is not None and v != [])
    }
    if len(pruned_data) == len(data):
        return ord_cli
    return {**ord_cli, "status": {**status, "data": pruned_data}}


def build_snapshot(
    repo_root: str | os.PathLike[str], *, spannercg: dict[str, Any] | None = None,
    spannercg_json: str | os.PathLike[str] | None = None, ord_bin: str | None = None,
    require_clean: bool = True, require_spannercg: bool = True, allow_no_repo_status: bool = True,
    compact: bool = False, recent_commits: int | None = None, check_doc_drift: bool = True,
) -> dict[str, Any]:
    """Assemble and validate an `ordinality.stitch.snapshot.v1` payload."""
    if recent_commits is None:
        commit_limit = COMPACT_RECENT_COMMITS if compact else DEFAULT_RECENT_COMMITS
    elif recent_commits < 0:
        raise ValueError("recent_commits must be a non-negative integer")
    else:
        commit_limit = recent_commits
    root = os.fspath(repo_root)
    index_rel_dirs = tuple(rel_dir for _, rel_dir in SNAPSHOT_INDEX_DIRS)
    log_args, ls_args = ("log", "-n", str(commit_limit), "--oneline"), ("ls-files", "-z", "--", *index_rel_dirs)
    status_proc = log_proc = ls_proc = None
    try:
        if collect_git_state is _DEFAULT_COLLECT_GIT_STATE:
            status_proc = _start_git(root, "status", "--porcelain=v2", "--branch")
            if commit_limit > 0:
                log_proc = _start_git(root, *log_args)
        if _index_directories is _DEFAULT_INDEX_DIRECTORIES and os.path.exists(os.path.join(root, ".git")):
            try:
                ls_proc = _start_git(root, *ls_args)
            except OSError:
                ls_proc = None
        crates = parse_workspace_crates(root)
        doc_hashes = collect_doc_hashes(root)
        top_docs = _collect_top_docs(root)
        doc_drift_errors = (
            check_context_doc_drift(root, expected_hashes=doc_hashes, workspace_crates=crates, actual_hashes=doc_hashes)
            if check_doc_drift
            else []
        )
        ord_cli = collect_ord_cli(root, ord_bin=ord_bin)
        import datetime
        import json

        if spannercg is None and spannercg_json is not None:
            with open(os.fspath(spannercg_json), encoding="utf-8") as fh:
                spannercg = json.load(fh)

        git = _assemble_git_state(status_proc, log_proc, log_args) if status_proc is not None else collect_git_state(repo_root, recent_commits=commit_limit)
        if isinstance(git, dict) and isinstance(git.get("recent_commits"), list):
            commits = git["recent_commits"][:commit_limit]
            if compact:
                commits = [
                    c[: COMPACT_RECENT_COMMIT_MAX_CHARS - 3] + "..."
                    if isinstance(c, str) and len(c) > COMPACT_RECENT_COMMIT_MAX_CHARS
                    else c
                    for c in commits
                ]
            if commits != git["recent_commits"]:
                git = {**git, "recent_commits": commits}
        if compact and isinstance(git, dict) and git.get("dirty_count") == 0 and "dirty_sample" in git:
            git = {k: v for k, v in git.items() if k != "dirty_sample"}
        dir_indexes: dict[str, dict[str, Any]] | None = None
        if ls_proc is not None:
            try:
                dir_indexes = _parse_ls_files_z(_finish_git(ls_proc, ls_args, check=True), index_rel_dirs, limit=20, include_sample=not compact)
            except Exception as exc:
                if not isinstance(exc, OSError) and not _is_called_process_error(exc):
                    raise
                dir_indexes = None
        if dir_indexes is None:
            dir_indexes = _index_directories(root, index_rel_dirs, include_sample=not compact)
    finally:
        _cleanup_procs(status_proc, log_proc, ls_proc)

    payload: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA, "collectedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": DEFAULT_REPO_NAME, "git": git, "crates": _summarize_crates(crates) if compact else crates, "topDocs": top_docs,
        "docsIndex": dir_indexes["docs"], "artifactsIndex": dir_indexes["artifacts"],
        "workflowsIndex": dir_indexes[".github/workflows"], "scriptsIndex": dir_indexes["scripts"],
        "docHashes": doc_hashes, "ordCli": _compact_ord_cli(ord_cli) if compact else ord_cli, "spannercg": spannercg,
    }
    errors = validate_snapshot(
        payload, repo_root=root, require_clean=require_clean, require_spannercg=require_spannercg,
        allow_no_repo_status=allow_no_repo_status, workspace_crates=crates, doc_hashes=doc_hashes, doc_drift_errors=doc_drift_errors,
    )
    if errors:
        raise ValueError("snapshot validation failed:\n- " + "\n- ".join(errors))
    return payload


_SUPPORT_MODULE: Any = None


def _import_support() -> Any:
    global _SUPPORT_MODULE
    if _SUPPORT_MODULE is not None:
        return _SUPPORT_MODULE
    if not __package__:
        try:
            import stitch_snapshot_support
        except ModuleNotFoundError:
            pass
        else:
            _SUPPORT_MODULE = stitch_snapshot_support
            return _SUPPORT_MODULE
    try:
        from scripts.automation import stitch_snapshot_support
    except ModuleNotFoundError:
        try:
            from automation import stitch_snapshot_support
        except ModuleNotFoundError:
            import stitch_snapshot_support
    _SUPPORT_MODULE = stitch_snapshot_support
    return _SUPPORT_MODULE


def _parse_yaml_scalar(raw: str) -> str:
    return _import_support().parse_yaml_scalar(raw)


def check_pulumi_esc_spannercg_repo(
    repo_root: str | os.PathLike[str],
    *,
    warnings: list[str] | None = None,
) -> list[str]:
    """Validate `SPANNERCG_REPO_ID` and detect placeholder credentials in `infra/pulumi/esc/ordinality-dev.yaml`."""
    return _import_support().check_pulumi_esc_spannercg_repo(
        repo_root,
        esc_rel_path=PULUMI_ESC_DEV_REL_PATH,
        spannercg_re=_rx("spannercg_repo_id"),
        canonical_repo=CANONICAL_SPANNERCG_REPO,
        retired_repos=RETIRED_SPANNERCG_REPOS,
        spannercg_api_url_re=_rx("spannercg_api_url"),
        stitch_api_key_re=_rx("stitch_api_key"),
        placeholder_url_hosts=PLACEHOLDER_URL_HOSTS,
        placeholder_url_suffixes=PLACEHOLDER_URL_HOST_SUFFIXES,
        placeholder_api_keys=PLACEHOLDER_API_KEYS,
        warnings=warnings,
    )


def run_offline_check(
    repo_root: str | os.PathLike[str],
    *,
    warnings: list[str] | None = None,
) -> list[str]:
    """Run offline context-doc drift and snapshot contract checks (no network calls)."""
    return _import_support().run_offline_check(
        repo_root, check_pulumi_fn=check_pulumi_esc_spannercg_repo, parse_crates_fn=parse_workspace_crates,
        collect_doc_hashes_fn=collect_doc_hashes, validate_snapshot_fn=validate_snapshot,
        snapshot_schema=SNAPSHOT_SCHEMA, default_repo_name=DEFAULT_REPO_NAME,
        cli_schema=CLI_SCHEMA, canonical_spannercg_repo=CANONICAL_SPANNERCG_REPO,
        warnings=warnings,
    )


_WORKSPACE_MAP_MODULE: Any = None


def _import_workspace_map() -> Any:
    global _WORKSPACE_MAP_MODULE
    if _WORKSPACE_MAP_MODULE is not None:
        return _WORKSPACE_MAP_MODULE
    if not __package__:
        try:
            import stitch_workspace_map
        except ModuleNotFoundError:
            pass
        else:
            _WORKSPACE_MAP_MODULE = stitch_workspace_map
            return _WORKSPACE_MAP_MODULE
    try:
        from scripts.automation import stitch_workspace_map
    except ModuleNotFoundError:
        try:
            from automation import stitch_workspace_map
        except ModuleNotFoundError:
            import stitch_workspace_map
    _WORKSPACE_MAP_MODULE = stitch_workspace_map
    return _WORKSPACE_MAP_MODULE


def build_workspace_map(repo_root: str | os.PathLike[str]) -> dict[str, Any]:
    """Emit workspace member names, crate paths, and local path dependencies offline."""
    from pathlib import Path

    return _import_workspace_map().build_workspace_map(Path(repo_root), parse_crates_fn=parse_workspace_crates)


class _ParsedArgs:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def _fast_parse_args(argv: list[str]) -> _ParsedArgs | None:
    if not argv or any(tok in ("-h", "--help", "--") for tok in argv):
        return None
    cmd, rest = argv[0], argv[1:]
    specs: dict[str, tuple[dict[str, Any], dict[str, tuple[str, Any]], dict[str, str], str | None]] = {
        "check": ({"command": "check", "repo_root": default_repo_root()}, {"--repo-root": ("repo_root", str)}, {}, None),
        "workspace-map": ({"command": "workspace-map", "repo_root": default_repo_root(), "compact": False}, {"--repo-root": ("repo_root", str)}, {"--compact": "compact"}, None),
        "build": (
            {"command": "build", "repo_root": default_repo_root(), "spannercg_json": None, "ord_bin": None,
             "allow_dirty": False, "allow_missing_spannercg": False, "compact": False, "recent_commits": None, "output": None},
            {"--repo-root": ("repo_root", str), "--spannercg-json": ("spannercg_json", str),
             "--ord-bin": ("ord_bin", str), "--recent-commits": ("recent_commits", int), "--output": ("output", str)},
            {"--allow-dirty": "allow_dirty", "--allow-missing-spannercg": "allow_missing_spannercg", "--compact": "compact"},
            None,
        ),
        "validate": (
            {"command": "validate", "snapshot": None, "repo_root": None, "allow_dirty": False, "allow_missing_spannercg": False},
            {"--repo-root": ("repo_root", str)}, {"--allow-dirty": "allow_dirty", "--allow-missing-spannercg": "allow_missing_spannercg"}, "snapshot",
        ),
    }
    if cmd not in specs:
        return None
    ns, val_flags, bool_flags, pos_key = specs[cmd]
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in bool_flags:
            ns[bool_flags[tok]], idx = True, idx + 1
        elif ("=" in tok and tok.startswith("--")) or tok in val_flags:
            if "=" in tok and tok.startswith("--"):
                flag, raw_val, step = *tok.split("=", 1), 1
            else:
                if idx + 1 >= len(rest):
                    return None
                flag, raw_val, step = tok, rest[idx + 1], 2
            if flag not in val_flags:
                return None
            dest, conv = val_flags[flag]
            try:
                ns[dest] = conv(raw_val)
            except ValueError:
                return None
            idx += step
        elif not tok.startswith("-") and pos_key is not None and ns[pos_key] is None:
            ns[pos_key], idx = tok, idx + 1
        else:
            return None
    return None if pos_key is not None and ns[pos_key] is None else _ParsedArgs(**ns)


def _parse_args_argparse(argv: list[str] | None) -> Any:
    return _import_support().parse_args_argparse(argv, default_repo_root=default_repo_root)


def _report_errors(errors: list[str], ok_message: str) -> int:
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print(ok_message)
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = _fast_parse_args(raw_argv) or _parse_args_argparse(raw_argv)
    if args.command == "check":
        warnings: list[str] = []
        errors = run_offline_check(os.path.realpath(os.fspath(args.repo_root)), warnings=warnings)
        prefix = "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "warning: "
        for warn in warnings:
            print(f"{prefix}{warn}", file=sys.stderr)
        return _report_errors(errors, "OK: workspace crates, context docs, and snapshot schema checks passed.")
    if args.command == "workspace-map":
        from pathlib import Path

        return _import_workspace_map().run_workspace_map_cli(Path(args.repo_root).resolve(), compact=args.compact, parse_crates_fn=parse_workspace_crates)
    if args.command == "build":
        try:
            payload = build_snapshot(
                os.path.realpath(os.fspath(args.repo_root)), spannercg_json=args.spannercg_json, ord_bin=args.ord_bin,
                require_clean=not args.allow_dirty, require_spannercg=not args.allow_missing_spannercg, compact=args.compact, recent_commits=args.recent_commits,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        import json

        rendered = (json.dumps(payload, separators=(",", ":")) if args.compact else json.dumps(payload, indent=2)) + "\n"
        if args.output is not None:
            with open(os.fspath(args.output), "w", encoding="utf-8") as fh:
                fh.write(rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    if args.command == "validate":
        import json

        with open(os.fspath(args.snapshot), encoding="utf-8") as fh:
            payload = json.load(fh)
        repo_root = os.path.realpath(os.fspath(args.repo_root)) if args.repo_root is not None else None
        errors = validate_snapshot(payload, repo_root=repo_root, require_clean=not args.allow_dirty, require_spannercg=not args.allow_missing_spannercg)
        return _report_errors(errors, "OK: snapshot payload is valid.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
