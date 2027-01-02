"""Parent-precomputed read-only template cache for GitHooksTestBase subclasses.

Exports an immutable temporary directory via ``ORD_AUTOMATION_GITHOOKS_TEMPLATE_DIR``
so all parallel ``fork`` and ``spawn`` workers reuse ``rename_repo``, ``hook_repo``,
and ``py_shim`` without rebuilding them once per worker process.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

GITHOOKS_TEMPLATE_ENV_VAR = "ORD_AUTOMATION_GITHOOKS_TEMPLATE_DIR"
_MANIFEST_NAME = "manifest.json"
_MANIFEST_VERSION = 1


class SharedDirHandle:
    """Read-only stand-in for TemporaryDirectory pointing at a parent-owned directory."""

    def __init__(self, path: Path) -> None:
        self.name = str(path)

    def cleanup(self) -> None:
        return None


def load_shared_githooks_template(
    template_dir: Path,
) -> tuple[SharedDirHandle, Path, str, Path, str] | None:
    if not template_dir.is_dir():
        return None
    manifest_path = template_dir / _MANIFEST_NAME
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    if not isinstance(manifest, dict) or manifest.get("version") != _MANIFEST_VERSION:
        return None
    rename_sha = manifest.get("rename_old_sha")
    hook_sha = manifest.get("hook_head_sha")
    if not (isinstance(rename_sha, str) and rename_sha and isinstance(hook_sha, str) and hook_sha):
        return None
    rename_repo = template_dir / "rename_repo"
    hook_repo = template_dir / "hook_repo"
    if not ((rename_repo / ".git").is_dir() and (hook_repo / ".git").is_dir()):
        return None
    return SharedDirHandle(template_dir), rename_repo, rename_sha, hook_repo, hook_sha


def is_valid_githooks_template_dir(template_dir: Path) -> bool:
    return load_shared_githooks_template(template_dir) is not None


def load_shared_githooks_template_from_env() -> tuple[SharedDirHandle, Path, str, Path, str] | None:
    env_val = os.environ.get(GITHOOKS_TEMPLATE_ENV_VAR, "").strip()
    if not env_val:
        return None
    return load_shared_githooks_template(Path(env_val))


def precompute_shared_githooks_template() -> Path | None:
    if not (shutil.which("git") and shutil.which("sh") and shutil.which("bash")):
        return None
    try:
        from scripts.automation import githooks_test_support as support
    except ModuleNotFoundError:
        try:
            import githooks_test_support as support
        except ModuleNotFoundError:
            return None

    target_dir = Path(tempfile.mkdtemp(prefix="ord_githooks_tpl_"))
    try:
        rename_repo, rename_old_sha, hook_repo, hook_head_sha = support.build_template_fixture_in_dir(
            target_dir, support.NOREPLY_EMAIL, support.PINNED_SHA
        )
        _ = rename_repo, hook_repo
        manifest: dict[str, Any] = {
            "version": _MANIFEST_VERSION,
            "rename_old_sha": rename_old_sha,
            "hook_head_sha": hook_head_sha,
        }
        (target_dir / _MANIFEST_NAME).write_text(
            json.dumps(manifest, separators=(",", ":")), encoding="utf-8"
        )
        return target_dir
    except Exception:
        shutil.rmtree(target_dir, ignore_errors=True)
        return None


_WORKER_SCOPE_CACHE: tuple[int, Any, Path | None, Any, tempfile.TemporaryDirectory[str] | None] | None = None


def _cleanup_worker_scope_cache() -> None:
    global _WORKER_SCOPE_CACHE
    if _WORKER_SCOPE_CACHE is not None and _WORKER_SCOPE_CACHE[0] == os.getpid():
        _, _, _, helper, graph_tmp = _WORKER_SCOPE_CACHE
        _WORKER_SCOPE_CACHE = None
        if helper is not None:
            helper.close()
        if graph_tmp is not None:
            graph_tmp.cleanup()


def get_or_init_worker_scope_cache(
    root: Path,
    ci_scope_graph_mod: Any,
    serialize_fn: Any,
    helper_cls: Any,
    cache_env_var: str,
) -> tuple[Path | None, str | None, str | None]:
    global _WORKER_SCOPE_CACHE
    import atexit

    pid = os.getpid()
    existing_cache = os.environ.get(cache_env_var, "").strip()
    shared_dir = os.environ.get("ORD_AUTOMATION_CI_SCOPE_FIXTURES_DIR", "").strip()
    shared_graph = Path(shared_dir) / "workspace_graph_cache.json" if shared_dir else None
    external_cache = (
        Path(existing_cache) if existing_cache and Path(existing_cache).is_file()
        else (shared_graph if shared_graph is not None and shared_graph.is_file() else None)
    )
    if _WORKER_SCOPE_CACHE is not None and _WORKER_SCOPE_CACHE[0] == pid:
        _, _, cached_path, helper, _ = _WORKER_SCOPE_CACHE
        return (
            external_cache or cached_path,
            helper.addr if helper is not None else None,
            helper.token if helper is not None else None,
        )
    try:
        graph = ci_scope_graph_mod.load_workspace_graph(root)
    except Exception:  # noqa: BLE001
        return None, None, None
    graph_tmp: tempfile.TemporaryDirectory[str] | None = None
    cache_path: Path | None = external_cache
    if cache_path is None:
        try:
            graph_tmp = tempfile.TemporaryDirectory()
            payload = serialize_fn(root, graph)
            cache_path = Path(graph_tmp.name) / "workspace-scope-graph.json"
            cache_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        except Exception:  # noqa: BLE001
            cache_path = None
    try:
        helper = helper_cls(graph)
    except OSError:
        helper = None
    _WORKER_SCOPE_CACHE = (pid, graph, cache_path, helper, graph_tmp)
    atexit.register(_cleanup_worker_scope_cache)
    return (
        cache_path,
        helper.addr if helper is not None else None,
        helper.token if helper is not None else None,
    )

