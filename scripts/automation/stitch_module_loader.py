"""Shared lazy sibling-module loader for Stitch automation scripts.

Supports direct script execution, ``automation.*``, and ``scripts.automation.*``
import layouts using static imports inside lazy loaders while avoiding eager
imports of heavy stdlib modules such as ``importlib`` or ``typing``.
"""

from __future__ import annotations

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

_MODULE_CACHE: dict[str, Any] = {}


def _load_stitch_loop_sync_support() -> Any:
    if __package__:
        from . import stitch_loop_sync_support as mod

        return mod
    try:
        import stitch_loop_sync_support as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_loop_sync_support as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_loop_sync_support as mod

            return mod


def _load_stitch_loop_sync_cli() -> Any:
    if __package__:
        from . import stitch_loop_sync_cli as mod

        return mod
    try:
        import stitch_loop_sync_cli as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_loop_sync_cli as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_loop_sync_cli as mod

            return mod


def _load_stitch_loop_sync_http() -> Any:
    if __package__:
        from . import stitch_loop_sync_http as mod

        return mod
    try:
        import stitch_loop_sync_http as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_loop_sync_http as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_loop_sync_http as mod

            return mod


def _load_stitch_snapshot_support() -> Any:
    if __package__:
        from . import stitch_snapshot_support as mod

        return mod
    try:
        import stitch_snapshot_support as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_snapshot_support as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_snapshot_support as mod

            return mod


def _load_stitch_snapshot_doc_drift() -> Any:
    if __package__:
        from . import stitch_snapshot_doc_drift as mod

        return mod
    try:
        import stitch_snapshot_doc_drift as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_snapshot_doc_drift as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_snapshot_doc_drift as mod

            return mod


def _load_stitch_workspace_map() -> Any:
    if __package__:
        from . import stitch_workspace_map as mod

        return mod
    try:
        import stitch_workspace_map as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_workspace_map as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_workspace_map as mod

            return mod


def _load_stitch_snapshot_cli() -> Any:
    if __package__:
        from . import stitch_snapshot_cli as mod

        return mod
    try:
        import stitch_snapshot_cli as mod

        return mod
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_snapshot_cli as mod

            return mod
        except ModuleNotFoundError:
            from automation import stitch_snapshot_cli as mod

            return mod


_LOADERS: dict[str, Callable[[], Any]] = {
    "stitch_loop_sync_support": _load_stitch_loop_sync_support,
    "stitch_loop_sync_cli": _load_stitch_loop_sync_cli,
    "stitch_loop_sync_http": _load_stitch_loop_sync_http,
    "stitch_snapshot_support": _load_stitch_snapshot_support,
    "stitch_snapshot_doc_drift": _load_stitch_snapshot_doc_drift,
    "stitch_workspace_map": _load_stitch_workspace_map,
    "stitch_snapshot_cli": _load_stitch_snapshot_cli,
}


def get_loaded_stitch_module(module_name: str) -> Any | None:
    """Return a previously cached Stitch module without triggering an import."""
    return _MODULE_CACHE.get(module_name)


def load_stitch_module(
    module_name: str,
    *,
    package: str | None = None,
    prefer_direct: bool = False,
) -> Any:
    """Lazily import and cache a sibling Stitch module across supported import paths."""
    del package, prefer_direct
    cached = _MODULE_CACHE.get(module_name)
    if cached is not None:
        return cached
    loader = _LOADERS.get(module_name)
    if loader is None:
        raise ModuleNotFoundError(f"Unknown Stitch sibling module: {module_name!r}")
    mod = loader()
    _MODULE_CACHE[module_name] = mod
    return mod
