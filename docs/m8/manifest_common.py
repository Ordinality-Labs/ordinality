#!/usr/bin/env python3
"""Shared stdlib-only manifest validation helpers for M8 validators."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def require(condition: bool, message: str, error_cls: type[Exception] = ValueError) -> None:
    if not condition:
        raise error_cls(message)


def load_json(path: Path, error_cls: type[Exception] = ValueError) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise error_cls(f"missing JSON input: {path}") from None
    except json.JSONDecodeError as exc:
        raise error_cls(f"invalid JSON input {path}: {exc}") from None


def load_manifest(root: Path, manifest_rel: Path, error_cls: type[Exception] = ValueError) -> dict:
    return load_json(root / manifest_rel, error_cls)


def sha384_bytes(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def validate_relative_path(
    path: object,
    context: str,
    error_cls: type[Exception] = ValueError,
    label: str = "path",
) -> str:
    require(isinstance(path, str) and bool(path), f"{context}: {label} must be a nonempty string", error_cls)
    assert isinstance(path, str)
    require(not path.startswith("/"), f"{context}: absolute {label} refused: {path}", error_cls)
    require(".." not in Path(path).parts, f"{context}: parent traversal in {label} refused: {path}", error_cls)
    require("\\" not in path, f"{context}: backslash {label} refused: {path}", error_cls)
    return path


def bind_manifest_helpers(
    *,
    manifest_rel: Path,
    error_cls: type[Exception],
    path_label: str = "path",
) -> dict[str, Any]:
    """Return manifest validation helpers bound to a domain exception class."""

    def _fail(message: str) -> None:
        raise error_cls(message)

    def _require(condition: bool, message: str) -> None:
        require(condition, message, error_cls)

    def _load_json(path: Path) -> dict:
        return load_json(path, error_cls)

    def _load_manifest(root: Path) -> dict:
        return load_manifest(root, manifest_rel, error_cls)

    def _validate_relative_path(path: object, context: str) -> str:
        return validate_relative_path(path, context, error_cls, label=path_label)

    return {
        "fail": _fail,
        "require": _require,
        "load_json": _load_json,
        "load_manifest": _load_manifest,
        "_validate_relative_path": _validate_relative_path,
    }
