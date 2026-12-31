"""Shared GitHub API token resolution helper for automation scripts."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from typing import Literal, overload

GH_AUTH_TOKEN_TIMEOUT_SECONDS = 10


@overload
def resolve_github_token(
    token_env: str | None = None,
    *,
    fallback_envs: Sequence[str],
    allow_anonymous: Literal[False] = False,
    error_cls: type[Exception] = RuntimeError,
    missing_env_message: str | None = None,
    missing_token_message: str | None = None,
) -> str: ...


@overload
def resolve_github_token(
    token_env: str | None = None,
    *,
    fallback_envs: Sequence[str],
    allow_anonymous: bool,
    error_cls: type[Exception] = RuntimeError,
    missing_env_message: str | None = None,
    missing_token_message: str | None = None,
) -> str | None: ...


def resolve_github_token_with_source(
    token_env: str | None = None,
    *,
    fallback_envs: Sequence[str],
    allow_anonymous: bool = False,
    error_cls: type[Exception] = RuntimeError,
    missing_env_message: str | None = None,
    missing_token_message: str | None = None,
) -> tuple[str | None, str]:
    """Resolve a GitHub API token and return ``(token, source)``."""
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if not token:
            message = (
                missing_env_message
                if missing_env_message is not None
                else f"Required environment variable {token_env} is not set or empty."
            )
            raise error_cls(message)
        return token, token_env

    for env_name in fallback_envs:
        token = os.environ.get(env_name, "").strip()
        if token:
            return token, env_name

    try:
        output = subprocess.check_output(
            ["gh", "auth", "token"],
            stderr=subprocess.DEVNULL,
            timeout=GH_AUTH_TOKEN_TIMEOUT_SECONDS,
        )
        token = output.decode("utf-8", errors="replace").strip()
        if token:
            return token, "gh_cli"
    except (OSError, subprocess.SubprocessError):
        pass

    if allow_anonymous:
        return None, "anonymous"

    message = (
        missing_token_message
        if missing_token_message is not None
        else "No GitHub API token found."
    )
    raise error_cls(message)


def resolve_github_token(
    token_env: str | None = None,
    *,
    fallback_envs: Sequence[str],
    allow_anonymous: bool = False,
    error_cls: type[Exception] = RuntimeError,
    missing_env_message: str | None = None,
    missing_token_message: str | None = None,
) -> str | None:
    """Resolve a GitHub API token from environment variables or the gh CLI.

    Checks ``token_env`` first when specified (failing immediately if unset or
    whitespace-only), then scans ``fallback_envs`` in order, and finally falls
    back to ``gh auth token`` with a 10-second timeout.
    """
    token, _ = resolve_github_token_with_source(
        token_env,
        fallback_envs=fallback_envs,
        allow_anonymous=allow_anonymous,
        error_cls=error_cls,
        missing_env_message=missing_env_message,
        missing_token_message=missing_token_message,
    )
    return token
