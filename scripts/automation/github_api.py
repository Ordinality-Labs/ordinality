"""Shared stateless GitHub REST API client helpers for automation scripts."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

GITHUB_API_ACCEPT_HEADER = "application/vnd.github+json"
GITHUB_API_VERSION_HEADER = "2022-11-28"
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def extract_next_link(headers: Mapping[str, str]) -> str | None:
    """Extract the ``rel="next"`` URL from a GitHub REST ``Link`` header."""
    link_header = headers.get("link") or headers.get("Link") or ""
    if not link_header:
        for key, value in headers.items():
            if key.lower() == "link":
                link_header = value
                break
    match = NEXT_LINK_RE.search(link_header)
    return match.group(1) if match else None


def github_api_request_with_headers(
    method: str,
    url: str,
    *,
    token: str | None,
    user_agent: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
    empty_response: Any = None,
    error_cls: type[Exception] = RuntimeError,
    http_error_factory: Callable[[urllib.error.HTTPError, str], Exception] | None = None,
) -> tuple[Any, dict[str, str]]:
    """Perform a GitHub REST API request and return ``(parsed_body, lowercase_headers)``."""
    headers = {
        "Accept": GITHUB_API_ACCEPT_HEADER,
        "User-Agent": user_agent,
        "X-GitHub-Api-Version": GITHUB_API_VERSION_HEADER,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            parsed_body = json.loads(body) if body.strip() else empty_response
            return parsed_body, resp_headers
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(err_body)
            detail = parsed.get("message") or err_body
        except Exception:
            detail = exc.reason if isinstance(exc.reason, str) else str(exc)
        message = f"GitHub API {method} {url} failed with HTTP {exc.code}: {detail}"
        if http_error_factory is not None:
            raise http_error_factory(exc, message) from exc
        raise error_cls(message) from exc
    except urllib.error.URLError as exc:
        raise error_cls(
            f"GitHub API {method} {url} network error: {exc.reason}"
        ) from exc


def github_api_request(
    method: str,
    url: str,
    *,
    token: str | None,
    user_agent: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
    empty_response: Any = None,
    error_cls: type[Exception] = RuntimeError,
    http_error_factory: Callable[[urllib.error.HTTPError, str], Exception] | None = None,
) -> Any:
    """Perform a GitHub REST API request and return only the parsed JSON body."""
    body, _ = github_api_request_with_headers(
        method,
        url,
        token=token,
        user_agent=user_agent,
        payload=payload,
        timeout=timeout,
        empty_response=empty_response,
        error_cls=error_cls,
        http_error_factory=http_error_factory,
    )
    return body


def github_api_get_paginated(
    url: str,
    *,
    token: str | None,
    user_agent: str,
    max_pages: int = 50,
    timeout: int = 30,
    require_list: bool = False,
    page_fetcher: Callable[..., tuple[Any, Mapping[str, str]]] | None = None,
    error_cls: type[Exception] = RuntimeError,
    http_error_factory: Callable[[urllib.error.HTTPError, str], Exception] | None = None,
) -> list[Any]:
    """Fetch all pages of a GitHub REST API list endpoint using ``Link`` headers."""
    items: list[Any] = []
    next_url: str | None = url
    pages = 0

    while next_url and pages < max_pages:
        if page_fetcher is not None:
            data, headers = page_fetcher(next_url, token=token)
        else:
            data, headers = github_api_request_with_headers(
                "GET",
                next_url,
                token=token,
                user_agent=user_agent,
                timeout=timeout,
                empty_response=[],
                error_cls=error_cls,
                http_error_factory=http_error_factory,
            )

        if isinstance(data, list):
            items.extend(data)
        elif require_list:
            raise error_cls(
                f"Expected list response from {next_url}, got {type(data).__name__}"
            )
        pages += 1
        next_url = extract_next_link(headers)

    return items
