"""HTTP transport, retry, and keep-alive connection pooling for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import os
import sys
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    import threading
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any


def is_retryable_http_status(code: int, *, retryable_statuses: frozenset[int]) -> bool:
    return code in retryable_statuses or 500 <= code < 600


def parse_retry_after(headers: Any, max_delay: float) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        parsed = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    import math

    if not math.isfinite(parsed) or parsed < 0:
        return None
    return min(parsed, max_delay)


def compute_retry_delay(
    attempt: int,
    *,
    base_delay: float,
    max_delay: float,
    headers: Any = None,
) -> float:
    retry_after = parse_retry_after(headers, max_delay)
    if retry_after is not None:
        return retry_after
    import random

    capped = min(base_delay * (2**attempt), max_delay)
    return min(max_delay, capped * (0.5 + 0.5 * random.random()))


class KeepAliveConnectionPool:
    """Thread-safe, host-keyed keep-alive pool backed by stdlib http.client."""

    def __init__(self, *, max_idle_per_host: int = 4) -> None:
        self._max_idle_per_host = max(1, max_idle_per_host)
        self._lock: Any = None
        self._idle: dict[tuple[str, str, int, int], list[Any]] = {}
        self._default_ssl_context: Any = None

    def _get_lock(self) -> Any:
        if self._lock is None:
            import threading

            self._lock = threading.Lock()
        return self._lock

    def _get_ssl_context(self, ssl_context: Any) -> Any:
        if ssl_context is not None:
            return ssl_context
        if self._default_ssl_context is None:
            import ssl

            self._default_ssl_context = ssl.create_default_context()
        return self._default_ssl_context

    def acquire(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout: float,
        *,
        ssl_context: Any = None,
    ) -> tuple[Any, bool]:
        key = (scheme, host, port, id(ssl_context))
        lock = self._get_lock()
        with lock:
            bucket = self._idle.get(key)
            if bucket:
                conn = bucket.pop()
                conn.timeout = timeout
                sock = getattr(conn, "sock", None)
                if sock is not None:
                    try:
                        sock.settimeout(timeout)
                    except OSError:
                        pass
                return conn, True

        import http.client

        if scheme == "https":
            ctx = self._get_ssl_context(ssl_context)
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx), False
        return http.client.HTTPConnection(host, port, timeout=timeout), False

    def release(
        self,
        scheme: str,
        host: str,
        port: int,
        conn: Any,
        *,
        ssl_context: Any = None,
    ) -> None:
        key = (scheme, host, port, id(ssl_context))
        lock = self._get_lock()
        evicted: Any = None
        with lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < self._max_idle_per_host:
                bucket.append(conn)
            else:
                evicted = conn
        if evicted is not None:
            self.discard(evicted)

    def discard(self, conn: Any) -> None:
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        if self._lock is None and not self._idle:
            return
        lock = self._get_lock()
        to_close: list[Any] = []
        with lock:
            for bucket in self._idle.values():
                to_close.extend(bucket)
            self._idle.clear()
        for conn in to_close:
            self.discard(conn)


_DEFAULT_HTTP_POOL: KeepAliveConnectionPool | None = None


def get_http_pool() -> KeepAliveConnectionPool:
    global _DEFAULT_HTTP_POOL
    if _DEFAULT_HTTP_POOL is None:
        _DEFAULT_HTTP_POOL = KeepAliveConnectionPool()
    return _DEFAULT_HTTP_POOL


def close_http_pool() -> None:
    if _DEFAULT_HTTP_POOL is not None:
        _DEFAULT_HTTP_POOL.close_all()


def _is_urllib_urlopen_patched() -> bool:
    mod = sys.modules.get("urllib.request")
    if mod is None:
        return False
    urlopen_fn = getattr(mod, "urlopen", None)
    return not (
        type(urlopen_fn).__name__ == "function"
        and getattr(urlopen_fn, "__module__", None) == "urllib.request"
        and getattr(urlopen_fn, "__name__", None) == "urlopen"
    )


def _has_http_proxy_env(scheme: str) -> bool:
    keys = ("all_proxy", "ALL_PROXY")
    if scheme == "https":
        keys = ("https_proxy", "HTTPS_PROXY", *keys)
    elif scheme == "http":
        keys = ("http_proxy", "HTTP_PROXY", *keys)
    return any(os.environ.get(key, "").strip() for key in keys)


def _should_use_urllib_fallback(scheme: str, parsed_url: Any) -> bool:
    if scheme not in ("http", "https"):
        return True
    if not parsed_url.hostname or parsed_url.username is not None or parsed_url.password is not None:
        return True
    if _is_urllib_urlopen_patched():
        return True
    if _has_http_proxy_env(scheme):
        return True
    return False


def _send_pooled_http_request(
    *,
    pool: KeepAliveConnectionPool,
    scheme: str,
    host: str,
    port: int,
    target: str,
    method: str,
    payload: bytes | None,
    req_headers: dict[str, str],
    timeout: float,
    ssl_context: Any,
) -> tuple[int, str, Any]:
    import http.client

    stale_exc_types = (
        http.client.RemoteDisconnected,
        http.client.BadStatusLine,
        ConnectionResetError,
        BrokenPipeError,
    )
    pooled_headers = dict(req_headers)
    if not any(k.lower() == "connection" for k in pooled_headers):
        pooled_headers["Connection"] = "keep-alive"

    for _ in range(2):
        conn, reused = pool.acquire(scheme, host, port, timeout, ssl_context=ssl_context)
        try:
            conn.request(method, target, body=payload, headers=pooled_headers)
            resp = conn.getresponse()
            raw_bytes = resp.read()
            status = resp.status
            resp_headers = resp.headers
            will_close = getattr(resp, "will_close", True)
        except stale_exc_types:
            pool.discard(conn)
            if reused:
                continue
            raise
        except Exception:
            pool.discard(conn)
            raise
        if will_close:
            pool.discard(conn)
        else:
            pool.release(scheme, host, port, conn, ssl_context=ssl_context)
        return status, raw_bytes.decode("utf-8", errors="replace"), resp_headers

    raise http.client.RemoteDisconnected("stale keep-alive connection closed")


def http_json_request(
    url: str,
    *,
    payload: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    method: str = "POST",
    timeout: float,
    secrets: Sequence[str] | None = None,
    secrets_lock: threading.Lock | None = None,
    max_retries: int,
    retry_base_delay: float,
    retry_max_delay: float,
    retryable_statuses: frozenset[int],
    on_retry: Callable[[], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    sync_error_cls: type[RuntimeError],
    redact_fn: Callable[[str, Sequence[str]], str],
    snapshot_secrets_fn: Callable[[Sequence[str] | None, threading.Lock | None], tuple[str, ...]],
    pool: KeepAliveConnectionPool | None = None,
    ssl_context: Any = None,
) -> dict[str, Any]:
    import http.client
    import json
    from urllib.parse import urlsplit

    req_headers = {"Accept": "application/json", "User-Agent": "ordinality-stitch-loop-sync/1"}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    retries = max(0, max_retries)
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    raw = ""

    parsed_url = urlsplit(url)
    scheme = (parsed_url.scheme or "").lower()
    use_urllib = _should_use_urllib_fallback(scheme, parsed_url)

    if use_urllib:
        import urllib.error
        import urllib.request

        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=payload, headers=req_headers, method=method)
            retry_headers: Any = None
            retryable = False
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read().decode("utf-8")
                break
            except urllib.error.HTTPError as exc:
                body = ""
                try:
                    body = exc.read().decode("utf-8", errors="replace").strip()
                except Exception:
                    body = ""
                detail = f" ({body[:240]})" if body else ""
                secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
                err_msg = redact_fn(f"HTTP {exc.code} from {url}{detail}", secret_snapshot)
                retryable = is_retryable_http_status(
                    exc.code, retryable_statuses=retryable_statuses
                )
                retry_headers = getattr(exc, "headers", None)
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
                detail = exc.reason if isinstance(exc, urllib.error.URLError) else (str(exc) or type(exc).__name__)
                err_msg = redact_fn(f"network error contacting {url}: {detail}", secret_snapshot)
                retryable = True

            if attempt < retries and retryable:
                delay = compute_retry_delay(
                    attempt,
                    base_delay=retry_base_delay,
                    max_delay=retry_max_delay,
                    headers=retry_headers,
                )
                if on_retry is not None:
                    on_retry()
                sys.stderr.write(
                    redact_fn(
                        f"warning: transient {err_msg}; retrying ({attempt + 1}/{retries}) in {delay:.2f}s\n",
                        secret_snapshot,
                    )
                )
                sleeper(delay)
                continue
            raise sync_error_cls(err_msg) from None
    else:
        active_pool = pool if pool is not None else get_http_pool()
        host = parsed_url.hostname or ""
        port = parsed_url.port or (443 if scheme == "https" else 80)
        target = parsed_url.path or "/"
        if parsed_url.query:
            target = f"{target}?{parsed_url.query}"

        for attempt in range(retries + 1):
            retry_headers = None
            retryable = False
            try:
                status, body_text, resp_headers = _send_pooled_http_request(
                    pool=active_pool,
                    scheme=scheme,
                    host=host,
                    port=port,
                    target=target,
                    method=method,
                    payload=payload,
                    req_headers=req_headers,
                    timeout=timeout,
                    ssl_context=ssl_context,
                )
                if 200 <= status < 300:
                    raw = body_text
                    break
                body_clean = body_text.strip()
                detail = f" ({body_clean[:240]})" if body_clean else ""
                secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
                err_msg = redact_fn(f"HTTP {status} from {url}{detail}", secret_snapshot)
                retryable = is_retryable_http_status(
                    status, retryable_statuses=retryable_statuses
                )
                retry_headers = resp_headers
            except (http.client.HTTPException, TimeoutError, OSError) as exc:
                secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
                detail = str(exc) or type(exc).__name__
                err_msg = redact_fn(f"network error contacting {url}: {detail}", secret_snapshot)
                retryable = True

            if attempt < retries and retryable:
                delay = compute_retry_delay(
                    attempt,
                    base_delay=retry_base_delay,
                    max_delay=retry_max_delay,
                    headers=retry_headers,
                )
                if on_retry is not None:
                    on_retry()
                sys.stderr.write(
                    redact_fn(
                        f"warning: transient {err_msg}; retrying ({attempt + 1}/{retries}) in {delay:.2f}s\n",
                        secret_snapshot,
                    )
                )
                sleeper(delay)
                continue
            raise sync_error_cls(err_msg) from None

    if not raw.strip():
        return {}
    secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise sync_error_cls(
            redact_fn(f"invalid JSON response from {url}: {exc.msg}", secret_snapshot)
        ) from None
    if not isinstance(parsed, dict):
        raise sync_error_cls(redact_fn(f"expected JSON object response from {url}", secret_snapshot))
    return parsed
