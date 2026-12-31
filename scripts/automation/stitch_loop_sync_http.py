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

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY_S = 0.5
DEFAULT_RETRY_MAX_DELAY_S = 15.0
RETRYABLE_HTTP_STATUSES = frozenset({429})
PLACEHOLDER_URL_HOSTS = frozenset({"example", "example.com", "example.net", "example.org"})
PLACEHOLDER_URL_HOST_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")


def is_placeholder_url(
    url: str,
    *,
    hosts: frozenset[str] = PLACEHOLDER_URL_HOSTS,
    suffixes: tuple[str, ...] = PLACEHOLDER_URL_HOST_SUFFIXES,
) -> bool:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").rstrip(".").lower()
    if not host:
        return False
    return host in hosts or any(host.endswith(suffix) for suffix in suffixes)


def has_live_spannercg_auth(env: Mapping[str, str]) -> bool:
    """Return True when bearer token or full GitHub OIDC credentials are present."""
    if env.get("SPANNERCG_ACCESS_TOKEN", "").strip() or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip():
        return True
    return all(
        env.get(key, "").strip()
        for key in (
            "GCP_WIF_PROVIDER",
            "GCP_WIF_SERVICE_ACCOUNT",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        )
    )


def validate_live_spannercg_env(
    env: Mapping[str, str],
    spannercg_url: str,
    *,
    hosts: frozenset[str] = PLACEHOLDER_URL_HOSTS,
    suffixes: tuple[str, ...] = PLACEHOLDER_URL_HOST_SUFFIXES,
    error_cls: type[Exception],
) -> None:
    """Validate live SpannerCG endpoint URL and authentication credentials."""
    if not spannercg_url:
        raise error_cls(
            "missing SPANNERCG_API_URL for live SpannerCG status query. "
            "Set SPANNERCG_API_URL or pass --spannercg-json <path> for offline verification."
        )
    if is_placeholder_url(spannercg_url, hosts=hosts, suffixes=suffixes):
        raise error_cls(
            f"SPANNERCG_API_URL is still set to a placeholder host ({spannercg_url}); "
            "configure a real endpoint in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) "
            "or GitHub Actions secrets/variables, or pass --spannercg-json <path> for offline verification."
        )
    if not has_live_spannercg_auth(env):
        raise error_cls(
            "missing live SpannerCG authentication credentials for SPANNERCG_API_URL: "
            "set SPANNERCG_ACCESS_TOKEN, GOOGLE_OAUTH_ACCESS_TOKEN, or full GitHub OIDC "
            "credentials (GCP_WIF_PROVIDER, GCP_WIF_SERVICE_ACCOUNT, "
            "ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN), "
            "or pass --spannercg-json <path> for offline verification."
        )


def validate_stitch_api_url(
    stitch_url: str,
    *,
    hosts: frozenset[str] = PLACEHOLDER_URL_HOSTS,
    suffixes: tuple[str, ...] = PLACEHOLDER_URL_HOST_SUFFIXES,
    error_cls: type[Exception],
) -> None:
    """Validate that STITCH_API_URL is a non-empty, non-placeholder https:// endpoint."""
    from urllib.parse import urlparse

    cleaned = stitch_url.strip()
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        parsed = None
    if not cleaned:
        reason = "missing STITCH_API_URL for --update publishing"
    elif parsed is None or parsed.scheme.lower() != "https" or not parsed.hostname:
        reason = "STITCH_API_URL must be a valid https:// URL with a hostname"
    elif is_placeholder_url(cleaned, hosts=hosts, suffixes=suffixes):
        reason = "STITCH_API_URL is still set to a placeholder host"
    else:
        return
    raise error_cls(
        f"{reason}; configure a verified https:// endpoint in Pulumi ESC "
        "(infra/pulumi/esc/ordinality-dev.yaml) or GitHub Actions secrets/variables "
        "(see infra/pulumi/README.md)."
    )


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
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    secrets: Sequence[str] | None = None,
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY_S,
    retry_max_delay: float = DEFAULT_RETRY_MAX_DELAY_S,
    retryable_statuses: frozenset[int] = RETRYABLE_HTTP_STATUSES,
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


def exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int,
    on_retry: Callable[[], None] | None = None,
    http_request_fn: Callable[..., dict[str, Any]],
    add_secret_fn: Callable[[list[str], str, threading.Lock | None], None],
    sync_error_cls: type[RuntimeError],
) -> str | None:
    """Exchange GitHub Actions OIDC JWT for a short-lived GCP access token if configured."""
    wif_provider = env.get("GCP_WIF_PROVIDER", "").strip()
    service_account = env.get("GCP_WIF_SERVICE_ACCOUNT", "").strip()
    req_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "").strip()
    req_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "").strip()
    if not (wif_provider and service_account and req_url and req_token):
        return None

    import json
    from urllib.parse import quote

    audience = f"https://iam.googleapis.com/{wif_provider.lstrip('/')}"
    sep = "&" if "?" in req_url else "?"
    oidc_resp = http_request_fn(
        f"{req_url}{sep}audience={quote(audience, safe='')}",
        payload=None,
        headers={"Authorization": f"Bearer {req_token}"},
        method="GET",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    subject_token = str(oidc_resp.get("value", "")).strip()
    if not subject_token:
        raise sync_error_cls("GitHub OIDC endpoint returned an empty token")
    add_secret_fn(secrets, subject_token, secrets_lock)

    sts_body = json.dumps(
        {
            "audience": f"//iam.googleapis.com/{wif_provider.lstrip('/')}",
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
            "subjectToken": subject_token,
        }
    ).encode("utf-8")
    sts_resp = http_request_fn(
        "https://sts.googleapis.com/v1/token",
        payload=sts_body,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    fed_token = str(sts_resp.get("access_token", "")).strip()
    if not fed_token:
        raise sync_error_cls("GCP STS token exchange returned no access_token")
    add_secret_fn(secrets, fed_token, secrets_lock)

    iam_url = (
        f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        f"{service_account}:generateAccessToken"
    )
    iam_body = json.dumps(
        {"scope": ["https://www.googleapis.com/auth/cloud-platform"]}
    ).encode("utf-8")
    iam_resp = http_request_fn(
        iam_url,
        payload=iam_body,
        headers={"Authorization": f"Bearer {fed_token}"},
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    access_token = str(iam_resp.get("accessToken", "")).strip()
    if not access_token:
        raise sync_error_cls("GCP IAM Credentials API returned no accessToken")
    add_secret_fn(secrets, access_token, secrets_lock)
    return access_token


def publish_snapshot_to_stitch(
    snapshot_bytes: bytes,
    *,
    api_url: str,
    api_key: str,
    commit_sha: str,
    timeout: float,
    secrets: Sequence[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int,
    on_retry: Callable[[], None] | None = None,
    http_request_fn: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Upload the validated compact snapshot payload to Stitch."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Ordinality-Commit-Sha": commit_sha,
    }
    return http_request_fn(
        api_url,
        payload=snapshot_bytes,
        headers=headers,
        method="POST",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
