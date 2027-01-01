"""Shared HTTP test harness and Worker asset helpers for site live-parity tests."""

from __future__ import annotations

import http.server
import json
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
HANDLER_SCRIPT = SITE_DIR / "handler.mjs"
BUILD_SCRIPT = SITE_DIR / "build.mjs"
WORKER_BUNDLE = SITE_DIR / "dist" / "worker.mjs"
PUBLIC_DIR = SITE_DIR / "dist" / "public"

REDIRECTS = {
    "/Home.html": "/workbench/#working-copy",
    "/HowItWorks.html": "/how-it-works/",
    "/TryIt.html": "/try/",
    "/workbench/Home.html": "/workbench/#working-copy",
    "/workbench/HowItWorks.html": "/how-it-works/",
    "/workbench/TryIt.html": "/try/",
}

IMMUTABLE_CC = "public, max-age=31536000, immutable"
REVALIDATED_CC = "no-cache"
REDIRECT_CC = "public, max-age=3600"
NOT_FOUND_CC = "no-store"


@dataclass(frozen=True)
class _AssetEntry:
    mime: str
    body: bytes
    etag: str
    cache_control: str


def _matches_if_none_match(header_value: str | None, etag: str) -> bool:
    if not header_value or not etag:
        return False
    trimmed = header_value.strip()
    if trimmed == "*":
        return True
    for part in trimmed.split(","):
        token = part.strip()
        if token == etag or token == f"W/{etag}":
            return True
    return False


def _route_to_public_path(route: str) -> Path:
    normalized = route.lstrip("/")
    if not normalized:
        return PUBLIC_DIR / "index.html"
    if normalized.endswith("/"):
        return PUBLIC_DIR / normalized / "index.html"
    return PUBLIC_DIR / normalized


def _load_security_headers() -> dict[str, object]:
    probe = (
        "import { pathToFileURL } from 'node:url'; "
        "const { SECURITY_HEADERS, createCspResolver } = await import(pathToFileURL(process.argv[1]).href); "
        "const worker = await import(pathToFileURL(process.argv[2]).href); "
        "const resolveCsp = createCspResolver(worker.cspHashes || {}, worker.billingOrigin || ''); "
        "const routeCsps = Object.fromEntries(Object.keys(worker.cspHashes?.routeStyleHashes || {}).map(p => [p, resolveCsp(p)])); "
        "console.log(JSON.stringify({ ...SECURITY_HEADERS, defaultCsp: resolveCsp('/'), billingCsp: resolveCsp('/pricing/'), workbenchCsp: resolveCsp('/workbench/'), routeCsps }));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", probe, str(HANDLER_SCRIPT), str(WORKER_BUNDLE)],
        cwd=str(REPO_ROOT), check=True, capture_output=True, text=True,
    )
    return json.loads(proc.stdout)


def _csp_for_path(sec: dict[str, object], path: str) -> str:
    clean = path.split("?", 1)[0]
    if clean == "/workbench" or clean.startswith("/workbench/"):
        return str(sec["workbenchCsp"])
    if clean == "/pricing" or clean.startswith("/pricing/") or clean == "/portal" or clean.startswith("/portal/"):
        return str(sec["billingCsp"])
    route_csps = sec.get("routeCsps")
    return str(route_csps[clean]) if isinstance(route_csps, dict) and clean in route_csps else str(sec["defaultCsp"])


def _load_worker_assets() -> tuple[dict[str, _AssetEntry], dict[str, str]]:
    subprocess.run(["node", str(BUILD_SCRIPT)], cwd=str(REPO_ROOT), check=True, capture_output=True)
    probe = (
        "import { pathToFileURL } from 'node:url'; "
        "const mod = await import(pathToFileURL(process.argv[1]).href); "
        "console.log(JSON.stringify({ manifest: mod.manifest, assetRedirects: mod.assetRedirects }));"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", probe, str(WORKER_BUNDLE)],
        cwd=str(REPO_ROOT), check=True, capture_output=True, text=True,
    )
    exported = json.loads(proc.stdout)
    assets: dict[str, _AssetEntry] = {}
    for route, entry in exported["manifest"].items():
        digest = str(entry[2]) if len(entry) > 2 else ""
        immutable = bool(entry[3]) if len(entry) > 3 else False
        cache_control = NOT_FOUND_CC if route == "/404.html" else (IMMUTABLE_CC if immutable else REVALIDATED_CC)
        assets[route] = _AssetEntry(
            mime=str(entry[0]), body=_route_to_public_path(route).read_bytes(),
            etag=f'"{digest}"' if digest else "", cache_control=cache_control,
        )
    return assets, exported["assetRedirects"]


class _LocalWorkerServer:
    """Minimal HTTP server mirroring site/handler.mjs with injectable faults."""

    def __init__(
        self,
        assets: dict[str, _AssetEntry],
        overrides: dict | None = None,
        asset_redirects: dict[str, str] | None = None,
        security_headers: dict[str, str] | None = None,
    ) -> None:
        self.assets = assets
        self.overrides = overrides or {}
        self.redirects = {**REDIRECTS, **(asset_redirects or {})}
        self.security_headers = security_headers or _load_security_headers()
        self.request_counts: dict[str, int] = {}
        self._lock = threading.Lock()
        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_security_headers(self, path: str) -> None:
                sec = server_ref.security_headers
                self.send_header("Content-Security-Policy", _csp_for_path(sec, path))
                self.send_header("Permissions-Policy", str(sec["permissionsPolicy"]))
                self.send_header("X-Frame-Options", str(sec["xFrameOptions"]))
                self.send_header("X-Content-Type-Options", str(sec["xContentTypeOptions"]))
                self.send_header("Referrer-Policy", str(sec["referrerPolicy"]))

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                with server_ref._lock:
                    count = server_ref.request_counts.get(path, 0) + 1
                    server_ref.request_counts[path] = count

                override = server_ref.overrides.get(path)
                if callable(override):
                    try:
                        override = override(count, self.headers)
                    except TypeError:
                        override = override(count)
                if override is not None:
                    status, headers, body = override
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                    return

                index_target = path[: -len("index.html")] if path.endswith("/index.html") else None
                redirect_target = (
                    server_ref.redirects[path]
                    if path in server_ref.redirects
                    else index_target
                    if index_target and index_target in server_ref.assets
                    else f"{path}/"
                    if f"{path}/" in server_ref.assets
                    else None
                )
                if redirect_target is not None:
                    self.send_response(308)
                    self.send_header("Location", redirect_target)
                    self.send_header("Cache-Control", REDIRECT_CC)
                    self._send_security_headers(path)
                    self.end_headers()
                    return

                if path != "/404.html" and path in server_ref.assets:
                    asset = server_ref.assets[path]
                    if _matches_if_none_match(self.headers.get("If-None-Match"), asset.etag):
                        self.send_response(304)
                        self.send_header("ETag", asset.etag)
                        self.send_header("Cache-Control", asset.cache_control)
                        self._send_security_headers(path)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", asset.mime)
                    self.send_header("ETag", asset.etag)
                    self.send_header("Cache-Control", asset.cache_control)
                    self._send_security_headers(path)
                    self.end_headers()
                    self.wfile.write(asset.body)
                    return

                not_found = server_ref.assets["/404.html"]
                self.send_response(404)
                self.send_header("Content-Type", not_found.mime)
                self.send_header("Cache-Control", NOT_FOUND_CC)
                self.send_header("X-Robots-Tag", "noindex")
                self._send_security_headers(path)
                self.end_headers()
                self.wfile.write(not_found.body)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self._httpd.server_port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LocalWorkerServer:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
