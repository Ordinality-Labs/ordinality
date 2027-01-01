"""Worker build/runtime and external link audit helpers for site/site_audit.py."""

from __future__ import annotations

import html as html_lib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

DEFAULT_EXTERNAL_LINK_TIMEOUT = 15.0
MAX_WORKER_BUNDLE_BYTES = 350 * 1024


def _expand_docs_links(text: str, docs_url: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        path_match = re.match(r"^([^#?]*)(.*)$", rel_path)
        assert path_match is not None
        path_part, suffix = path_match.group(1), path_match.group(2)
        if not path_part or path_part == "index.md":
            return f"{docs_url}/README.md{suffix}"
        return f"{docs_url}/{rel_path}"

    return re.sub(r"\{\{docs\}\}/([^\s\"'<>]*)", _replace, text).replace("{{docs}}", docs_url)


def _strip_markdown_code(content: str) -> str:
    """Remove fenced code blocks and inline code spans before scanning Markdown links."""
    cleaned = re.sub(r"```.*?```", "", content, flags=re.DOTALL)
    cleaned = re.sub(r"~~~.*?~~~", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"``[^`]*``|`[^`\n]*`", "", cleaned)
    return cleaned


def _extract_markdown_link_targets(content: str) -> list[str]:
    """Return raw link targets from Markdown inline links/images and reference definitions."""
    cleaned = _strip_markdown_code(content)
    targets: list[str] = []
    for match in re.finditer(r"!?\[[^\]]*\]\(([^)\n]+)\)", cleaned):
        raw = match.group(1).strip()
        if not raw:
            continue
        if raw.startswith("<") and ">" in raw:
            target = raw[1 : raw.index(">")].strip()
        else:
            target = raw.split()[0].strip()
        if target:
            targets.append(target)
    for match in re.finditer(r"^\s*\[[^\]]+\]:\s*(\S+)", cleaned, flags=re.MULTILINE):
        raw = match.group(1).strip()
        if raw.startswith("<") and raw.endswith(">"):
            raw = raw[1:-1].strip()
        if raw:
            targets.append(raw)
    return targets


def _audit_markdown_relative_links(docs_dir: Path, rel_doc: str) -> list[str]:
    """Verify every relative link inside docs/<rel_doc> targets an existing path on disk."""
    errors: list[str] = []
    docs_root = docs_dir.resolve()
    repo_root = docs_root.parent
    repo_tree_present = (repo_root / "Cargo.toml").is_file() or (repo_root / "README.md").is_file()
    md_path = docs_root / rel_doc
    if not md_path.is_file():
        return errors

    content = md_path.read_text(encoding="utf-8")
    for raw_target in _extract_markdown_link_targets(content):
        if raw_target.startswith("#") or raw_target.startswith("//"):
            continue
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw_target):
            continue
        target_path = urllib.parse.unquote(raw_target.split("#", 1)[0].split("?", 1)[0]).strip()
        if not target_path or target_path.startswith("/"):
            continue

        resolved = (md_path.parent / target_path).resolve()
        if resolved.is_relative_to(docs_root):
            if not resolved.exists():
                missing_rel = resolved.relative_to(repo_root).as_posix()
                errors.append(
                    f"docs/{rel_doc}: broken relative link {raw_target!r} (missing {missing_rel})"
                )
        elif resolved.is_relative_to(repo_root):
            if repo_tree_present and not resolved.exists():
                missing_rel = resolved.relative_to(repo_root).as_posix()
                errors.append(
                    f"docs/{rel_doc}: broken relative link {raw_target!r} (missing {missing_rel})"
                )
        else:
            errors.append(
                f"docs/{rel_doc}: relative link {raw_target!r} escapes repository root"
            )
    return errors


def _extract_status_limitations_pairs(status_path: Path) -> list[tuple[str, str]]:
    text = status_path.read_text(encoding="utf-8")
    aside_match = re.search(
        r'<aside\b[^>]*class="[^"]*\blimitations\b[^"]*"[^>]*>(.*?)</aside>',
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if not aside_match:
        return []
    pairs: list[tuple[str, str]] = []
    for dt_raw, dd_raw in re.findall(
        r"<dt>(.*?)</dt>\s*<dd>(.*?)</dd>",
        aside_match.group(1),
        flags=re.IGNORECASE | re.DOTALL,
    ):
        dt = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", dt_raw))).strip()
        dd = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", dd_raw))).strip()
        pairs.append((dt, dd))
    return pairs


def _resolve_existing_worker_bundle(site_dir: Path) -> tuple[Path | None, list[str]]:
    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return None, [
            "site/dist/worker.mjs is missing (run `node site/build.mjs` before passing --reuse-build)"
        ]
    public_dir = site_dir / "dist" / "public"
    if not public_dir.is_dir():
        return None, [
            "site/dist/public/ is missing (run `node site/build.mjs` before passing --reuse-build)"
        ]
    return worker_path, []


def _extract_worker_manifest_keys(worker_path: Path) -> tuple[set[str], list[str]]:
    probe = (
        "import { pathToFileURL } from 'node:url';\n"
        "const mod = await import(pathToFileURL(process.argv[1]).href);\n"
        "if (!mod.manifest || typeof mod.manifest !== 'object' || Array.isArray(mod.manifest)) {\n"
        "  console.error('site/dist/worker.mjs: missing exported manifest object');\n"
        "  process.exit(1);\n"
        "}\n"
        "console.log(JSON.stringify(Object.keys(mod.manifest)));\n"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", probe, str(worker_path)],
        cwd=str(worker_path.parent.parent.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return set(), [detail or "site/dist/worker.mjs: failed to load exported manifest"]
    try:
        keys = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return set(), [f"site/dist/worker.mjs: invalid manifest keys JSON ({exc})"]
    if not isinstance(keys, list):
        return set(), ["site/dist/worker.mjs: manifest keys must be a JSON array"]
    return {str(key) for key in keys}, []


def _build_worker_bundle(site_dir: Path) -> tuple[Path | None, str, list[str]]:
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return None, "", ["missing site/build.mjs"]

    env = dict(os.environ)
    env["ORD_SKIP_STANDALONE_WRITE"] = "1"
    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return None, "", [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return None, "", ["site/dist/worker.mjs was not generated by site/build.mjs"]
    public_dir = site_dir / "dist" / "public"
    if not public_dir.is_dir():
        return None, "", ["site/dist/public/ was not generated by site/build.mjs"]
    return worker_path, build_proc.stdout, []


class _AnchorHrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.hrefs.append(value.strip())


def extract_worker_external_links(site_dir: Path) -> tuple[dict[str, set[str]], list[str]]:
    """Extract unique external HTTP(S) anchor URLs rendered across all Worker HTML routes."""
    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return {}, ["external link check: missing site/dist/worker.mjs (run `node site/build.mjs` first)"]

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[3]);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/404.html', '/workbench/'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }), assetsEnv);
  pages[route] = await res.text();
}
console.log(JSON.stringify({ pages }));
"""
    probe_proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_probe,
            str(worker_path),
            str(site_dir / "assets_shim.mjs"),
            str(site_dir / "dist" / "public"),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return {}, [f"external link check: worker probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return {}, [f"external link check: worker probe emitted invalid JSON: {exc}"]

    url_routes: dict[str, set[str]] = {}
    for route, html in payload.get("pages", {}).items():
        parser = _AnchorHrefParser()
        parser.feed(html)
        parser.close()
        for href in parser.hrefs:
            if href.startswith("http://") or href.startswith("https://"):
                clean_url = href.split("#", 1)[0]
                url_routes.setdefault(clean_url, set()).add(route)
    return url_routes, []


def _probe_external_url(url: str, timeout: float) -> tuple[int | None, str | None]:
    """Check whether an external URL returns HTTP 200 (HEAD with GET fallback)."""
    headers = {"User-Agent": "ordinality-site-audit/1.0"}
    for attempt in range(2):
        status: int | None = None
        error_detail: str | None = None
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(url, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = int(resp.status)
                    error_detail = None
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                error_detail = f"HTTP {exc.code}"
            except urllib.error.URLError as exc:
                status = None
                error_detail = str(exc.reason)
            except OSError as exc:
                status = None
                error_detail = str(exc)

            if status == 200:
                return 200, None
            if method == "HEAD" and status in (403, 405, 501):
                continue
            break

        if status in (429, 500, 502, 503, 504) and attempt == 0:
            time.sleep(1.0)
            continue
        return status, error_detail
    return None, "unreachable"


def audit_external_links(
    site_dir: Path,
    *,
    timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
) -> list[str]:
    """Verify every external HTTP(S) anchor URL rendered in site/dist/worker.mjs returns HTTP 200."""
    url_routes, errors = extract_worker_external_links(site_dir)
    if errors:
        return errors

    probe = fetcher or _probe_external_url
    for url in sorted(url_routes):
        status, detail = probe(url, timeout)
        if status != 200:
            routes = ", ".join(sorted(url_routes[url]))
            reason = f"HTTP {status}" if status is not None else (detail or "request failed")
            errors.append(
                f"external link check: {url} returned {reason} (referenced on {routes})"
            )
    return errors
