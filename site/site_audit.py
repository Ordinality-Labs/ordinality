#!/usr/bin/env python3
"""Offline parity, CSS cascade, 404, and build audit gate for site/.

Checks:
  1. `node site/build.mjs` succeeds and produces `site/dist/worker.mjs`.
  2. Status and preview honesty: forbids "1.0 format approved", hardcoded commit
     snapshots, and unsupported compliance claims; requires early developer
     preview, unfrozen draft format, and macOS ad-hoc signing notices.
  3. Platform and install parity: requires Linux, macOS, and Windows plus
     prebuilt v0.1.0-preview.N archives, collision-aware installer scripts,
     GHCR container, and aws-lc-sys native build prerequisites, and ensures
     any Homebrew mention is scoped to numbered stable releases.
  4. Documentation links: verifies repository docs/ links against
     docs/SUMMARY.md, requires /workbench/ walkthrough links, forbids dead
     ordinality-labs.github.io URLs, and requires the onboarding tutorial,
     five-minute proof demo, CLI command reference, ord-tui, and
     ordinality-vscode entries.
  5. Mobile CSS cascade: verifies @media (max-width: 36rem) sets nav ul with
     justify-content: space-between and gap: 0 .25rem and is not overridden by
     a later @media (max-width: 54rem) nav ul rule.
  6. Worker runtime: verifies GET/HEAD 404 HTML responses, sitemap exclusion of
     404, valid 200 HTML routes with no unexpanded template placeholders or
     dead GitHub Pages URLs, and 405 for unsupported HTTP methods.
  7. Tablist ARIA: verifies every role="tablist" has role="tab" elements whose
     aria-controls IDs target role="tabpanel" elements with valid
     aria-labelledby references.
  8. External links (opt-in via `--check-external-links`): verifies every
     external HTTP(S) anchor rendered in `site/dist/worker.mjs` returns HTTP 200.

Usage:
    python3 site/site_audit.py
    python3 site/site_audit.py --json
    python3 site/site_audit.py --check-external-links
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DOCS_URL = f"{REPO_URL}/blob/main/docs"
WALKTHROUGH_URL = "/workbench/"
FORBIDDEN_PAGES_HOST = "ordinality-labs.github.io"
DEFAULT_EXTERNAL_LINK_TIMEOUT = 15.0

HTML_SOURCE_FILES = (
    "home.html",
    "workflow.html",
    "try.html",
    "docs.html",
    "status.html",
    "404.html",
)

FORBIDDEN_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("false 1.0 format approval claim", re.compile(r"1\.0\s+format\s+approved", re.IGNORECASE)),
    ("stale 2026-12-20 snapshot date", re.compile(r"2026-12-20")),
    ("hardcoded stale commit hash 65a673b8", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    ("hardcoded stale commit hash d9228a2a", re.compile(r"\bd9228a2a", re.IGNORECASE)),
    ("hardcoded GitHub tree commit snapshot", re.compile(r"/tree/[0-9a-f]{7,40}\b", re.IGNORECASE)),
)

FORBIDDEN_TRY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("contradicts README prebuilt binaries", re.compile(r"no\s+published\s+prebuilt\s+binaries", re.IGNORECASE)),
    ("contradicts README Intel macOS releases", re.compile(r"intel\s+macos\s+native\s+builds\s+are\s+not\s+supported", re.IGNORECASE)),
    (
        "advertises copyable Homebrew commands for 0.1.0 preview",
        re.compile(r"<pre><code>[^<]*\bbrew\s+(?:tap|install)\b", re.IGNORECASE),
    ),
)


def _expand_templates(text: str) -> str:
    return (
        text.replace("{{repo}}", REPO_URL)
        .replace("{{docs}}", DOCS_URL)
        .replace("{{walkthrough}}", WALKTHROUGH_URL)
    )


def parse_summary_docs_paths(summary_md: Path) -> set[str]:
    """Return the set of canonical relative Markdown paths listed in docs/SUMMARY.md."""
    paths: set[str] = set()
    if not summary_md.is_file():
        return paths
    content = summary_md.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+\.md)\)", content):
        rel = match.group(1).strip()
        if rel.startswith("http://") or rel.startswith("https://"):
            continue
        paths.add(rel)
    return paths


def audit_status_and_honesty(site_dir: Path) -> list[str]:
    errors: list[str] = []
    status_path = site_dir / "status.html"
    if not status_path.is_file():
        return ["missing site/status.html"]

    for name in HTML_SOURCE_FILES + ("build.mjs",):
        path = site_dir / name
        if not path.is_file():
            errors.append(f"missing site/{name}")
            continue
        text = path.read_text(encoding="utf-8")
        for label, pattern in FORBIDDEN_STATUS_PATTERNS:
            if pattern.search(text):
                errors.append(f"site/{name}: contains {label}")

    status_text = status_path.read_text(encoding="utf-8").lower()
    required_status_markers = (
        ("early developer preview", "early developer preview notice"),
        ("draft", "draft file format notice"),
        ("not frozen", "unfrozen file format notice"),
        ("ad-hoc signed", "macOS ad-hoc signing notice"),
        ("notarized", "macOS notarization disclaimer"),
        ("linux", "Linux platform mention"),
        ("macos", "macOS platform mention"),
        ("windows", "Windows platform mention"),
    )
    for needle, label in required_status_markers:
        if needle not in status_text:
            errors.append(f"site/status.html: missing {label} ({needle!r})")

    return errors


def audit_install_parity(site_dir: Path) -> list[str]:
    errors: list[str] = []
    try_path = site_dir / "try.html"
    build_path = site_dir / "build.mjs"
    if not try_path.is_file():
        return ["missing site/try.html"]
    if not build_path.is_file():
        return ["missing site/build.mjs"]

    try_text = try_path.read_text(encoding="utf-8")
    try_lower = try_text.lower()
    build_lower = build_path.read_text(encoding="utf-8").lower()

    for label, pattern in FORBIDDEN_TRY_PATTERNS:
        if pattern.search(try_text):
            errors.append(f"site/try.html: {label}")

    required_try_markers = (
        ("linux", "Linux platform coverage"),
        ("macos", "macOS platform coverage"),
        ("windows", "Windows platform coverage"),
        ("v0.1.0-preview.n", "prebuilt v0.1.0-preview.N archive mention"),
        ("aarch64-apple-darwin", "Apple Silicon macOS target"),
        ("x86_64-apple-darwin", "Intel macOS target"),
        ("ad-hoc signed", "macOS ad-hoc signing disclaimer"),
        ("notarized", "macOS notarization disclaimer"),
        ("scripts/install-ord.sh", "POSIX collision-aware installer script"),
        ("scripts/install-ord.ps1", "Windows collision-aware installer script"),
        ("ghcr.io/ordinality-labs/ordinality:preview", "GHCR evaluation container"),
        ("aws-lc-sys", "aws-lc-sys native prerequisite mention"),
        ("cmake", "cmake build prerequisite"),
        ("c compiler", "C compiler build prerequisite"),
    )
    for needle, label in required_try_markers:
        if needle not in try_lower:
            errors.append(f"site/try.html: missing {label} ({needle!r})")

    if "homebrew" in try_lower and "numbered stable releases" not in try_lower:
        errors.append("site/try.html: Homebrew mention must be scoped to numbered stable releases")

    for platform in ("linux", "macos", "windows"):
        if platform not in build_lower:
            errors.append(f"site/build.mjs: missing {platform} metadata coverage")
    for install_term in ("prebuilt", "installer", "ghcr"):
        if install_term not in build_lower:
            errors.append(f"site/build.mjs: missing {install_term!r} in page metadata")
    if "homebrew" in build_lower:
        errors.append("site/build.mjs: preview page metadata must not advertise Homebrew as an active preview install path")

    return errors


def audit_docs_links(site_dir: Path, summary_md: Path) -> list[str]:
    errors: list[str] = []
    docs_path = site_dir / "docs.html"
    if not docs_path.is_file():
        return ["missing site/docs.html"]

    for name in HTML_SOURCE_FILES + ("build.mjs",):
        path = site_dir / name
        if path.is_file():
            raw = path.read_text(encoding="utf-8")
            if FORBIDDEN_PAGES_HOST in raw.lower():
                errors.append(
                    f"site/{name}: contains dead GitHub Pages host {FORBIDDEN_PAGES_HOST}"
                )

    summary_docs = parse_summary_docs_paths(summary_md)
    docs_tree_present = (summary_md.parent / "index.md").is_file()

    for page_name in ("docs.html", "status.html", "try.html"):
        page_path = site_dir / page_name
        if not page_path.is_file():
            errors.append(f"missing site/{page_name}")
            continue
        raw_html = page_path.read_text(encoding="utf-8")
        raw_hrefs = re.findall(r'href="([^"]+)"', raw_html)
        expanded_hrefs = [_expand_templates(href) for href in raw_hrefs]

        if not any(href.startswith(DOCS_URL + "/") for href in expanded_hrefs):
            errors.append(
                f"site/{page_name}: no links point to repository docs at {DOCS_URL}/"
            )
        if not any(
            href == WALKTHROUGH_URL or href.startswith(WALKTHROUGH_URL + "#")
            for href in expanded_hrefs
        ):
            errors.append(
                f"site/{page_name}: missing {WALKTHROUGH_URL} walkthrough link"
            )

        for raw_href, expanded_href in zip(raw_hrefs, expanded_hrefs):
            if FORBIDDEN_PAGES_HOST in expanded_href.lower():
                errors.append(
                    f"site/{page_name}: links to disabled GitHub Pages URL {expanded_href}"
                )
            elif expanded_href.startswith(DOCS_URL + "/"):
                rel_path = expanded_href[len(DOCS_URL) + 1 :].split("#", 1)[0]
                if not rel_path:
                    errors.append(
                        f"site/{page_name}: docs link {raw_href} must target a Markdown file in docs/SUMMARY.md"
                    )
                    continue
                if (
                    (raw_href.startswith("{{docs}}/") or raw_href.startswith(DOCS_URL + "/"))
                    and summary_docs
                    and rel_path not in summary_docs
                ):
                    errors.append(
                        f"site/{page_name}: repository docs link {expanded_href} not found in docs/SUMMARY.md"
                    )
                if docs_tree_present and not (summary_md.parent / rel_path).is_file():
                    errors.append(
                        f"site/{page_name}: repository docs link {expanded_href} targets missing file docs/{rel_path}"
                    )

    docs_expanded = _expand_templates(docs_path.read_text(encoding="utf-8"))
    docs_href_set = set(re.findall(r'href="([^"]+)"', docs_expanded))

    required_hrefs = (
        (f"{DOCS_URL}/index.md", "documentation index"),
        (f"{DOCS_URL}/guides/tutorial.md", "onboarding tutorial"),
        (f"{DOCS_URL}/guides/five-minute-demo.md", "five-minute proof demo"),
        (f"{DOCS_URL}/reference/cli-commands.md", "CLI command reference"),
        (f"{DOCS_URL}/m2/README.md", "Local CLI guide"),
        (f"{DOCS_URL}/m3/README.md", "Git colocation guide"),
        (f"{DOCS_URL}/format-spec/README.md", "Core format specification"),
        (f"{REPO_URL}/blob/main/sidecars/ord-tui/README.md", "ord-tui sidecar"),
        (f"{REPO_URL}/blob/main/editors/vscode/README.md", "ordinality-vscode extension"),
        (WALKTHROUGH_URL, "built-in browser walkthrough"),
    )
    for expected, label in required_hrefs:
        if expected not in docs_href_set:
            errors.append(f"site/docs.html: missing {label} link ({expected})")

    return errors


def _extract_media_blocks(css_text: str) -> list[tuple[str, str]]:
    """Return ordered list of (media_query, block_body) from CSS text."""
    blocks: list[tuple[str, str]] = []
    # Strip CSS block comments before scanning.
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    idx = 0
    length = len(cleaned)
    while idx < length:
        match = re.search(r"@media\s*([^{]+)\{", cleaned[idx:])
        if not match:
            break
        query = re.sub(r"\s+", " ", match.group(1)).strip()
        body_start = idx + match.end()
        depth = 1
        pos = body_start
        while pos < length and depth > 0:
            ch = cleaned[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        blocks.append((query, cleaned[body_start : pos - 1]))
        idx = pos
    return blocks


def audit_mobile_css(site_dir: Path) -> list[str]:
    errors: list[str] = []
    css_path = site_dir / "site.css"
    if not css_path.is_file():
        return ["missing site/site.css"]

    css_text = css_path.read_text(encoding="utf-8")
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    blocks = _extract_media_blocks(css_text)
    narrow_index: int | None = None
    narrow_nav_ok = False
    mobile_38rem_body: str | None = None

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 38rem)" in query:
            mobile_38rem_body = body
        elif "(max-width: 36rem)" in query:
            nav_match = re.search(r"\bnav\s+ul\s*\{([^}]*)\}", body)
            if nav_match:
                narrow_index = i
                decls = re.sub(r"\s+", " ", nav_match.group(1)).strip()
                if "justify-content: space-between" in decls and "gap: 0 .25rem" in decls:
                    narrow_nav_ok = True
                else:
                    errors.append(
                        f"site/site.css: @media (max-width: 36rem) nav ul missing expected spacing ({decls})"
                    )
        elif "(max-width: 54rem)" in query and narrow_index is not None and i > narrow_index:
            if re.search(r"\bnav\s+ul\s*\{", body):
                errors.append(
                    "site/site.css: @media (max-width: 54rem) defines nav ul after @media (max-width: 36rem), overriding narrow mobile navigation"
                )

    if narrow_index is None:
        errors.append("site/site.css: missing @media (max-width: 36rem) nav ul rule")
    elif not narrow_nav_ok and not any("36rem" in e for e in errors):
        errors.append("site/site.css: @media (max-width: 36rem) nav ul rule incomplete")

    try_head_match = re.search(r"\.try-output-head\s*\{([^}]*)\}", cleaned)
    if not try_head_match:
        errors.append("site/site.css: missing .try-output-head rule")
    else:
        head_decls = re.sub(r"\s+", " ", try_head_match.group(1)).strip()
        if not re.search(r"\bflex-wrap\s*:\s*wrap\b", head_decls):
            errors.append("site/site.css: .try-output-head must set flex-wrap: wrap to prevent mobile overflow")

    try_pill_match = re.search(r"\.try-status-pill\s*\{([^}]*)\}", cleaned)
    if not try_pill_match:
        errors.append("site/site.css: missing .try-status-pill rule")
    else:
        pill_decls = re.sub(r"\s+", " ", try_pill_match.group(1)).strip()
        if re.search(r"\bwhite-space\s*:\s*nowrap\b", pill_decls):
            errors.append("site/site.css: .try-status-pill must not set white-space: nowrap")
        if re.search(r"\bflex-shrink\s*:\s*0\b", pill_decls):
            errors.append("site/site.css: .try-status-pill must not set flex-shrink: 0")
        if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", pill_decls):
            errors.append("site/site.css: .try-status-pill must set max-width: 100%")

    avail_cell_match = re.search(r"\.availability\s+:is\(th,\s*td\)\s*\{([^}]*)\}", cleaned)
    if avail_cell_match:
        avail_decls = re.sub(r"\s+", " ", avail_cell_match.group(1)).strip()
        if re.search(r"\boverflow-wrap\s*:\s*anywhere\b", avail_decls):
            errors.append("site/site.css: .availability :is(th, td) must use overflow-wrap: break-word instead of anywhere")

    if mobile_38rem_body is None:
        errors.append("site/site.css: missing @media (max-width: 38rem) block")
    else:
        if re.search(r"\.availability\s+th:first-child\s*\{[^}]*width\s*:\s*\d+%", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability rows instead of setting a narrow th:first-child percentage width"
            )
        if not re.search(r"\.availability\b[^{]*\{[^}]*\bdisplay\s*:\s*block\b", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability table rows with display: block"
            )

    return errors


_HTML_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _TablistAriaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements_by_id: dict[str, dict[str, str]] = {}
        self.tablists: list[list[dict[str, str]]] = []
        self._stack: list[tuple[str, int | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=tag in _HTML_VOID_ELEMENTS)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._process_start(tag, attrs, is_self_closing=True)

    def _process_start(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
        *,
        is_self_closing: bool,
    ) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        elem_id = attr_map.get("id", "").strip()
        if elem_id:
            self.elements_by_id[elem_id] = {
                "tag": tag,
                "role": attr_map.get("role", "").strip(),
                "aria-labelledby": attr_map.get("aria-labelledby", "").strip(),
            }

        role = attr_map.get("role", "").strip()
        current_tablist_idx = self._current_tablist_idx()
        if role == "tab" and current_tablist_idx is not None:
            self.tablists[current_tablist_idx].append(
                {
                    "tag": tag,
                    "id": elem_id,
                    "aria-controls": attr_map.get("aria-controls", "").strip(),
                }
            )

        new_tablist_idx: int | None = None
        if role == "tablist":
            new_tablist_idx = len(self.tablists)
            self.tablists.append([])

        if not is_self_closing:
            self._stack.append((tag, new_tablist_idx))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def _current_tablist_idx(self) -> int | None:
        for _, tablist_idx in reversed(self._stack):
            if tablist_idx is not None:
                return tablist_idx
        return None


def audit_tablist_aria(site_dir: Path) -> list[str]:
    errors: list[str] = []
    for name in HTML_SOURCE_FILES:
        path = site_dir / name
        if not path.is_file():
            errors.append(f"missing site/{name}")
            continue

        parser = _TablistAriaParser()
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()

        for tablist_index, tabs in enumerate(parser.tablists, start=1):
            if not tabs:
                errors.append(f'site/{name}: role="tablist" #{tablist_index} has no role="tab" elements')
                continue

            checked_panels: set[str] = set()
            for tab_index, tab in enumerate(tabs, start=1):
                tab_label = f"#{tab['id']}" if tab["id"] else f"tab #{tab_index}"
                controls_id = tab["aria-controls"]
                if not controls_id:
                    errors.append(f'site/{name}: role="tab" ({tab_label}) missing aria-controls')
                    continue

                panel = parser.elements_by_id.get(controls_id)
                if panel is None:
                    errors.append(
                        f'site/{name}: role="tab" ({tab_label}) aria-controls="{controls_id}" '
                        "does not match any element id"
                    )
                    continue

                if controls_id in checked_panels:
                    continue
                checked_panels.add(controls_id)

                if panel["role"] != "tabpanel":
                    errors.append(
                        f'site/{name}: element #{controls_id} controlled by {tab_label} missing role="tabpanel"'
                    )

                labelledby = panel["aria-labelledby"]
                if not labelledby:
                    errors.append(f"site/{name}: tabpanel #{controls_id} missing aria-labelledby")
                    continue

                for ref_id in labelledby.split():
                    if ref_id not in parser.elements_by_id:
                        errors.append(
                            f'site/{name}: tabpanel #{controls_id} aria-labelledby="{ref_id}" '
                            "does not match any element id"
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


def audit_build_and_worker(site_dir: Path) -> list[str]:
    errors: list[str] = []
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return ["missing site/build.mjs"]

    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return ["site/dist/worker.mjs was not generated by site/build.mjs"]

    packaged_tokens = build_proc.stdout.strip().split()
    packaged_assets = (
        set(packaged_tokens[1:])
        if packaged_tokens and packaged_tokens[0] == "Packaged"
        else set()
    )
    worker_text = worker_path.read_text(encoding="utf-8")
    for forbidden in (
        "/workbench/Home.html",
        "/workbench/HowItWorks.html",
        "/workbench/TryIt.html",
    ):
        if forbidden in packaged_assets or f'"{forbidden}":[' in worker_text:
            errors.append(
                f"site/build.mjs packaged duplicate prototype HTML asset {forbidden}"
            )

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const errors = [];
let statusFaq = null;

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }));
  const text = await res.text();
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    xRobotsTag: res.headers.get('x-robots-tag') || '',
    text
  };
}

function extractJsonLd(html) {
  return [...html.matchAll(/<script\\b[^>]*type=["']application\\/ld\\+json["'][^>]*>([\\s\\S]*?)<\\/script>/gi)].map(
    m => m[1]
  );
}

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/docs/': ['TechArticle', 'BreadcrumbList'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList']
};

function validateRouteJsonLd(route, html) {
  const blocks = extractJsonLd(html);
  if (blocks.length !== 1) {
    errors.push(`${route}: expected 1 JSON-LD script block, got ${blocks.length}`);
    return;
  }
  if (blocks[0].includes('<')) {
    errors.push(`${route}: JSON-LD script block contains unescaped '<'`);
  }
  let doc;
  try {
    doc = JSON.parse(blocks[0]);
  } catch (err) {
    errors.push(`${route}: invalid JSON-LD (${err.message})`);
    return;
  }
  if (doc['@context'] !== 'https://schema.org') {
    errors.push(`${route}: unexpected JSON-LD @context ${JSON.stringify(doc['@context'])}`);
  }
  if (!Array.isArray(doc['@graph']) || doc['@graph'].length === 0) {
    errors.push(`${route}: JSON-LD @graph must be a non-empty array`);
    return;
  }
  const types = new Set(doc['@graph'].map(node => node && node['@type']).filter(Boolean));
  for (const expectedType of expectedJsonLdTypes[route]) {
    if (!types.has(expectedType)) {
      errors.push(`${route}: JSON-LD @graph missing @type ${expectedType}`);
    }
  }
  if (route === '/') {
    const sw = doc['@graph'].find(node => node && node['@type'] === 'SoftwareApplication');
    if (sw) {
      if (sw['@id'] !== 'https://ordinality.dev/#software') {
        errors.push(`/: unexpected SoftwareApplication @id ${sw['@id']}`);
      }
      if (sw.softwareVersion !== '0.1.0') {
        errors.push(`/: unexpected SoftwareApplication softwareVersion ${sw.softwareVersion}`);
      }
      if (sw.operatingSystem !== 'macOS, Linux, Windows') {
        errors.push(`/: unexpected SoftwareApplication operatingSystem ${sw.operatingSystem}`);
      }
      if (sw.codeRepository !== 'https://github.com/Ordinality-Labs/ordinality') {
        errors.push(`/: unexpected SoftwareApplication codeRepository ${sw.codeRepository}`);
      }
      if (!String(sw.license || '').includes('LICENSE')) {
        errors.push(`/: SoftwareApplication missing license URL`);
      }
    }
  }
  if (route === '/status/') {
    const faq = doc['@graph'].find(node => node && node['@type'] === 'FAQPage');
    if (faq && Array.isArray(faq.mainEntity)) {
      statusFaq = faq.mainEntity.map(item => [
        String(item?.name || ''),
        String(item?.acceptedAnswer?.text || '')
      ]);
    } else {
      errors.push('/status/: FAQPage missing mainEntity array');
    }
  }
}

for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (r.xRobotsTag !== '') errors.push(`${route}: unexpected X-Robots-Tag ${r.xRobotsTag}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (!r.text.includes(`<link rel="canonical" href="https://ordinality.dev${route}">`)) errors.push(`${route}: missing canonical link`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (r.text.toLowerCase().includes('ordinality-labs.github.io')) errors.push(`${route}: references disabled GitHub Pages host`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
  validateRouteJsonLd(route, r.text);
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');
validateRouteJsonLd('/workbench/', wbRoot.text);

const wbSlash = await check('/workbench', 'GET');
if (wbSlash.status !== 308 || wbSlash.location !== '/workbench/') {
  errors.push(`GET /workbench: expected 308 -> /workbench/, got ${wbSlash.status} -> ${wbSlash.location}`);
}

const homeRedirect = await check('/Home.html', 'GET');
if (homeRedirect.status !== 308 || homeRedirect.location !== '/workbench/#working-copy') {
  errors.push(`GET /Home.html: expected 308 -> /workbench/#working-copy, got ${homeRedirect.status} -> ${homeRedirect.location}`);
}

for (const [fromPath, expectedLocation] of [
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=audit', '/workbench/?ref=audit#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/TryIt.html', '/try/'],
]) {
  const getRedir = await check(fromPath, 'GET');
  if (getRedir.status !== 308 || getRedir.location !== expectedLocation || getRedir.xcto !== 'nosniff') {
    errors.push(`GET ${fromPath}: expected 308 -> ${expectedLocation}, got ${getRedir.status} -> ${getRedir.location}`);
  }
  const headRedir = await check(fromPath, 'HEAD');
  if (headRedir.status !== 308 || headRedir.location !== expectedLocation || headRedir.xcto !== 'nosniff' || headRedir.text.length !== 0) {
    errors.push(`HEAD ${fromPath}: expected 308 -> ${expectedLocation} with empty body, got ${headRedir.status} -> ${headRedir.location} (${headRedir.text.length} bytes)`);
  }
}

const wbCss = await check('/workbench/tokens.css', 'GET');
if (wbCss.status !== 200 || wbCss.ct !== 'text/css; charset=utf-8' || wbCss.xcto !== 'nosniff') {
  errors.push(`GET /workbench/tokens.css: unexpected response ${wbCss.status} ${wbCss.ct}`);
}

const wbJs = await check('/workbench/app.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.xcto !== 'nosniff') {
  errors.push(`GET /workbench/app.js: unexpected response ${wbJs.status} ${wbJs.ct}`);
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (nfGet.xRobotsTag !== 'noindex') errors.push(`GET 404: expected X-Robots-Tag: noindex, got ${nfGet.xRobotsTag}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (!nfGet.text.includes('<meta name="robots" content="noindex">')) errors.push('GET 404: missing noindex robots meta tag');
if (nfGet.text.includes('rel="canonical"')) errors.push('GET 404: must not emit rel="canonical"');
if (nfGet.text.includes('og:')) errors.push('GET 404: must not emit og: tags');
if (nfGet.text.includes('twitter:')) errors.push('GET 404: must not emit twitter: tags');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');
if (/\\{\\{\\w+\\}\\}/.test(nfGet.text)) errors.push('GET 404: unexpanded template placeholder');
if (extractJsonLd(nfGet.text).length !== 0) errors.push('GET 404: must not include JSON-LD script tags');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.xRobotsTag !== 'noindex') errors.push(`HEAD 404: expected X-Robots-Tag: noindex, got ${nfHead.xRobotsTag}`);
if (nfHead.text.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.text.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);
if (direct404.xRobotsTag !== 'noindex') errors.push(`GET /404.html: expected X-Robots-Tag: noindex, got ${direct404.xRobotsTag}`);
if (!direct404.text.includes('<meta name="robots" content="noindex">')) errors.push('GET /404.html: missing noindex robots meta tag');
if (direct404.text.includes('rel="canonical"')) errors.push('GET /404.html: must not emit rel="canonical"');
if (direct404.text.includes('og:')) errors.push('GET /404.html: must not emit og: tags');
if (direct404.text.includes('twitter:')) errors.push('GET /404.html: must not emit twitter: tags');
if (/\\{\\{\\w+\\}\\}/.test(direct404.text)) errors.push('GET /404.html: unexpanded template placeholder');
if (extractJsonLd(direct404.text).length !== 0) errors.push('GET /404.html: must not include JSON-LD script tags');

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);

console.log(JSON.stringify({ errors, statusFaq }));
"""
    probe_proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_probe, str(worker_path)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if probe_proc.returncode != 0:
        detail = (probe_proc.stderr or probe_proc.stdout).strip()
        return [f"worker runtime probe failed (exit {probe_proc.returncode}): {detail}"]

    try:
        payload = json.loads(probe_proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"worker runtime probe emitted invalid JSON: {exc}"]

    for err in payload.get("errors", []):
        errors.append(f"worker runtime: {err}")

    status_path = site_dir / "status.html"
    expected_faq = _extract_status_limitations_pairs(status_path) if status_path.is_file() else []
    actual_faq = [tuple(pair) for pair in (payload.get("statusFaq") or [])]
    if len(expected_faq) != 5:
        errors.append(f"site/status.html: expected 5 limitations entries, found {len(expected_faq)}")
    elif actual_faq != expected_faq:
        errors.append(
            "worker runtime: /status/ FAQPage entries do not match visible limitations in site/status.html"
        )

    return errors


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
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/404.html', '/workbench/'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }));
  pages[route] = await res.text();
}
console.log(JSON.stringify({ pages }));
"""
    probe_proc = subprocess.run(
        ["node", "--input-type=module", "-e", node_probe, str(worker_path)],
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


def run_audit(
    site_dir: Path = SITE_DIR,
    summary_md: Path | None = None,
    *,
    check_external_links: bool = False,
    external_link_timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    external_link_fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
) -> dict[str, Any]:
    if summary_md is None:
        summary_md = site_dir.parent / "docs" / "SUMMARY.md"
    checks = {
        "status_and_honesty": audit_status_and_honesty(site_dir),
        "install_parity": audit_install_parity(site_dir),
        "docs_links": audit_docs_links(site_dir, summary_md),
        "mobile_css": audit_mobile_css(site_dir),
        "tablist_aria": audit_tablist_aria(site_dir),
        "build_and_worker": audit_build_and_worker(site_dir),
    }
    if check_external_links:
        checks["external_links"] = audit_external_links(
            site_dir,
            timeout=external_link_timeout,
            fetcher=external_link_fetcher,
        )
    all_errors = [err for errs in checks.values() for err in errs]
    return {
        "passed": not all_errors,
        "error_count": len(all_errors),
        "checks": checks,
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit site/ parity, CSS cascade, 404, and Worker build.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    parser.add_argument(
        "--check-external-links",
        action="store_true",
        help="Verify every external HTTP(S) anchor rendered in site/dist/worker.mjs returns HTTP 200.",
    )
    parser.add_argument(
        "--external-link-timeout",
        type=float,
        default=DEFAULT_EXTERNAL_LINK_TIMEOUT,
        help=f"Per-request timeout in seconds for --check-external-links (default: {DEFAULT_EXTERNAL_LINK_TIMEOUT}).",
    )
    args = parser.parse_args(argv)

    report = run_audit(
        check_external_links=args.check_external_links,
        external_link_timeout=args.external_link_timeout,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, errs in report["checks"].items():
            status = "PASS" if not errs else f"FAIL ({len(errs)})"
            print(f"SITE AUDIT [{name}]: {status}")
            for err in errs:
                print(f"  FAIL: {err}", file=sys.stderr)
        if not report["passed"]:
            print(f"AUDIT FAILED: {report['error_count']} error(s)", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
