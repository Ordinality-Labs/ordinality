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
  8. Try CLI sandbox contract: validates site/try-fixtures.generated.json envelopes
     (`ordinality.cli.v1` with `schema`, `command`, `ok`, `data`/`error`),
     forbids `schema_version` and top-level `result`, verifies site/try.html
     initial output parity, checks `agent` scope consistency, and validates all
     `ord` commands against Rust Clap definitions via `load_ord_cli_schema`.
  9. CLI sandbox parity: verifies site/try.html and site/try-fixtures.generated.json match
     the Rust CLI ordinality.cli.v1 envelope, supports_json rules, clap flags,
     config keys, version fields, restore defaults, and refs/ord/parked rules.
 10. CLI fixtures & scopes: verifies interactive CLI fixtures and workflow
     steps in site/try-fixtures.generated.json, site/site.js, site/try.html, and
     site/workflow.html match real ord CLI flags, defaults, agent scopes,
     proof provenance, and undo confirmation requirements.
 11. Metadata and social card: verifies primary route <title> (<= 60 chars),
     <meta name="description"> (120-155 chars), uniqueness across routes,
     route-specific Open Graph / Twitter tags (og:type, og:locale,
     og:image:type, unique og:image:alt and twitter:image:alt), 404 noindex
     without leaked social tags, and 1200x630 JPEG dimensions for site/social.jpg.
 12. External links (opt-in via `--check-external-links`): verifies every
     external HTTP(S) anchor rendered in `site/dist/worker.mjs` returns HTTP 200.

Usage:
    python3 site/site_audit.py
    python3 site/site_audit.py --json
    python3 site/site_audit.py --check-external-links
    python3 site/site_audit.py --check-links
    python3 site/site_audit.py --check-live
"""

from __future__ import annotations

import argparse
import html as html_lib
import importlib.util
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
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
MAX_WORKER_BUNDLE_BYTES = 350 * 1024

HTML_SOURCE_FILES = (
    "home.html",
    "workflow.html",
    "try.html",
    "pricing.html",
    "portal.html",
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


def _expand_docs_links(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        path_match = re.match(r"^([^#?]*)(.*)$", rel_path)
        assert path_match is not None
        path_part, suffix = path_match.group(1), path_match.group(2)
        if not path_part or path_part == "index.md":
            return f"{DOCS_URL}/README.md{suffix}"
        return f"{DOCS_URL}/{rel_path}"

    return re.sub(r"\{\{docs\}\}/([^\s\"'<>]*)", _replace, text).replace("{{docs}}", DOCS_URL)


def _expand_templates(text: str) -> str:
    return (
        _expand_docs_links(text)
        .replace("{{repo}}", REPO_URL)
        .replace("{{walkthrough}}", WALKTHROUGH_URL)
    )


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

    for name in HTML_SOURCE_FILES + ("build.mjs", "site.js"):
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
        ("ord-mcp", "ord-mcp capability mention"),
        ("sidecars/ord-mcp/readme.md", "ord-mcp sidecar link"),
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
        ("ord-mcp", "ord-mcp prebuilt archive mention"),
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


class _DirectoryLinkParser(HTMLParser):
    """Find `.directory li a` links that place `<code>` directly inside `<a>`."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[tuple[str, frozenset[str], str]] = []
        self.unwrapped_code_hrefs: list[str] = []
        self._recorded_anchors: set[int] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = frozenset(attr_map.get("class", "").split())
        href = attr_map.get("href", "").strip()

        if tag == "code" and self._stack and self._stack[-1][0] == "a":
            anchor_depth = len(self._stack) - 1
            in_li = any(t == "li" for t, _, _ in self._stack[:anchor_depth])
            in_directory = any("directory" in cls for _, cls, _ in self._stack[:anchor_depth])
            if in_li and in_directory and anchor_depth not in self._recorded_anchors:
                self._recorded_anchors.add(anchor_depth)
                self.unwrapped_code_hrefs.append(self._stack[anchor_depth][2] or "<missing href>")

        if tag not in _HTML_VOID_ELEMENTS:
            self._stack.append((tag, classes, href))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _HTML_VOID_ELEMENTS and self._stack and self._stack[-1][0] == tag:
            self._stack.pop()

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                for depth in list(self._recorded_anchors):
                    if depth >= i:
                        self._recorded_anchors.discard(depth)
                del self._stack[i:]
                break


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
    allowed_docs = summary_docs | {"README.md"} if summary_docs else set()
    docs_tree_present = (summary_md.parent / "README.md").is_file() or (
        summary_md.parent / "index.md"
    ).is_file()
    linked_docs_files: set[str] = set()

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
                rel_path = expanded_href[len(DOCS_URL) + 1 :].split("#", 1)[0].split("?", 1)[0]
                if not rel_path:
                    errors.append(
                        f"site/{page_name}: docs link {raw_href} must target a Markdown file in docs/SUMMARY.md"
                    )
                    continue
                if (
                    (raw_href.startswith("{{docs}}/") or raw_href.startswith(DOCS_URL + "/"))
                    and allowed_docs
                    and rel_path not in allowed_docs
                ):
                    errors.append(
                        f"site/{page_name}: repository docs link {expanded_href} not found in docs/SUMMARY.md"
                    )
                if docs_tree_present:
                    doc_file = summary_md.parent / rel_path
                    if not doc_file.is_file():
                        errors.append(
                            f"site/{page_name}: repository docs link {expanded_href} targets missing file docs/{rel_path}"
                        )
                    elif doc_file.suffix.lower() == ".md":
                        linked_docs_files.add(rel_path)

    if docs_tree_present:
        for rel_doc in sorted(linked_docs_files):
            errors.extend(_audit_markdown_relative_links(summary_md.parent, rel_doc))

    docs_raw = docs_path.read_text(encoding="utf-8")
    docs_expanded = _expand_templates(docs_raw)
    docs_href_set = set(re.findall(r'href="([^"]+)"', docs_expanded))

    dir_parser = _DirectoryLinkParser()
    dir_parser.feed(docs_raw)
    dir_parser.close()
    for bad_href in dir_parser.unwrapped_code_hrefs:
        errors.append(
            f"site/docs.html: .directory li a ({bad_href}) contains direct <code> child; "
            'wrap label text and inline code in <span class="dir-label">'
        )

    required_hrefs = (
        (f"{DOCS_URL}/README.md", "documentation index"),
        (f"{DOCS_URL}/guides/tutorial.md", "onboarding tutorial"),
        (f"{DOCS_URL}/guides/five-minute-demo.md", "five-minute proof demo"),
        (f"{DOCS_URL}/reference/cli-commands.md", "CLI command reference"),
        (f"{DOCS_URL}/m2/README.md", "Local CLI guide"),
        (f"{DOCS_URL}/m3/README.md", "Git colocation guide"),
        (f"{DOCS_URL}/format-spec/README.md", "Core format specification"),
        (f"{REPO_URL}/blob/main/sidecars/ord-tui/README.md", "ord-tui sidecar"),
        (f"{REPO_URL}/blob/main/sidecars/ord-mcp/README.md", "ord-mcp sidecar"),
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
    mobile_36rem_bodies: list[str] = []

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 38rem)" in query:
            mobile_38rem_body = body
        elif "(max-width: 36rem)" in query:
            mobile_36rem_bodies.append(body)
            nav_match = re.search(r"\bnav\s+ul\s*\{([^}]*)\}", body)
            if nav_match:
                narrow_index = i
                decls = re.sub(r"\s+", " ", nav_match.group(1)).strip()
                if "justify-content: space-between" in decls and (
                    "gap: 0 .25rem" in decls or "gap: 0 var(--space-1)" in decls
                ):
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

    workflow_h1_match = re.search(r"\.workflow-intro\s+h1\s*\{([^}]*)\}", cleaned)
    if not workflow_h1_match:
        errors.append("site/site.css: missing .workflow-intro h1 rule")
    else:
        wf_h1_decls = re.sub(r"\s+", " ", workflow_h1_match.group(1)).strip()
        if not re.search(r"\bfont-size\s*:\s*var\(--text-heading-xl\)", wf_h1_decls):
            errors.append(
                "site/site.css: .workflow-intro h1 must use var(--text-heading-xl) to stay strictly larger than h2"
            )

    for body in mobile_36rem_bodies:
        for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
            selectors = [re.sub(r"\s+", " ", s.strip()) for s in rule_match.group(1).split(",")]
            if any(sel in (".intro h1", ".workflow-intro h1") for sel in selectors):
                errors.append(
                    "site/site.css: @media (max-width: 36rem) must scope .intro:not(.workflow-intro) h1 so it does not override .workflow-intro h1"
                )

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

    if re.search(r"\.directory\s+li\s+a\s+span\s*\{", cleaned):
        errors.append(
            'site/site.css: .directory li a span must be scoped to .directory li a > span[aria-hidden="true"]'
        )

    dir_arrow_match = re.search(
        r"""\.directory\s+li\s+a\s*>\s*span\[aria-hidden=["']true["']\]\s*\{([^}]*)\}""",
        cleaned,
    )
    if not dir_arrow_match:
        errors.append('site/site.css: missing scoped .directory li a > span[aria-hidden="true"] arrow rule')
    else:
        arrow_decls = re.sub(r"\s+", " ", dir_arrow_match.group(1)).strip()
        if not re.search(r"\bflex-shrink\s*:\s*0(?:\s*;|\s*$)", arrow_decls):
            errors.append(
                'site/site.css: .directory li a > span[aria-hidden="true"] must set flex-shrink: 0'
            )

    dir_label_match = re.search(r"\.directory\s+li\s+a\s+\.dir-label\s*\{([^}]*)\}", cleaned)
    if not dir_label_match:
        errors.append("site/site.css: missing .directory li a .dir-label rule")
    else:
        label_decls = re.sub(r"\s+", " ", dir_label_match.group(1)).strip()
        if not re.search(r"\bmin-width\s*:\s*0(?:\s*;|\s*$)", label_decls):
            errors.append("site/site.css: .directory li a .dir-label must set min-width: 0")
        if not re.search(r"\boverflow-wrap\s*:\s*break-word(?:\s*;|\s*$)", label_decls):
            errors.append("site/site.css: .directory li a .dir-label must set overflow-wrap: break-word")

    switch_match = re.search(r"(?:^|[\s}])\.switch\s*\{([^}]*)\}", cleaned)
    if not switch_match:
        errors.append("site/site.css: missing .switch rule")
    else:
        switch_decls = re.sub(r"\s+", " ", switch_match.group(1)).strip()
        if not re.search(r"\bflex-wrap\s*:\s*wrap\b", switch_decls):
            errors.append("site/site.css: .switch must set flex-wrap: wrap to prevent mobile overflow")
        if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", switch_decls):
            errors.append("site/site.css: .switch must set max-width: 100%")

    avail_cell_match = re.search(r"\.availability\s+:is\(th,\s*td\)\s*\{([^}]*)\}", cleaned)
    if avail_cell_match:
        avail_decls = re.sub(r"\s+", " ", avail_cell_match.group(1)).strip()
        if re.search(r"\boverflow-wrap\s*:\s*anywhere\b", avail_decls):
            errors.append("site/site.css: .availability :is(th, td) must use overflow-wrap: break-word instead of anywhere")

    avail_link_match = re.search(r"\.availability\s+td\s+a\s*\{([^}]*)\}", cleaned)
    if not avail_link_match:
        errors.append("site/site.css: missing .availability td a rule")
    else:
        avail_link_decls = re.sub(r"\s+", " ", avail_link_match.group(1)).strip()
        if not re.search(r"\bcolor\s*:\s*var\(--cobalt\)", avail_link_decls):
            errors.append("site/site.css: .availability td a must set color: var(--cobalt)")
        if not re.search(r"\btext-decoration\s*:\s*underline\b", avail_link_decls):
            errors.append("site/site.css: .availability td a must set text-decoration: underline")

    avail_link_hover_match = re.search(r"\.availability\s+td\s+a:hover\s*\{([^}]*)\}", cleaned)
    if not avail_link_hover_match:
        errors.append("site/site.css: missing .availability td a:hover rule")
    else:
        avail_hover_decls = re.sub(r"\s+", " ", avail_link_hover_match.group(1)).strip()
        if not re.search(r"\bcolor\s*:\s*var\(--cobalt-hover\)", avail_hover_decls):
            errors.append("site/site.css: .availability td a:hover must set color: var(--cobalt-hover)")

    avail_link_code_match = re.search(r"\.availability\s+td\s+a\s+code\s*\{([^}]*)\}", cleaned)
    if not avail_link_code_match:
        errors.append("site/site.css: missing .availability td a code rule")
    else:
        avail_code_decls = re.sub(r"\s+", " ", avail_link_code_match.group(1)).strip()
        if not re.search(r"\bcolor\s*:\s*inherit\b", avail_code_decls):
            errors.append("site/site.css: .availability td a code must set color: inherit")

    if mobile_38rem_body is None:
        errors.append("site/site.css: missing @media (max-width: 38rem) block")
    else:
        picker_match = re.search(r"(?:^|[\s}])\.system-picker\s*\{([^}]*)\}", mobile_38rem_body)
        if not picker_match:
            errors.append("site/site.css: @media (max-width: 38rem) missing .system-picker responsive rule")
        else:
            picker_decls = re.sub(r"\s+", " ", picker_match.group(1)).strip()
            if not (
                re.search(r"\bdisplay\s*:\s*flex\b", picker_decls)
                and re.search(r"\bwidth\s*:\s*100%(?:\s*;|\s*$)", picker_decls)
            ):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker must set display: flex and width: 100%"
                )
        picker_btn_match = re.search(r"(?:^|[\s}])\.system-picker\s+button\s*\{([^}]*)\}", mobile_38rem_body)
        if not picker_btn_match:
            errors.append("site/site.css: @media (max-width: 38rem) missing .system-picker button responsive rule")
        else:
            picker_btn_decls = re.sub(r"\s+", " ", picker_btn_match.group(1)).strip()
            if not re.search(r"\bflex\s*:\s*1\s+1\s+auto\b", picker_btn_decls):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker button must set flex: 1 1 auto"
                )
            if not re.search(r"\bmin-height\s*:\s*2\.75rem\b", picker_btn_decls):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker button must preserve min-height: 2.75rem"
                )
        if re.search(r"\.availability\s+th:first-child\s*\{[^}]*width\s*:\s*\d+%", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability rows instead of setting a narrow th:first-child percentage width"
            )
        if not re.search(r"\.availability\b[^{]*\{[^}]*\bdisplay\s*:\s*block\b", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability table rows with display: block"
            )

    wb_css_paths = [
        site_dir.parent / "docs" / "prototypes" / "workbench-layout.css",
        site_dir.parent / "docs" / "prototypes" / "workbench-extensions.css",
    ]
    missing_wb = [p for p in wb_css_paths if not p.is_file()]
    if missing_wb:
        for p in missing_wb:
            errors.append(f"missing docs/prototypes/{p.name}")
    else:
        mobile_wb_found = False
        file_tree_height_reserved = False
        for wb_css_path in wb_css_paths:
            wb_blocks = _extract_media_blocks(wb_css_path.read_text(encoding="utf-8"))
            for query, body in wb_blocks:
                if "(max-width: 960px)" not in query:
                    continue
                mobile_wb_found = True
                for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
                    selectors = [s.strip() for s in rule_match.group(1).split(",")]
                    if ".file-tree-panel" not in selectors:
                        continue
                    decls = re.sub(r"\s+", " ", rule_match.group(2)).strip()
                    if re.search(r"\b(?:min-)?height\s*:\s*(?:auto|0(?:[a-z%]+)?)\b", decls):
                        file_tree_height_reserved = False
                    elif re.search(r"\b(?:min-)?height\s*:\s*[1-9]\d*(?:\.\d+)?(?:px|rem|em|vh|dvh|svh)\b", decls):
                        file_tree_height_reserved = True
        if not mobile_wb_found:
            errors.append(
                "docs/prototypes/workbench-*.css: missing @media (max-width: 960px) mobile breakpoint"
            )
        elif not file_tree_height_reserved:
            errors.append(
                "docs/prototypes/workbench-*.css: @media (max-width: 960px) missing explicit height reservation for .file-tree-panel"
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


_PROTO_CLI_AUDIT_CACHE: dict[Path, Any] = {}
_TRY_INIT_PLACEHOLDERS = {
    "cmd-status-pill": "{{try_init_status}}",
    "cmd-diff-output": "{{try_init_diff}}",
    "cmd-json-pill": "{{try_init_json_pill}}",
    "cmd-json-output": "{{try_init_json}}",
}


def _load_prototype_cli_audit(repo_root: Path) -> Any:
    resolved = repo_root.resolve()
    cached = _PROTO_CLI_AUDIT_CACHE.get(resolved)
    if cached is not None:
        return cached
    module_path = resolved / "docs" / "prototypes" / "prototype_content_audit.py"
    if not module_path.is_file():
        raise FileNotFoundError(f"missing {module_path}")
    spec = importlib.util.spec_from_file_location("_ord_prototype_content_audit", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load module spec from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    proto_dir_str = str(module_path.parent)
    added_path = proto_dir_str not in sys.path
    if added_path:
        sys.path.insert(0, proto_dir_str)
    try:
        spec.loader.exec_module(module)
    finally:
        if added_path and proto_dir_str in sys.path:
            sys.path.remove(proto_dir_str)
    _PROTO_CLI_AUDIT_CACHE[resolved] = module
    return module


def _path_matches_scope_glob(path: str, pattern: str) -> bool:
    norm_path = path.replace("\\", "/").lstrip("./")
    norm_pat = pattern.replace("\\", "/").lstrip("./")
    regex_parts: list[str] = ["^"]
    idx = 0
    length = len(norm_pat)
    while idx < length:
        if norm_pat.startswith("**/", idx):
            regex_parts.append("(?:.*/)?")
            idx += 3
        elif norm_pat.startswith("/**", idx) and idx + 3 == length:
            regex_parts.append("/.*")
            idx += 3
        elif norm_pat.startswith("**", idx):
            regex_parts.append(".*")
            idx += 2
        elif norm_pat[idx] == "*":
            regex_parts.append("[^/]*")
            idx += 1
        elif norm_pat[idx] == "?":
            regex_parts.append("[^/]")
            idx += 1
        else:
            regex_parts.append(re.escape(norm_pat[idx]))
            idx += 1
    regex_parts.append("$")
    return re.match("".join(regex_parts), norm_path) is not None


class _TrySandboxParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.buttons: list[dict[str, str]] = []
        self.elements: dict[str, str] = {}
        self._capture_ids = frozenset(
            {"example", "cmd-status-pill", "cmd-diff-output", "cmd-json-pill", "cmd-json-output"}
        )
        self._active_capture: list[tuple[str, str, list[str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "button" and "data-cmd" in attr_map:
            self.buttons.append(
                {
                    "cmd": attr_map.get("data-cmd", "").strip(),
                    "example": attr_map.get("data-example", "").strip(),
                    "note": attr_map.get("data-note", "").strip(),
                }
            )
        elem_id = attr_map.get("id", "").strip()
        if elem_id in self._capture_ids and tag not in _HTML_VOID_ELEMENTS:
            self._active_capture.append((tag, elem_id, []))

    def handle_data(self, data: str) -> None:
        if self._active_capture:
            self._active_capture[-1][2].append(data)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._active_capture) - 1, -1, -1):
            if self._active_capture[i][0] == tag:
                _, elem_id, chunks = self._active_capture.pop(i)
                self.elements[elem_id] = "".join(chunks)
                break


def _validate_cli_v1_envelope(payload: Any, label: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return [f"{label}: JSON payload must be an object"]

    if "schema_version" in payload:
        errors.append(f"{label}: forbidden legacy key 'schema_version' (use 'schema')")
    if "result" in payload:
        errors.append(f"{label}: forbidden legacy top-level key 'result' (use 'data' or 'error')")

    if payload.get("schema") != "ordinality.cli.v1":
        errors.append(
            f"{label}: expected schema='ordinality.cli.v1', got {payload.get('schema')!r}"
        )

    command = payload.get("command")
    if not isinstance(command, str) or not command.strip():
        errors.append(f"{label}: 'command' must be a non-empty string")

    ok = payload.get("ok")
    if not isinstance(ok, bool):
        errors.append(f"{label}: 'ok' must be a boolean")
        return errors

    expected_keys = {"schema", "command", "ok", "data" if ok else "error"}
    actual_keys = set(payload.keys())
    extra = sorted(actual_keys - expected_keys - {"schema_version", "result"})
    missing = sorted(expected_keys - actual_keys)
    if missing:
        errors.append(f"{label}: missing required envelope key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{label}: unexpected top-level envelope key(s): {', '.join(extra)}")

    if ok:
        if "data" in payload and not isinstance(payload["data"], dict):
            errors.append(f"{label}: 'data' must be an object when ok is true")
    else:
        err_obj = payload.get("error")
        if not isinstance(err_obj, dict):
            errors.append(f"{label}: 'error' must be an object when ok is false")
        else:
            if not isinstance(err_obj.get("kind"), str) or not err_obj["kind"].strip():
                errors.append(f"{label}: error.kind must be a non-empty string")
            if not isinstance(err_obj.get("message"), str) or not err_obj["message"].strip():
                errors.append(f"{label}: error.message must be a non-empty string")

    return errors


def _extract_fixture_diff_commands(diff_text: str) -> list[str]:
    commands: list[str] = []
    for raw_line in diff_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        usage_match = re.match(r"^Usage:\s*(ord\s+.+)$", line, flags=re.IGNORECASE)
        if usage_match:
            usage_cmd = re.sub(r"\s+\[OPTIONS\]", "", usage_match.group(1).strip())
            commands.append(usage_cmd)
            continue
        if re.match(r"^(?:\$\s*)?ord\s+[a-z-]", line):
            commands.append(re.sub(r"^\$\s*", "", line).strip())
            continue
        for backtick in re.finditer(r"`([^`\n]+)`", line):
            inner = backtick.group(1).strip()
            if re.match(r"^(?:\$\s*)?ord\s+[a-z-]", inner):
                commands.append(re.sub(r"^\$\s*", "", inner).strip())
    return commands


def audit_try_cli_sandbox(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    fixtures_path = site_dir / "try-fixtures.generated.json"
    try_path = site_dir / "try.html"
    site_js_path = site_dir / "site.js"
    build_path = site_dir / "build.mjs"

    for name, path in (
        ("try-fixtures.generated.json", fixtures_path),
        ("try.html", try_path),
        ("site.js", site_js_path),
    ):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    fixtures_text = fixtures_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    site_js_text = site_js_path.read_text(encoding="utf-8")

    for name, text in (
        ("try-fixtures.generated.json", fixtures_text),
        ("try.html", try_text),
        ("site.js", site_js_text),
    ):
        if re.search(r"\bschema_version\b", text):
            errors.append(f"site/{name}: contains forbidden legacy key 'schema_version'")

    if re.search(r"""(?:"result"|\bresult)\s*:""", site_js_text):
        errors.append("site/site.js: contains forbidden legacy 'result:' fixture key")
    if "/*__TRY_CLI_FIXTURES__*/ {}" not in site_js_text:
        errors.append("site/site.js: missing /*__TRY_CLI_FIXTURES__*/ {} build injection marker")

    try:
        fixtures = json.loads(fixtures_text)
    except json.JSONDecodeError as exc:
        return errors + [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]

    if not isinstance(fixtures, dict) or not fixtures:
        return errors + ["site/try-fixtures.generated.json: root must be a non-empty JSON object"]

    parser = _TrySandboxParser()
    parser.feed(try_text)
    parser.close()

    button_cmds = [b["cmd"] for b in parser.buttons if b["cmd"]]
    button_cmd_set = set(button_cmds)
    fixture_keys = set(fixtures.keys())

    missing_fixtures = sorted(button_cmd_set - fixture_keys)
    extra_fixtures = sorted(fixture_keys - button_cmd_set)
    if missing_fixtures:
        errors.append(
            f"site/try-fixtures.generated.json: missing fixture(s) for try.html buttons: {', '.join(missing_fixtures)}"
        )
    if extra_fixtures:
        errors.append(
            f"site/try-fixtures.generated.json: unused fixture(s) not referenced in try.html: {', '.join(extra_fixtures)}"
        )

    cli_audit = _load_prototype_cli_audit(repo_root)
    global_flags, commands = cli_audit.load_ord_cli_schema()

    agent_example_scopes: list[str] = []
    for btn in parser.buttons:
        example = btn["example"]
        if not example:
            errors.append(f"site/try.html: button data-cmd={btn['cmd']!r} missing data-example")
            continue
        cmd_err = cli_audit.validate_ord_command(example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: button {btn['cmd']!r} invalid CLI example: {cmd_err}")
        if btn["cmd"] == "agent":
            try:
                tokens = shlex.split(example)
            except ValueError:
                tokens = example.split()
            for idx, tok in enumerate(tokens):
                if tok == "--scope" and idx + 1 < len(tokens):
                    agent_example_scopes.append(tokens[idx + 1])
                elif tok.startswith("--scope="):
                    agent_example_scopes.append(tok.split("=", 1)[1])

    initial_example = parser.elements.get("example", "").strip()
    if initial_example:
        cmd_err = cli_audit.validate_ord_command(initial_example, global_flags, commands)
        if cmd_err is not None:
            errors.append(f"site/try.html: #example invalid CLI command: {cmd_err}")

    for key, fx in fixtures.items():
        label = f"site/try-fixtures.generated.json[{key}]"
        if not isinstance(fx, dict):
            errors.append(f"{label}: fixture entry must be an object")
            continue
        for field in ("status", "diff"):
            if not isinstance(fx.get(field), str) or not fx[field].strip():
                errors.append(f"{label}: {field!r} must be a non-empty string")
        payload = fx.get("json")
        if payload is None:
            notice = fx.get("json_text") or fx.get("jsonNotice")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(f"{label}: json is null without non-empty 'json_text' or 'jsonNotice'")
        else:
            errors.extend(_validate_cli_v1_envelope(payload, label))

        if isinstance(fx.get("diff"), str):
            for raw_cmd in _extract_fixture_diff_commands(fx["diff"]):
                for expanded in cli_audit._expand_help_brackets(raw_cmd):
                    cmd_err = cli_audit.validate_ord_command(expanded, global_flags, commands)
                    if cmd_err is not None:
                        errors.append(f"{label}: invalid CLI command in diff: {cmd_err}")

        if isinstance(payload, dict) and payload.get("ok") is True and isinstance(payload.get("data"), dict):
            data = payload["data"]
            if key == "git-mapping":
                if "mappings" in data:
                    errors.append(f"{label}: use data.entries instead of data.mappings for ord git mapping")
                if not isinstance(data.get("entries"), list):
                    errors.append(f"{label}: ord git mapping must emit data.entries list")
            elif key == "restore":
                restore_from = data.get("from")
                if restore_from is not None and restore_from != "@-":
                    errors.append(
                        f"{label}: restore from must be '@-', got {restore_from!r}"
                    )
            elif key == "agent":
                scopes = data.get("scope")
                touched = data.get("touched_paths")
                if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) for s in scopes):
                    errors.append(f"{label}: agent ok:true fixture must include non-empty data.scope list")
                if not isinstance(touched, list) or not touched or not all(isinstance(p, str) for p in touched):
                    errors.append(
                        f"{label}: agent ok:true fixture must include non-empty data.touched_paths list"
                    )
                if isinstance(scopes, list) and isinstance(touched, list):
                    for expected_scope in agent_example_scopes:
                        if expected_scope not in scopes:
                            errors.append(
                                f"{label}: data.scope {scopes!r} missing scope {expected_scope!r} from site/try.html"
                            )
                    for path in touched:
                        if not any(_path_matches_scope_glob(path, glob) for glob in scopes):
                            errors.append(
                                f"{label}: ok:true reports out-of-scope path {path!r} outside {scopes!r}"
                            )

    init_fx = fixtures.get("init")
    if isinstance(init_fx, dict):
        build_text = build_path.read_text(encoding="utf-8") if build_path.is_file() else ""
        uses_placeholders = False
        expected_literal = {
            "cmd-status-pill": init_fx.get("status", ""),
            "cmd-diff-output": init_fx.get("diff", ""),
            "cmd-json-pill": init_fx.get("json_pill")
            or ("ok: true" if isinstance(init_fx.get("json"), dict) and init_fx["json"].get("ok") else "ok: false"),
        }
        for elem_id, placeholder in _TRY_INIT_PLACEHOLDERS.items():
            if elem_id not in parser.elements:
                errors.append(f"site/try.html: missing #{elem_id} initial sandbox element")
                continue
            actual = parser.elements[elem_id].strip()
            if actual == placeholder:
                uses_placeholders = True
                if placeholder not in build_text:
                    errors.append(f"site/build.mjs: does not expand {placeholder} for site/try.html")
            elif elem_id == "cmd-json-output":
                try:
                    parsed_initial = json.loads(actual)
                except json.JSONDecodeError as exc:
                    errors.append(f"site/try.html: #cmd-json-output is not valid JSON ({exc})")
                else:
                    errors.extend(_validate_cli_v1_envelope(parsed_initial, "site/try.html#cmd-json-output"))
                    if parsed_initial != init_fx.get("json"):
                        errors.append(
                            "site/try.html: #cmd-json-output does not match site/try-fixtures.generated.json[init]"
                        )
            elif actual != expected_literal[elem_id]:
                errors.append(
                    f"site/try.html: #{elem_id} does not match site/try-fixtures.generated.json[init]"
                )
        if uses_placeholders and "try-fixtures.generated.json" not in build_text:
            errors.append(
                "site/build.mjs: must read try-fixtures.generated.json to populate try.html placeholders"
            )

    return errors


PRIMARY_ROUTES = ("/", "/how-it-works/", "/try/", "/docs/", "/status/")
INDEXABLE_ROUTES = PRIMARY_ROUTES + ("/workbench/",)
TITLE_MAX_LEN = 60
DESCRIPTION_MIN_LEN = 120
DESCRIPTION_MAX_LEN = 155
SOCIAL_IMAGE_DIMENSIONS = (1200, 630)
LOGO_MIN_DIMENSION = 112
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_JPEG_SOF_MARKERS = frozenset({0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF})
_JPEG_STANDALONE_MARKERS = frozenset({0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7})


def _read_jpeg_dimensions(path: Path) -> tuple[int, int] | None:
    """Return (width, height) for a JPEG file using stdlib binary parsing, or None if invalid."""
    data = path.read_bytes()
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    pos = 2
    length = len(data)
    while pos < length:
        while pos < length and data[pos] != 0xFF:
            pos += 1
        while pos < length and data[pos] == 0xFF:
            pos += 1
        if pos >= length:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD9, 0xDA):
            break
        if marker in _JPEG_STANDALONE_MARKERS:
            continue
        if pos + 2 > length:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > length:
            break
        if marker in _JPEG_SOF_MARKERS:
            if seg_len < 7:
                return None
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            return (width, height)
        pos += seg_len
    return None


def _read_png_dimensions(path: Path) -> tuple[int, int] | None:
    """Return (width, height) for a PNG file using stdlib binary parsing, or None if invalid."""
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != _PNG_SIGNATURE:
        return None
    chunk_len = struct.unpack(">I", data[8:12])[0]
    if chunk_len != 13 or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        return None
    return (width, height)


class _HeadMetadataParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self.meta_by_name: dict[str, str] = {}
        self.meta_by_property: dict[str, str] = {}

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title":
            self._in_title = True
        elif tag_lower == "meta":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            content = attr_map.get("content", "")
            if "name" in attr_map:
                self.meta_by_name[attr_map["name"].strip().lower()] = content
            if "property" in attr_map:
                self.meta_by_property[attr_map["property"].strip().lower()] = content

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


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


def audit_metadata_and_social(site_dir: Path) -> list[str]:
    errors: list[str] = []

    social_path = site_dir / "social.jpg"
    if not social_path.is_file():
        errors.append("missing site/social.jpg")
    else:
        dims = _read_jpeg_dimensions(social_path)
        if dims is None:
            errors.append("site/social.jpg: invalid JPEG file")
        elif dims != SOCIAL_IMAGE_DIMENSIONS:
            errors.append(
                f"site/social.jpg: expected {SOCIAL_IMAGE_DIMENSIONS[0]}x{SOCIAL_IMAGE_DIMENSIONS[1]} JPEG, "
                f"got {dims[0]}x{dims[1]}"
            )

    logo_path = site_dir / "ordinality-logo.png"
    if not logo_path.is_file():
        errors.append("missing site/ordinality-logo.png")
    else:
        logo_dims = _read_png_dimensions(logo_path)
        if logo_dims is None:
            errors.append("site/ordinality-logo.png: invalid PNG file")
        else:
            width, height = logo_dims
            if width != height:
                errors.append(
                    f"site/ordinality-logo.png: expected square PNG logo, got {width}x{height}"
                )
            if width < LOGO_MIN_DIMENSION or height < LOGO_MIN_DIMENSION:
                errors.append(
                    f"site/ordinality-logo.png: expected at least {LOGO_MIN_DIMENSION}x{LOGO_MIN_DIMENSION} PNG, "
                    f"got {width}x{height}"
                )

    worker_path, _, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return errors + build_errors

    fetch_script = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[2]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[3]);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/workbench/', '/definitely-not-a-route'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }), assetsEnv);
  pages[route] = { status: res.status, html: await res.text() };
}
console.log(JSON.stringify(pages));
"""
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            fetch_script,
            str(worker_path),
            str(site_dir / "assets_shim.mjs"),
            str(site_dir / "dist" / "public"),
        ],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        return errors + [f"metadata probe failed (exit {proc.returncode}): {detail}"]

    try:
        rendered: dict[str, dict[str, Any]] = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return errors + [f"metadata probe emitted invalid JSON: {exc}"]

    seen_titles: dict[str, str] = {}
    seen_descriptions: dict[str, str] = {}
    seen_og_alts: dict[str, str] = {}
    seen_twitter_alts: dict[str, str] = {}

    for route in INDEXABLE_ROUTES:
        entry = rendered.get(route) or {}
        html = str(entry.get("html", ""))
        parser = _HeadMetadataParser()
        parser.feed(html)
        parser.close()

        title = parser.title
        if not title:
            errors.append(f"{route}: missing <title>")
        else:
            if len(title) > TITLE_MAX_LEN:
                errors.append(f"{route}: <title> exceeds {TITLE_MAX_LEN} chars ({len(title)}): {title!r}")
            if title in seen_titles:
                errors.append(f"{route}: duplicate <title> also used by {seen_titles[title]}: {title!r}")
            else:
                seen_titles[title] = route

        desc = parser.meta_by_name.get("description", "").strip()
        if not desc:
            errors.append(f'{route}: missing <meta name="description">')
        else:
            if len(desc) < DESCRIPTION_MIN_LEN or len(desc) > DESCRIPTION_MAX_LEN:
                errors.append(
                    f'{route}: <meta name="description"> must be {DESCRIPTION_MIN_LEN}-{DESCRIPTION_MAX_LEN} chars '
                    f"(got {len(desc)})"
                )
            if desc in seen_descriptions:
                errors.append(
                    f'{route}: duplicate <meta name="description"> also used by {seen_descriptions[desc]}'
                )
            else:
                seen_descriptions[desc] = route

        expected_og_type = "website" if route in ("/", "/workbench/") else "article"
        og_type = parser.meta_by_property.get("og:type", "").strip()
        if og_type != expected_og_type:
            errors.append(f"{route}: expected og:type={expected_og_type!r}, got {og_type!r}")

        og_locale = parser.meta_by_property.get("og:locale", "").strip()
        if og_locale != "en_US":
            errors.append(f"{route}: expected og:locale='en_US', got {og_locale!r}")

        og_image_type = parser.meta_by_property.get("og:image:type", "").strip()
        if og_image_type != "image/jpeg":
            errors.append(f"{route}: expected og:image:type='image/jpeg', got {og_image_type!r}")

        og_image_alt = parser.meta_by_property.get("og:image:alt", "").strip()
        if not og_image_alt:
            errors.append(f"{route}: missing og:image:alt")
        elif og_image_alt in seen_og_alts:
            errors.append(f"{route}: duplicate og:image:alt also used by {seen_og_alts[og_image_alt]}")
        else:
            seen_og_alts[og_image_alt] = route

        twitter_image_alt = parser.meta_by_name.get("twitter:image:alt", "").strip()
        if not twitter_image_alt:
            errors.append(f"{route}: missing twitter:image:alt")
        else:
            if og_image_alt and twitter_image_alt != og_image_alt:
                errors.append(f"{route}: twitter:image:alt does not match og:image:alt")
            if twitter_image_alt in seen_twitter_alts:
                errors.append(
                    f"{route}: duplicate twitter:image:alt also used by {seen_twitter_alts[twitter_image_alt]}"
                )
            else:
                seen_twitter_alts[twitter_image_alt] = route

    nf_html = str((rendered.get("/definitely-not-a-route") or {}).get("html", ""))
    if re.search(r"\{\{\w+\}\}", nf_html):
        errors.append("/404.html: unexpanded template placeholder")
    nf_parser = _HeadMetadataParser()
    nf_parser.feed(nf_html)
    nf_parser.close()
    if nf_parser.meta_by_name.get("robots", "").strip().lower() != "noindex":
        errors.append('/404.html: expected <meta name="robots" content="noindex">')
    leaked_og = sorted(k for k in nf_parser.meta_by_property if k.startswith("og:"))
    if leaked_og:
        errors.append(f"/404.html: must not emit og: tags ({', '.join(leaked_og)})")
    leaked_twitter = sorted(k for k in nf_parser.meta_by_name if k.startswith("twitter:"))
    if leaked_twitter:
        errors.append(f"/404.html: must not emit twitter: tags ({', '.join(leaked_twitter)})")

    return errors


def audit_build_and_worker(
    site_dir: Path,
    *,
    max_bundle_bytes: int = MAX_WORKER_BUNDLE_BYTES,
) -> list[str]:
    errors: list[str] = []
    worker_path, build_stdout, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return build_errors

    worker_size = worker_path.stat().st_size
    if worker_size > max_bundle_bytes:
        errors.append(
            f"site/dist/worker.mjs: bundle size {worker_size} bytes exceeds budget ceiling "
            f"of {max_bundle_bytes} bytes"
        )

    packaged_tokens = build_stdout.strip().split()
    packaged_assets = (
        set(packaged_tokens[1:])
        if packaged_tokens and packaged_tokens[0] == "Packaged"
        else set()
    )
    public_dir = site_dir / "dist" / "public"
    worker_source = worker_path.read_text(encoding="utf-8")
    for forbidden in (
        "/workbench/tokens.css",
        "/workbench/app.js",
        "/workbench/Home.html",
        "/workbench/HowItWorks.html",
        "/workbench/TryIt.html",
        "/workbench/workbench-core.css",
        "/workbench/workbench-core.js",
        "/workbench/chunks/pr-workbench.js",
        "/workbench/chunks/view-agent-ops.js",
        "/workbench/chunks/view-trust-hosted.js",
        "/workbench/chunks/cli-drawer.js",
        "/workbench/chunks/workbench-controls-cmds.js",
        "/workbench/chunks/repo-fixtures-auth-v2.js",
        "/workbench/chunks/repo-fixtures-core-sdk.js",
    ):
        if forbidden in packaged_assets or f'"{forbidden}":' in worker_source:
            errors.append(
                f'site/dist/worker.mjs: unexpected packaged asset key "{forbidden}"'
            )
        if (public_dir / forbidden.lstrip("/")).exists():
            errors.append(
                f'site/dist/public: unexpected static asset file "{forbidden}"'
            )
    for unhashed_asset in (
        "/assets/tokens.css",
        "/assets/control-states.css",
        "/assets/site.css",
        "/assets/site.js",
        "/assets/ordinality-icon.svg",
        "/assets/ordinality-logo.png",
        "/assets/social.jpg",
    ):
        if unhashed_asset in packaged_assets:
            errors.append(
                f'site/dist/worker.mjs: unhashed asset "{unhashed_asset}" must not be packaged as a 200 route'
            )
        if (public_dir / unhashed_asset.lstrip("/")).exists():
            errors.append(
                f'site/dist/public: unhashed asset "{unhashed_asset}" must not be emitted as a static file'
            )

    node_probe = """
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

let decompressCount = 0;
const NativeDecompressionStream = globalThis.DecompressionStream;
globalThis.DecompressionStream = class CountingDecompressionStream extends NativeDecompressionStream {
  constructor(format) {
    decompressCount += 1;
    super(format);
  }
};

const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const routes = workerMod.routes || {};
const assetRedirects = workerMod.assetRedirects || {};
const expectedSocialBytes = readFileSync(process.argv[2]);
const { createLocalAssetsEnv } = await import(pathToFileURL(process.argv[3]).href);
const assetsEnv = createLocalAssetsEnv(process.argv[4]);
const errors = [];
const NO_CACHE = 'no-cache';
const NO_STORE = 'no-store';
const IMMUTABLE_CACHE = 'public, max-age=31536000, immutable';
const EXPECTED_RP = 'strict-origin-when-cross-origin';
const ISO_LASTMOD_RE = /^\\d{4}-\\d{2}-\\d{2}(?:T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2}))?$/;
let statusFaq = null;
const IMMUTABLE_CC = 'public, max-age=31536000, immutable';
const REDIRECT_CC = 'public, max-age=3600';
const FINGERPRINTED_RE = /\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg|png)$/;

function resolveFingerprinted(unhashedPath) {
  if (Object.hasOwn(assetRedirects, unhashedPath)) {
    return assetRedirects[unhashedPath];
  }
  const dot = unhashedPath.lastIndexOf('.');
  const prefix = unhashedPath.slice(0, dot).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
  const ext = unhashedPath.slice(dot).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
  const re = new RegExp(`^${prefix}\\.[0-9a-f]{16}${ext}$`);
  return Object.keys(routes).find(r => re.test(r)) || null;
}

const routeKeys = Object.keys(routes);
const fingerprintedRouteKeys = routeKeys.filter(r => FINGERPRINTED_RE.test(r));
if (routeKeys.length !== 43 || fingerprintedRouteKeys.length !== 30) {
  errors.push(`routes manifest: expected 43 total routes (30 fingerprinted static), got ${routeKeys.length} total (${fingerprintedRouteKeys.length} fingerprinted)`);
}

const EXPECTED_HSTS = 'max-age=31536000; includeSubDomains';
const EXPECTED_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const cspHashes = workerMod.cspHashes || {};
const defaultScriptSrc = cspHashes.scriptHash ? `'self' ${cspHashes.scriptHash}` : "'self'";
const defaultStyleSrc = cspHashes.styleHash ? `'self' ${cspHashes.styleHash}` : "'self'";
const DEFAULT_CSP = `default-src 'self'; script-src ${defaultScriptSrc}; style-src ${defaultStyleSrc}; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`;
const WORKBENCH_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

function isWorkbenchPath(path) {
  const pathname = path.split('?', 1)[0];
  return pathname === '/workbench' || pathname.startsWith('/workbench/');
}

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }), assetsEnv);
  const bytes = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    cc: res.headers.get('cache-control') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    hsts: res.headers.get('strict-transport-security') || '',
    csp: res.headers.get('content-security-policy') || '',
    permissionsPolicy: res.headers.get('permissions-policy') || '',
    xfo: res.headers.get('x-frame-options') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    referrerPolicy: res.headers.get('referrer-policy') || '',
    xRobotsTag: res.headers.get('x-robots-tag') || '',
    bytes,
    text: bytes.toString('utf8')
  };
}

function checkSecurityHeaders(r, label, isWorkbench = false) {
  if (r.hsts !== EXPECTED_HSTS) {
    errors.push(`${label}: expected strict-transport-security ${EXPECTED_HSTS}, got ${r.hsts}`);
  }
  const expectedCsp = isWorkbench ? WORKBENCH_CSP : DEFAULT_CSP;
  if (r.csp !== expectedCsp) {
    errors.push(`${label}: expected content-security-policy ${expectedCsp}, got ${r.csp}`);
  }
  if (r.permissionsPolicy !== EXPECTED_PERMISSIONS_POLICY) {
    errors.push(`${label}: expected permissions-policy ${EXPECTED_PERMISSIONS_POLICY}, got ${r.permissionsPolicy}`);
  }
  if (r.xfo !== 'DENY') {
    errors.push(`${label}: expected x-frame-options DENY, got ${r.xfo}`);
  }
  if (r.xcto !== 'nosniff') {
    errors.push(`${label}: expected X-Content-Type-Options nosniff, got ${r.xcto}`);
  }
  if (r.referrerPolicy !== EXPECTED_RP) {
    errors.push(`${label}: expected Referrer-Policy ${EXPECTED_RP}, got ${r.referrerPolicy}`);
  }
}

let homeHtml = '';

const socialPath = resolveFingerprinted('/assets/social.jpg');
if (!socialPath || !Object.hasOwn(routes, socialPath)) {
  errors.push('missing fingerprinted /assets/social.<hash>.jpg route');
} else {
  const social = await check(socialPath, 'GET');
  if (social.status !== 200 || social.ct !== 'image/jpeg' || social.cc !== IMMUTABLE_CC) {
    errors.push(`GET ${socialPath}: unexpected response ${social.status} ${social.ct} cc=${social.cc}`);
  }
  checkSecurityHeaders(social, `GET ${socialPath}`, false);
  if (!social.bytes.equals(expectedSocialBytes)) {
    errors.push(`GET ${socialPath}: response bytes do not match site/social.jpg`);
  }
  if (decompressCount !== 0) {
    errors.push(`GET ${socialPath}: expected 0 gzip decompressions, got ${decompressCount}`);
  }
}
function extractJsonLd(html) {
  return [...html.matchAll(/<script\\b[^>]*type=["']application\\/ld\\+json["'][^>]*>([\\s\\S]*?)<\\/script>/gi)].map(
    m => m[1]
  );
}

const expectedJsonLdTypes = {
  '/': ['Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/how-it-works/': ['HowTo', 'BreadcrumbList'],
  '/try/': ['HowTo', 'BreadcrumbList'],
  '/docs/': ['TechArticle', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode'],
  '/status/': ['FAQPage', 'BreadcrumbList'],
  '/workbench/': ['WebApplication', 'BreadcrumbList', 'Organization', 'WebSite', 'SoftwareApplication', 'SoftwareSourceCode']
};

function nodeTypes(node) {
  if (!node || typeof node !== 'object') return [];
  const raw = node['@type'];
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) return raw.filter(t => typeof t === 'string');
  return [];
}

function hasType(node, typeName) {
  return nodeTypes(node).includes(typeName);
}

function extractLogoUrl(logo) {
  if (typeof logo === 'string') return logo;
  if (logo && typeof logo === 'object' && typeof logo.url === 'string') return logo.url;
  return '';
}

function collectIdRefs(value, out) {
  if (Array.isArray(value)) {
    for (const item of value) collectIdRefs(item, out);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const keys = Object.keys(value);
  if (keys.length === 1 && keys[0] === '@id' && typeof value['@id'] === 'string') {
    out.push(value['@id']);
    return;
  }
  for (const val of Object.values(value)) {
    collectIdRefs(val, out);
  }
}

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
  const types = new Set(doc['@graph'].flatMap(node => nodeTypes(node)));
  for (const expectedType of expectedJsonLdTypes[route]) {
    if (!types.has(expectedType)) {
      errors.push(`${route}: JSON-LD @graph missing @type ${expectedType}`);
    }
  }
  const definedIds = new Set(
    doc['@graph']
      .map(node => (node && typeof node['@id'] === 'string' ? node['@id'] : ''))
      .filter(Boolean)
  );
  const idRefs = [];
  collectIdRefs(doc['@graph'], idRefs);
  for (const refId of idRefs) {
    if (!definedIds.has(refId)) {
      errors.push(`${route}: unresolved JSON-LD @id reference ${refId}`);
    }
  }
  for (const node of doc['@graph']) {
    if (node && Object.hasOwn(node, 'codeRepository') && !hasType(node, 'SoftwareSourceCode')) {
      errors.push(`${route}: JSON-LD node with codeRepository must include SoftwareSourceCode in @type`);
    }
    if (hasType(node, 'Organization')) {
      const logoUrl = extractLogoUrl(node.logo);
      if (!logoUrl) {
        errors.push(`${route}: Organization missing logo URL`);
      } else if (/\\.svg(?:$|[?#])/i.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must not use SVG URL (${logoUrl})`);
      } else if (!/^https:\\/\\/ordinality\\.dev\\/assets\\/ordinality-logo\\.[0-9a-f]{16}\\.png$/.test(logoUrl)) {
        errors.push(`${route}: Organization.logo must use fingerprinted PNG URL, got ${logoUrl}`);
      }
    }
    if (hasType(node, 'WebApplication')) {
      const offers = node.offers;
      if (
        !offers ||
        typeof offers !== 'object' ||
        offers['@type'] !== 'Offer' ||
        offers.price === undefined ||
        !offers.priceCurrency
      ) {
        errors.push(`${route}: WebApplication missing valid Offer in offers`);
      }
    }
  }
  if (route === '/') {
    const sw = doc['@graph'].find(node => hasType(node, 'SoftwareApplication'));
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
    const faq = doc['@graph'].find(node => hasType(node, 'FAQPage'));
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

const expectedSitemapRoutes = Object.keys(expectedJsonLdTypes);
for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (route === '/') homeHtml = r.text;
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (r.cc !== NO_CACHE) errors.push(`${route}: expected cache-control ${NO_CACHE}, got ${r.cc}`);
  checkSecurityHeaders(r, `GET ${route}`, false);
  if (r.xRobotsTag !== '') errors.push(`${route}: unexpected X-Robots-Tag ${r.xRobotsTag}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (!r.text.includes(`<link rel="canonical" href="https://ordinality.dev${route}">`)) errors.push(`${route}: missing canonical link`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (r.text.toLowerCase().includes('ordinality-labs.github.io')) errors.push(`${route}: references disabled GitHub Pages host`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
  if (!r.text.includes('href="/status/"')) errors.push(`${route}: missing Status nav link`);
  if (r.text.includes('https://ordinality-labs.github.io/ordinality/prototypes/')) {
    errors.push(`${route}: contains off-site GitHub Pages walkthrough link`);
  }
  validateRouteJsonLd(route, r.text);
  if (!r.text.includes(`<meta property="og:url" content="https://ordinality.dev${route}">`)) {
    errors.push(`${route}: missing og:url meta tag`);
  }
  if (r.text.includes('name="robots" content="noindex"')) {
    errors.push(`${route}: indexable route must not emit noindex`);
  }
  const inlineStyleMatch = r.text.match(/<style>([\\s\\S]*?)<\\/style>/);
  if (!inlineStyleMatch || !inlineStyleMatch[1].includes('--control-hover-bg')) {
    errors.push(`${route}: expected inline <style> block containing shared control-states.css rules`);
  }
  if (/href="\\/assets\\/control-states(?:\\.[0-9a-f]{16})?\\.css"/.test(r.text)) {
    errors.push(`${route}: must inline control-states.css instead of linking /assets/control-states*.css`);
  }
}

const siteCssPath = resolveFingerprinted('/assets/site.css');
const siteCssRes = await check(siteCssPath || '/assets/site.css', 'GET');
if (siteCssRes.status !== 200) {
  errors.push(`GET ${siteCssPath || '/assets/site.css'}: expected 200, got ${siteCssRes.status}`);
} else if (/@import\\s+(?:url\\()?["'][^"']*control-states\\.css["']\\)?/.test(siteCssRes.text)) {
  errors.push(`GET ${siteCssPath || '/assets/site.css'}: must not @import control-states.css`);
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (wbRoot.cc !== NO_CACHE) errors.push(`GET /workbench/: expected cache-control ${NO_CACHE}, got ${wbRoot.cc}`);
checkSecurityHeaders(wbRoot, 'GET /workbench/', true);
if (!/href="\\/assets\\/ordinality-icon(?:\\.[0-9a-f]{16})?\\.svg"/.test(wbRoot.text)) errors.push('GET /workbench/: missing /assets/ordinality-icon.svg favicon');
if (!/class="brand"[^>]*><img[^>]+src="\\/assets\\/ordinality-icon(?:\\.[0-9a-f]{16})?\\.svg"/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing Ordinality SVG brand mark');
}
if (wbRoot.text.includes('<span class="wordmark-mark" aria-hidden="true">Ø</span>')) errors.push('GET /workbench/: still renders raw Ø text glyph instead of SVG mark');
if (!wbRoot.text.includes('href="/"')) errors.push('GET /workbench/: missing back-to-home / link');
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');
if (!wbRoot.text.includes('href="/docs/"')) errors.push('GET /workbench/: missing /docs/ link');
if (!wbRoot.text.includes('href="/status/"')) errors.push('GET /workbench/: missing /status/ link');
if (!wbRoot.text.includes('class="masthead sticky"')) errors.push('GET /workbench/: missing canonical site masthead');
if (wbRoot.text.includes('href="HowItWorks.html"') || wbRoot.text.includes('href="TryIt.html"')) {
  errors.push('GET /workbench/: contains unrewritten HowItWorks.html or TryIt.html link');
}
if (/href="index\\.html(?:#[^"]*)?"/.test(wbRoot.text)) errors.push('GET /workbench/: contains raw index.html href');
if (wbRoot.text.includes('https://ordinality-labs.github.io/ordinality/prototypes/')) {
  errors.push('GET /workbench/: contains off-site GitHub Pages walkthrough link');
}
validateRouteJsonLd('/workbench/', wbRoot.text);
if (/<title>[^<]*\\(1280px\\)[^<]*<\\/title>/i.test(wbRoot.text)) {
  errors.push('GET /workbench/: title still includes (1280px)');
}
if (!wbRoot.text.includes('<title>Ordinality Workbench | Interactive browser walkthrough</title>')) {
  errors.push('GET /workbench/: missing cleaned workbench title');
}
if (!/<meta name="description" content="[^"]+">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing meta description');
}
if (!wbRoot.text.includes('<meta name="theme-color" content="#F8FAFC">')) {
  errors.push('GET /workbench/: missing theme-color meta tag');
}
if (!wbRoot.text.includes('<link rel="canonical" href="https://ordinality.dev/workbench/">')) {
  errors.push('GET /workbench/: missing canonical link');
}
for (const tag of [
  '<meta property="og:type" content="website">',
  '<meta property="og:locale" content="en_US">',
  '<meta property="og:site_name" content="Ordinality">',
  '<meta property="og:url" content="https://ordinality.dev/workbench/">',
  '<meta property="og:title" content="Ordinality Workbench | Interactive browser walkthrough">',
  '<meta property="og:description" content="',
  '<meta property="og:image:type" content="image/jpeg">',
  '<meta property="og:image:width" content="1200">',
  '<meta property="og:image:height" content="630">',
  '<meta property="og:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  '<meta name="twitter:card" content="summary_large_image">',
  '<meta name="twitter:title" content="Ordinality Workbench | Interactive browser walkthrough">',
  '<meta name="twitter:description" content="',
  '<meta name="twitter:image:alt" content="Ordinality. Order matters. Verifiable version control for humans and coding agents.">',
  'href="#action-log"',
  'href="#working-copy"',
]) {
  if (!wbRoot.text.includes(tag)) {
    errors.push(`GET /workbench/: missing metadata tag ${tag}`);
  }
}
if (!/<meta property="og:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted og:image meta tag');
}
if (!/<meta name="twitter:image" content="https:\\/\\/ordinality\\.dev\\/assets\\/social\\.[0-9a-f]{16}\\.jpg">/.test(wbRoot.text)) {
  errors.push('GET /workbench/: missing fingerprinted twitter:image meta tag');
}
if (/href=["']index\\.html(?:#[^"']*)?["']/.test(wbRoot.text)) {
  errors.push('GET /workbench/: contains non-canonical index.html link');
}

const wbHead = await check('/workbench/', 'HEAD');
if (wbHead.status !== 200) errors.push(`HEAD /workbench/: expected 200, got ${wbHead.status}`);
if (wbHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD /workbench/: unexpected content-type ${wbHead.ct}`);
if (wbHead.text.length !== 0) errors.push(`HEAD /workbench/: expected empty body, got ${wbHead.text.length} bytes`);
checkSecurityHeaders(wbHead, 'HEAD /workbench/', true);

const expectedRedirects = [
  ['/workbench', '/workbench/'],
  ['/Home.html', '/workbench/#working-copy'],
  ['/HowItWorks.html', '/how-it-works/'],
  ['/TryIt.html', '/try/'],
  ['/workbench/index.html', '/workbench/'],
  ['/workbench/index.html?ref=audit', '/workbench/?ref=audit'],
  ['/workbench/index.html?foo=bar', '/workbench/?foo=bar'],
  ['/workbench/Home.html', '/workbench/#working-copy'],
  ['/workbench/Home.html?ref=audit', '/workbench/?ref=audit#working-copy'],
  ['/workbench/HowItWorks.html', '/how-it-works/'],
  ['/workbench/HowItWorks.html?ref=audit', '/how-it-works/?ref=audit'],
  ['/workbench/TryIt.html', '/try/'],
  ['/workbench/TryIt.html?ref=audit', '/try/?ref=audit']
];

for (const [fromPath, expectedLocation] of expectedRedirects) {
  const redirectPathname = fromPath.split('?')[0];
  const isWorkbench = redirectPathname === '/workbench' || redirectPathname.startsWith('/workbench/');
  for (const method of ['GET', 'HEAD']) {
    const r = await check(fromPath, method);
    if (r.status !== 308 || r.location !== expectedLocation || r.text.length !== 0) {
      errors.push(`${method} ${fromPath}: expected 308 -> ${expectedLocation} with empty body, got ${r.status} -> ${r.location} (${r.text.length} bytes)`);
    }
    checkSecurityHeaders(r, `${method} ${fromPath}`, isWorkbench);
  }
}

const expectedAssetAliases = [
  '/assets/tokens.css',
  '/assets/control-states.css',
  '/assets/site.css',
  '/assets/site.js',
  '/assets/ordinality-icon.svg',
  '/assets/ordinality-logo.png',
  '/assets/social.jpg',
];
for (const assetAlias of expectedAssetAliases) {
  const fpTarget = assetRedirects[assetAlias];
  if (!fpTarget || !FINGERPRINTED_RE.test(fpTarget) || !Object.hasOwn(routes, fpTarget)) {
    errors.push(`assetRedirects[${assetAlias}]: missing or invalid fingerprinted target ${fpTarget}`);
    continue;
  }
  for (const method of ['GET', 'HEAD']) {
    const redir = await check(assetAlias, method);
    if (redir.status !== 308 || redir.location !== fpTarget || redir.cc !== REDIRECT_CC || redir.xcto !== 'nosniff' || redir.bytes.length !== 0) {
      errors.push(`${method} ${assetAlias}: expected 308 -> ${fpTarget} (${REDIRECT_CC}), got ${redir.status} -> ${redir.location} (${redir.cc})`);
    }
  }
  const queryRedir = await check(`${assetAlias}?v=audit`, 'GET');
  if (queryRedir.status !== 308 || queryRedir.location !== `${fpTarget}?v=audit` || queryRedir.cc !== REDIRECT_CC) {
    errors.push(`GET ${assetAlias}?v=audit: expected 308 -> ${fpTarget}?v=audit, got ${queryRedir.status} -> ${queryRedir.location}`);
  }
}

const tokensCssPath = resolveFingerprinted('/assets/tokens.css');
const assetsCss = await check(tokensCssPath || '/assets/tokens.css', 'GET');
if (assetsCss.status !== 200 || assetsCss.ct !== 'text/css; charset=utf-8' || assetsCss.xcto !== 'nosniff' || assetsCss.cc !== IMMUTABLE_CC) {
  errors.push(`GET ${tokensCssPath}: unexpected response ${assetsCss.status} ${assetsCss.ct} cc=${assetsCss.cc}`);
}
checkSecurityHeaders(assetsCss, 'GET /assets/tokens.css', false);
const wbStylesheets = wbRoot.text.match(/<link\\b[^>]*rel="stylesheet"[^>]*>/gi) || [];
if (wbStylesheets.length !== 1 || !/href="\\/workbench\\/workbench-core\\.[0-9a-f]{16}\\.css"/.test(wbStylesheets[0])) {
  errors.push(`GET /workbench/: expected single bundled stylesheet /workbench/workbench-core.<hash>.css, got ${wbStylesheets.length}`);
}
const wbScripts = wbRoot.text.match(/<script\\b[^>]*src="[^"]+"[^>]*>/gi) || [];
if (wbScripts.length !== 1 || !/src="\\/workbench\\/workbench-core\\.[0-9a-f]{16}\\.js"/.test(wbScripts[0]) || !/\\bdefer\\b/.test(wbScripts[0])) {
  errors.push(`GET /workbench/: expected single deferred script /workbench/workbench-core.<hash>.js, got ${wbScripts.length}`);
}
if (wbRoot.text.includes('./tokens.css') || wbRoot.text.includes('./app.js')) {
  errors.push('GET /workbench/: must not reference unbundled raw prototype assets');
}

const wbCssPath = resolveFingerprinted('/workbench/workbench-core.css');
const wbCss = await check(wbCssPath || '/workbench/workbench-core.css', 'GET');
if (wbCss.status !== 200 || wbCss.ct !== 'text/css; charset=utf-8' || wbCss.cc !== IMMUTABLE_CC) {
  errors.push(`GET ${wbCssPath}: unexpected response ${wbCss.status} ${wbCss.ct} cc=${wbCss.cc}`);
}
checkSecurityHeaders(wbCss, `GET ${wbCssPath}`, true);

const wbJsPath = resolveFingerprinted('/workbench/workbench-core.js');
const wbJs = await check(wbJsPath || '/workbench/workbench-core.js', 'GET');
if (wbJs.status !== 200 || wbJs.ct !== 'text/javascript; charset=utf-8' || wbJs.cc !== IMMUTABLE_CC) {
  errors.push(`GET ${wbJsPath}: unexpected response ${wbJs.status} ${wbJs.ct} cc=${wbJs.cc}`);
}
checkSecurityHeaders(wbJs, `GET ${wbJsPath}`, true);
const wbJsText = wbJs.text;

const workbenchChunkAliases = [
  '/workbench/chunks/pr-workbench.js',
  '/workbench/chunks/view-agent-ops.js',
  '/workbench/chunks/view-trust-hosted.js',
  '/workbench/chunks/cli-drawer.js',
  '/workbench/chunks/workbench-controls-cmds.js',
  '/workbench/chunks/repo-fixtures-auth-v2.js',
  '/workbench/chunks/repo-fixtures-core-sdk.js'
];
for (const chunk of workbenchChunkAliases) {
  const chunkPath = resolveFingerprinted(chunk);
  if (!chunkPath) {
    errors.push(`missing fingerprinted route for ${chunk}`);
    continue;
  }
  const c = await check(chunkPath, 'GET');
  if (c.status !== 200 || c.ct !== 'text/javascript; charset=utf-8' || c.cc !== IMMUTABLE_CC) {
    errors.push(`GET ${chunkPath}: unexpected response ${c.status} ${c.ct} cc=${c.cc}`);
  }
  checkSecurityHeaders(c, `GET ${chunkPath}`, true);
}

const fingerprintedRefs = new Set([
  ...[...homeHtml.matchAll(/\\/assets\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
  ...[...wbRoot.text.matchAll(/\\/(?:assets|workbench)\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.(?:css|js|svg|jpg)/g)].map(m => m[0]),
  ...[...wbJsText.matchAll(/\\/workbench\\/chunks\\/[a-z0-9-]+\\.[0-9a-f]{16}\\.js/g)].map(m => m[0]),
]);
if (fingerprintedRefs.size === 0) {
  errors.push('expected fingerprinted static asset references in rendered HTML');
}
for (const fpPath of fingerprintedRefs) {
  const fpRes = await check(fpPath, 'GET');
  if (fpRes.status !== 200) {
    errors.push(`GET ${fpPath}: expected 200, got ${fpRes.status}`);
  }
  if (fpRes.cc !== IMMUTABLE_CACHE) {
    errors.push(`GET ${fpPath}: expected cache-control ${IMMUTABLE_CACHE}, got ${fpRes.cc}`);
  }
  checkSecurityHeaders(fpRes, `GET ${fpPath}`, isWorkbenchPath(fpPath));
}

for (const excluded of [
  '/workbench/tokens.css',
  '/workbench/app.js',
  '/workbench/workbench-core.css',
  '/workbench/workbench-core.js',
  ...workbenchChunkAliases
]) {
  const ex = await check(excluded, 'GET');
  if (ex.status !== 404 || ex.xRobotsTag !== 'noindex' || ex.cc !== 'no-store') {
    errors.push(`GET ${excluded}: expected 404 (noindex, no-store), got ${ex.status} xRobotsTag=${ex.xRobotsTag} cc=${ex.cc}`);
  }
  checkSecurityHeaders(ex, `GET ${excluded}`, true);
}

const nfGet = await check('/definitely-not-a-route', 'GET');
if (nfGet.status !== 404) errors.push(`GET 404: expected 404, got ${nfGet.status}`);
if (nfGet.ct !== 'text/html; charset=utf-8') errors.push(`GET 404: expected text/html; charset=utf-8, got ${nfGet.ct}`);
if (nfGet.cc !== NO_STORE) errors.push(`GET 404: expected cache-control ${NO_STORE}, got ${nfGet.cc}`);
checkSecurityHeaders(nfGet, 'GET 404', false);
if (nfGet.xRobotsTag !== 'noindex') errors.push(`GET 404: expected X-Robots-Tag: noindex, got ${nfGet.xRobotsTag}`);
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (/\\{\\{\\w+\\}\\}/.test(nfGet.text)) errors.push('GET 404: unexpanded template placeholder');
if (!nfGet.text.includes('<meta name="robots" content="noindex">')) errors.push('GET 404: missing noindex robots meta tag');
if (nfGet.text.includes('rel="canonical"')) errors.push('GET 404: must not emit rel="canonical"');
if (nfGet.text.includes('og:')) errors.push('GET 404: must not emit og: tags');
if (nfGet.text.includes('twitter:')) errors.push('GET 404: must not emit twitter: tags');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');
if (!nfGet.text.includes('href="/try/"')) errors.push('GET 404: missing link to /try/');
if (!nfGet.text.includes('href="/workbench/"')) errors.push('GET 404: missing link to /workbench/');
if (extractJsonLd(nfGet.text).length !== 0) errors.push('GET 404: must not include JSON-LD script tags');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.cc !== NO_STORE) errors.push(`HEAD 404: expected cache-control ${NO_STORE}, got ${nfHead.cc}`);
checkSecurityHeaders(nfHead, 'HEAD 404', false);
if (nfHead.xRobotsTag !== 'noindex') errors.push(`HEAD 404: expected X-Robots-Tag: noindex, got ${nfHead.xRobotsTag}`);
if (nfHead.bytes.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.bytes.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);
if (direct404.cc !== NO_STORE) errors.push(`GET /404.html: expected cache-control ${NO_STORE}, got ${direct404.cc}`);
checkSecurityHeaders(direct404, 'GET /404.html', false);
if (direct404.xRobotsTag !== 'noindex') errors.push(`GET /404.html: expected X-Robots-Tag: noindex, got ${direct404.xRobotsTag}`);
if (!direct404.text.includes('<meta name="robots" content="noindex">')) errors.push('GET /404.html: missing noindex robots meta tag');
if (direct404.text.includes('rel="canonical"')) errors.push('GET /404.html: must not emit rel="canonical"');
if (direct404.text.includes('og:')) errors.push('GET /404.html: must not emit og: tags');
if (direct404.text.includes('twitter:')) errors.push('GET /404.html: must not emit twitter: tags');
if (/\\{\\{\\w+\\}\\}/.test(direct404.text)) errors.push('GET /404.html: unexpanded template placeholder');
if (extractJsonLd(direct404.text).length !== 0) errors.push('GET /404.html: must not include JSON-LD script tags');

const robots = await check('/robots.txt', 'GET');
if (robots.status !== 200 || robots.ct !== 'text/plain; charset=utf-8') {
  errors.push(`GET /robots.txt: unexpected response ${robots.status} ${robots.ct}`);
}
if (robots.cc !== NO_CACHE) errors.push(`GET /robots.txt: expected cache-control ${NO_CACHE}, got ${robots.cc}`);
checkSecurityHeaders(robots, 'GET /robots.txt');

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.cc !== NO_CACHE) errors.push(`GET /sitemap.xml: expected cache-control ${NO_CACHE}, got ${sitemap.cc}`);
checkSecurityHeaders(sitemap, 'GET /sitemap.xml', false);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');
for (const route of expectedSitemapRoutes) {
  if (!sitemap.text.includes(`<loc>https://ordinality.dev${route}</loc>`)) {
    errors.push(`GET /sitemap.xml: missing expected route https://ordinality.dev${route}`);
  }
}
const sitemapUrls = [...sitemap.text.matchAll(/<url>([\\s\\S]*?)<\\/url>/g)];
if (sitemapUrls.length < 6) {
  errors.push(`GET /sitemap.xml: expected at least 6 <url> entries, got ${sitemapUrls.length}`);
}
for (const [, entry] of sitemapUrls) {
  const lastmod = entry.match(/<lastmod>([^<]+)<\\/lastmod>/);
  if (!lastmod) {
    errors.push(`GET /sitemap.xml: missing <lastmod> in ${entry}`);
  } else if (!ISO_LASTMOD_RE.test(lastmod[1])) {
    errors.push(`GET /sitemap.xml: invalid <lastmod> ${lastmod[1]}`);
  }
}

for (const discoveryPath of ['/llms.txt', '/llms-full.txt']) {
  const dGet = await check(discoveryPath, 'GET');
  if (dGet.status !== 200) errors.push(`GET ${discoveryPath}: expected 200, got ${dGet.status}`);
  if (dGet.ct !== 'text/plain; charset=utf-8') errors.push(`GET ${discoveryPath}: unexpected content-type ${dGet.ct}`);
  if (dGet.cc !== NO_CACHE) errors.push(`GET ${discoveryPath}: expected cache-control ${NO_CACHE}, got ${dGet.cc}`);
  checkSecurityHeaders(dGet, `GET ${discoveryPath}`);
  if (dGet.text.length === 0) errors.push(`GET ${discoveryPath}: expected non-empty body`);
  if (dGet.text.includes('/404.html')) errors.push(`GET ${discoveryPath}: must not include /404.html`);
  if (/\\{\\{\\w+\\}\\}/.test(dGet.text)) errors.push(`GET ${discoveryPath}: unexpanded template placeholder`);

  const dHead = await check(discoveryPath, 'HEAD');
  if (dHead.status !== 200) errors.push(`HEAD ${discoveryPath}: expected 200, got ${dHead.status}`);
  if (dHead.ct !== 'text/plain; charset=utf-8') errors.push(`HEAD ${discoveryPath}: unexpected content-type ${dHead.ct}`);
  if (dHead.cc !== NO_CACHE) errors.push(`HEAD ${discoveryPath}: expected cache-control ${NO_CACHE}, got ${dHead.cc}`);
  checkSecurityHeaders(dHead, `HEAD ${discoveryPath}`);
  if (dHead.text.length !== 0) errors.push(`HEAD ${discoveryPath}: expected empty body, got ${dHead.text.length} bytes`);
}

if (!workerMod.routes || typeof workerMod.routes !== 'object') {
  errors.push('missing packaged routes manifest in site/dist/worker.mjs');
} else {
  const sitemapRoutes = new Set(
    [...sitemap.text.matchAll(/<loc>https:\\/\\/ordinality\\.dev([^<]+)<\\/loc>/g)].map(m => m[1])
  );
  const packagedHtmlRoutes = new Set();
  for (const [route, mime] of Object.entries(workerMod.routes)) {
    if (!mime.startsWith('text/html')) continue;
    const r = await check(route, 'GET');
    if (r.status === 200) {
      packagedHtmlRoutes.add(route);
      if (!sitemapRoutes.has(route)) {
        errors.push(`packaged HTTP 200 HTML route missing from /sitemap.xml: ${route}`);
      }
    }
  }
  for (const route of sitemapRoutes) {
    if (!packagedHtmlRoutes.has(route)) {
      errors.push(`/sitemap.xml route is not a packaged HTTP 200 HTML route: ${route}`);
    }
  }
}

const tryPage = await check('/try/', 'GET');
if (tryPage.text.includes('schema_version')) errors.push('GET /try/: contains legacy schema_version');
if (tryPage.text.includes('"result":')) errors.push('GET /try/: contains legacy top-level "result"');
if (!tryPage.text.includes('"schema": "ordinality.cli.v1"')) errors.push('GET /try/: missing ordinality.cli.v1 initial JSON');

const siteJsPath = resolveFingerprinted('/assets/site.js');
const siteJs = await check(siteJsPath || '/assets/site.js', 'GET');
if (siteJs.status !== 200 || siteJs.cc !== IMMUTABLE_CC) errors.push(`GET ${siteJsPath}: expected 200 immutable, got ${siteJs.status} cc=${siteJs.cc}`);
if (siteJs.text.includes('__TRY_CLI_FIXTURES__')) errors.push(`GET ${siteJsPath}: unexpanded __TRY_CLI_FIXTURES__ placeholder`);
if (siteJs.text.includes('schema_version')) errors.push(`GET ${siteJsPath}: contains legacy schema_version`);
if (!siteJs.text.includes('"ordinality.cli.v1"')) errors.push(`GET ${siteJsPath}: missing injected try-fixtures.generated.json payload`);

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);
if (method405.cc !== NO_STORE) errors.push(`POST /: expected cache-control ${NO_STORE}, got ${method405.cc}`);
checkSecurityHeaders(method405, 'POST /', false);

if (decompressCount !== 0) {
  errors.push(`static assets runtime: expected 0 gzip decompressions total, got ${decompressCount}`);
}

console.log(JSON.stringify({ errors, statusFaq }));
"""
    probe_proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            node_probe,
            str(worker_path),
            str(site_dir / "social.jpg"),
            str(site_dir / "assets_shim.mjs"),
            str(public_dir),
        ],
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


def audit_try_fixtures(site_dir: Path) -> list[str]:
    """Verify generated /try/ CLI fixtures cover all 23 buttons and use ordinality.cli.v1."""
    errors: list[str] = []
    try_html_path = site_dir / "try.html"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not try_html_path.is_file():
        return ["missing site/try.html"]
    if not fixtures_path.is_file():
        return ["missing site/try-fixtures.generated.json"]

    try_html = try_html_path.read_text(encoding="utf-8")
    button_cmds = re.findall(r'data-cmd="([^"]+)"', try_html)
    if not button_cmds:
        return ["site/try.html: no data-cmd buttons found"]

    try:
        fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(fixtures, dict):
        return ["site/try-fixtures.generated.json: top-level value must be a JSON object"]

    expected_keys = set(button_cmds)
    actual_keys = set(fixtures.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    if missing:
        errors.append(f"site/try-fixtures.generated.json: missing button keys {missing}")
    if extra:
        errors.append(f"site/try-fixtures.generated.json: unexpected extra keys {extra}")

    non_json_cmds = {"agent", "restore", "proof-warrant", "proof-protect"}

    def _has_forbidden_key(obj: Any, forbidden: str) -> bool:
        if isinstance(obj, dict):
            if forbidden in obj:
                return True
            return any(_has_forbidden_key(v, forbidden) for v in obj.values())
        if isinstance(obj, list):
            return any(_has_forbidden_key(v, forbidden) for v in obj)
        return False

    for key in button_cmds:
        entry = fixtures.get(key)
        if not isinstance(entry, dict):
            continue
        for req_field in ("status", "diff", "json_pill"):
            if not isinstance(entry.get(req_field), str) or not entry[req_field].strip():
                errors.append(f"site/try-fixtures.generated.json[{key!r}]: missing non-empty {req_field}")
        payload = entry.get("json")
        if key in non_json_cmds:
            if payload is not None:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command must have json: null"
                )
            if "ok: true" in str(entry.get("json_pill", "")).lower():
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command must not show 'ok: true' pill"
                )
            if not isinstance(entry.get("json_text"), str) or not entry["json_text"].strip():
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: non-JSON command missing json_text"
                )
        else:
            if not isinstance(payload, dict):
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected JSON envelope object"
                )
                continue
            expected_env_keys = {"schema", "command", "ok", "data"}
            if set(payload.keys()) != expected_env_keys:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected envelope keys "
                    f"{sorted(expected_env_keys)}, got {sorted(payload.keys())}"
                )
            if payload.get("schema") != "ordinality.cli.v1":
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected schema 'ordinality.cli.v1', "
                    f"got {payload.get('schema')!r}"
                )
            if payload.get("ok") is not True:
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected ok: true"
                )
            if not isinstance(payload.get("data"), dict):
                errors.append(
                    f"site/try-fixtures.generated.json[{key!r}]: expected data object"
                )
            for forbidden in ("schema_version", "result"):
                if _has_forbidden_key(payload, forbidden):
                    errors.append(
                        f"site/try-fixtures.generated.json[{key!r}]: contains forbidden key {forbidden!r}"
                    )

    if '"schema_version"' in try_html or '"result"' in try_html:
        errors.append("site/try.html: contains drifted 'schema_version' or 'result' JSON keys")

    return errors


def audit_cli_contract(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Run the shared static CLI and JSON contract verifier against site/."""
    report: dict[str, Any] | None = None
    try:
        from scripts.cli_contract_audit import audit_directory

        report = audit_directory(site_dir, repo_root=repo_root, rel_prefix="site/")
    except ModuleNotFoundError:
        verifier = repo_root / "scripts" / "cli_contract_audit.py"
        if not verifier.is_file():
            return [f"missing shared verifier: {verifier}"]
        proc = subprocess.run(
            [
                sys.executable,
                str(verifier),
                "--scope",
                "site",
                "--site-dir",
                str(site_dir),
                "--repo-root",
                str(repo_root),
                "--json",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            detail = (proc.stderr or proc.stdout).strip()
            return [f"cli_contract_audit failed (exit {proc.returncode}): {exc} {detail}"]
        report = payload.get("targets", {}).get("site", payload)

    errors: list[str] = []
    for err in report.get("errors", []):
        errors.append(f"{err['file']}:{err['line']}: {err['error']}")
    return errors


def audit_copy_and_snippets(site_dir: Path) -> list[str]:
    errors: list[str] = []
    try_path = site_dir / "try.html"
    docs_path = site_dir / "docs.html"
    js_path = site_dir / "site.js"
    for path in (try_path, docs_path, js_path):
        if not path.is_file():
            return [f"missing site/{path.name}"]

    try_html = try_path.read_text(encoding="utf-8")
    docs_html = docs_path.read_text(encoding="utf-8")
    js_text = js_path.read_text(encoding="utf-8")

    build_match = re.search(r'<section[^>]*\bid="build"[^>]*>.*?</section>', try_html, flags=re.DOTALL)
    if not build_match or "system-picker" not in build_match.group(0):
        errors.append("site/try.html: #build missing .system-picker control")

    snippet_re = re.compile(
        r'<div[^>]*class="[^"]*\bsnippet\b[^"]*"[^>]*>.*?<pre><code[^>]*>(.*?)</code></pre>',
        flags=re.DOTALL,
    )
    for idx, raw_code in enumerate(snippet_re.findall(try_html), start=1):
        code = html_lib.unescape(raw_code)
        if "<tag>" in code or "<target>" in code:
            errors.append(f"site/try.html: snippet #{idx} contains unquoted <tag>/<target> placeholder")
        if "scripts/install-ord.sh" in code and "scripts/install-ord.ps1" in code:
            errors.append(f"site/try.html: snippet #{idx} mixes POSIX and PowerShell installer commands")
        if re.search(r"\bdocker\s+run\b[^\n]*-it\b", code) and len(re.findall(r"\bdocker\s+run\b", code)) > 1:
            errors.append(f"site/try.html: snippet #{idx} bundles interactive docker run -it with other docker commands")
        if re.search(r"scripts/(install-ord|m5-demo-contract)\.", code) and "git clone" not in code:
            errors.append(f"site/try.html: snippet #{idx} invokes repository script without git clone")

    for section_id, posix_var, ps_var in (
        ("quickstart", "DEMO", "$Demo"),
        ("verify", "CHECK", "$Check"),
    ):
        sec_match = re.search(rf'<section[^>]*\bid="{section_id}"[^>]*>.*?</section>', try_html, flags=re.DOTALL)
        if not sec_match:
            errors.append(f"site/try.html: missing #{section_id} section")
            continue
        sec_snippets = [html_lib.unescape(c) for c in snippet_re.findall(sec_match.group(0))]
        if len(sec_snippets) != 3:
            errors.append(f"site/try.html: #{section_id} expected 3 platform snippets, found {len(sec_snippets)}")
            continue
        for code in sec_snippets:
            if "mktemp -d" in code:
                if f'echo "${posix_var}"' not in code:
                    errors.append(f'site/try.html: #{section_id} POSIX snippet missing echo "${posix_var}"')
                if f"trap 'rm -rf \"${posix_var}\"' EXIT" not in code:
                    errors.append(f"site/try.html: #{section_id} POSIX snippet missing EXIT cleanup trap")
            elif "Join-Path $env:TEMP" in code:
                if f"Write-Output {ps_var}" not in code:
                    errors.append(f"site/try.html: #{section_id} Windows snippet missing Write-Output {ps_var}")
                if not re.search(rf"finally\s*\{{[^}}]*Remove-Item[^}}]*{re.escape(ps_var)}", code, flags=re.DOTALL):
                    errors.append(f"site/try.html: #{section_id} Windows snippet missing Remove-Item cleanup in finally")

    for target_id in ("example", "cmd-diff-output", "cmd-json-output"):
        if not re.search(rf'class="(?:[^"]*\s)?copy(?:\s[^"]*)?"[^>]*data-copy-target="{target_id}"', try_html):
            errors.append(f'site/try.html: missing .copy button targeting #{target_id}')

    fig_re = re.compile(r'<figure[^>]*class="[^"]*\breference-example\b[^"]*"[^>]*>(.*?)</figure>', flags=re.DOTALL)
    for idx, fig_body in enumerate(fig_re.findall(docs_html), start=1):
        if "<code" not in fig_body:
            continue
        if not re.search(r'class="(?:[^"]*\s)?copy(?:\s[^"]*)?"', fig_body):
            errors.append(f"site/docs.html: .reference-example code block #{idx} missing .copy button")
        if 'role="status"' not in fig_body:
            errors.append(f'site/docs.html: .reference-example code block #{idx} missing role="status" element')

    if "dataset.system.split(',')" not in js_text and 'dataset.system.split(",")' not in js_text:
        errors.append("site/site.js: selectSystem does not support comma-separated data-system values")
    if "copyTarget" not in js_text:
        errors.append("site/site.js: clipboard controller missing data-copy-target support")

    return errors


def audit_control_states_completeness(site_dir: Path) -> list[str]:
    prototype_dir = site_dir.parent / "docs" / "prototypes"
    if str(prototype_dir) not in sys.path:
        sys.path.insert(0, str(prototype_dir))
    from prototype_control_states_audit import audit_control_states  # type: ignore[import-not-found]

    report = audit_control_states(prototype_dir=prototype_dir, site_dir=site_dir)
    return list(report["errors"])


def audit_control_border_contrast_check(site_dir: Path) -> list[str]:
    prototype_dir = site_dir.parent / "docs" / "prototypes"
    tokens_path = prototype_dir / "tokens.css"
    site_css_path = site_dir / "site.css"
    if not tokens_path.exists():
        return [f"control border contrast check: missing {tokens_path}"]
    if not site_css_path.exists():
        return [f"control border contrast check: missing {site_css_path}"]
    if str(prototype_dir) not in sys.path:
        sys.path.insert(0, str(prototype_dir))
    from prototype_border_contrast_audit import audit_control_border_contrast  # type: ignore[import-not-found]

    return audit_control_border_contrast(
        tokens_path.read_text(encoding="utf-8"),
        {"site/site.css": site_css_path.read_text(encoding="utf-8")},
        required_selectors=(".history-item",),
    )


def _glob_matches(path: str, pattern: str) -> bool:
    """Match a POSIX repo path against a glob pattern supporting **, *, and ?."""
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.match("".join(parts), path) is not None


def _extract_js_object(text: str, key_pattern: str) -> str | None:
    """Return the brace-balanced JS object literal following key_pattern."""
    match = re.search(key_pattern + r"\s*\{", text)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    quote: str | None = None
    escaped = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return None


def _extract_scope_globs(cmd: str) -> list[str]:
    globs: list[str] = []
    for match in re.finditer(r"""--scope\s+(?:"([^"]+)"|'([^']+)'|(\S+))""", cmd):
        val = match.group(1) or match.group(2) or match.group(3)
        if val:
            globs.append(val)
    return globs


class _TryCommandsParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.examples: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "button":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        cmd = attr_map.get("data-cmd", "").strip()
        example = attr_map.get("data-example", "").strip()
        if cmd and example:
            self.examples[cmd] = example


def audit_cli_fixtures_and_scopes(site_dir: Path) -> list[str]:
    errors: list[str] = []
    js_path = site_dir / "site.js"
    try_path = site_dir / "try.html"
    workflow_path = site_dir / "workflow.html"
    fixtures_path = site_dir / "try-fixtures.generated.json"

    for name, path in (
        ("site.js", js_path),
        ("try.html", try_path),
        ("workflow.html", workflow_path),
        ("try-fixtures.generated.json", fixtures_path),
    ):
        if not path.is_file():
            errors.append(f"missing site/{name}")
    if errors:
        return errors

    js_text = js_path.read_text(encoding="utf-8")
    try_text = try_path.read_text(encoding="utf-8")
    workflow_text = workflow_path.read_text(encoding="utf-8")

    # 1. Check generated CLI fixture entries in site/try-fixtures.generated.json.
    try:
        fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(fixtures, dict):
        return ["site/try-fixtures.generated.json: top-level value must be a JSON object"]

    warrant_entry = fixtures.get("proof-warrant")
    if not isinstance(warrant_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'proof-warrant' fixture")
    else:
        warrant_text = str(warrant_entry.get("diff", ""))
        if re.search(r"(?:^|[\s'\"])--allow(?=$|[\s'\"=])", warrant_text):
            errors.append("site/try-fixtures.generated.json: proof-warrant fixture uses nonexistent --allow flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", warrant_text):
            errors.append(
                "site/try-fixtures.generated.json: proof-warrant fixture uses nonexistent --out flag (use -o/--output)"
            )
        for required_flag in ("--run", "--latest", "--output"):
            if required_flag not in warrant_text:
                errors.append(f"site/try-fixtures.generated.json: proof-warrant fixture missing {required_flag}")

    protect_entry = fixtures.get("proof-protect")
    if not isinstance(protect_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'proof-protect' fixture")
    else:
        protect_text = str(protect_entry.get("diff", ""))
        if re.search(r"(?:^|[\s'\"])--bundle(?=$|[\s'\"=])", protect_text):
            errors.append("site/try-fixtures.generated.json: proof-protect fixture uses nonexistent --bundle flag")
        if re.search(r"(?:^|[\s'\"])--out(?=$|[\s'\"=])", protect_text):
            errors.append(
                "site/try-fixtures.generated.json: proof-protect fixture uses nonexistent --out flag (use -o/--output)"
            )
        for required_flag in ("--descriptor", "--reconciliation", "--evaluation-time", "--output"):
            if required_flag not in protect_text:
                errors.append(f"site/try-fixtures.generated.json: proof-protect fixture missing {required_flag}")
        if not re.search(r"<proof>", protect_text, re.IGNORECASE):
            errors.append("site/try-fixtures.generated.json: proof-protect fixture missing positional <PROOF> argument")

    restore_entry = fixtures.get("restore")
    if not isinstance(restore_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'restore' fixture")
    else:
        restore_text = str(restore_entry.get("diff", ""))
        if re.search(r"""default(?:_source)?[\s:=]+[`'"]?HEAD[`'"]?""", restore_text):
            errors.append("site/try-fixtures.generated.json: restore fixture sets default to 'HEAD' instead of '@-'")
        if "@-" not in restore_text:
            errors.append("site/try-fixtures.generated.json: restore fixture missing '@-' default revision")
        if re.search(r"(?<!\[)<path>\.\.\.", restore_text, re.IGNORECASE):
            errors.append(
                "site/try-fixtures.generated.json: restore fixture marks <path>... required instead of optional [<PATH>...]"
            )
        elif not re.search(r"\[(?:<path>|paths)\]\.\.\.", restore_text, re.IGNORECASE):
            errors.append("site/try-fixtures.generated.json: restore fixture missing optional [PATHS]... argument")

    # 2. Check /try/ agent scope consistency between site/try.html and generated agent-show fixture.
    touched_paths: list[str] = []
    agent_show_entry = fixtures.get("agent-show")
    if not isinstance(agent_show_entry, dict):
        errors.append("site/try-fixtures.generated.json: missing 'agent-show' fixture")
    else:
        show_data = (agent_show_entry.get("json") or {}).get("data") if isinstance(agent_show_entry.get("json"), dict) else {}
        if isinstance(show_data, dict):
            raw_changed = show_data.get("changed_paths")
            if isinstance(raw_changed, list):
                touched_paths = [str(p) for p in raw_changed if isinstance(p, str)]
            raw_scopes = show_data.get("scope")
            show_scopes = [str(s) for s in raw_scopes if isinstance(s, str)] if isinstance(raw_scopes, list) else []
        else:
            show_scopes = []
        if not touched_paths:
            errors.append("site/try-fixtures.generated.json: agent-show fixture missing changed_paths")
        for path in touched_paths:
            if show_scopes and not any(_glob_matches(path, glob) for glob in show_scopes):
                errors.append(
                    f"site/try-fixtures.generated.json: agent-show fixture scope {show_scopes} does not match touched path {path!r}"
                )
        diff_scope_match = re.search(r"scope:\s*([^\s),'\"]+)", str(agent_show_entry.get("diff", "")))
        if not diff_scope_match:
            errors.append("site/try-fixtures.generated.json: agent-show fixture diff missing scope glob")
        else:
            diff_glob = diff_scope_match.group(1)
            for path in touched_paths:
                if not _glob_matches(path, diff_glob):
                    errors.append(
                        f"site/try-fixtures.generated.json: agent-show fixture diff scope {diff_glob!r} does not match touched path {path!r}"
                    )
    try_parser = _TryCommandsParser()
    try_parser.feed(try_text)
    try_parser.close()
    agent_example = try_parser.examples.get("agent", "")
    if not agent_example:
        errors.append('site/try.html: missing data-cmd="agent" data-example')
    else:
        example_scopes = _extract_scope_globs(agent_example)
        if not example_scopes:
            errors.append('site/try.html: data-cmd="agent" example missing --scope')
        else:
            for path in touched_paths or ["charts/Sales.tsx"]:
                if not any(_glob_matches(path, glob) for glob in example_scopes):
                    errors.append(
                        f"site/try.html: agent example --scope {example_scopes} does not match captured path {path!r}"
                    )

    # 3. Check /how-it-works/ workflow Step 2 scope and proof provenance in site/site.js.
    wf_agent_cmds = [
        m.group(1) or m.group(2)
        for m in re.finditer(r"""cmd\s*:\s*(?:'([^']*ord\s+agent[^']*)'|"([^"]*ord\s+agent[^"]*)")""", js_text)
    ]
    if not wf_agent_cmds:
        errors.append("site/site.js: workflow steps missing 'ord agent' command")
    else:
        for cmd in wf_agent_cmds:
            wf_scopes = _extract_scope_globs(cmd)
            if not wf_scopes:
                errors.append(f"site/site.js: workflow agent command missing --scope ({cmd!r})")
            elif not any(_glob_matches("charts/Sales.tsx", glob) for glob in wf_scopes):
                errors.append(
                    f"site/site.js: workflow agent command --scope {wf_scopes} does not match charts/Sales.tsx"
                )

    wf_section = _extract_js_object(js_text, r"if\s*\(\s*byId\(['\"]workflow-sandbox['\"]\)\s*\)")
    if wf_section is not None:
        if "ord proof warrant" not in wf_section:
            errors.append("site/site.js: workflow sandbox missing 'ord proof warrant' provenance documentation")
        if "ord proof create" not in wf_section:
            errors.append("site/site.js: workflow sandbox missing 'ord proof create' provenance documentation")

    # 4. Reject unconfirmed `ord undo --run` invocations in site/site.js and site/workflow.html.
    for filename, source_text in (("site.js", js_text), ("workflow.html", workflow_text)):
        for match in re.finditer(r"ord\s+undo\s+--run\b[^\n'\"`<)#]*", source_text):
            invocation = match.group(0).strip()
            has_dry_run = re.search(r"(?:^|\s)--dry-run(?=$|\s)", invocation) is not None
            has_yes = re.search(r"(?:^|\s)--yes(?=$|\s)", invocation) is not None
            if not (has_dry_run or has_yes):
                errors.append(
                    f"site/{filename}: unconfirmed 'ord undo --run' invocation missing --dry-run or --yes ({invocation!r})"
                )

    return errors


class _CliSandboxParityParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.buttons: dict[str, dict[str, str]] = {}
        self.initial_json_parts: list[str] = []
        self._in_json_output = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "button" and "data-cmd" in attr_map:
            cmd = attr_map["data-cmd"].strip()
            if cmd:
                self.buttons[cmd] = {
                    "example": attr_map.get("data-example", ""),
                    "note": attr_map.get("data-note", ""),
                }
        elif tag == "code" and attr_map.get("id", "").strip() == "cmd-json-output":
            self._in_json_output = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "code" and self._in_json_output:
            self._in_json_output = False

    def handle_data(self, data: str) -> None:
        if self._in_json_output:
            self.initial_json_parts.append(data)


def _load_try_fixtures(site_dir: Path) -> tuple[dict[str, Any] | None, list[str]]:
    """Load generated `/try/` CLI fixtures and verify site/site.js injection placeholder."""
    site_js_path = site_dir / "site.js"
    fixtures_path = site_dir / "try-fixtures.generated.json"
    if not site_js_path.is_file():
        return None, ["missing site/site.js"]
    if not fixtures_path.is_file():
        return None, ["missing site/try-fixtures.generated.json"]
    if "/*__TRY_CLI_FIXTURES__*/" not in site_js_path.read_text(encoding="utf-8"):
        return None, ["site/site.js: missing /*__TRY_CLI_FIXTURES__*/ build-time injection marker"]
    try:
        parsed = json.loads(fixtures_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, [f"site/try-fixtures.generated.json: invalid JSON ({exc})"]
    if not isinstance(parsed, dict):
        return None, ["site/try-fixtures.generated.json: top-level value must be an object"]
    return parsed, []


def _extract_rust_brace_block(text: str, start_idx: int) -> str | None:
    """Return the content inside the balanced `{ ... }` starting at `start_idx`."""
    if start_idx >= len(text) or text[start_idx] != "{":
        return None
    depth = 0
    for pos in range(start_idx, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx + 1 : pos]
    return None


def _parse_clap_struct_flags(
    rust_file: Path, struct_name: str, fixture_name: str
) -> tuple[set[str], list[str]]:
    """Extract allowed CLI long/short flags from a clap Args struct or manual `impl clap::Args`."""
    if not rust_file.is_file():
        return set(), [f"{rust_file}: missing Rust CLI source for fixture '{fixture_name}'"]
    text = rust_file.read_text(encoding="utf-8")
    match = re.search(rf"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+{re.escape(struct_name)}\s*\{{", text)
    if not match:
        return set(), [
            f"{rust_file}: could not find `struct {struct_name}` for fixture '{fixture_name}'"
        ]
    body = _extract_rust_brace_block(text, match.end() - 1)
    if body is None:
        return set(), [
            f"{rust_file}: unterminated `struct {struct_name}` for fixture '{fixture_name}'"
        ]

    flags: set[str] = {"--help", "-h"}
    pending_arg_attrs: list[str] = []
    in_arg_attr = False
    arg_buf: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if in_arg_attr:
            if line.endswith(")]"):
                arg_buf.append(line[:-2])
                pending_arg_attrs.append(" ".join(arg_buf))
                arg_buf = []
                in_arg_attr = False
            else:
                arg_buf.append(line)
            continue
        arg_match = re.match(r"#\[arg\((.*)\)\]$", line)
        if arg_match:
            pending_arg_attrs.append(arg_match.group(1))
            continue
        if line.startswith("#[arg("):
            in_arg_attr = True
            arg_buf = [line[len("#[arg("):]]
            continue
        field_match = re.match(r"(?:pub(?:\([^)]*\))?\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:", line)
        if field_match:
            field_name = field_match.group(1)
            combined = ", ".join(pending_arg_attrs)
            pending_arg_attrs = []
            if combined:
                explicit_long = re.search(r'\blong\s*=\s*"([^"]+)"', combined)
                if explicit_long:
                    flags.add(f"--{explicit_long.group(1)}")
                elif re.search(r"\blong\b", combined):
                    flags.add(f"--{field_name.replace('_', '-')}")
                explicit_short = re.search(r"\bshort\s*=\s*'([^'])'", combined)
                if explicit_short:
                    flags.add(f"-{explicit_short.group(1)}")
                elif re.search(r"\bshort\b", combined):
                    flags.add(f"-{field_name[0]}")

    if len(flags) <= 2:
        candidate_texts = [text]
        sibling_cli_args = (
            rust_file.parent / "cli_args.rs"
            if rust_file.name == "mod.rs"
            else rust_file.parent / rust_file.stem / "cli_args.rs"
        )
        if sibling_cli_args.is_file():
            candidate_texts.append(sibling_cli_args.read_text(encoding="utf-8"))
        impl_re = re.compile(rf"\bimpl\s+(?:clap::)?Args\s+for\s+{re.escape(struct_name)}\s*\{{")
        for cand_text in candidate_texts:
            impl_match = impl_re.search(cand_text)
            if not impl_match:
                continue
            impl_body = _extract_rust_brace_block(cand_text, impl_match.end() - 1) or ""
            for lm in re.finditer(r'\.long\s*\(\s*"([^"]+)"\s*\)', impl_body):
                flags.add(f"--{lm.group(1)}")
            for am in re.finditer(r'\.(?:visible_)?alias\s*\(\s*"([^"]+)"\s*\)', impl_body):
                alias = am.group(1)
                flags.add(alias if alias.startswith("-") else f"--{alias}")
            for sm in re.finditer(r"\.short\s*\(\s*'([^'])'\s*\)", impl_body):
                flags.add(f"-{sm.group(1)}")
            for sam in re.finditer(r"\.(?:visible_)?short_alias\s*\(\s*'([^'])'\s*\)", impl_body):
                flags.add(f"-{sam.group(1)}")
            if len(flags) > 2:
                break

    if len(flags) <= 2:
        return set(), [
            f"{rust_file}: failed to parse clap flags from `{struct_name}` for fixture '{fixture_name}'"
        ]
    return flags, []


_VALID_PARKED_REF_RE = re.compile(
    r"^refs/ord/parked/(?:<branch>/<n>|[A-Za-z0-9._%-]+/[0-9]+)$"
)
_ORD_REF_TOKEN_RE = re.compile(r"refs/ord/[^\s'\",)\]]+")
_LONG_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])--[a-z][a-z0-9-]*\b")
_SITE_JS_PROOF_CODE_RE = re.compile(r"""\bcode:\s*(?:"([^"]+)"|'([^']+)')""")


def _extract_json_object_fields(
    rust_block: str,
    receiver: str = "obj",
    *,
    include_helper_calls: bool = False,
) -> set[str]:
    """Extract top-level JSON field names written on a specific JsonObject receiver."""
    fields = set(
        re.findall(
            rf"\b{re.escape(receiver)}\.field_[a-z0-9_]+\(\s*\"([^\"]+)\"",
            rust_block,
        )
    )
    if include_helper_calls:
        fields.update(
            re.findall(
                rf"\bwrite_[a-z0-9_]+_field\(\s*{re.escape(receiver)}\s*,\s*\"([^\"]+)\"",
                rust_block,
            )
        )
    return fields


def _extract_rust_emitter_fields(
    repo_root: Path,
    fixture_name: str,
    sources: tuple[tuple[str, str, str, bool, bool], ...],
) -> tuple[set[str], list[str]]:
    """Parse allowed top-level JSON `data` fields from Rust emitter functions.

    Each source tuple is `(rel_path, start_pattern, receiver, include_helpers, match_all)`.
    """
    fields: set[str] = set()
    errors: list[str] = []
    for rel_path, start_pattern, receiver, include_helpers, match_all in sources:
        rust_path = repo_root / rel_path
        if not rust_path.is_file():
            errors.append(f"{rust_path}: missing Rust CLI JSON emitter source for fixture '{fixture_name}'")
            continue
        text = rust_path.read_text(encoding="utf-8")
        matches = list(re.finditer(start_pattern, text))
        if not matches:
            errors.append(
                f"{rust_path}: could not locate JSON emitter block for fixture '{fixture_name}'"
            )
            continue
        selected = matches if match_all else matches[:1]
        extracted_here: set[str] = set()
        for match in selected:
            body = _extract_rust_brace_block(text, match.end() - 1)
            if body is None:
                errors.append(
                    f"{rust_path}: unterminated JSON emitter block for fixture '{fixture_name}'"
                )
                continue
            extracted_here.update(
                _extract_json_object_fields(
                    body,
                    receiver=receiver,
                    include_helper_calls=include_helpers,
                )
            )
        if not extracted_here:
            errors.append(
                f"{rust_path}: extracted zero JSON fields for fixture '{fixture_name}'"
            )
        fields.update(extracted_here)
    return fields, errors


_FIXTURE_RUST_FIELD_SPECS: dict[str, tuple[tuple[str, str, str, bool, bool], ...]] = {
    "init": (
        (
            "crates/pqvcs-cli-mutate/src/commands/init.rs",
            r'json::success_stream\(\s*"init"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "init-no-git": (
        (
            "crates/pqvcs-cli-mutate/src/commands/init.rs",
            r'json::success_stream\(\s*"init"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "status": (
        (
            "crates/pqvcs-cli-inspect/src/commands/status/status_json.rs",
            r"fn\s+write_status_data\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "save": (
        (
            "crates/pqvcs-cli-proof/src/commands/save/format.rs",
            r"fn\s+format_save_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "restore": (
        (
            "crates/pqvcs-cli-mutate/src/commands/restore.rs",
            r'json::success_stream\(\s*"restore"[^{]*\{',
            "obj",
            False,
            True,
        ),
        (
            "crates/pqvcs-cli-engine/src/commands/dry_run.rs",
            r"fn\s+write_wc_diff_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "log": (
        (
            "crates/pqvcs-cli-inspect/src/commands/log/json_output.rs",
            r"fn\s+render_revisions_json\b[^{]*\{",
            "data",
            False,
            False,
        ),
    ),
    "who": (
        (
            "crates/pqvcs-cli-inspect/src/commands/who.rs",
            r"fn\s+path_report_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "verify": (
        (
            "crates/pqvcs-cli-inspect/src/commands/verify_output.rs",
            r"fn\s+write_summary_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "agent-list": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent list"[^{]*\{',
            "obj",
            False,
            False,
        ),
    ),
    "agent-show": (
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r'json::print_success_stream\(\s*ctx\s*,\s*"agent show"[^{]*\{',
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent.rs",
            r"fn\s+write_run_summary_fields\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/metadata.rs",
            r"fn\s+write_metadata_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-engine/src/commands/agent_scope.rs",
            r"fn\s+write_scope_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
        (
            "crates/pqvcs-cli-agent/src/commands/agent/checkpoint.rs",
            r"fn\s+write_checkpoints_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "undo": (
        (
            "crates/pqvcs-cli-engine/src/commands/undo_engine.rs",
            r"fn\s+render_plan_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "resolve": (
        (
            "crates/pqvcs-cli-mutate/src/commands/resolve/json_output.rs",
            r"fn\s+format_list_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-warrant": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_warrant_created\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-create": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_create_accepted\b[\s\S]*?let\s+write_fields\s*=\s*\|obj[^|]*\|\s*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-verify": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_output/mod.rs",
            r"fn\s+format_verify_accepted_styled\b[\s\S]*?let\s+write_fields\s*=\s*\|obj[^|]*\|\s*\{",
            "obj",
            False,
            False,
        ),
    ),
    "proof-show": (
        (
            "crates/pqvcs-cli-proof/src/commands/proof_show.rs",
            r"fn\s+write_projection_json\b[^{]*\{",
            "w",
            True,
            False,
        ),
    ),
    "git-colocate": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+format_colocate_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "git-sync": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+format_sync_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
    "git-mapping": (
        (
            "crates/pqvcs-cli-mutate/src/commands/git/json_output.rs",
            r"fn\s+print_mapping_json\b[^{]*\{",
            "obj",
            False,
            False,
        ),
    ),
}


def audit_cli_sandbox_parity(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Validate site/try.html and generated /try/ fixtures against Rust CLI source files."""
    errors: list[str] = []
    try_path = site_dir / "try.html"
    if not try_path.is_file():
        return ["missing site/try.html"]

    # 1. Parse Rust CLI source metadata.
    json_rs = repo_root / "crates/pqvcs-cli-runtime/src/json.rs"
    expected_schema: str | None = None
    if not json_rs.is_file():
        errors.append(f"{json_rs}: missing Rust CLI JSON runtime source")
    else:
        schema_match = re.search(
            r'pub\s+const\s+SCHEMA\s*:\s*&str\s*=\s*"([^"]+)"\s*;',
            json_rs.read_text(encoding="utf-8"),
        )
        if not schema_match:
            errors.append(f"{json_rs}: could not parse `pub const SCHEMA`")
        else:
            expected_schema = schema_match.group(1)

    metadata_rs = repo_root / "crates/pqvcs-cli/src/cli/metadata.rs"
    non_json_cmds: set[str] = set()
    if not metadata_rs.is_file():
        errors.append(f"{metadata_rs}: missing Rust CLI metadata source")
    else:
        meta_text = metadata_rs.read_text(encoding="utf-8")
        supports_match = re.search(r"fn\s+supports_json\s*\([^)]*\)\s*->\s*bool\s*\{", meta_text)
        if not supports_match:
            errors.append(f"{metadata_rs}: could not parse `fn supports_json`")
        else:
            supports_body = _extract_rust_brace_block(meta_text, supports_match.end() - 1) or ""
            if re.search(r"Command::Agent\([^)]*\)\s+if\s+[^=]*subcommand\.is_none\(\)\s*=>\s*false", supports_body):
                non_json_cmds.add("agent")
            if not non_json_cmds:
                errors.append(
                    f"{metadata_rs}: could not detect non-JSON commands in `supports_json`"
                )

    global_flags, global_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli/src/cli.rs",
        "GlobalArgs",
        "global",
    )
    errors.extend(global_errs)

    warrant_flags, warrant_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli-proof/src/commands/proof_create.rs",
        "ProofWarrantArgs",
        "proof-warrant",
    )
    errors.extend(warrant_errs)

    protect_flags, protect_errs = _parse_clap_struct_flags(
        repo_root / "crates/pqvcs-cli-proof/src/commands/proof_protect.rs",
        "ProofProtectArgs",
        "proof-protect",
    )
    errors.extend(protect_errs)

    restore_rs = repo_root / "crates/pqvcs-cli-mutate/src/commands/restore.rs"
    restore_flags, restore_errs = _parse_clap_struct_flags(
        restore_rs, "RestoreArgs", "restore"
    )
    errors.extend(restore_errs)
    restore_default: str | None = None
    if restore_rs.is_file():
        restore_text = restore_rs.read_text(encoding="utf-8")
        default_match = re.search(r"default\s+`([^`]+)`", restore_text)
        if not default_match:
            errors.append(
                f"{restore_rs}: could not parse default `--from` revision in `RestoreArgs` for fixture 'restore'"
            )
        else:
            restore_default = default_match.group(1)

    config_rs = repo_root / "crates/pqvcs-cli-inspect/src/commands/config.rs"
    config_dir = repo_root / "crates/pqvcs-cli-inspect/src/commands/config"
    config_sources: list[Path] = []
    if config_rs.is_file():
        config_sources.append(config_rs)
    if config_dir.is_dir():
        config_sources.extend(sorted(p for p in config_dir.rglob("*.rs") if p.is_file()))
    valid_config_keys: set[str] = set()
    if not config_sources:
        errors.append(f"{config_rs}: missing Rust CLI config source for fixture 'config'")
    else:
        as_str_source: Path | None = None
        as_str_body: str | None = None
        as_str_re = re.compile(r"fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{")
        for src_path in config_sources:
            src_text = src_path.read_text(encoding="utf-8")
            for impl_match in re.finditer(r"impl\s+ConfigKey\s*\{", src_text):
                impl_body = _extract_rust_brace_block(src_text, impl_match.end() - 1) or ""
                as_str_match = as_str_re.search(impl_body)
                if as_str_match:
                    as_str_source = src_path
                    as_str_body = _extract_rust_brace_block(impl_body, as_str_match.end() - 1) or ""
                    break
            if as_str_body is not None:
                break
        if as_str_body is None:
            for src_path in config_sources:
                src_text = src_path.read_text(encoding="utf-8")
                as_str_match = as_str_re.search(src_text)
                if as_str_match:
                    as_str_source = src_path
                    as_str_body = _extract_rust_brace_block(src_text, as_str_match.end() - 1) or ""
                    break
        if as_str_body is None:
            errors.append(f"{config_rs}: could not parse `ConfigKey::as_str` for fixture 'config'")
        else:
            valid_config_keys = set(re.findall(r'Self::\w+\s*=>\s*"([^"]+)"', as_str_body))
            if not valid_config_keys:
                errors.append(f"{as_str_source}: extracted zero config keys from `ConfigKey::as_str`")

    refusal_rs = repo_root / "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs"
    valid_refusal_codes: set[str] = set()
    if not refusal_rs.is_file():
        errors.append(f"{refusal_rs}: missing Rust proof refusal source for site/site.js")
    else:
        refusal_text = refusal_rs.read_text(encoding="utf-8")
        refusal_match = re.search(
            r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{",
            refusal_text,
        )
        if not refusal_match:
            errors.append(f"{refusal_rs}: could not parse `RefusalCode::as_str` for site/site.js")
        else:
            refusal_body = _extract_rust_brace_block(refusal_text, refusal_match.end() - 1) or ""
            valid_refusal_codes = set(re.findall(r'Self::\w+\s*=>\s*"([^"]+)"', refusal_body))
            if not valid_refusal_codes:
                errors.append(f"{refusal_rs}: extracted zero refusal codes from `RefusalCode::as_str`")

    expected_fixture_fields: dict[str, set[str]] = {}
    for fx_name, fx_sources in _FIXTURE_RUST_FIELD_SPECS.items():
        fx_fields, fx_errs = _extract_rust_emitter_fields(repo_root, fx_name, fx_sources)
        errors.extend(fx_errs)
        if fx_fields:
            expected_fixture_fields[fx_name] = fx_fields

    version_rs = repo_root / "crates/pqvcs-cli-inspect/src/commands/version.rs"
    expected_version_fields: set[str] = set()
    if not version_rs.is_file():
        errors.append(f"{version_rs}: missing Rust CLI version source for fixture 'version'")
    else:
        version_text = version_rs.read_text(encoding="utf-8")
        version_fn = re.search(r"pub\s+fn\s+version\s*\([^)]*\)[^{]*\{", version_text)
        if not version_fn:
            errors.append(f"{version_rs}: could not parse `pub fn version` for fixture 'version'")
        else:
            version_body = _extract_rust_brace_block(version_text, version_fn.end() - 1) or ""
            expected_version_fields = set(re.findall(r'obj\.field_str\(\s*"([^"]+)"', version_body))
            if not expected_version_fields:
                errors.append(f"{version_rs}: extracted zero JSON fields from `pub fn version`")

    for git_rel in ("crates/pqvcs-kernel/src/git.rs", "crates/pqvcs-cli-git/src/git/drift.rs"):
        git_path = repo_root / git_rel
        if not git_path.is_file():
            errors.append(f"{git_path}: missing Rust Git ref source for git-* fixtures")
        elif 'b"refs/ord/parked/"' not in git_path.read_text(encoding="utf-8"):
            errors.append(
                f"{git_path}: expected `refs/ord/parked/` namespace definition for git-* fixtures"
            )

    # 2. Parse site/try.html and load site/try-fixtures.generated.json.
    try_html_text = try_path.read_text(encoding="utf-8")
    try_parser = _CliSandboxParityParser()
    try_parser.feed(try_html_text)
    try_parser.close()

    fixtures, extract_errs = _load_try_fixtures(site_dir)
    errors.extend(extract_errs)
    if fixtures is None:
        return errors

    # 3. Verify every data-cmd button has a matching fixture.
    for cmd in try_parser.buttons:
        if cmd not in fixtures:
            errors.append(
                f"site/try.html: data-cmd={cmd!r} has no matching fixture in site/try-fixtures.generated.json"
            )

    # 4. Validate initial JSON block in site/try.html (or its build-time placeholder).
    initial_json_text = "".join(try_parser.initial_json_parts).strip()
    if not initial_json_text:
        errors.append("site/try.html: missing initial JSON block inside #cmd-json-output")
    else:
        initial_payload: Any = None
        if initial_json_text == "{{try_init_json}}":
            init_fx = fixtures.get("init")
            if isinstance(init_fx, dict):
                initial_payload = init_fx.get("json")
            else:
                errors.append("site/try.html: #cmd-json-output placeholder requires 'init' fixture")
        else:
            try:
                initial_payload = json.loads(initial_json_text)
            except json.JSONDecodeError as exc:
                errors.append(f"site/try.html: #cmd-json-output is not valid JSON ({exc})")
        if initial_payload is not None:
            if not isinstance(initial_payload, dict):
                errors.append("site/try.html: #cmd-json-output must be a JSON object")
            else:
                if "schema_version" in initial_payload:
                    errors.append("site/try.html: #cmd-json-output uses forbidden key 'schema_version'")
                if "result" in initial_payload:
                    errors.append("site/try.html: #cmd-json-output uses forbidden key 'result'")
                for required_key in ("schema", "command", "ok", "data"):
                    if required_key not in initial_payload:
                        errors.append(
                            f"site/try.html: #cmd-json-output missing required envelope key {required_key!r}"
                        )
                if expected_schema and initial_payload.get("schema") != expected_schema:
                    errors.append(
                        f"site/try.html: #cmd-json-output schema={initial_payload.get('schema')!r}, "
                        f"expected {expected_schema!r}"
                    )

    # 5. Validate every fixture in try-fixtures.generated.json.
    for cmd, fx in fixtures.items():
        if not isinstance(fx, dict):
            errors.append(f"site/try-fixtures.generated.json: fixture '{cmd}' must be an object")
            continue

        fx_json = fx.get("json")
        btn = try_parser.buttons.get(cmd, {})
        is_help_example = "--help" in btn.get("example", "").split()
        if cmd in non_json_cmds or is_help_example:
            if fx_json is not None:
                reason = "supports_json is false" if cmd in non_json_cmds else "example uses --help"
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' must omit JSON envelope because {reason}"
                )
            notice = fx.get("json_text")
            if not isinstance(notice, str) or not notice.strip():
                errors.append(
                    f"site/try-fixtures.generated.json: non-JSON fixture '{cmd}' missing plain-text json_text"
                )
        else:
            if not isinstance(fx_json, dict):
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' missing JSON envelope object"
                )
            else:
                if "schema_version" in fx_json:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses forbidden envelope key 'schema_version'"
                    )
                if "result" in fx_json:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses forbidden envelope key 'result'"
                    )
                for required_key in ("schema", "command", "ok", "data"):
                    if required_key not in fx_json:
                        errors.append(
                            f"site/try-fixtures.generated.json: fixture '{cmd}' missing required envelope key {required_key!r}"
                        )
                if expected_schema and fx_json.get("schema") != expected_schema:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' schema={fx_json.get('schema')!r}, "
                        f"expected {expected_schema!r}"
                    )
                if not isinstance(fx_json.get("data"), dict):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' envelope 'data' must be an object"
                    )

        # Validate refs/ord/ tokens in diff and json.
        texts_to_scan = [str(fx.get("diff", ""))]
        if fx_json is not None:
            texts_to_scan.append(json.dumps(fx_json))
        if isinstance(fx.get("json_text"), str):
            texts_to_scan.append(fx["json_text"])
        for blob in texts_to_scan:
            for ref in _ORD_REF_TOKEN_RE.findall(blob):
                if not _VALID_PARKED_REF_RE.match(ref):
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' uses invalid refs/ord/ namespace {ref!r} "
                        "(only refs/ord/parked/<branch>/<n> is valid)"
                    )

    # Also validate any refs/ord/ references in site/try.html.
    for ref in _ORD_REF_TOKEN_RE.findall(try_html_text):
        if not _VALID_PARKED_REF_RE.match(ref):
            errors.append(
                f"site/try.html: uses invalid refs/ord/ namespace {ref!r} "
                "(only refs/ord/parked/<branch>/<n> is valid)"
            )

    # 6. Validate documented CLI flags against clap Args structs.
    flag_specs = (
        ("proof-warrant", warrant_flags, "ProofWarrantArgs"),
        ("proof-protect", protect_flags, "ProofProtectArgs"),
        ("restore", restore_flags, "RestoreArgs"),
    )
    for cmd, allowed_flags, struct_name in flag_specs:
        if not allowed_flags:
            continue
        fx = fixtures.get(cmd)
        if isinstance(fx, dict):
            diff_text = str(fx.get("diff", ""))
            valid_flags = allowed_flags | global_flags
            for flag in _LONG_FLAG_RE.findall(diff_text):
                if flag not in valid_flags:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture '{cmd}' documents unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )
        btn = try_parser.buttons.get(cmd)
        if btn:
            valid_flags = allowed_flags | global_flags
            for flag in _LONG_FLAG_RE.findall(btn.get("example", "")):
                if flag not in valid_flags:
                    errors.append(
                        f"site/try.html: button '{cmd}' data-example uses unsupported flag {flag!r} "
                        f"(not in {struct_name})"
                    )

    # 7. Validate restore `from` against RestoreArgs.
    restore_fx = fixtures.get("restore")
    if restore_default and isinstance(restore_fx, dict):
        if isinstance(restore_fx.get("json"), dict) and isinstance(restore_fx["json"].get("data"), dict):
            actual_from = restore_fx["json"]["data"].get("from")
            if actual_from != restore_default:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'restore' from={actual_from!r}, "
                    f"expected {restore_default!r}"
                )
        elif restore_default not in str(restore_fx.get("diff", "")):
            errors.append(
                f"site/try-fixtures.generated.json: fixture 'restore' diff missing default revision {restore_default!r}"
            )

    # 8. Validate config fixture keys against ConfigKey::as_str.
    config_fx = fixtures.get("config")
    config_meta_keys = {"entries", "scope"}
    if valid_config_keys and isinstance(config_fx, dict):
        if isinstance(config_fx.get("json"), dict) and isinstance(config_fx["json"].get("data"), dict):
            config_data = config_fx["json"]["data"]
            for key in config_data:
                if key not in config_meta_keys and key not in valid_config_keys:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture 'config' JSON uses unknown config key {key!r}"
                    )
            entries = config_data.get("entries")
            if isinstance(entries, list):
                for entry in entries:
                    if isinstance(entry, dict) and "key" in entry and entry["key"] not in valid_config_keys:
                        errors.append(
                            f"site/try-fixtures.generated.json: fixture 'config' entries uses unknown config key {entry['key']!r}"
                        )
        for line in str(config_fx.get("diff", "")).splitlines():
            kv_match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*=", line)
            if kv_match:
                key = kv_match.group(1)
                if key not in valid_config_keys:
                    errors.append(
                        f"site/try-fixtures.generated.json: fixture 'config' diff uses unknown config key {key!r}"
                    )

    # 9. Validate version fixture payload fields against version.rs.
    version_fx = fixtures.get("version")
    if expected_version_fields and isinstance(version_fx, dict):
        if isinstance(version_fx.get("json"), dict) and isinstance(version_fx["json"].get("data"), dict):
            actual_fields = set(version_fx["json"]["data"].keys())
            missing = sorted(expected_version_fields - actual_fields)
            extra = sorted(actual_fields - expected_version_fields)
            if missing:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'version' missing version.rs fields: {', '.join(missing)}"
                )
            if extra:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture 'version' has fabricated fields not in version.rs: {', '.join(extra)}"
                )

    # 10. Validate fixture `data` keys against Rust CLI `--json` emitters.
    for cmd, allowed_fields in expected_fixture_fields.items():
        fx = fixtures.get(cmd)
        if not isinstance(fx, dict):
            continue
        fx_json = fx.get("json")
        if not isinstance(fx_json, dict) or not isinstance(fx_json.get("data"), dict):
            continue
        for key in fx_json["data"]:
            if key not in allowed_fields:
                errors.append(
                    f"site/try-fixtures.generated.json: fixture '{cmd}' data key {key!r} "
                    "not emitted by Rust CLI --json handler"
                )

    # 11. Validate proof refusal codes in site/site.js against RefusalCode::as_str.
    site_js_path = site_dir / "site.js"
    if valid_refusal_codes and site_js_path.is_file():
        allowed_codes = valid_refusal_codes | {"OK"}
        site_js_text = site_js_path.read_text(encoding="utf-8")
        for match in _SITE_JS_PROOF_CODE_RE.finditer(site_js_text):
            code = match.group(1) or match.group(2)
            if code not in allowed_codes:
                errors.append(
                    f"site/site.js: unknown proof refusal code {code!r} "
                    "(not in RefusalCode::as_str or 'OK')"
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
    for route, page_html in payload.get("pages", {}).items():
        parser = _AnchorHrefParser()
        parser.feed(page_html)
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


def _extract_element_text_by_id(html_text: str, element_id: str) -> str | None:
    pattern = re.compile(
        rf'<(?P<tag>[a-z0-9-]+)\b[^>]*\bid=["\']{re.escape(element_id)}["\'][^>]*>(?P<body>[\s\S]*?)</(?P=tag)>',
        re.IGNORECASE,
    )
    match = pattern.search(html_text)
    if not match:
        return None
    return html_lib.unescape(re.sub(r"<[^>]+>", "", match.group("body"))).strip()


def audit_standalone_prototypes(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    proto_dir = site_dir.parent / "docs" / "prototypes"
    if not proto_dir.is_dir():
        if site_dir.resolve() == SITE_DIR.resolve():
            return ["missing docs/prototypes directory for standalone prototype audit"]
        return []

    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return ["missing site/build.mjs"]

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_out = Path(tmpdir)
        env = dict(os.environ)
        env["ORD_STANDALONE_OUT_DIR"] = str(tmp_out)
        env["ORD_SKIP_WORKER_WRITE"] = "1"
        proc = subprocess.run(
            ["node", str(build_script)],
            cwd=str(site_dir.parent),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            return [f"standalone prototype build failed (exit {proc.returncode}): {detail}"]

        for file_name in ("HowItWorks.html", "TryIt.html"):
            expected_path = tmp_out / file_name
            committed_path = proto_dir / file_name
            if not expected_path.is_file():
                errors.append(f"site/build.mjs did not generate standalone {file_name}")
                continue
            if not committed_path.is_file():
                errors.append(f"missing committed docs/prototypes/{file_name}")
                continue
            expected_text = expected_path.read_text(encoding="utf-8")
            committed_text = committed_path.read_text(encoding="utf-8")
            if committed_text != expected_text:
                errors.append(
                    f"docs/prototypes/{file_name}: out of sync with site/build.mjs standalone output (run `node site/build.mjs`)"
                )

            for bad_ref in ('href="/assets/', 'src="/assets/', 'href="/workbench/'):
                if bad_ref in committed_text:
                    errors.append(
                        f"docs/prototypes/{file_name}: contains non-relative worker path {bad_ref!r}"
                    )

            if file_name == "TryIt.html":
                lower = committed_text.lower()
                for label, pattern in FORBIDDEN_TRY_PATTERNS:
                    if pattern.search(committed_text):
                        errors.append(f"docs/prototypes/TryIt.html: {label}")
                if "homebrew" in lower and "numbered stable releases" not in lower:
                    errors.append(
                        "docs/prototypes/TryIt.html: Homebrew mention must be scoped to numbered stable releases"
                    )
                if "ghcr.io/ordinality-labs/ordinality:preview" not in lower:
                    errors.append(
                        "docs/prototypes/TryIt.html: missing GHCR evaluation container command"
                    )
                init_json_raw = _extract_element_text_by_id(committed_text, "cmd-json-output")
                if not init_json_raw:
                    errors.append("docs/prototypes/TryIt.html: missing initial #cmd-json-output payload")
                else:
                    try:
                        init_payload = json.loads(init_json_raw)
                    except json.JSONDecodeError as exc:
                        errors.append(f"docs/prototypes/TryIt.html: invalid JSON in #cmd-json-output: {exc}")
                    else:
                        errors.extend(
                            _validate_cli_v1_envelope(init_payload, "docs/prototypes/TryIt.html#cmd-json-output")
                        )
            elif file_name == "HowItWorks.html":
                for required_marker in (
                    "charts/Sales.tsx",
                    "Tamper digest",
                    "Scope mismatch",
                    "Composite Hybrid",
                    "ML-DSA-87 Strict",
                ):
                    if required_marker not in committed_text:
                        errors.append(
                            f"docs/prototypes/HowItWorks.html: missing required workflow control {required_marker!r}"
                        )
                proof_json_raw = _extract_element_text_by_id(committed_text, "wf-proof-json")
                if not proof_json_raw:
                    errors.append("docs/prototypes/HowItWorks.html: missing initial #wf-proof-json payload")
                else:
                    try:
                        proof_payload = json.loads(proof_json_raw)
                    except json.JSONDecodeError as exc:
                        errors.append(
                            f"docs/prototypes/HowItWorks.html: invalid JSON in #wf-proof-json: {exc}"
                        )
                    else:
                        errors.extend(
                            _validate_cli_v1_envelope(
                                proof_payload, "docs/prototypes/HowItWorks.html#wf-proof-json"
                            )
                        )
    return errors


def extract_wire_proof_refusal_codes(repo_root: Path = REPO_ROOT) -> tuple[set[str], list[str]]:
    """Extract canonical wire proof refusal code strings from refusal.rs (`as_str`)."""
    refusal_rs = repo_root / "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs"
    if not refusal_rs.is_file():
        return set(), [f"{refusal_rs}: missing wire proof refusal source"]
    text = refusal_rs.read_text(encoding="utf-8")
    as_str_match = re.search(
        r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{",
        text,
    )
    if not as_str_match:
        return set(), [f"{refusal_rs}: could not locate `pub const fn as_str`"]
    body = _extract_rust_brace_block(text, as_str_match.end() - 1)
    if not body:
        return set(), [f"{refusal_rs}: could not extract `as_str` match body"]
    codes = set(re.findall(r'=>\s*"(ERR_[A-Z0-9_]+)"', body))
    if not codes:
        return set(), [f"{refusal_rs}: no ERR_* refusal codes extracted from `as_str`"]
    return codes, []


def audit_proof_refusal_codes(site_dir: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify all proof verdict `code: "..."` strings in site/site.js match refusal.rs or OK."""
    site_js_path = site_dir / "site.js"
    if not site_js_path.is_file():
        return ["missing site/site.js"]
    valid_codes, errors = extract_wire_proof_refusal_codes(repo_root)
    if errors:
        return errors
    allowed = valid_codes | {"OK"}
    js_text = site_js_path.read_text(encoding="utf-8")
    seen_codes = re.findall(r"""\bcode:\s*["']([^"']+)["']""", js_text)
    for code in seen_codes:
        if code not in allowed:
            errors.append(
                f"site/site.js: unknown proof refusal code {code!r} "
                f"(must be 'OK' or a canonical code from crates/pqvcs-wire-proofs/src/change_proof/refusal.rs)"
            )
    return errors


def run_audit(
    site_dir: Path = SITE_DIR,
    summary_md: Path | None = None,
    repo_root: Path | None = None,
    *,
    skip_build: bool = False,
    check_external_links: bool = False,
    external_link_timeout: float = DEFAULT_EXTERNAL_LINK_TIMEOUT,
    external_link_fetcher: Callable[[str, float], tuple[int | None, str | None]] | None = None,
    check_links: bool = False,
    check_live: bool = False,
    live_origin: str = "https://ordinality.dev",
) -> dict[str, Any]:
    if summary_md is None:
        summary_md = site_dir.parent / "docs" / "SUMMARY.md"
    if repo_root is None:
        repo_root = site_dir.parent if (site_dir.parent / "crates").is_dir() else REPO_ROOT
    checks = {
        "status_and_honesty": audit_status_and_honesty(site_dir),
        "install_parity": audit_install_parity(site_dir),
        "docs_links": audit_docs_links(site_dir, summary_md),
        "mobile_css": audit_mobile_css(site_dir),
        "tablist_aria": audit_tablist_aria(site_dir),
        "try_fixtures": audit_try_fixtures(site_dir),
        "cli_contract": audit_cli_contract(site_dir, repo_root),
    }
    if not skip_build:
        checks["copy_and_snippets"] = audit_copy_and_snippets(site_dir)
        checks["control_states"] = audit_control_states_completeness(site_dir)
        checks["control_border_contrast"] = audit_control_border_contrast_check(site_dir)
        checks["try_cli_sandbox"] = audit_try_cli_sandbox(site_dir, repo_root)
        checks["cli_sandbox_parity"] = audit_cli_sandbox_parity(site_dir, repo_root)
        checks["cli_fixtures_and_scopes"] = audit_cli_fixtures_and_scopes(site_dir)
        checks["standalone_prototypes"] = audit_standalone_prototypes(site_dir, repo_root)
        checks["proof_refusal_codes"] = audit_proof_refusal_codes(site_dir, repo_root)
        checks["build_and_worker"] = audit_build_and_worker(site_dir)
        checks["metadata_and_social"] = audit_metadata_and_social(site_dir)
    if check_external_links:
        checks["external_links"] = audit_external_links(
            site_dir,
            timeout=external_link_timeout,
            fetcher=external_link_fetcher,
        )
    if check_links or check_live:
        import live_audit

        if check_links and "external_links" not in checks:
            checks["external_links"] = live_audit.audit_rendered_external_links(site_dir)
        if check_live:
            checks["live_site"] = live_audit.audit_live_site(origin=live_origin)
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
        "--skip-build",
        action="store_true",
        help="Run static parity checks only and skip Node build/Worker runtime probe.",
    )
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
    parser.add_argument(
        "--check-links",
        action="store_true",
        help="Probe rendered external links on /docs/, /status/, and /try/ for HTTP 2xx.",
    )
    parser.add_argument(
        "--check-live",
        action="store_true",
        help="Audit live ordinality.dev routes and external links for production drift.",
    )
    parser.add_argument(
        "--live-origin",
        default="https://ordinality.dev",
        help="Origin to audit when --check-live is enabled (default: https://ordinality.dev).",
    )
    args = parser.parse_args(argv)

    report = run_audit(
        skip_build=args.skip_build,
        check_external_links=args.check_external_links,
        external_link_timeout=args.external_link_timeout,
        check_links=args.check_links,
        check_live=args.check_live,
        live_origin=args.live_origin,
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
