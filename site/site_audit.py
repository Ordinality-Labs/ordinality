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
import json
import os
import re
import sys
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from site_audit_links import (
    DEFAULT_EXTERNAL_LINK_TIMEOUT,
    MAX_WORKER_BUNDLE_BYTES,
    _AnchorHrefParser,
    _audit_markdown_relative_links,
    _build_worker_bundle,
    _expand_docs_links,
    _extract_markdown_link_targets,
    _extract_status_limitations_pairs,
    _probe_external_url,
    _strip_markdown_code,
    audit_external_links,
    extract_worker_external_links,
)
from site_audit_worker import audit_build_and_worker
from site_audit_metadata import (
    DESCRIPTION_MAX_LEN,
    DESCRIPTION_MIN_LEN,
    HTML_SOURCE_FILES,
    PRIMARY_ROUTES,
    SOCIAL_IMAGE_DIMENSIONS,
    TITLE_MAX_LEN,
    _HeadMetadataParser,
    _TablistAriaParser,
    _read_jpeg_dimensions,
    audit_cli_contract,
    audit_metadata_and_social,
    audit_tablist_aria,
)
from site_audit_sandbox import (
    _FIXTURE_RUST_FIELD_SPECS,
    _CliSandboxParityParser,
    _TryCommandsParser,
    _extract_js_object,
    _extract_js_string_list,
    _extract_rust_brace_block,
    _extract_scope_globs,
    _glob_matches,
    _load_try_fixtures,
    _parse_clap_struct_flags,
    audit_cli_fixtures_and_scopes,
    audit_cli_sandbox_parity,
)
from site_audit_try import (
    FORBIDDEN_TRY_PATTERNS,
    _HTML_VOID_ELEMENTS,
    _TrySandboxParser,
    _extract_element_text_by_id,
    _extract_fixture_diff_commands,
    _load_prototype_cli_audit,
    _path_matches_scope_glob,
    _validate_cli_v1_envelope,
    audit_copy_and_snippets,
    audit_proof_refusal_codes,
    audit_standalone_prototypes,
    audit_try_cli_sandbox,
    audit_try_fixtures,
    extract_wire_proof_refusal_codes,
)

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DOCS_URL = f"{REPO_URL}/blob/main/docs"
WALKTHROUGH_URL = "/workbench/"
FORBIDDEN_PAGES_HOST = "ordinality-labs.github.io"

FORBIDDEN_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("false 1.0 format approval claim", re.compile(r"1\.0\s+format\s+approved", re.IGNORECASE)),
    ("stale 2026-12-20 snapshot date", re.compile(r"2026-12-20")),
    ("hardcoded stale commit hash 65a673b8", re.compile(r"\b65a673b8\b", re.IGNORECASE)),
    ("hardcoded stale commit hash d9228a2a", re.compile(r"\bd9228a2a", re.IGNORECASE)),
    ("hardcoded GitHub tree commit snapshot", re.compile(r"/tree/[0-9a-f]{7,40}\b", re.IGNORECASE)),
)


def _expand_templates(text: str) -> str:
    return (
        _expand_docs_links(text, DOCS_URL)
        .replace("{{repo}}", REPO_URL)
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
    for extra_css in ("site-sandbox.css", "site-portal.css"):
        extra_css_path = site_dir / extra_css
        if extra_css_path.is_file():
            css_text = f"{css_text}\n{extra_css_path.read_text(encoding='utf-8')}"
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    blocks = _extract_media_blocks(css_text)
    narrow_index: int | None = None
    narrow_nav_ok = False
    mobile_38rem_bodies: list[str] = []
    mobile_36rem_bodies: list[str] = []

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 38rem)" in query:
            mobile_38rem_bodies.append(body)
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

    for selector in (".switch", ".families"):
        ctrl_match = re.search(rf"(?:^|[\s}}]){re.escape(selector)}\s*\{{([^}}]*)\}}", cleaned)
        if not ctrl_match:
            errors.append(f"site/site.css: missing {selector} rule")
        else:
            ctrl_decls = re.sub(r"\s+", " ", ctrl_match.group(1)).strip()
            if not re.search(r"\bflex-wrap\s*:\s*wrap\b", ctrl_decls):
                errors.append(f"site/site.css: {selector} must set flex-wrap: wrap to prevent mobile overflow")
            if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", ctrl_decls):
                errors.append(f"site/site.css: {selector} must set max-width: 100%")

    avail_cell_match = re.search(r"\.availability\s+:is\(th,\s*td\)\s*\{([^}]*)\}", cleaned)
    if avail_cell_match:
        avail_decls = re.sub(r"\s+", " ", avail_cell_match.group(1)).strip()
        if re.search(r"\boverflow-wrap\s*:\s*anywhere\b", avail_decls):
            errors.append("site/site.css: .availability :is(th, td) must use overflow-wrap: break-word instead of anywhere")

    for sel, pattern, label, reqs in (
        (
            ".availability td a",
            r"\.availability\s+td\s+a\s*\{([^}]*)\}",
            "site/site.css: .availability td a",
            (
                (r"\bcolor\s*:\s*var\(--cobalt\)", "color: var(--cobalt)"),
                (r"\btext-decoration\s*:\s*underline\b", "text-decoration: underline"),
            ),
        ),
        (
            ".availability td a:hover",
            r"\.availability\s+td\s+a:hover\s*\{([^}]*)\}",
            "site/site.css: .availability td a:hover",
            ((r"\bcolor\s*:\s*var\(--cobalt-hover\)", "color: var(--cobalt-hover)"),),
        ),
        (
            ".availability td a code",
            r"\.availability\s+td\s+a\s+code\s*\{([^}]*)\}",
            "site/site.css: .availability td a code",
            ((r"\bcolor\s*:\s*inherit\b", "color: inherit"),),
        ),
    ):
        match = re.search(pattern, cleaned)
        if not match:
            errors.append(f"site/site.css: missing {sel} rule")
        else:
            decls = re.sub(r"\s+", " ", match.group(1)).strip()
            for req_pat, req_desc in reqs:
                if not re.search(req_pat, decls):
                    errors.append(f"{label} must set {req_desc}")

    if not mobile_38rem_bodies:
        errors.append("site/site.css: missing @media (max-width: 38rem) block")
    else:
        mobile_38rem_body = "\n".join(mobile_38rem_bodies)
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

    portal_css_path = site_dir / "site-portal.css"
    if not portal_css_path.is_file():
        errors.append("missing site/site-portal.css")
    else:
        portal_blocks = _extract_media_blocks(portal_css_path.read_text(encoding="utf-8"))
        portal_36rem_indices: list[int] = []
        portal_collapsed_36rem: set[str] = set()
        for idx, (query, body) in enumerate(portal_blocks):
            if "(max-width: 36rem)" in query:
                portal_36rem_indices.append(idx)
                for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
                    decls = re.sub(r"\s+", " ", rule_match.group(2)).strip()
                    if re.search(
                        r"\bgrid-template-columns\s*:\s*(?:1fr|minmax\(\s*0\s*,\s*1fr\s*\))(?:\s*;|\s*$)",
                        decls,
                    ):
                        portal_collapsed_36rem.update(
                            re.sub(r"\s+", " ", sel.strip())
                            for sel in rule_match.group(1).split(",")
                        )
            elif "(max-width: 60rem)" in query and portal_36rem_indices:
                if re.search(r"\.(?:pricing-grid|form-field-split)\b", body):
                    errors.append(
                        "site/site-portal.css: @media (max-width: 60rem) defines .pricing-grid or .form-field-split after @media (max-width: 36rem), overriding narrow mobile reflow"
                    )
        if not portal_36rem_indices:
            errors.append("site/site-portal.css: missing @media (max-width: 36rem) mobile reflow block")
        else:
            for sel in (".pricing-grid", ".form-field-split"):
                if sel not in portal_collapsed_36rem:
                    errors.append(
                        f"site/site-portal.css: @media (max-width: 36rem) must collapse {sel} to grid-template-columns: 1fr"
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

    css_sources = {"site/site.css": site_css_path.read_text(encoding="utf-8")}
    for extra_css in ("site-sandbox.css", "site-portal.css"):
        extra_css_path = site_dir / extra_css
        if extra_css_path.exists():
            css_sources[f"site/{extra_css}"] = extra_css_path.read_text(encoding="utf-8")
    return audit_control_border_contrast(
        tokens_path.read_text(encoding="utf-8"),
        css_sources,
        required_selectors=(
            ".history-item",
            '.form-field input[type="text"]',
            '.form-field input[type="email"]',
            '.form-field input[type="number"]',
        ),
    )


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
    }
    if not skip_build:
        checks["cli_contract"] = audit_cli_contract(site_dir, repo_root)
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
    parser.add_argument("--skip-build", action="store_true", help="Run static parity checks only and skip Node build/Worker runtime probe.")
    parser.add_argument("--check-external-links", action="store_true", help="Verify every external HTTP(S) anchor rendered in site/dist/worker.mjs returns HTTP 200.")
    parser.add_argument("--external-link-timeout", type=float, default=DEFAULT_EXTERNAL_LINK_TIMEOUT, help=f"Per-request timeout in seconds for --check-external-links (default: {DEFAULT_EXTERNAL_LINK_TIMEOUT}).")
    parser.add_argument("--check-links", action="store_true", help="Probe rendered external links on /docs/, /status/, and /try/ for HTTP 2xx.")
    parser.add_argument("--check-live", action="store_true", help="Audit live ordinality.dev routes and external links for production drift.")
    parser.add_argument("--live-origin", default="https://ordinality.dev", help="Origin to audit when --check-live is enabled (default: https://ordinality.dev).")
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
