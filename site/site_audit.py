#!/usr/bin/env python3
"""Offline parity, CSS cascade, 404, and build audit gate for site/.

Checks:
  1. `node site/build.mjs` succeeds and produces `site/dist/worker.mjs`.
  2. Status and preview honesty: forbids "1.0 format approved", hardcoded commit
     snapshots, and unsupported compliance claims; requires early developer
     preview, unfrozen draft format, and macOS ad-hoc signing notices.
  3. Platform and install parity: requires Linux, macOS, and Windows plus
     prebuilt v0.1.0-preview.N archives, Homebrew, collision-aware installer
     scripts, GHCR container, and aws-lc-sys native build prerequisites.
  4. Documentation links: verifies hosted mdBook links against docs/SUMMARY.md,
     forbids raw GitHub blob links for hosted mdBook pages, and requires the
     onboarding tutorial, five-minute proof demo, CLI command reference,
     ord-tui, and ordinality-vscode entries.
  5. Mobile CSS cascade: verifies @media (max-width: 36rem) sets nav ul with
     justify-content: space-between and gap: 0 .25rem and is not overridden by
     a later @media (max-width: 54rem) nav ul rule.
  6. Worker runtime: verifies GET/HEAD 404 HTML responses, sitemap exclusion of
     404, valid 200 HTML routes with no unexpanded template placeholders, and
     405 for unsupported HTTP methods.
  7. Tablist ARIA: verifies every role="tablist" has role="tab" elements whose
     aria-controls IDs target role="tabpanel" elements with valid
     aria-labelledby references.
  8. Metadata and social card: verifies primary route <title> (<= 60 chars),
     <meta name="description"> (120-155 chars), uniqueness across routes,
     route-specific Open Graph / Twitter tags (og:type, og:locale,
     og:image:type, unique og:image:alt and twitter:image:alt), and 1200x630
     JPEG dimensions for site/social.jpg.

Usage:
    python3 site/site_audit.py
    python3 site/site_audit.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DOCS_URL = "https://ordinality-labs.github.io/ordinality"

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
)


def _expand_templates(text: str) -> str:
    return text.replace("{{repo}}", REPO_URL).replace("{{docs}}", DOCS_URL)


def parse_summary_hosted_pages(summary_md: Path) -> set[str]:
    """Return the set of hosted mdBook HTML paths derived from docs/SUMMARY.md."""
    hosted: set[str] = set()
    if not summary_md.is_file():
        return hosted
    content = summary_md.read_text(encoding="utf-8")
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+\.md)\)", content):
        rel = match.group(1).strip()
        if rel.startswith("http://") or rel.startswith("https://"):
            continue
        if rel.endswith("/README.md"):
            hosted.add(rel[: -len("README.md")] + "index.html")
        elif rel == "README.md":
            hosted.add("index.html")
        else:
            hosted.add(rel[:-3] + ".html")
    # pages.yml stages docs/prototypes/ under /prototypes/.
    hosted.add("prototypes/index.html")
    return hosted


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
        ("brew tap ordinality-labs/tap", "Homebrew tap command"),
        ("brew install ordinality", "Homebrew install command"),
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

    for platform in ("linux", "macos", "windows"):
        if platform not in build_lower:
            errors.append(f"site/build.mjs: missing {platform} metadata coverage")
    for install_term in ("prebuilt", "homebrew", "ghcr"):
        if install_term not in build_lower:
            errors.append(f"site/build.mjs: missing {install_term!r} in page metadata")

    return errors


def audit_docs_links(site_dir: Path, summary_md: Path) -> list[str]:
    errors: list[str] = []
    docs_path = site_dir / "docs.html"
    if not docs_path.is_file():
        return ["missing site/docs.html"]

    hosted_pages = parse_summary_hosted_pages(summary_md)
    raw_html = docs_path.read_text(encoding="utf-8")
    expanded = _expand_templates(raw_html)
    hrefs = re.findall(r'href="([^"]+)"', expanded)

    if not any(href.startswith(DOCS_URL) for href in hrefs):
        errors.append(f"site/docs.html: no links point to hosted mdBook at {DOCS_URL}/")

    required_hrefs = (
        (f"{DOCS_URL}/guides/tutorial.html", "onboarding tutorial"),
        (f"{DOCS_URL}/guides/five-minute-demo.html", "five-minute proof demo"),
        (f"{DOCS_URL}/reference/cli-commands.html", "CLI command reference"),
        (f"{DOCS_URL}/m2/index.html", "Local CLI guide"),
        (f"{DOCS_URL}/m3/index.html", "Git colocation guide"),
        (f"{DOCS_URL}/format-spec/index.html", "Core format specification"),
        (f"{REPO_URL}/blob/main/sidecars/ord-tui/README.md", "ord-tui sidecar"),
        (f"{REPO_URL}/blob/main/editors/vscode/README.md", "ordinality-vscode extension"),
    )
    href_set = set(hrefs)
    for expected, label in required_hrefs:
        if expected not in href_set:
            errors.append(f"site/docs.html: missing {label} link ({expected})")

    blob_docs_prefix = f"{REPO_URL}/blob/main/docs/"
    for href in hrefs:
        if href.startswith(blob_docs_prefix):
            rel_md = href[len(blob_docs_prefix) :]
            if rel_md.endswith("/README.md"):
                candidate = rel_md[: -len("README.md")] + "index.html"
            elif rel_md.endswith(".md"):
                candidate = rel_md[:-3] + ".html"
            else:
                candidate = rel_md
            if candidate in hosted_pages:
                errors.append(
                    f"site/docs.html: links raw GitHub blob {href} instead of hosted mdBook {DOCS_URL}/{candidate}"
                )
        elif href.startswith(DOCS_URL + "/"):
            rel_html = href[len(DOCS_URL) + 1 :].split("#", 1)[0]
            if rel_html and hosted_pages and rel_html not in hosted_pages:
                errors.append(f"site/docs.html: hosted mdBook link {href} not found in docs/SUMMARY.md")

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

    blocks = _extract_media_blocks(css_path.read_text(encoding="utf-8"))
    narrow_index: int | None = None
    narrow_nav_ok = False

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 36rem)" in query:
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


PRIMARY_ROUTES = ("/", "/how-it-works/", "/try/", "/docs/", "/status/")
TITLE_MAX_LEN = 60
DESCRIPTION_MIN_LEN = 120
DESCRIPTION_MAX_LEN = 155
SOCIAL_IMAGE_DIMENSIONS = (1200, 630)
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


def _build_worker_bundle(site_dir: Path) -> tuple[Path | None, list[str]]:
    build_script = site_dir / "build.mjs"
    if not build_script.is_file():
        return None, ["missing site/build.mjs"]

    build_proc = subprocess.run(
        ["node", str(build_script)],
        cwd=str(site_dir.parent),
        capture_output=True,
        text=True,
        check=False,
    )
    if build_proc.returncode != 0:
        detail = (build_proc.stderr or build_proc.stdout).strip()
        return None, [f"node site/build.mjs failed (exit {build_proc.returncode}): {detail}"]

    worker_path = site_dir / "dist" / "worker.mjs"
    if not worker_path.is_file():
        return None, ["site/dist/worker.mjs was not generated by site/build.mjs"]
    return worker_path, []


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

    worker_path, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return errors + build_errors

    fetch_script = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const routes = ['/', '/how-it-works/', '/try/', '/docs/', '/status/', '/definitely-not-a-route'];
const pages = {};
for (const route of routes) {
  const res = await worker.fetch(new Request('https://ordinality.dev' + route, { method: 'GET' }));
  pages[route] = { status: res.status, html: await res.text() };
}
console.log(JSON.stringify(pages));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", fetch_script, str(worker_path)],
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

    for route in PRIMARY_ROUTES:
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

        expected_og_type = "website" if route == "/" else "article"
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
    if nf_parser.meta_by_property.get("og:type", "").strip() != "website":
        errors.append(
            f"/404.html: expected og:type='website', got {nf_parser.meta_by_property.get('og:type', '')!r}"
        )
    if nf_parser.meta_by_property.get("og:locale", "").strip() != "en_US":
        errors.append(
            f"/404.html: expected og:locale='en_US', got {nf_parser.meta_by_property.get('og:locale', '')!r}"
        )
    if nf_parser.meta_by_property.get("og:image:type", "").strip() != "image/jpeg":
        errors.append(
            f"/404.html: expected og:image:type='image/jpeg', got {nf_parser.meta_by_property.get('og:image:type', '')!r}"
        )
    if not nf_parser.meta_by_property.get("og:image:alt", "").strip():
        errors.append("/404.html: missing og:image:alt")
    if not nf_parser.meta_by_name.get("twitter:image:alt", "").strip():
        errors.append("/404.html: missing twitter:image:alt")

    return errors


def audit_build_and_worker(site_dir: Path) -> list[str]:
    errors: list[str] = []
    worker_path, build_errors = _build_worker_bundle(site_dir)
    if build_errors or worker_path is None:
        return build_errors

    node_probe = """
import { pathToFileURL } from 'node:url';
const workerMod = await import(pathToFileURL(process.argv[1]).href);
const worker = workerMod.default;
const errors = [];

async function check(path, method = 'GET') {
  const res = await worker.fetch(new Request('https://ordinality.dev' + path, { method }));
  const text = await res.text();
  return {
    status: res.status,
    ct: res.headers.get('content-type') || '',
    allow: res.headers.get('allow') || '',
    location: res.headers.get('location') || '',
    xcto: res.headers.get('x-content-type-options') || '',
    text
  };
}

for (const route of ['/', '/how-it-works/', '/try/', '/docs/', '/status/']) {
  const r = await check(route, 'GET');
  if (r.status !== 200) errors.push(`${route}: expected 200, got ${r.status}`);
  if (r.ct !== 'text/html; charset=utf-8') errors.push(`${route}: unexpected content-type ${r.ct}`);
  if (/\\{\\{\\w+\\}\\}/.test(r.text)) errors.push(`${route}: unexpanded template placeholder`);
  if (r.text.includes('/404.html')) errors.push(`${route}: nav or page references /404.html`);
  if (!r.text.includes('href="/workbench/"')) errors.push(`${route}: missing Workbench nav link`);
}

const wbRoot = await check('/workbench/', 'GET');
if (wbRoot.status !== 200) errors.push(`GET /workbench/: expected 200, got ${wbRoot.status}`);
if (wbRoot.ct !== 'text/html; charset=utf-8') errors.push(`GET /workbench/: unexpected content-type ${wbRoot.ct}`);
if (!wbRoot.text.includes('href="/how-it-works/"')) errors.push('GET /workbench/: missing rewritten /how-it-works/ link');
if (!wbRoot.text.includes('href="/try/"')) errors.push('GET /workbench/: missing rewritten /try/ link');

const wbSlash = await check('/workbench', 'GET');
if (wbSlash.status !== 308 || wbSlash.location !== '/workbench/') {
  errors.push(`GET /workbench: expected 308 -> /workbench/, got ${wbSlash.status} -> ${wbSlash.location}`);
}

const homeRedirect = await check('/Home.html', 'GET');
if (homeRedirect.status !== 308 || homeRedirect.location !== '/workbench/#working-copy') {
  errors.push(`GET /Home.html: expected 308 -> /workbench/#working-copy, got ${homeRedirect.status} -> ${homeRedirect.location}`);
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
if (!nfGet.text.includes('<!doctype html>')) errors.push('GET 404: response does not use site/layout.html');
if (!nfGet.text.includes('href="/"')) errors.push('GET 404: missing link back to /');
if (!nfGet.text.includes('href="/docs/"')) errors.push('GET 404: missing link to /docs/');

const nfHead = await check('/definitely-not-a-route', 'HEAD');
if (nfHead.status !== 404) errors.push(`HEAD 404: expected 404, got ${nfHead.status}`);
if (nfHead.ct !== 'text/html; charset=utf-8') errors.push(`HEAD 404: expected text/html; charset=utf-8, got ${nfHead.ct}`);
if (nfHead.text.length !== 0) errors.push(`HEAD 404: expected empty body, got ${nfHead.text.length} bytes`);

const direct404 = await check('/404.html', 'GET');
if (direct404.status !== 404) errors.push(`GET /404.html: expected 404, got ${direct404.status}`);

const sitemap = await check('/sitemap.xml', 'GET');
if (sitemap.status !== 200) errors.push(`GET /sitemap.xml: expected 200, got ${sitemap.status}`);
if (sitemap.text.includes('404')) errors.push('GET /sitemap.xml: must not include 404 route');

const method405 = await check('/', 'POST');
if (method405.status !== 405) errors.push(`POST /: expected 405, got ${method405.status}`);

console.log(JSON.stringify({ errors }));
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
    return errors


def run_audit(site_dir: Path = SITE_DIR, summary_md: Path | None = None) -> dict[str, Any]:
    if summary_md is None:
        summary_md = site_dir.parent / "docs" / "SUMMARY.md"
    checks = {
        "status_and_honesty": audit_status_and_honesty(site_dir),
        "install_parity": audit_install_parity(site_dir),
        "docs_links": audit_docs_links(site_dir, summary_md),
        "mobile_css": audit_mobile_css(site_dir),
        "tablist_aria": audit_tablist_aria(site_dir),
        "build_and_worker": audit_build_and_worker(site_dir),
        "metadata_and_social": audit_metadata_and_social(site_dir),
    }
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
    args = parser.parse_args(argv)

    report = run_audit()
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
