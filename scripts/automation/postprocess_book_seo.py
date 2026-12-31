#!/usr/bin/env python3
"""Offline stdlib-only SEO post-processor for built mdBook HTML under ``book/``.

Runs after ``mdbook build`` and prototype staging in ``.github/workflows/pages.yml``.
For every built HTML file under ``book/``:

1. Extracts a unique plain-text description from each chapter's opening prose
   paragraph (falling back to ``[book].description`` in ``book.toml``) and
   injects ``description``, self-referencing ``rel="canonical"``, OpenGraph,
   Twitter Card, and ``TechArticle`` JSON-LD metadata into ``<head>``.
2. Marks ``print.html``, ``404.html``, and ``[output.html.redirect]`` pages
   with a ``noindex`` robots meta tag.
3. Injects cross-origin ``rel="canonical"`` tags on staged ``book/prototypes/``
   HTML files pointing to ``https://ordinality.dev/workbench/`` (and matching
   ``ordinality.dev`` routes for ``HowItWorks.html`` and ``TryIt.html``).
4. Generates ``book/robots.txt`` and ``book/sitemap.xml`` covering all
   canonical documentation chapters while excluding ``print.html``,
   ``404.html``, redirect stubs, and ``prototypes/``.

HTML rewriting is idempotent: running the post-processor twice produces
byte-for-byte identical output with zero duplicate meta, canonical, or JSON-LD
tags.

Strictly offline and stdlib-only (zero external dependencies, zero network I/O).
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

DEFAULT_BOOK_DIR = Path("book")
DEFAULT_BOOK_TOML = Path("book.toml")
DEFAULT_DOCS_ORIGIN = "https://ordinality-labs.github.io"
DEFAULT_SITE_URL = "/ordinality/"
DEFAULT_PRIMARY_ORIGIN = "https://ordinality.dev"
DEFAULT_SOCIAL_IMAGE = "https://ordinality.dev/assets/social.jpg"
DEFAULT_BOOK_TITLE = "Ordinality Documentation"
DEFAULT_BOOK_DESCRIPTION = (
    "Local-first version control beside Git for parallel coding agents with "
    "signed operation history, offline proof receipts, and one-command rollback."
)
DEFAULT_PUBLISHER_NAME = "Ordinality Labs"
DEFAULT_LANGUAGE = "en"
MAX_DESCRIPTION_LEN = 160

SEO_BLOCK_START = "<!-- ordinality-seo:start -->"
SEO_BLOCK_END = "<!-- ordinality-seo:end -->"

PROTOTYPE_CANONICAL_PATHS: Mapping[str, str] = {
    "prototypes/index.html": "/workbench/",
    "prototypes/Home.html": "/workbench/",
    "prototypes/HowItWorks.html": "/how-it-works/",
    "prototypes/TryIt.html": "/try/",
}

PROTOTYPE_DESCRIPTIONS: Mapping[str, str] = {
    "prototypes/index.html": (
        "Interactive offline browser workbench for Ordinality: explore working-copy "
        "diffs, signed action logs, selective undo, and proof verification."
    ),
    "prototypes/Home.html": (
        "Redirect to the interactive Ordinality browser workbench at ordinality.dev/workbench/."
    ),
    "prototypes/HowItWorks.html": (
        "Walk through how Ordinality turns signed snapshots, agent runs, and "
        "selective undo into verifiable change history."
    ),
    "prototypes/TryIt.html": (
        "Try Ordinality locally via prebuilt binaries, Homebrew, installer scripts, "
        "the GHCR container, or a source build."
    ),
}

_SEO_BLOCK_RE = re.compile(
    rf"[ \t]*{re.escape(SEO_BLOCK_START)}.*?{re.escape(SEO_BLOCK_END)}\r?\n?",
    re.DOTALL,
)
_META_DESC_RE = re.compile(
    r'[ \t]*<meta\b[^>]*\bname\s*=\s*["\']description["\'][^>]*>\r?\n?',
    re.IGNORECASE,
)
_META_ROBOTS_RE = re.compile(
    r'[ \t]*<meta\b[^>]*\bname\s*=\s*["\']robots["\'][^>]*>\r?\n?',
    re.IGNORECASE,
)
_LINK_CANONICAL_RE = re.compile(
    r'[ \t]*<link\b[^>]*\brel\s*=\s*["\']canonical["\'][^>]*>\r?\n?',
    re.IGNORECASE,
)
_HEAD_CLOSE_RE = re.compile(r"</head\s*>", re.IGNORECASE)
_META_REFRESH_RE = re.compile(
    r'<meta\b[^>]*\bhttp-equiv\s*=\s*["\']refresh["\']',
    re.IGNORECASE,
)


@dataclass(frozen=True)
class BookConfig:
    """Resolved metadata and routing configuration from ``book.toml``."""

    title: str = DEFAULT_BOOK_TITLE
    description: str = DEFAULT_BOOK_DESCRIPTION
    language: str = DEFAULT_LANGUAGE
    site_url: str = DEFAULT_SITE_URL
    docs_origin: str = DEFAULT_DOCS_ORIGIN
    primary_origin: str = DEFAULT_PRIMARY_ORIGIN
    social_image: str = DEFAULT_SOCIAL_IMAGE
    publisher_name: str = DEFAULT_PUBLISHER_NAME
    redirects: frozenset[str] = frozenset()

    @property
    def docs_base_url(self) -> str:
        return f"{self.docs_origin.rstrip('/')}{self.site_url}"


@dataclass(frozen=True)
class PostprocessSummary:
    """Counts of pages processed and artifacts emitted."""

    chapter_pages: int
    prototype_pages: int
    noindex_pages: int
    sitemap_urls: int


class _ChapterContentParser(HTMLParser):
    """Extract ``<title>``, first ``<h1>``, and prose ``<p>`` candidates from HTML."""

    _SKIP_CONTAINERS = frozenset({"pre", "code", "table", "nav", "aside", "script", "style"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self._in_main = False
        self._main_depth = 0
        self._in_h1 = False
        self._h1_parts: list[str] = []
        self._blockquote_depth = 0
        self._skip_depth = 0
        self._in_p = False
        self._p_in_blockquote = False
        self._p_parts: list[str] = []
        self.prose_paragraphs: list[str] = []
        self.blockquote_paragraphs: list[str] = []

    @property
    def title(self) -> str:
        return _collapse_ws("".join(self._title_parts))

    @property
    def h1(self) -> str:
        return _collapse_ws("".join(self._h1_parts))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = True
        elif t == "main":
            self._in_main = True
            self._main_depth += 1
        elif self._in_main:
            if t == "blockquote":
                self._blockquote_depth += 1
            elif t in self._SKIP_CONTAINERS:
                self._skip_depth += 1
            elif t == "h1" and not self._h1_parts:
                self._in_h1 = True
            elif t == "p" and self._skip_depth == 0:
                self._in_p = True
                self._p_in_blockquote = self._blockquote_depth > 0
                self._p_parts = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "main" and self._main_depth > 0:
            self._main_depth -= 1
            if self._main_depth == 0:
                self._in_main = False
        elif self._in_main:
            if t == "blockquote" and self._blockquote_depth > 0:
                self._blockquote_depth -= 1
            elif t in self._SKIP_CONTAINERS and self._skip_depth > 0:
                self._skip_depth -= 1
            elif t == "h1":
                self._in_h1 = False
            elif t == "p" and self._in_p:
                self._in_p = False
                text = _collapse_ws("".join(self._p_parts))
                if text:
                    if self._p_in_blockquote:
                        self.blockquote_paragraphs.append(text)
                    else:
                        self.prose_paragraphs.append(text)
                self._p_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        if self._in_h1:
            self._h1_parts.append(data)
        if self._in_p and self._skip_depth == 0:
            self._p_parts.append(data)


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def normalize_site_url(site_url: str) -> str:
    """Normalize ``site-url`` to always begin and end with ``/``."""
    stripped = site_url.strip()
    if not stripped or stripped == "/":
        return "/"
    return f"/{stripped.strip('/')}/"


def load_book_config(
    book_toml: Path,
    *,
    docs_origin: str = DEFAULT_DOCS_ORIGIN,
    primary_origin: str = DEFAULT_PRIMARY_ORIGIN,
    site_url_override: str | None = None,
) -> BookConfig:
    """Load book metadata, ``site-url``, and redirect entries from ``book.toml``."""
    data: dict[str, Any] = {}
    if book_toml.is_file():
        data = tomllib.loads(book_toml.read_text(encoding="utf-8"))

    book_cfg = data.get("book") if isinstance(data.get("book"), dict) else {}
    html_cfg = (
        data.get("output", {}).get("html", {})
        if isinstance(data.get("output"), dict)
        and isinstance(data.get("output", {}).get("html"), dict)
        else {}
    )
    redirect_cfg = html_cfg.get("redirect") if isinstance(html_cfg.get("redirect"), dict) else {}

    title = str(book_cfg.get("title") or DEFAULT_BOOK_TITLE).strip() or DEFAULT_BOOK_TITLE
    description = (
        str(book_cfg.get("description") or DEFAULT_BOOK_DESCRIPTION).strip()
        or DEFAULT_BOOK_DESCRIPTION
    )
    language = str(book_cfg.get("language") or DEFAULT_LANGUAGE).strip() or DEFAULT_LANGUAGE
    authors = book_cfg.get("authors")
    publisher = (
        str(authors[0]).strip()
        if isinstance(authors, list) and authors and str(authors[0]).strip()
        else DEFAULT_PUBLISHER_NAME
    )

    raw_site_url = site_url_override if site_url_override is not None else html_cfg.get("site-url")
    site_url = (
        normalize_site_url(str(raw_site_url))
        if isinstance(raw_site_url, str) and raw_site_url.strip()
        else DEFAULT_SITE_URL
    )

    redirects = frozenset(
        str(key).replace("\\", "/").lstrip("./")
        for key in redirect_cfg
        if isinstance(key, str) and key.strip()
    )

    norm_primary = primary_origin.rstrip("/")
    return BookConfig(
        title=title,
        description=description,
        language=language,
        site_url=site_url,
        docs_origin=docs_origin.rstrip("/"),
        primary_origin=norm_primary,
        social_image=f"{norm_primary}/assets/social.jpg",
        publisher_name=publisher,
        redirects=redirects,
    )


def truncate_description(text: str, max_len: int = MAX_DESCRIPTION_LEN) -> str:
    """Truncate plain-text description cleanly at a word boundary."""
    cleaned = _collapse_ws(text)
    if len(cleaned) <= max_len:
        return cleaned
    clipped = cleaned[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-")
    if not clipped:
        clipped = cleaned[: max_len - 1].rstrip()
    return f"{clipped}…"


def extract_page_metadata(html_text: str, fallback_description: str, fallback_title: str) -> tuple[str, str]:
    """Return ``(title, description)`` extracted from built chapter HTML."""
    parser = _ChapterContentParser()
    parser.feed(html_text)
    parser.close()

    title = parser.title or parser.h1 or fallback_title
    raw_desc = ""
    for para in parser.prose_paragraphs:
        if len(para) >= 20:
            raw_desc = para
            break
    if not raw_desc and parser.prose_paragraphs:
        raw_desc = parser.prose_paragraphs[0]
    if not raw_desc and parser.blockquote_paragraphs:
        raw_desc = parser.blockquote_paragraphs[0]
    if not raw_desc:
        raw_desc = fallback_description

    return title, truncate_description(raw_desc)


def canonical_url_for_chapter(rel_posix: str, config: BookConfig) -> str:
    """Compute canonical GitHub Pages URL for a built chapter relative path."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    if norm == "index.html":
        return config.docs_base_url
    return f"{config.docs_base_url}{norm}"


def canonical_url_for_prototype(rel_posix: str, config: BookConfig) -> str:
    """Compute cross-origin canonical ``ordinality.dev`` URL for a staged prototype."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    target_path = PROTOTYPE_CANONICAL_PATHS.get(norm, "/workbench/")
    return f"{config.primary_origin}{target_path}"


def _serialize_json_ld(payload: Mapping[str, Any]) -> str:
    # Escape `</` so serialized JSON-LD can never prematurely terminate `<script>`.
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", r"<\/")


def _attr_escape(value: str) -> str:
    return html.escape(value, quote=True)


def _render_seo_block(lines: list[str]) -> str:
    body = "\n".join(f"        {line}" for line in lines)
    return f"        {SEO_BLOCK_START}\n{body}\n        {SEO_BLOCK_END}\n"


def _build_chapter_seo_block(
    *,
    rel_posix: str,
    title: str,
    description: str,
    canonical_url: str,
    config: BookConfig,
) -> str:
    og_type = "website" if rel_posix == "index.html" else "article"
    json_ld = {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        "headline": title,
        "description": description,
        "url": canonical_url,
        "inLanguage": config.language,
        "publisher": {
            "@type": "Organization",
            "name": config.publisher_name,
            "url": f"{config.primary_origin}/",
        },
        "isPartOf": {
            "@type": "WebSite",
            "name": config.title,
            "url": config.docs_base_url,
        },
    }
    esc_title = _attr_escape(title)
    esc_desc = _attr_escape(description)
    esc_url = _attr_escape(canonical_url)
    esc_site = _attr_escape(config.title)
    esc_img = _attr_escape(config.social_image)

    lines = [
        f'<meta name="description" content="{esc_desc}">',
        f'<link rel="canonical" href="{esc_url}">',
        f'<meta property="og:type" content="{og_type}">',
        f'<meta property="og:site_name" content="{esc_site}">',
        f'<meta property="og:title" content="{esc_title}">',
        f'<meta property="og:description" content="{esc_desc}">',
        f'<meta property="og:url" content="{esc_url}">',
        f'<meta property="og:image" content="{esc_img}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{esc_title}">',
        f'<meta name="twitter:description" content="{esc_desc}">',
        f'<meta name="twitter:image" content="{esc_img}">',
        f'<script type="application/ld+json">{_serialize_json_ld(json_ld)}</script>',
    ]
    return _render_seo_block(lines)


def _build_prototype_seo_block(
    *,
    rel_posix: str,
    title: str,
    description: str,
    canonical_url: str,
    is_redirect: bool,
    config: BookConfig,
) -> str:
    esc_url = _attr_escape(canonical_url)
    if is_redirect:
        lines = [
            '<meta name="robots" content="noindex, follow">',
            f'<link rel="canonical" href="{esc_url}">',
        ]
        return _render_seo_block(lines)

    schema_type = "WebApplication" if rel_posix == "prototypes/index.html" else "WebPage"
    json_ld = {
        "@context": "https://schema.org",
        "@type": schema_type,
        "name": title,
        "description": description,
        "url": canonical_url,
        "inLanguage": config.language,
        "publisher": {
            "@type": "Organization",
            "name": config.publisher_name,
            "url": f"{config.primary_origin}/",
        },
    }
    esc_title = _attr_escape(title)
    esc_desc = _attr_escape(description)
    esc_img = _attr_escape(config.social_image)
    lines = [
        f'<meta name="description" content="{esc_desc}">',
        f'<link rel="canonical" href="{esc_url}">',
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="Ordinality">',
        f'<meta property="og:title" content="{esc_title}">',
        f'<meta property="og:description" content="{esc_desc}">',
        f'<meta property="og:url" content="{esc_url}">',
        f'<meta property="og:image" content="{esc_img}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{esc_title}">',
        f'<meta name="twitter:description" content="{esc_desc}">',
        f'<meta name="twitter:image" content="{esc_img}">',
        f'<script type="application/ld+json">{_serialize_json_ld(json_ld)}</script>',
    ]
    return _render_seo_block(lines)


def _build_noindex_block(robots_value: str) -> str:
    return _render_seo_block([f'<meta name="robots" content="{_attr_escape(robots_value)}">'])


def _inject_head_block(
    html_text: str,
    block: str,
    *,
    strip_description: bool,
    strip_canonical: bool,
    strip_robots: bool,
) -> str:
    cleaned = _SEO_BLOCK_RE.sub("", html_text)
    if strip_description:
        cleaned = _META_DESC_RE.sub("", cleaned)
    if strip_canonical:
        cleaned = _LINK_CANONICAL_RE.sub("", cleaned)
    if strip_robots:
        cleaned = _META_ROBOTS_RE.sub("", cleaned)

    match = _HEAD_CLOSE_RE.search(cleaned)
    if match is None:
        return cleaned
    return f"{cleaned[: match.start()]}{block}{cleaned[match.start() :]}"


def render_robots_txt(config: BookConfig) -> str:
    """Render ``book/robots.txt`` referencing ``sitemap.xml``."""
    return f"User-agent: *\nAllow: /\nSitemap: {config.docs_base_url}sitemap.xml\n"


def render_sitemap_xml(urls: list[str]) -> str:
    """Render deterministic ``book/sitemap.xml`` for canonical chapter URLs."""
    entries = "\n".join(f"  <url><loc>{xml_escape(url)}</loc></url>" for url in urls)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>\n"
    )


def postprocess_book_seo(
    book_dir: Path,
    *,
    book_toml: Path = DEFAULT_BOOK_TOML,
    docs_origin: str = DEFAULT_DOCS_ORIGIN,
    primary_origin: str = DEFAULT_PRIMARY_ORIGIN,
    site_url: str | None = None,
) -> PostprocessSummary:
    """Post-process built mdBook HTML, inject SEO metadata, and write robots/sitemap."""
    book_root = book_dir.resolve()
    if not book_root.is_dir():
        raise FileNotFoundError(f"Built book directory does not exist: {book_dir}")

    config = load_book_config(
        book_toml,
        docs_origin=docs_origin,
        primary_origin=primary_origin,
        site_url_override=site_url,
    )

    chapter_pages = 0
    prototype_pages = 0
    noindex_pages = 0
    sitemap_urls: list[str] = []

    for html_file in sorted(book_root.rglob("*.html")):
        rel_posix = html_file.relative_to(book_root).as_posix()
        original = html_file.read_text(encoding="utf-8", errors="replace")

        if rel_posix in {"print.html", "404.html"}:
            block = _build_noindex_block("noindex, nofollow")
            updated = _inject_head_block(
                original,
                block,
                strip_description=False,
                strip_canonical=True,
                strip_robots=True,
            )
            if updated != original:
                html_file.write_text(updated, encoding="utf-8")
            noindex_pages += 1
            continue

        if rel_posix in config.redirects:
            block = _build_noindex_block("noindex, follow")
            updated = _inject_head_block(
                original,
                block,
                strip_description=False,
                strip_canonical=True,
                strip_robots=True,
            )
            if updated != original:
                html_file.write_text(updated, encoding="utf-8")
            noindex_pages += 1
            continue

        if rel_posix.startswith("prototypes/"):
            canonical_url = canonical_url_for_prototype(rel_posix, config)
            is_redirect = rel_posix == "prototypes/Home.html" or bool(
                _META_REFRESH_RE.search(original)
            )
            fallback_desc = PROTOTYPE_DESCRIPTIONS.get(rel_posix, config.description)
            title, extracted_desc = extract_page_metadata(
                original, fallback_desc, config.title
            )
            description = PROTOTYPE_DESCRIPTIONS.get(rel_posix, extracted_desc)
            block = _build_prototype_seo_block(
                rel_posix=rel_posix,
                title=title,
                description=description,
                canonical_url=canonical_url,
                is_redirect=is_redirect,
                config=config,
            )
            updated = _inject_head_block(
                original,
                block,
                strip_description=not is_redirect,
                strip_canonical=True,
                strip_robots=is_redirect,
            )
            if updated != original:
                html_file.write_text(updated, encoding="utf-8")
            prototype_pages += 1
            continue

        # Canonical documentation chapter page.
        title, description = extract_page_metadata(original, config.description, config.title)
        canonical_url = canonical_url_for_chapter(rel_posix, config)
        block = _build_chapter_seo_block(
            rel_posix=rel_posix,
            title=title,
            description=description,
            canonical_url=canonical_url,
            config=config,
        )
        updated = _inject_head_block(
            original,
            block,
            strip_description=True,
            strip_canonical=True,
            strip_robots=False,
        )
        if updated != original:
            html_file.write_text(updated, encoding="utf-8")
        chapter_pages += 1
        sitemap_urls.append(canonical_url)

    # Sort sitemap deterministically with root index first.
    sitemap_urls = sorted(
        set(sitemap_urls),
        key=lambda url: (0 if url == config.docs_base_url else 1, url),
    )

    (book_root / "robots.txt").write_text(render_robots_txt(config), encoding="utf-8")
    (book_root / "sitemap.xml").write_text(render_sitemap_xml(sitemap_urls), encoding="utf-8")

    return PostprocessSummary(
        chapter_pages=chapter_pages,
        prototype_pages=prototype_pages,
        noindex_pages=noindex_pages,
        sitemap_urls=len(sitemap_urls),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Post-process built mdBook HTML with SEO metadata, robots.txt, and sitemap.xml."
    )
    parser.add_argument(
        "--book-dir",
        type=Path,
        default=DEFAULT_BOOK_DIR,
        help=f"Built mdBook HTML directory (default: {DEFAULT_BOOK_DIR}).",
    )
    parser.add_argument(
        "--book-toml",
        type=Path,
        default=DEFAULT_BOOK_TOML,
        help=f"Path to book.toml (default: {DEFAULT_BOOK_TOML}).",
    )
    parser.add_argument(
        "--docs-origin",
        default=DEFAULT_DOCS_ORIGIN,
        help=f"Origin for hosted mdBook docs (default: {DEFAULT_DOCS_ORIGIN}).",
    )
    parser.add_argument(
        "--primary-origin",
        default=DEFAULT_PRIMARY_ORIGIN,
        help=f"Primary site origin for cross-origin prototype canonicals (default: {DEFAULT_PRIMARY_ORIGIN}).",
    )
    parser.add_argument(
        "--site-url",
        default=None,
        help="Optional site-url override (defaults to [output.html].site-url in book.toml).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        summary = postprocess_book_seo(
            args.book_dir,
            book_toml=args.book_toml,
            docs_origin=args.docs_origin,
            primary_origin=args.primary_origin,
            site_url=args.site_url,
        )
    except FileNotFoundError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: post-processed SEO metadata for {summary.chapter_pages} chapter(s), "
        f"{summary.prototype_pages} prototype page(s), and {summary.noindex_pages} noindex page(s); "
        f"wrote robots.txt and sitemap.xml ({summary.sitemap_urls} URL(s))"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
