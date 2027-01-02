#!/usr/bin/env python3
"""Offline local HTML link checker for the built mdBook site under ``book/``.

Runs after the post-prune staging step in ``.github/workflows/pages.yml`` and
fails closed if any built HTML page under ``book/`` contains a broken local
link, a parent-escaping relative path, a root-relative path outside the
configured ``site-url``, or an unrendered ``.md`` link target.

Strictly offline and stdlib-only (zero external dependencies, zero network I/O).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

DEFAULT_BOOK_DIR = Path("book")
DEFAULT_BOOK_TOML = Path("book.toml")
DEFAULT_REPO_ROOT = Path(".")
DEFAULT_SITE_URL = "/ordinality/"
DEFAULT_DOCS_ORIGIN = "https://ordinality-labs.github.io"
DEFAULT_PRIMARY_ORIGIN = "https://ordinality.dev"
DEFAULT_GIT_REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DEFAULT_GIT_BRANCH = "main"

EXTERNAL_SCHEMES = frozenset({"http", "https", "mailto", "tel", "javascript", "data"})
SKIP_HTML_FILES = frozenset({"print.html"})
_HREF_ATTR_RE = re.compile(r'href=(["\'])([^"\']*)\1')

REQUIRED_OG_PROPS = (
    "og:type",
    "og:locale",
    "og:title",
    "og:description",
    "og:url",
    "og:image",
    "og:image:type",
    "og:image:width",
    "og:image:height",
    "og:image:alt",
)
REQUIRED_TWITTER_NAMES = (
    "twitter:card",
    "twitter:title",
    "twitter:description",
    "twitter:image",
    "twitter:image:alt",
)
_LASTMOD_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PROTOTYPE_CANONICAL_PATHS: dict[str, str] = {
    "prototypes/index.html": "/workbench/",
    "prototypes/Home.html": "/workbench/",
    "prototypes/HowItWorks.html": "/how-it-works/",
    "prototypes/TryIt.html": "/try/",
}


@dataclass(frozen=True)
class LinkError:
    """A single broken or disallowed local HTML link."""

    html_rel: str
    line: int
    attr: str
    raw_url: str
    reason: str

    def format(self) -> str:
        return f"{self.html_rel}:{self.line}: {self.attr}=\"{self.raw_url}\" -> {self.reason}"


class _HtmlLinkParser(HTMLParser):
    """Collect ``href`` and ``src`` attributes with 1-based line numbers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[int, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        line = self.getpos()[0]
        for attr_name, attr_value in attrs:
            if attr_name in ("href", "src") and attr_value is not None:
                trimmed = attr_value.strip()
                if trimmed:
                    self.links.append((line, attr_name, trimmed))


def normalize_site_url(site_url: str) -> str:
    """Normalize ``site-url`` to always begin and end with ``/``."""
    stripped = site_url.strip()
    if not stripped or stripped == "/":
        return "/"
    return f"/{stripped.strip('/')}/"


def load_site_url(book_toml: Path) -> str:
    """Read ``[output.html].site-url`` from ``book.toml`` when present."""
    if not book_toml.is_file():
        return DEFAULT_SITE_URL
    data = tomllib.loads(book_toml.read_text(encoding="utf-8"))
    html_cfg = data.get("output", {}).get("html", {})
    raw = html_cfg.get("site-url")
    if isinstance(raw, str) and raw.strip():
        return normalize_site_url(raw)
    return DEFAULT_SITE_URL


def load_git_repo_url(book_toml: Path) -> str:
    """Read ``[output.html].git-repository-url`` from ``book.toml`` when present."""
    if not book_toml.is_file():
        return DEFAULT_GIT_REPO_URL
    data = tomllib.loads(book_toml.read_text(encoding="utf-8"))
    html_cfg = data.get("output", {}).get("html", {})
    raw = html_cfg.get("git-repository-url")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().rstrip("/")
    return DEFAULT_GIT_REPO_URL


def load_book_src_dir(book_toml: Path) -> str:
    """Read ``[book].src`` from ``book.toml`` when present."""
    if not book_toml.is_file():
        return "docs"
    data = tomllib.loads(book_toml.read_text(encoding="utf-8"))
    raw = data.get("book", {}).get("src")
    if isinstance(raw, str) and raw.strip():
        return raw.strip().strip("/")
    return "docs"


def load_book_redirects(book_toml: Path) -> frozenset[str]:
    """Read ``[output.html.redirect]`` keys from ``book.toml`` when present."""
    if not book_toml.is_file():
        return frozenset()
    data = tomllib.loads(book_toml.read_text(encoding="utf-8"))
    redirect_cfg = data.get("output", {}).get("html", {}).get("redirect", {})
    if not isinstance(redirect_cfg, dict):
        return frozenset()
    return frozenset(
        str(key).replace("\\", "/").lstrip("./")
        for key in redirect_cfg
        if isinstance(key, str) and key.strip()
    )


def rewrite_frozen_repo_links(
    book_dir: Path,
    html_rel_paths: Sequence[str],
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    git_repo_url: str = DEFAULT_GIT_REPO_URL,
    src_dir: str = "docs",
    branch: str = DEFAULT_GIT_BRANCH,
) -> int:
    """Rewrite parent-escaping in-repo ``href`` links in explicitly listed frozen HTML files.

    Frozen specification documents (such as ``docs/m3/format.md`` pinned by the M8
    compatibility manifest) cannot have their source markdown edited without
    breaking cryptographic pins. This rewrites only ``../`` links that resolve to
    an existing file or directory inside ``repo_root``; missing or invalid links
    are left untouched so ``check_book_links`` still fails closed.
    """
    book_root = book_dir.resolve()
    resolved_repo = repo_root.resolve()
    base_url = git_repo_url.rstrip("/")
    rewritten_total = 0

    for rel_str in html_rel_paths:
        html_file = (book_root / rel_str).resolve()
        try:
            rel_path = html_file.relative_to(book_root)
        except ValueError:
            continue
        if not html_file.is_file():
            continue

        source_dir = (resolved_repo / src_dir / rel_path.parent).resolve()
        original = html_file.read_text(encoding="utf-8", errors="replace")

        def _replace(match: re.Match[str]) -> str:
            nonlocal rewritten_total
            quote, raw_url = match.group(1), match.group(2)
            trimmed = raw_url.strip()
            if not trimmed or trimmed.startswith(("#", "/", "//")):
                return match.group(0)
            parsed = urlsplit(trimmed)
            if parsed.scheme:
                return match.group(0)
            path_str = unquote(parsed.path)
            if not path_str.startswith(".."):
                return match.group(0)

            book_candidate = (html_file.parent / path_str).resolve()
            try:
                book_candidate.relative_to(book_root)
                return match.group(0)
            except ValueError:
                pass

            repo_candidate = (source_dir / path_str).resolve()
            try:
                repo_rel = repo_candidate.relative_to(resolved_repo).as_posix()
            except ValueError:
                return match.group(0)

            if repo_candidate.is_file():
                kind = "blob"
            elif repo_candidate.is_dir():
                kind = "tree"
            else:
                return match.group(0)

            suffix = ""
            if parsed.query:
                suffix += f"?{parsed.query}"
            if parsed.fragment:
                suffix += f"#{parsed.fragment}"
            rewritten_total += 1
            return f"href={quote}{base_url}/{kind}/{branch}/{repo_rel}{suffix}{quote}"

        updated = _HREF_ATTR_RE.sub(_replace, original)
        if updated != original:
            html_file.write_text(updated, encoding="utf-8")

    return rewritten_total


def _resolve_local_target(
    book_root: Path,
    html_file: Path,
    path_str: str,
    site_url: str,
) -> tuple[Path | None, str | None]:
    """Resolve a local link path against ``book_root`` and ``html_file``."""
    if path_str.startswith("/"):
        if site_url != "/" and not path_str.startswith(site_url):
            if path_str == site_url.rstrip("/"):
                rel_from_root = ""
            else:
                return None, f"root-relative path escapes configured site-url ({site_url})"
        else:
            rel_from_root = path_str[len(site_url) :] if site_url != "/" else path_str.lstrip("/")
        candidate = (book_root / rel_from_root).resolve()
    else:
        candidate = (html_file.parent / path_str).resolve()

    try:
        candidate.relative_to(book_root)
    except ValueError:
        return None, "relative path escapes book root"

    return candidate, None


def check_book_links(
    book_dir: Path,
    *,
    site_url: str = DEFAULT_SITE_URL,
) -> tuple[int, int, list[LinkError]]:
    """Validate all local ``href`` and ``src`` links in HTML files under ``book_dir``.

    Returns ``(checked_html_files, checked_local_links, errors)``.
    """
    book_root = book_dir.resolve()
    if not book_root.is_dir():
        return 0, 0, [LinkError(book_dir.as_posix(), 1, "dir", book_dir.as_posix(), "book directory does not exist")]

    norm_site_url = normalize_site_url(site_url)
    html_files = sorted(book_root.rglob("*.html"))
    checked_files = 0
    checked_links = 0
    errors: list[LinkError] = []

    for html_file in html_files:
        rel_posix = html_file.relative_to(book_root).as_posix()
        if html_file.name in SKIP_HTML_FILES and html_file.parent == book_root:
            continue

        checked_files += 1
        parser = _HtmlLinkParser()
        parser.feed(html_file.read_text(encoding="utf-8", errors="replace"))
        parser.close()

        for line, attr, raw_url in parser.links:
            if raw_url.startswith("#"):
                continue
            if raw_url.startswith("//"):
                continue
            parsed = urlsplit(raw_url)
            if parsed.scheme.lower() in EXTERNAL_SCHEMES:
                continue
            if parsed.scheme:
                continue

            path_str = unquote(parsed.path)
            if not path_str:
                continue

            checked_links += 1

            if path_str.lower().endswith(".md"):
                errors.append(
                    LinkError(
                        rel_posix,
                        line,
                        attr,
                        raw_url,
                        "unrendered markdown (.md) link target",
                    )
                )
                continue

            target, resolve_err = _resolve_local_target(book_root, html_file, path_str, norm_site_url)
            if resolve_err is not None or target is None:
                errors.append(LinkError(rel_posix, line, attr, raw_url, resolve_err or "unresolved target"))
                continue

            if target.is_dir():
                if not (target / "index.html").is_file():
                    errors.append(
                        LinkError(rel_posix, line, attr, raw_url, "directory target missing index.html")
                    )
            elif not target.is_file():
                errors.append(LinkError(rel_posix, line, attr, raw_url, "missing target file"))

    return checked_files, checked_links, errors


@dataclass(frozen=True)
class SeoError:
    """A single SEO, canonical, JSON-LD, robots, or sitemap validation failure."""

    rel_path: str
    reason: str

    def format(self) -> str:
        return f"{self.rel_path}: {self.reason}"


class _HeadSeoParser(HTMLParser):
    """Collect SEO meta/link tags and JSON-LD script blocks from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.descriptions: list[str] = []
        self.robots: list[str] = []
        self.canonicals: list[str] = []
        self.og: dict[str, list[str]] = {}
        self.twitter: dict[str, list[str]] = {}
        self.json_ld_blocks: list[str] = []
        self.has_meta_refresh = False
        self._in_json_ld = False
        self._json_ld_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                self.has_meta_refresh = True
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            content = attr_map.get("content", "")
            if name == "description":
                self.descriptions.append(content)
            elif name == "robots":
                self.robots.append(content)
            elif name.startswith("twitter:"):
                self.twitter.setdefault(name, []).append(content)
            if prop.startswith("og:"):
                self.og.setdefault(prop, []).append(content)
        elif t == "link":
            rel_tokens = {tok.lower() for tok in attr_map.get("rel", "").split()}
            if "canonical" in rel_tokens:
                self.canonicals.append(attr_map.get("href", ""))
        elif t == "script":
            script_type = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            if script_type == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_json_ld:
            self._in_json_ld = False
            self.json_ld_blocks.append("".join(self._json_ld_parts).strip())
            self._json_ld_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_json_ld:
            self._json_ld_parts.append(data)


def _validate_social_image_url(
    *,
    rel_posix: str,
    tag_name: str,
    image_url: str,
    book_root: Path,
    docs_base_url: str,
    errors: list[SeoError],
) -> None:
    assets_prefix = f"{docs_base_url}assets/"
    if not image_url.startswith(assets_prefix):
        errors.append(
            SeoError(
                rel_posix,
                f'{tag_name}="{image_url}" must be a same-origin asset under {assets_prefix}',
            )
        )
        return
    rel_asset = unquote(image_url[len(docs_base_url) :])
    assets_root = (book_root / "assets").resolve()
    target = (book_root / rel_asset).resolve()
    try:
        target.relative_to(assets_root)
    except ValueError:
        errors.append(SeoError(rel_posix, f'{tag_name}="{image_url}" escapes book/assets/'))
        return
    if not target.is_file():
        errors.append(
            SeoError(rel_posix, f'{tag_name}="{image_url}" references missing staged file {rel_asset}')
        )


def _validate_social_meta(
    *,
    rel_posix: str,
    parser: _HeadSeoParser,
    book_root: Path,
    docs_base_url: str,
    errors: list[SeoError],
) -> None:
    for prop in REQUIRED_OG_PROPS:
        vals = [v for v in parser.og.get(prop, []) if v]
        if not vals:
            errors.append(SeoError(rel_posix, f'missing OpenGraph tag property="{prop}"'))

    for name in REQUIRED_TWITTER_NAMES:
        vals = [v for v in parser.twitter.get(name, []) if v]
        if not vals:
            errors.append(SeoError(rel_posix, f'missing Twitter Card tag name="{name}"'))

    og_locale_vals = [v for v in parser.og.get("og:locale", []) if v]
    if og_locale_vals and og_locale_vals[0] != "en_US":
        errors.append(SeoError(rel_posix, f'expected og:locale="en_US", got {og_locale_vals[0]!r}'))

    og_img_type_vals = [v for v in parser.og.get("og:image:type", []) if v]
    if og_img_type_vals and og_img_type_vals[0] != "image/jpeg":
        errors.append(
            SeoError(rel_posix, f'expected og:image:type="image/jpeg", got {og_img_type_vals[0]!r}')
        )

    for dim_prop in ("og:image:width", "og:image:height"):
        dim_vals = [v for v in parser.og.get(dim_prop, []) if v]
        if dim_vals and (not dim_vals[0].isdigit() or int(dim_vals[0]) <= 0):
            errors.append(SeoError(rel_posix, f'{dim_prop} must be a positive integer, got {dim_vals[0]!r}'))

    for img_url in [v for v in parser.og.get("og:image", []) if v]:
        _validate_social_image_url(
            rel_posix=rel_posix,
            tag_name="og:image",
            image_url=img_url,
            book_root=book_root,
            docs_base_url=docs_base_url,
            errors=errors,
        )
    for img_url in [v for v in parser.twitter.get("twitter:image", []) if v]:
        _validate_social_image_url(
            rel_posix=rel_posix,
            tag_name="twitter:image",
            image_url=img_url,
            book_root=book_root,
            docs_base_url=docs_base_url,
            errors=errors,
        )


def _validate_chapter_json_ld(
    rel_posix: str,
    json_ld_blocks: Sequence[str],
    errors: list[SeoError],
) -> None:
    if not json_ld_blocks:
        errors.append(SeoError(rel_posix, 'missing <script type="application/ld+json"> block'))
        return
    expected_primary = "CollectionPage" if rel_posix == "index.html" else "TechArticle"
    for idx, raw_block in enumerate(json_ld_blocks, start=1):
        try:
            payload = json.loads(raw_block)
        except json.JSONDecodeError as exc:
            errors.append(SeoError(rel_posix, f"invalid JSON-LD block #{idx}: {exc}"))
            continue
        if not isinstance(payload, dict) or payload.get("@context") != "https://schema.org":
            errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} missing @context='https://schema.org'"))
            continue
        graph = payload.get("@graph")
        if not isinstance(graph, list) or not graph:
            errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} missing non-empty @graph list"))
            continue
        nodes_by_type: dict[str, dict[str, object]] = {}
        for node_idx, node in enumerate(graph, start=1):
            if not isinstance(node, dict) or not node.get("@type"):
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} @graph[{node_idx}] missing @type"))
                continue
            raw_type = node["@type"]
            types = raw_type if isinstance(raw_type, list) else [raw_type]
            for t in types:
                if isinstance(t, str) and t.strip():
                    nodes_by_type.setdefault(t, node)
        for req_type in ("Organization", "WebSite", "BreadcrumbList", expected_primary):
            if req_type not in nodes_by_type:
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} @graph missing {req_type} node"))
        org_node = nodes_by_type.get("Organization")
        if org_node is not None:
            logo = org_node.get("logo")
            if not isinstance(logo, dict) or not isinstance(logo.get("url"), str) or not logo["url"].strip():
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} Organization missing logo.url"))
        bc_node = nodes_by_type.get("BreadcrumbList")
        if bc_node is not None:
            items = bc_node.get("itemListElement")
            if not isinstance(items, list) or not items:
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} BreadcrumbList missing itemListElement"))
        primary = nodes_by_type.get(expected_primary)
        if primary is not None:
            dm = primary.get("dateModified")
            if not isinstance(dm, str) or not _LASTMOD_RE.fullmatch(dm):
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} {expected_primary} missing valid dateModified"))
            else:
                try:
                    date.fromisoformat(dm)
                except ValueError:
                    errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} {expected_primary} has invalid dateModified {dm!r}"))
            img = primary.get("image")
            if not isinstance(img, dict) or img.get("@type") != "ImageObject" or not isinstance(img.get("url"), str) or not img["url"].strip():
                errors.append(SeoError(rel_posix, f"JSON-LD block #{idx} {expected_primary} missing ImageObject image"))


def check_book_seo(
    book_dir: Path,
    *,
    site_url: str = DEFAULT_SITE_URL,
    docs_origin: str = DEFAULT_DOCS_ORIGIN,
    primary_origin: str = DEFAULT_PRIMARY_ORIGIN,
    redirects: frozenset[str] = frozenset(),
) -> list[SeoError]:
    """Validate SEO metadata, JSON-LD, noindex rules, robots.txt, and sitemap.xml."""
    book_root = book_dir.resolve()
    if not book_root.is_dir():
        return [SeoError(book_dir.as_posix(), "book directory does not exist")]

    norm_site_url = normalize_site_url(site_url)
    docs_base_url = f"{docs_origin.rstrip('/')}{norm_site_url}"
    norm_primary = primary_origin.rstrip("/")
    errors: list[SeoError] = []

    expected_sitemap_urls: set[str] = set()
    descriptions_seen: dict[str, str] = {}

    for html_file in sorted(book_root.rglob("*.html")):
        rel_posix = html_file.relative_to(book_root).as_posix()
        parser = _HeadSeoParser()
        parser.feed(html_file.read_text(encoding="utf-8", errors="replace"))
        parser.close()

        if rel_posix in {"print.html", "404.html"} or rel_posix in redirects:
            if not any("noindex" in r.lower() for r in parser.robots):
                errors.append(SeoError(rel_posix, 'missing <meta name="robots" content="noindex...">'))
            if rel_posix in {"print.html", "404.html"} and parser.canonicals:
                errors.append(SeoError(rel_posix, "noindex error/print page must not emit rel=canonical"))
            continue

        if rel_posix.startswith("prototypes/"):
            expected_proto_canonical = f"{norm_primary}{PROTOTYPE_CANONICAL_PATHS.get(rel_posix, '/workbench/')}"
            if len(parser.canonicals) != 1 or parser.canonicals[0] != expected_proto_canonical:
                errors.append(
                    SeoError(
                        rel_posix,
                        f'expected cross-origin rel="canonical"={expected_proto_canonical!r}, got {parser.canonicals!r}',
                    )
                )
            is_proto_redirect = (
                rel_posix == "prototypes/Home.html"
                or parser.has_meta_refresh
                or any("noindex" in r.lower() for r in parser.robots)
            )
            if not is_proto_redirect:
                _validate_social_meta(
                    rel_posix=rel_posix,
                    parser=parser,
                    book_root=book_root,
                    docs_base_url=docs_base_url,
                    errors=errors,
                )
            continue

        expected_canonical = docs_base_url if rel_posix == "index.html" else f"{docs_base_url}{rel_posix}"
        expected_sitemap_urls.add(expected_canonical)

        if len(parser.descriptions) != 1 or not parser.descriptions[0]:
            errors.append(SeoError(rel_posix, f"expected 1 non-empty meta description, got {len(parser.descriptions)}"))
        else:
            desc = parser.descriptions[0]
            prior = descriptions_seen.get(desc)
            if prior is not None:
                errors.append(SeoError(rel_posix, f"duplicate meta description also used by {prior}"))
            else:
                descriptions_seen[desc] = rel_posix

        if len(parser.canonicals) != 1 or parser.canonicals[0] != expected_canonical:
            errors.append(
                SeoError(
                    rel_posix,
                    f'expected rel="canonical"={expected_canonical!r}, got {parser.canonicals!r}',
                )
            )

        _validate_social_meta(
            rel_posix=rel_posix,
            parser=parser,
            book_root=book_root,
            docs_base_url=docs_base_url,
            errors=errors,
        )

        _validate_chapter_json_ld(rel_posix, parser.json_ld_blocks, errors)

    robots_path = book_root / "robots.txt"
    expected_sitemap_line = f"Sitemap: {docs_base_url}sitemap.xml"
    if not robots_path.is_file():
        errors.append(SeoError("robots.txt", "missing robots.txt"))
    else:
        robots_text = robots_path.read_text(encoding="utf-8", errors="replace")
        if expected_sitemap_line not in robots_text:
            errors.append(SeoError("robots.txt", f"missing {expected_sitemap_line!r}"))

    sitemap_path = book_root / "sitemap.xml"
    if not sitemap_path.is_file():
        errors.append(SeoError("sitemap.xml", "missing sitemap.xml"))
    else:
        try:
            root_el = ET.fromstring(sitemap_path.read_text(encoding="utf-8"))
        except ET.ParseError as exc:
            errors.append(SeoError("sitemap.xml", f"invalid XML: {exc}"))
        else:
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            locs: list[str] = []
            for url_el in root_el.findall(".//sm:url", ns):
                loc_el = url_el.find("sm:loc", ns)
                loc = (loc_el.text or "").strip() if loc_el is not None else ""
                if loc:
                    locs.append(loc)
                lastmod_el = url_el.find("sm:lastmod", ns)
                lastmod = (lastmod_el.text or "").strip() if lastmod_el is not None else ""
                if not lastmod:
                    errors.append(SeoError("sitemap.xml", f"missing <lastmod> for {loc or '<unknown>'}"))
                elif not _LASTMOD_RE.fullmatch(lastmod):
                    errors.append(
                        SeoError(
                            "sitemap.xml",
                            f"invalid <lastmod> {lastmod!r} for {loc or '<unknown>'} (expected YYYY-MM-DD)",
                        )
                    )
                else:
                    try:
                        date.fromisoformat(lastmod)
                    except ValueError:
                        errors.append(
                            SeoError(
                                "sitemap.xml",
                                f"invalid calendar date in <lastmod> {lastmod!r} for {loc or '<unknown>'}",
                            )
                        )
            loc_set = set(locs)
            if len(locs) != len(loc_set):
                errors.append(SeoError("sitemap.xml", "contains duplicate <loc> entries"))
            missing_urls = sorted(expected_sitemap_urls - loc_set)
            for url in missing_urls:
                errors.append(SeoError("sitemap.xml", f"missing canonical chapter URL {url}"))
            extra_urls = sorted(loc_set - expected_sitemap_urls)
            for url in extra_urls:
                errors.append(SeoError("sitemap.xml", f"unexpected non-canonical URL {url}"))

    return errors


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify all local HTML links and SEO metadata under the built mdBook directory offline."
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
        help=f"Path to book.toml for reading site-url (default: {DEFAULT_BOOK_TOML}).",
    )
    parser.add_argument(
        "--site-url",
        default=None,
        help="Optional site-url override (defaults to [output.html].site-url in book.toml).",
    )
    parser.add_argument(
        "--docs-origin",
        default=DEFAULT_DOCS_ORIGIN,
        help=f"Hosted mdBook origin for SEO canonical/sitemap checks (default: {DEFAULT_DOCS_ORIGIN}).",
    )
    parser.add_argument(
        "--primary-origin",
        default=DEFAULT_PRIMARY_ORIGIN,
        help=f"Primary site origin for prototype cross-origin canonical checks (default: {DEFAULT_PRIMARY_ORIGIN}).",
    )
    parser.add_argument(
        "--skip-seo",
        action="store_true",
        help="Skip SEO metadata, robots.txt, and sitemap.xml checks (links only).",
    )
    parser.add_argument(
        "--rewrite-repo-links",
        action="append",
        default=[],
        metavar="REL_HTML",
        help="Built HTML path (relative to --book-dir) whose frozen parent-escaping in-repo hrefs should be rewritten to GitHub URLs before checking.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help=f"Repository root used to validate --rewrite-repo-links targets (default: {DEFAULT_REPO_ROOT}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.rewrite_repo_links:
        rewrite_frozen_repo_links(
            args.book_dir,
            args.rewrite_repo_links,
            repo_root=args.repo_root,
            git_repo_url=load_git_repo_url(args.book_toml),
            src_dir=load_book_src_dir(args.book_toml),
        )
    site_url = normalize_site_url(args.site_url) if args.site_url else load_site_url(args.book_toml)
    checked_files, checked_links, errors = check_book_links(args.book_dir, site_url=site_url)
    seo_errors: list[SeoError] = []
    if not args.skip_seo:
        seo_errors = check_book_seo(
            args.book_dir,
            site_url=site_url,
            docs_origin=args.docs_origin,
            primary_origin=args.primary_origin,
            redirects=load_book_redirects(args.book_toml),
        )

    if errors or seo_errors:
        if errors:
            print(
                f"FAIL: found {len(errors)} broken or unrendered local link(s) across "
                f"{checked_files} HTML file(s) ({checked_links} local links checked):",
                file=sys.stderr,
            )
            for err in errors:
                print(f"  {err.format()}", file=sys.stderr)
        if seo_errors:
            print(
                f"FAIL: found {len(seo_errors)} SEO metadata/sitemap error(s) under "
                f"{args.book_dir.as_posix()}:",
                file=sys.stderr,
            )
            for seo_err in seo_errors:
                print(f"  {seo_err.format()}", file=sys.stderr)
        return 1

    print(
        f"OK: verified {checked_links} local links and SEO metadata across {checked_files} HTML file(s) "
        f"under {args.book_dir.as_posix()} (site-url={site_url})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
