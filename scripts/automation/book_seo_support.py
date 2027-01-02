"""Offline stdlib-only social card staging and sitemap lastmod helpers for mdBook SEO."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_OG_LOCALE = "en_US"
DEFAULT_SOCIAL_IMAGE_TYPE = "image/jpeg"
DEFAULT_SOCIAL_WIDTH = 1200
DEFAULT_SOCIAL_HEIGHT = 630
DEFAULT_LOGO_WIDTH = 512
DEFAULT_LOGO_HEIGHT = 512

_SUMMARY_HEADING_RE = re.compile(r"^#+\s+(.+?)\s*$")
_SUMMARY_LIST_ITEM_RE = re.compile(r"^([ \t]*)[-*+]\s+\[([^\]]+)\]\(([^)]+)\)")
_SUMMARY_LINK_RE = re.compile(r"^\[([^\]]+)\]\(([^)]+)\)")


class ShallowCloneError(RuntimeError):
    """Raised in CI when computing book/sitemap.xml <lastmod> on a shallow Git clone."""


@dataclass(frozen=True)
class SocialCardMeta:
    """Resolved social card metadata and fingerprinted relative asset path."""

    route: str
    file: str
    width: int
    height: int
    alt: str
    content_type: str
    fingerprinted_rel: str
    source_bytes: bytes


def hash_bytes_16(data: bytes) -> str:
    """Return the first 16 lowercase hex chars of SHA-256, matching site/build.mjs."""
    return hashlib.sha256(data).hexdigest()[:16]


def fingerprint_filename(filename: str, digest16: str) -> str:
    """Insert ``.<digest16>`` before the file extension, matching site/build.mjs."""
    dot = filename.rfind(".")
    if dot <= 0:
        return f"{filename}.{digest16}"
    return f"{filename[:dot]}.{digest16}{filename[dot:]}"


def resolve_site_dir(book_toml: Path, repo_root: Path | None = None, site_dir: Path | None = None) -> Path:
    """Resolve the directory containing ``social-cards.json`` and ``social-*.jpg``."""
    if site_dir is not None:
        return site_dir.resolve()
    candidates: list[Path] = []
    if repo_root is not None:
        candidates.append(repo_root.resolve() / "site")
    candidates.append(book_toml.resolve().parent / "site")
    candidates.append(Path(__file__).resolve().parents[2] / "site")
    for candidate in candidates:
        if (candidate / "social-cards.json").is_file():
            return candidate
    return candidates[0]


def load_social_card_manifest(site_dir: Path) -> dict[str, SocialCardMeta]:
    """Load route -> ``SocialCardMeta`` entries from ``site/social-cards.json``."""
    manifest_path = site_dir / "social-cards.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Social card manifest not found: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    dims = raw.get("dimensions") if isinstance(raw.get("dimensions"), dict) else {}
    width = int(dims.get("width") or DEFAULT_SOCIAL_WIDTH)
    height = int(dims.get("height") or DEFAULT_SOCIAL_HEIGHT)

    cards_raw = raw.get("cards")
    if not isinstance(cards_raw, list) or not cards_raw:
        raise ValueError(f"{manifest_path} must declare a non-empty 'cards' array")

    by_route: dict[str, SocialCardMeta] = {}
    for entry in cards_raw:
        if not isinstance(entry, dict):
            continue
        route = str(entry.get("route") or "").strip()
        filename = str(entry.get("file") or "").strip()
        alt = str(entry.get("alt") or "").strip()
        if not route or not filename or not alt:
            raise ValueError(f"{manifest_path} has incomplete social card entry: {entry!r}")
        img_path = site_dir / filename
        if not img_path.is_file():
            raise FileNotFoundError(f"Social card asset referenced by manifest not found: {img_path}")
        data = img_path.read_bytes()
        digest16 = hash_bytes_16(data)
        fingerprinted_name = fingerprint_filename(filename, digest16)
        by_route[route] = SocialCardMeta(
            route=route,
            file=filename,
            width=width,
            height=height,
            alt=alt,
            content_type=DEFAULT_SOCIAL_IMAGE_TYPE,
            fingerprinted_rel=f"assets/{fingerprinted_name}",
            source_bytes=data,
        )
    return by_route


def stage_book_social_cards(book_root: Path, cards: Sequence[SocialCardMeta]) -> list[Path]:
    """Stage fingerprinted social card JPEGs into ``book/assets/`` idempotently.

    Removes any stale ``social*.jpg`` files under ``book/assets/`` not in ``cards``.
    """
    assets_dir = book_root / "assets"
    expected_names = {Path(card.fingerprinted_rel).name for card in cards}
    if assets_dir.is_dir():
        for existing in sorted(assets_dir.glob("social*.jpg")):
            if existing.name not in expected_names:
                existing.unlink()

    if not cards:
        return []

    assets_dir.mkdir(parents=True, exist_ok=True)
    staged: list[Path] = []
    seen: set[str] = set()
    for card in cards:
        if card.fingerprinted_rel in seen:
            continue
        seen.add(card.fingerprinted_rel)
        target = book_root / card.fingerprinted_rel
        if not target.is_file() or target.read_bytes() != card.source_bytes:
            target.write_bytes(card.source_bytes)
        staged.append(target)
    return staged


def format_utc_date(epoch_seconds: float) -> str:
    """Format a POSIX timestamp as a UTC ``YYYY-MM-DD`` date string."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%d")


def is_shallow_git_repository(repo_root: Path) -> bool:
    """Return True if ``repo_root`` is inside a shallow Git clone."""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def guard_shallow_git_history(
    repo_root: Path,
    env: Mapping[str, str] | None = None,
) -> None:
    """Guard against shallow clones when computing ``book/sitemap.xml`` ``<lastmod>``.

    Matches ``site/build_lastmod.mjs:guardShallowGitHistory``.
    """
    env_map = os.environ if env is None else env
    source_date_epoch = (env_map.get("SOURCE_DATE_EPOCH") or "").strip()
    if source_date_epoch and source_date_epoch.isdigit():
        return
    if (env_map.get("ORD_ALLOW_SHALLOW_LASTMOD") or "").strip() == "1":
        return
    if not is_shallow_git_repository(repo_root):
        return

    ci_raw = (env_map.get("CI") or "").strip().lower()
    if ci_raw in {"true", "1"}:
        raise ShallowCloneError(
            "Shallow Git clone detected while computing book/sitemap.xml <lastmod> dates. "
            "Configure actions/checkout with `fetch-depth: 0` and `filter: blob:none` "
            "(or set SOURCE_DATE_EPOCH or ORD_ALLOW_SHALLOW_LASTMOD=1 to override)."
        )
    print(
        "WARNING: Shallow Git clone detected; book/sitemap.xml <lastmod> dates may collapse to HEAD. "
        "Use a full-history clone (or `fetch-depth: 0` with `filter: blob:none` in CI), "
        "or set SOURCE_DATE_EPOCH or ORD_ALLOW_SHALLOW_LASTMOD=1 to silence this warning.",
        file=sys.stderr,
    )


def chapter_source_candidates(rel_posix: str, src_dir: str, repo_root: Path) -> list[str]:
    """Map a built chapter HTML path back to source Markdown path(s) under ``[book].src``."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    prefix = src_dir.strip("/")
    join_src = (lambda rel: f"{prefix}/{rel}") if prefix else (lambda rel: rel)

    if norm == "index.html":
        candidates = [join_src("index.md"), join_src("README.md")]
    elif norm.endswith("/index.html"):
        parent = norm[: -len("index.html")]
        candidates = [join_src(f"{parent}README.md"), join_src(f"{parent}index.md")]
    elif norm.endswith(".html"):
        stem = norm[: -len(".html")]
        candidates = [join_src(f"{stem}.md")]
    else:
        candidates = []

    for candidate in candidates:
        if (repo_root / candidate).is_file():
            return [candidate]
    return candidates


def last_mod_date(
    repo_root: Path,
    rel_paths: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    fallback_file: Path | None = None,
) -> str:
    """Compute UTC ``YYYY-MM-DD`` lastmod: ``SOURCE_DATE_EPOCH`` -> ``git log`` -> mtime."""
    env_map = os.environ if env is None else env
    source_date_epoch = (env_map.get("SOURCE_DATE_EPOCH") or "").strip()
    if source_date_epoch and source_date_epoch.isdigit():
        return format_utc_date(int(source_date_epoch))

    existing = [rel for rel in rel_paths if (repo_root / rel).is_file()]
    candidates = existing if existing else list(rel_paths)
    if candidates:
        try:
            proc = subprocess.run(
                ["git", "log", "-1", "--format=%ct", "--", *candidates],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            raw = proc.stdout.strip()
            if proc.returncode == 0 and raw.isdigit():
                return format_utc_date(int(raw))
        except OSError:
            pass

    latest_mtime = 0.0
    for rel in existing:
        mtime = (repo_root / rel).stat().st_mtime
        if mtime > latest_mtime:
            latest_mtime = mtime
    if latest_mtime <= 0.0 and fallback_file is not None and fallback_file.is_file():
        latest_mtime = fallback_file.stat().st_mtime
    return format_utc_date(latest_mtime if latest_mtime > 0.0 else time.time())


@dataclass(frozen=True)
class SummaryChapter:
    """Chapter hierarchy metadata parsed from ``docs/SUMMARY.md``."""

    html_rel: str
    title: str
    section: str | None
    parents: tuple[tuple[str, str], ...]


def md_rel_to_html_rel(rel_md: str) -> str:
    """Map a Markdown path from ``SUMMARY.md`` to its built mdBook HTML path."""
    norm = rel_md.strip().strip("<>").replace("\\", "/").lstrip("./")
    if norm in {"README.md", "index.md"}:
        return "index.html"
    if norm.endswith("/README.md"):
        return f"{norm[: -len('README.md')]}index.html"
    if norm.endswith("/index.md"):
        return f"{norm[: -len('index.md')]}index.html"
    if norm.endswith(".md"):
        return f"{norm[:-3]}.html"
    return norm


def load_summary_chapters(summary_path: Path) -> dict[str, SummaryChapter]:
    """Parse ``SUMMARY.md`` into a mapping from built chapter HTML path to hierarchy metadata.

    Returns an empty dict when ``summary_path`` is missing so callers degrade gracefully.
    """
    if not summary_path.is_file():
        return {}

    chapters: dict[str, SummaryChapter] = {}
    current_section: str | None = None
    stack: list[tuple[int, str, str]] = []

    for raw_line in summary_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_line.strip():
            continue

        heading_match = _SUMMARY_HEADING_RE.match(raw_line)
        if heading_match:
            heading = heading_match.group(1).strip()
            if heading.lower() != "summary":
                current_section = heading
                stack.clear()
            continue

        list_match = _SUMMARY_LIST_ITEM_RE.match(raw_line)
        if list_match:
            indent_level = len(list_match.group(1).expandtabs(4))
            title = list_match.group(2).strip()
            raw_target = list_match.group(3).strip()
            if not raw_target:
                continue
            html_rel = md_rel_to_html_rel(raw_target)
            while stack and stack[-1][0] >= indent_level:
                stack.pop()
            parents = tuple((p_title, p_html) for _, p_title, p_html in stack)
            chapters[html_rel] = SummaryChapter(
                html_rel=html_rel,
                title=title,
                section=current_section,
                parents=parents,
            )
            stack.append((indent_level, title, html_rel))
            continue

        link_match = _SUMMARY_LINK_RE.match(raw_line.strip())
        if link_match:
            title = link_match.group(1).strip()
            raw_target = link_match.group(2).strip()
            if not raw_target:
                continue
            html_rel = md_rel_to_html_rel(raw_target)
            chapters[html_rel] = SummaryChapter(
                html_rel=html_rel,
                title=title,
                section=current_section,
                parents=(),
            )
            stack.clear()

    return chapters


def _chapter_url(rel_posix: str, docs_base_url: str) -> str:
    norm = rel_posix.replace("\\", "/").lstrip("./")
    if norm == "index.html":
        return docs_base_url
    return f"{docs_base_url}{norm}"


def build_chapter_json_ld(
    *,
    rel_posix: str,
    title: str,
    description: str,
    canonical_url: str,
    image_url: str,
    card: SocialCardMeta,
    date_modified: str,
    book_title: str,
    book_description: str,
    language: str,
    docs_base_url: str,
    primary_origin: str,
    publisher_name: str,
    git_repo_url: str,
    summary_chapters: Mapping[str, SummaryChapter],
) -> dict[str, Any]:
    """Build a Schema.org ``@graph`` JSON-LD payload for a canonical mdBook chapter."""
    norm_primary = primary_origin.rstrip("/")
    org_id = f"{norm_primary}/#organization"
    org_ref = {"@id": org_id}
    website_id = f"{docs_base_url}#website"
    website_ref = {"@id": website_id}

    org_node: dict[str, Any] = {
        "@type": "Organization",
        "@id": org_id,
        "name": publisher_name,
        "url": f"{norm_primary}/",
        "logo": {
            "@type": "ImageObject",
            "url": f"{norm_primary}/assets/ordinality-logo.png",
            "width": DEFAULT_LOGO_WIDTH,
            "height": DEFAULT_LOGO_HEIGHT,
        },
        "sameAs": [git_repo_url],
    }
    website_node: dict[str, Any] = {
        "@type": "WebSite",
        "@id": website_id,
        "url": docs_base_url,
        "name": book_title,
        "description": book_description,
        "publisher": org_ref,
        "inLanguage": language,
    }
    image_obj: dict[str, Any] = {
        "@type": "ImageObject",
        "url": image_url,
        "width": card.width,
        "height": card.height,
    }

    chapter_meta = summary_chapters.get(rel_posix)
    if rel_posix == "index.html":
        page_node: dict[str, Any] = {
            "@type": "CollectionPage",
            "@id": f"{canonical_url}#collection",
            "name": title,
            "description": description,
            "url": canonical_url,
            "mainEntityOfPage": {"@type": "WebPage", "@id": canonical_url},
            "image": image_obj,
            "dateModified": date_modified,
            "inLanguage": language,
            "author": org_ref,
            "publisher": org_ref,
            "isPartOf": website_ref,
        }
    else:
        page_node = {
            "@type": "TechArticle",
            "@id": f"{canonical_url}#article",
            "headline": title,
            "description": description,
            "url": canonical_url,
            "mainEntityOfPage": {"@type": "WebPage", "@id": canonical_url},
            "image": image_obj,
            "dateModified": date_modified,
            "inLanguage": language,
            "author": org_ref,
            "publisher": org_ref,
            "isPartOf": website_ref,
        }
        if chapter_meta is not None and chapter_meta.section:
            page_node["articleSection"] = chapter_meta.section

    root_entry = summary_chapters.get("index.html")
    root_name = root_entry.title if root_entry is not None else book_title
    crumbs: list[tuple[str, str]] = [(root_name, docs_base_url)]
    if rel_posix != "index.html":
        if chapter_meta is not None:
            for parent_title, parent_html in chapter_meta.parents:
                if parent_html != "index.html":
                    crumbs.append((parent_title, _chapter_url(parent_html, docs_base_url)))
            crumbs.append((chapter_meta.title, canonical_url))
        else:
            suffix = f" - {book_title}"
            clean_title = title[: -len(suffix)].strip() if title.endswith(suffix) else title
            crumbs.append((clean_title or title, canonical_url))

    breadcrumb_node: dict[str, Any] = {
        "@type": "BreadcrumbList",
        "@id": f"{canonical_url}#breadcrumb",
        "itemListElement": [
            {
                "@type": "ListItem",
                "position": idx,
                "name": name,
                "item": url,
            }
            for idx, (name, url) in enumerate(crumbs, start=1)
        ],
    }

    return {
        "@context": "https://schema.org",
        "@graph": [org_node, website_node, page_node, breadcrumb_node],
    }
