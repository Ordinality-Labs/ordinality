"""Offline stdlib-only social card staging and sitemap lastmod helpers for mdBook SEO."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_OG_LOCALE = "en_US"
DEFAULT_SOCIAL_IMAGE_TYPE = "image/jpeg"
DEFAULT_SOCIAL_WIDTH = 1200
DEFAULT_SOCIAL_HEIGHT = 630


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
