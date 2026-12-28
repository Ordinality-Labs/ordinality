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
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

DEFAULT_BOOK_DIR = Path("book")
DEFAULT_BOOK_TOML = Path("book.toml")
DEFAULT_REPO_ROOT = Path(".")
DEFAULT_SITE_URL = "/ordinality/"
DEFAULT_GIT_REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DEFAULT_GIT_BRANCH = "main"

EXTERNAL_SCHEMES = frozenset({"http", "https", "mailto", "tel", "javascript", "data"})
SKIP_HTML_FILES = frozenset({"print.html"})
_HREF_ATTR_RE = re.compile(r'href=(["\'])([^"\']*)\1')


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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify all local HTML links under the built mdBook directory offline."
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

    if errors:
        print(
            f"FAIL: found {len(errors)} broken or unrendered local link(s) across "
            f"{checked_files} HTML file(s) ({checked_links} local links checked):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  {err.format()}", file=sys.stderr)
        return 1

    print(
        f"OK: verified {checked_links} local links across {checked_files} HTML file(s) "
        f"under {args.book_dir.as_posix()} (site-url={site_url})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
