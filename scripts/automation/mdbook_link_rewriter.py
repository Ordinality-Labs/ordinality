#!/usr/bin/env python3
"""mdBook preprocessor that rewrites out-of-book and stripped-directory links.

During ``mdbook build``, transforms relative markdown links in every chapter so
links that:

1. Escape ``[book].src`` (e.g., ``../README.md`` or ``../../crates/...``),
2. Target stripped internal directories (``m4/`` through ``m9/`` and
   ``agent-context/``), or
3. Target unlisted ``.md`` files under ``docs/`` (or ``prototypes/README.md``,
   which ``.github/workflows/pages.yml`` replaces with static prototype files)

are rewritten to canonical GitHub ``blob``/``tree`` URLs under the configured
``git-repository-url`` while preserving ``?query`` and ``#fragment`` suffixes.

Links inside fenced code blocks or inline code spans are never modified.
Non-existent targets are left untouched so ``check_book_links.py`` still fails
closed on genuinely broken links.

Strictly stdlib-only (zero external dependencies, zero network I/O).
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

DEFAULT_GIT_REPO_URL = "https://github.com/Ordinality-Labs/ordinality"
DEFAULT_BRANCH = "main"
DEFAULT_SRC_DIR = "docs"
DEFAULT_STRIPPED_DIRS: frozenset[str] = frozenset(
    {"m4", "m5", "m6", "m7", "m8", "m9", "agent-context"}
)
DEFAULT_ALWAYS_REWRITE_PATHS: frozenset[str] = frozenset({"prototypes/README.md"})
DEFAULT_STATIC_INDEX_DIRS: frozenset[str] = frozenset({"prototypes"})

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_REF_DEF_RE = re.compile(
    r"^(?P<prefix>[ ]{0,3}\[(?:\\.|[^\]\\])+\]:[ \t]*)"
    r"(?P<dest><[^>\r\n]+>|[^\s]+)"
    r"(?P<rest>.*)$"
)


@dataclass(frozen=True)
class RewriteConfig:
    """Resolved configuration for rewriting relative chapter links."""

    repo_root: Path
    src_dir: str = DEFAULT_SRC_DIR
    git_repo_url: str = DEFAULT_GIT_REPO_URL
    branch: str = DEFAULT_BRANCH
    stripped_dirs: frozenset[str] = DEFAULT_STRIPPED_DIRS
    always_rewrite_paths: frozenset[str] = DEFAULT_ALWAYS_REWRITE_PATHS
    static_index_dirs: frozenset[str] = DEFAULT_STATIC_INDEX_DIRS

    @property
    def docs_root(self) -> Path:
        return (self.repo_root / self.src_dir).resolve()


def _normalize_rel(raw: str) -> str:
    return raw.replace("\\", "/").lstrip("./")


def _iter_book_items(book: Mapping[str, Any]) -> list[dict[str, Any]]:
    items = book.get("items")
    if isinstance(items, list):
        return items
    sections = book.get("sections")
    if isinstance(sections, list):
        return sections
    return []


def collect_listed_chapters(book: Mapping[str, Any]) -> set[str]:
    """Collect all chapter source paths listed in the mdBook tree."""
    listed: set[str] = set()

    def _walk(items: list[dict[str, Any]]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            chapter = item.get("Chapter")
            if not isinstance(chapter, dict):
                continue
            raw_path = chapter.get("source_path") or chapter.get("path")
            if isinstance(raw_path, str) and raw_path.strip():
                listed.add(_normalize_rel(raw_path.strip()))
            sub_items = chapter.get("sub_items")
            if isinstance(sub_items, list):
                _walk(sub_items)

    _walk(_iter_book_items(book))
    return listed


def _dir_has_published_index(
    docs_rel: str,
    listed_chapters: Collection[str],
    static_index_dirs: Collection[str],
) -> bool:
    norm_dir = docs_rel.strip("/")
    if not norm_dir:
        return True
    if norm_dir in static_index_dirs:
        return True
    return (
        f"{norm_dir}/README.md" in listed_chapters
        or f"{norm_dir}/index.md" in listed_chapters
    )


def rewrite_link_destination(
    raw_dest: str,
    chapter_rel: str,
    config: RewriteConfig,
    listed_chapters: Collection[str],
) -> str:
    """Return a canonical GitHub URL if ``raw_dest`` should be rewritten, else ``raw_dest``."""
    trimmed = raw_dest.strip()
    if not trimmed or trimmed.startswith(("#", "/", "//")):
        return raw_dest

    parsed = urlsplit(trimmed)
    if parsed.scheme:
        return raw_dest

    path_str = unquote(parsed.path)
    if not path_str:
        return raw_dest

    repo_root = config.repo_root.resolve()
    docs_root = config.docs_root
    chapter_dir = (docs_root / _normalize_rel(chapter_rel)).parent
    target = (chapter_dir / path_str).resolve()

    try:
        repo_rel = target.relative_to(repo_root).as_posix()
    except ValueError:
        return raw_dest

    if not target.exists():
        return raw_dest

    should_rewrite = False
    try:
        docs_rel = target.relative_to(docs_root).as_posix()
    except ValueError:
        # Escapes src = "docs" into another path inside the repository.
        should_rewrite = True
        docs_rel = ""

    if not should_rewrite:
        top_part = docs_rel.split("/", 1)[0]
        if top_part in config.stripped_dirs:
            should_rewrite = True
        elif docs_rel in config.always_rewrite_paths:
            should_rewrite = True
        elif target.is_file() and docs_rel.lower().endswith(".md"):
            if docs_rel not in listed_chapters:
                should_rewrite = True
        elif target.is_dir():
            if not _dir_has_published_index(
                docs_rel, listed_chapters, config.static_index_dirs
            ):
                should_rewrite = True

    if not should_rewrite:
        return raw_dest

    kind = "tree" if target.is_dir() else "blob"
    suffix = ""
    if parsed.query:
        suffix += f"?{parsed.query}"
    if parsed.fragment:
        suffix += f"#{parsed.fragment}"
    base = config.git_repo_url.rstrip("/")
    return f"{base}/{kind}/{config.branch}/{repo_rel}{suffix}"


def _consume_code_span(text: str, start: int) -> int:
    """Given ``text[start] == '`'``, return index immediately after the code span."""
    n = len(text)
    end_ticks = start
    while end_ticks < n and text[end_ticks] == "`":
        end_ticks += 1
    fence_len = end_ticks - start
    pos = end_ticks
    while pos < n:
        if text[pos] == "`":
            close_end = pos
            while close_end < n and text[close_end] == "`":
                close_end += 1
            if close_end - pos == fence_len:
                return close_end
            pos = close_end
        else:
            pos += 1
    # Unclosed backticks are literal characters, not a code span.
    return end_ticks


def _find_matching_bracket(text: str, start: int) -> int | None:
    """Given ``text[start] == '['``, return index of the matching ``]`` or None."""
    n = len(text)
    depth = 0
    pos = start
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch == "`":
            pos = _consume_code_span(text, pos)
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return pos
        pos += 1
    return None


def _parse_inline_dest(text: str, paren_open: int) -> tuple[int, int, bool] | None:
    """Parse destination inside ``(...)`` starting at ``paren_open``.

    Returns ``(dest_start, dest_end, is_angle_bracketed)`` or None if malformed.
    """
    n = len(text)
    pos = paren_open + 1
    while pos < n and text[pos] in " \t\r\n":
        pos += 1
    if pos >= n or text[pos] == ")":
        return None

    if text[pos] == "<":
        dest_start = pos + 1
        pos = dest_start
        while pos < n:
            ch = text[pos]
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch in "\r\n":
                return None
            if ch == ">":
                return dest_start, pos, True
            pos += 1
        return None

    dest_start = pos
    paren_depth = 0
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch in " \t\r\n":
            break
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                break
            paren_depth -= 1
        pos += 1

    if pos == dest_start:
        return None
    return dest_start, pos, False


def _rewrite_inline_links(
    text: str,
    chapter_rel: str,
    config: RewriteConfig,
    listed_chapters: Collection[str],
) -> str:
    """Rewrite inline markdown links in a non-fenced text segment."""
    n = len(text)
    out: list[str] = []
    pos = 0
    last_emit = 0

    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            pos += 2
            continue
        if ch == "`":
            pos = _consume_code_span(text, pos)
            continue
        if ch == "[" and (pos == 0 or text[pos - 1] != "!"):
            close_bracket = _find_matching_bracket(text, pos)
            if close_bracket is not None and close_bracket + 1 < n and text[close_bracket + 1] == "(":
                parsed_dest = _parse_inline_dest(text, close_bracket + 1)
                if parsed_dest is not None:
                    dest_start, dest_end, _ = parsed_dest
                    raw_dest = text[dest_start:dest_end]
                    new_dest = rewrite_link_destination(
                        raw_dest, chapter_rel, config, listed_chapters
                    )
                    if new_dest != raw_dest:
                        out.append(text[last_emit:dest_start])
                        out.append(new_dest)
                        last_emit = dest_end
                    pos = dest_end
                    continue
        pos += 1

    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def rewrite_markdown_content(
    content: str,
    chapter_rel: str,
    config: RewriteConfig,
    listed_chapters: Collection[str],
) -> str:
    """Rewrite relative links in ``content`` while skipping fenced code blocks and code spans."""
    lines = content.splitlines(keepends=True)
    out_chunks: list[str] = []
    normal_buf: list[str] = []

    fence_char: str | None = None
    fence_len = 0

    def _flush_normal() -> None:
        if not normal_buf:
            return
        segment = "".join(normal_buf)
        normal_buf.clear()
        out_chunks.append(
            _rewrite_inline_links(segment, chapter_rel, config, listed_chapters)
        )

    for line in lines:
        stripped_nl = line.rstrip("\r\n")
        newline = line[len(stripped_nl) :]

        if fence_char is not None:
            close_re = re.compile(rf"^[ ]{{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$")
            out_chunks.append(line)
            if close_re.match(stripped_nl):
                fence_char = None
                fence_len = 0
            continue

        open_match = _FENCE_OPEN_RE.match(stripped_nl)
        if open_match is not None:
            marker = open_match.group(1)
            info = open_match.group(2)
            # CommonMark: backtick fence info strings cannot contain backticks.
            if marker[0] != "`" or "`" not in info:
                _flush_normal()
                fence_char = marker[0]
                fence_len = len(marker)
                out_chunks.append(line)
                continue

        ref_match = _REF_DEF_RE.match(stripped_nl)
        if ref_match is not None:
            _flush_normal()
            raw_token = ref_match.group("dest")
            is_angled = raw_token.startswith("<") and raw_token.endswith(">")
            inner = raw_token[1:-1] if is_angled else raw_token
            rewritten = rewrite_link_destination(
                inner, chapter_rel, config, listed_chapters
            )
            new_token = f"<{rewritten}>" if is_angled else rewritten
            out_chunks.append(
                f"{ref_match.group('prefix')}{new_token}{ref_match.group('rest')}{newline}"
            )
            continue

        normal_buf.append(line)

    _flush_normal()
    return "".join(out_chunks)


def config_from_context(context: Mapping[str, Any]) -> RewriteConfig:
    """Build ``RewriteConfig`` from the mdBook preprocessor context dict."""
    root_raw = context.get("root", ".")
    repo_root = Path(str(root_raw)).resolve()
    cfg = context.get("config") if isinstance(context.get("config"), Mapping) else {}
    book_cfg = cfg.get("book") if isinstance(cfg.get("book"), Mapping) else {}
    output_cfg = cfg.get("output") if isinstance(cfg.get("output"), Mapping) else {}
    html_cfg = output_cfg.get("html") if isinstance(output_cfg.get("html"), Mapping) else {}
    preproc_all = (
        cfg.get("preprocessor") if isinstance(cfg.get("preprocessor"), Mapping) else {}
    )
    preproc_cfg = (
        preproc_all.get("link-rewriter")
        if isinstance(preproc_all.get("link-rewriter"), Mapping)
        else {}
    )

    src_dir = str(book_cfg.get("src") or DEFAULT_SRC_DIR).strip().strip("/")
    git_repo_url = str(
        html_cfg.get("git-repository-url") or DEFAULT_GIT_REPO_URL
    ).strip().rstrip("/")
    branch = str(preproc_cfg.get("branch") or DEFAULT_BRANCH).strip()

    stripped_raw = preproc_cfg.get("stripped-dirs")
    stripped_dirs = (
        frozenset(str(x).strip().strip("/") for x in stripped_raw if str(x).strip())
        if isinstance(stripped_raw, list)
        else DEFAULT_STRIPPED_DIRS
    )

    always_raw = preproc_cfg.get("always-rewrite-paths")
    always_rewrite = (
        frozenset(_normalize_rel(str(x).strip()) for x in always_raw if str(x).strip())
        if isinstance(always_raw, list)
        else DEFAULT_ALWAYS_REWRITE_PATHS
    )

    return RewriteConfig(
        repo_root=repo_root,
        src_dir=src_dir,
        git_repo_url=git_repo_url,
        branch=branch,
        stripped_dirs=stripped_dirs,
        always_rewrite_paths=always_rewrite,
    )


def process_book(context: Mapping[str, Any], book: dict[str, Any]) -> dict[str, Any]:
    """Rewrite relative links across all chapters in ``book`` in place and return ``book``."""
    config = config_from_context(context)
    listed_chapters = collect_listed_chapters(book)

    def _walk(items: list[dict[str, Any]]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            chapter = item.get("Chapter")
            if not isinstance(chapter, dict):
                continue
            raw_path = chapter.get("source_path") or chapter.get("path")
            content = chapter.get("content")
            if isinstance(raw_path, str) and raw_path.strip() and isinstance(content, str):
                chapter["content"] = rewrite_markdown_content(
                    content,
                    _normalize_rel(raw_path.strip()),
                    config,
                    listed_chapters,
                )
            sub_items = chapter.get("sub_items")
            if isinstance(sub_items, list):
                _walk(sub_items)

    _walk(_iter_book_items(book))
    return book


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) >= 2 and args[0] == "supports":
        renderer = args[1]
        return 0 if renderer == "html" else 1

    payload = json.load(sys.stdin)
    if not isinstance(payload, list) or len(payload) != 2:
        print("mdbook_link_rewriter: expected [context, book] JSON array on stdin", file=sys.stderr)
        return 1
    context, book = payload
    if not isinstance(context, Mapping) or not isinstance(book, dict):
        print("mdbook_link_rewriter: invalid context or book JSON structure", file=sys.stderr)
        return 1

    updated = process_book(context, book)
    json.dump(updated, sys.stdout)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
