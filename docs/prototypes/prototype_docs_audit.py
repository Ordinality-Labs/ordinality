#!/usr/bin/env python3
"""README anchor and release-distribution honesty audit helpers for Ordinality prototypes."""

from __future__ import annotations

from pathlib import Path
import re

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
README_MD = REPO_ROOT / "README.md"

PROTOTYPE_TEXT_EXTENSIONS = (".html", ".js", ".css", ".md")
CLI_SCAN_EXTENSIONS = (".html", ".js", ".md")

_RELEASE_WORKFLOW_REL = Path(".github/workflows/release.yml")
_HOMEBREW_TMPL_REL = Path("packaging/homebrew/ordinality.rb.tmpl")
_STALE_PROTOTYPE_DIST_PATTERNS = (
    ("stale_source_only_claim", re.compile(r"\bsource-only\b|\bsource\s+preview\b", re.IGNORECASE)),
    ("stale_no_release_binaries", re.compile(r"\bno\s+(?:published\s+)?(?:release|prebuilt)\s+binaries\b", re.IGNORECASE)),
)
_README_ANCHOR_URL_RE = re.compile(
    r"https://github\.com/Ordinality-Labs/ordinality(?:/blob/[^#\"'\s)]+/README\.md)?#([A-Za-z0-9_.-]+)"
)


def collect_prototype_files(
    prototype_dir: Path,
    extensions: tuple[str, ...] = PROTOTYPE_TEXT_EXTENSIONS,
) -> list[Path]:
    """Recursively collect non-Python prototype asset files under prototype_dir."""
    if not prototype_dir.is_dir():
        return []
    files = [
        path
        for path in prototype_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in extensions
    ]
    return sorted(files, key=lambda path: path.relative_to(prototype_dir).as_posix())


def github_heading_slugs(markdown_text: str) -> set[str]:
    """Generate GitHub-style heading anchor slugs from a Markdown document."""
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in markdown_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not match:
            continue
        heading = match.group(1)
        heading = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
        heading = re.sub(r"`([^`]+)`", r"\1", heading)
        heading = re.sub(r"<[^>]+>", "", heading)
        heading = heading.strip().lower()
        slug = re.sub(r"[^\w\s-]", "", heading, flags=re.UNICODE)
        slug = slug.replace(" ", "-")
        if not slug:
            continue
        seen_count = counts.get(slug, 0)
        counts[slug] = seen_count + 1
        final_slug = slug if seen_count == 0 else f"{slug}-{seen_count}"
        slugs.add(final_slug)
    return slugs


def audit_readme_anchors(
    prototype_dir: Path = PROTOTYPE_DIR,
    readme_path: Path = README_MD,
) -> dict[str, object]:
    """Validate GitHub README.md fragment links in prototype files against real README headings."""
    if not readme_path.exists():
        raise FileNotFoundError(f"README not found for anchor audit: {readme_path}")
    valid_slugs = github_heading_slugs(readme_path.read_text(encoding="utf-8"))
    errors: list[dict[str, object]] = []
    checked_count = 0

    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for m in _README_ANCHOR_URL_RE.finditer(text):
            checked_count += 1
            slug = m.group(1)
            if slug.lower() not in valid_slugs:
                line_no = text.count("\n", 0, m.start()) + 1
                errors.append(
                    {
                        "file": rel,
                        "line": line_no,
                        "anchor": slug,
                        "url": m.group(0),
                        "error": f"dead README.md anchor `#{slug}` in `{m.group(0)}`",
                    }
                )

    return {
        "passed": len(errors) == 0,
        "checked_anchor_count": checked_count,
        "error_count": len(errors),
        "errors": errors,
    }


def audit_distribution_honesty(
    prototype_dir: Path = PROTOTYPE_DIR,
    repo_root: Path = REPO_ROOT,
) -> list[dict[str, object]]:
    """Flag stale source-only claims in prototypes when release distribution files exist."""
    release_present = (repo_root / _RELEASE_WORKFLOW_REL).is_file() or (
        repo_root / _HOMEBREW_TMPL_REL
    ).is_file()
    if not release_present:
        return []
    hits: list[dict[str, object]] = []
    for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for rule, pattern in _STALE_PROTOTYPE_DIST_PATTERNS:
                if pattern.search(line):
                    hits.append({"file": rel, "line": line_no, "rule": rule})
    return hits
