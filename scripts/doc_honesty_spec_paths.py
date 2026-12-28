#!/usr/bin/env python3
"""Spec-path and relative-link scanning helpers for `scripts/doc_honesty_scanner.py`."""

from __future__ import annotations

import re
from pathlib import Path

SPEC_PATH_CHECK_FILES = (Path("README.md"),)
SPEC_PATH_CHECK_DIRS = tuple(
    Path(p)
    for p in (
        "docs/format-spec",
        "docs/guides",
        "docs/reference",
        "docs/m2",
        "docs/m3",
        "docs/m4",
        "docs/m5",
        "docs/m6",
        "docs/m7",
        "docs/m8",
        "docs/m9",
        "deploy",
        "actions",
        "examples",
    )
)
BACKTICK_CRATE_PATH_RE = re.compile(r"`(crates/[^`\s]+)`")
MARKDOWN_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FORBIDDEN_SPEC_REF_RE = re.compile(r"(?:\.kiro/|docs/decisions-log\.md)")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
BRACE_GROUP_RE = re.compile(r"\{([^{}]+)\}")
ALLOWED_CONTACT_EMAIL_DOMAINS: frozenset[str] = frozenset({"ordinality.dev"})
CONTACT_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-/])"
    r"([A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}))"
    r"(?![A-Za-z0-9._%+-])"
)


def scan_contact_email_domains(
    rel_path: str,
    text: str,
    *,
    allowed_domains: frozenset[str] = ALLOWED_CONTACT_EMAIL_DOMAINS,
) -> list[str]:
    """Validate contact email domains outside fenced code blocks against an offline allowlist."""
    violations: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    allowed_str = ", ".join(sorted(allowed_domains))

    for lineno, line in enumerate(text.splitlines(), start=1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fence_match.end():].strip():
                fence_char, fence_len = None, 0
            continue
        if fence_char is not None:
            continue

        for match in CONTACT_EMAIL_RE.finditer(line):
            email = match.group(1)
            domain = match.group(2).rstrip(".").lower()
            if domain not in allowed_domains:
                violations.append(
                    f"{rel_path}:{lineno}: unapproved contact email domain `{domain}` in `{email}` "
                    f"(allowed: {allowed_str})"
                )

    return violations


def iter_spec_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted root, guide, spec, deploy, and action markdown paths relative to repo_root."""
    files = [rel for rel in SPEC_PATH_CHECK_FILES if (repo_root / rel).is_file()]
    files.extend(
        path.relative_to(repo_root)
        for rel_dir in SPEC_PATH_CHECK_DIRS
        if (repo_root / rel_dir).is_dir()
        for path in sorted((repo_root / rel_dir).rglob("*.md"))
    )
    return files


def _is_placeholder_path(raw: str) -> bool:
    return "<" in raw or ">" in raw or "*" in raw


def _expand_brace_path(raw: str) -> list[str]:
    """Expand a single `{a,b}` brace group into candidate paths."""
    match = BRACE_GROUP_RE.search(raw)
    if not match:
        return [raw]
    prefix = raw[: match.start()]
    suffix = raw[match.end() :]
    parts = [item.strip() for item in match.group(1).split(",") if item.strip()]
    if not parts:
        return [raw]
    return [f"{prefix}{part}{suffix}" for part in parts]


def scan_spec_paths_in_text(repo_root: Path, rel_path: Path, text: str) -> list[str]:
    """Check backticked crate paths, relative links, and forbidden refs outside code fences."""
    violations: list[str] = []
    rel_posix = rel_path.as_posix()
    fence_char: str | None = None
    fence_len = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and not line[fence_match.end():].strip():
                fence_char, fence_len = None, 0
            continue
        if fence_char is not None:
            continue

        forbidden = FORBIDDEN_SPEC_REF_RE.search(line)
        if forbidden:
            violations.append(f"{rel_posix}:{lineno}: forbidden dead spec reference `{forbidden.group(0)}`")

        for match in BACKTICK_CRATE_PATH_RE.finditer(line):
            raw = match.group(1)
            if _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0].rstrip(".,;:")
            for candidate in _expand_brace_path(target):
                if not (repo_root / candidate).exists():
                    violations.append(f"{rel_posix}:{lineno}: unresolved crate path `{raw}`")
                    break

        for match in MARKDOWN_LINK_RE.finditer(line):
            raw = match.group(1)
            if raw.startswith(("http://", "https://", "mailto:", "#")) or _is_placeholder_path(raw):
                continue
            target = raw.split("#", 1)[0]
            if target and not (repo_root / rel_path.parent / target).resolve().exists():
                violations.append(f"{rel_posix}:{lineno}: unresolved relative markdown link `{raw}`")

    return violations


def scan_spec_paths(repo_root: Path) -> list[str]:
    """Scan root, guide, spec, deploy, and action markdown files for dead paths, links, and forbidden refs."""
    return [
        violation
        for rel in iter_spec_markdown_files(repo_root)
        for violation in scan_spec_paths_in_text(repo_root, rel, (repo_root / rel).read_text(encoding="utf-8"))
    ]
