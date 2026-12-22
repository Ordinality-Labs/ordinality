#!/usr/bin/env python3
"""Zero-clutter and CLI naming audit gate for 1280px Ordinality HTML prototypes.

Scans prototype HTML files for forbidden decorative clutter classes
(`backdrop-blur*`, `animate-pulse-dot`, `bg-hero-aura`, `shadow-2xl`),
legacy `sor` naming, unshipped `forge --port` commands, and unverified
compliance labels. Fails with a non-zero exit status if any violation is found.

Usage:
    python3 docs/prototypes/prototype_audit.py [PATH ...]
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

CLUTTER_PATTERNS: dict[str, re.Pattern[str]] = {
    "backdrop-blur": re.compile(r"backdrop-blur[\w-]*"),
    "animate-pulse-dot": re.compile(r"animate-pulse-dot"),
    "bg-hero-aura": re.compile(r"bg-hero-aura"),
    "shadow-2xl": re.compile(r"shadow-2xl"),
}

_LEGACY_TOKEN = "s" + "or"
LEGACY_SOR_PATTERN = re.compile(
    rf"(?:\b{_LEGACY_TOKEN}\b|\.{_LEGACY_TOKEN}\b|refs/{_LEGACY_TOKEN}/|{_LEGACY_TOKEN}-change|successor-ordinal|ordinalitylabs)",
    re.IGNORECASE,
)

UNSHIPPED_PATTERNS: dict[str, re.Pattern[str]] = {
    "forge-server": re.compile(r"\bforge\s+--port\b", re.IGNORECASE),
    "unverified-compliance": re.compile(
        r"\b(?:CNSA\s*2\.0|FIPS\s*140|BSI\s*&amp;\s*ANSSI)\b",
        re.IGNORECASE,
    ),
}


@dataclass(frozen=True)
class FileAudit:
    path: Path
    clutter_counts: dict[str, int]
    legacy_sor: int
    unshipped_counts: dict[str, int]
    findings: list[str]

    @property
    def clutter_total(self) -> int:
        return sum(self.clutter_counts.values())

    @property
    def unshipped_total(self) -> int:
        return sum(self.unshipped_counts.values())


def audit_html_text(path: Path, text: str) -> FileAudit:
    clutter_counts = {
        name: len(pattern.findall(text))
        for name, pattern in CLUTTER_PATTERNS.items()
    }
    legacy_sor = len(LEGACY_SOR_PATTERN.findall(text))
    unshipped_counts = {
        name: len(pattern.findall(text))
        for name, pattern in UNSHIPPED_PATTERNS.items()
    }

    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, pattern in CLUTTER_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: clutter[{name}]: {match.group(0)}")
        for match in LEGACY_SOR_PATTERN.finditer(line):
            findings.append(f"{path}:{line_no}: legacy_sor: {match.group(0)}")
        for name, pattern in UNSHIPPED_PATTERNS.items():
            for match in pattern.finditer(line):
                findings.append(f"{path}:{line_no}: unshipped[{name}]: {match.group(0)}")

    return FileAudit(
        path=path,
        clutter_counts=clutter_counts,
        legacy_sor=legacy_sor,
        unshipped_counts=unshipped_counts,
        findings=findings,
    )


def collect_html_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files.extend(sorted(target.glob("*.html")))
        elif target.is_file():
            files.append(target)
        else:
            raise FileNotFoundError(f"Prototype path not found: {target}")
    return files


def run_audit(targets: list[Path]) -> tuple[list[FileAudit], int, int, int]:
    files = collect_html_files(targets)
    if not files:
        raise ValueError("No HTML prototype files found to audit.")

    results: list[FileAudit] = []
    for html_path in files:
        text = html_path.read_text(encoding="utf-8")
        results.append(audit_html_text(html_path, text))

    total_clutter = sum(r.clutter_total for r in results)
    total_sor = sum(r.legacy_sor for r in results)
    total_unshipped = sum(r.unshipped_total for r in results)
    return results, total_clutter, total_sor, total_unshipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit 1280px Ordinality HTML prototypes for decorative clutter and legacy sor naming."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="HTML files or directories to audit (defaults to docs/prototypes/).",
    )
    args = parser.parse_args(argv)
    targets = args.paths if args.paths else [Path(__file__).resolve().parent]

    results, total_clutter, total_sor, total_unshipped = run_audit(targets)
    for res in results:
        print(
            f"{res.path.name}: clutter={res.clutter_total} "
            f"(backdrop-blur={res.clutter_counts['backdrop-blur']}, "
            f"animate-pulse-dot={res.clutter_counts['animate-pulse-dot']}, "
            f"bg-hero-aura={res.clutter_counts['bg-hero-aura']}, "
            f"shadow-2xl={res.clutter_counts['shadow-2xl']}), "
            f"legacy_sor={res.legacy_sor}, unshipped={res.unshipped_total}"
        )
        for finding in res.findings:
            print(f"  FAIL: {finding}", file=sys.stderr)

    print(f"TOTAL: clutter={total_clutter}, legacy_sor={total_sor}")
    assert total_clutter == 0, f"Expected total_clutter == 0, found {total_clutter}"
    assert total_sor == 0, f"Expected total_sor == 0, found {total_sor}"
    assert total_unshipped == 0, f"Expected total_unshipped == 0, found {total_unshipped}"
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(f"AUDIT FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
