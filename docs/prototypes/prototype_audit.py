#!/usr/bin/env python3
"""Audit script for Ordinality 1280px core workflow prototypes.

Checks:
  1. Zero legacy naming mentions (sor, .sor, refs/sor, sor-change, successor-ordinal, ordinalitylabs).
  2. Zero unsupported compliance claims (FIPS, CNSA, HSM, hardware-backed, SOC 2, etc.).
  3. Zero decorative clutter patterns (gradients, box-shadow, backdrop-filter, animations, emojis).
  4. 100% (5/5) core view prototype coverage across ord workflows.
  5. Baseline accessibility landmarks and semantic attributes.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent
ASSET_FILES = ("index.html", "styles.css", "fixtures.js", "app.js", "README.md")

LEGACY_PATTERNS = (
    ("legacy_sor_word", re.compile(r"\bsor\b", re.IGNORECASE)),
    ("legacy_dot_sor", re.compile(r"\.sor\b", re.IGNORECASE)),
    ("legacy_refs_sor", re.compile(r"refs/sor", re.IGNORECASE)),
    ("legacy_sor_change", re.compile(r"sor-change", re.IGNORECASE)),
    ("legacy_successor_ordinal", re.compile(r"successor-ordinal", re.IGNORECASE)),
    ("legacy_ordinalitylabs", re.compile(r"ordinalitylabs", re.IGNORECASE)),
)

HONESTY_PATTERNS = (
    ("unsupported_fips", re.compile(r"\bFIPS\b", re.IGNORECASE)),
    ("unsupported_cnsa", re.compile(r"\bCNSA\b", re.IGNORECASE)),
    ("unsupported_hsm", re.compile(r"\bHSM\b|\bhardware-backed\b", re.IGNORECASE)),
    ("unsupported_soc2", re.compile(r"\bSOC\s*2\b|\bISO\s*27001\b|\bFedRAMP\b", re.IGNORECASE)),
)

CLUTTER_PATTERNS = (
    ("css_gradient", re.compile(r"(?:linear|radial|conic)-gradient\s*\(", re.IGNORECASE)),
    ("css_box_shadow", re.compile(r"box-shadow\s*:", re.IGNORECASE)),
    ("css_backdrop_filter", re.compile(r"backdrop-filter\s*:", re.IGNORECASE)),
    ("css_keyframes", re.compile(r"@keyframes\b|\banimation\s*:", re.IGNORECASE)),
    (
        "emoji_glyph",
        re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]"),
    ),
)

CORE_VIEWS = (
    ("action-log", 'data-view-panel="action-log"'),
    ("conflict-resolver", 'data-view-panel="conflict-resolver"'),
    ("offline-proofs", 'data-view-panel="offline-proofs"'),
    ("git-bridge", 'data-view-panel="git-bridge"'),
    ("cli-command-drawer", 'id="cli-drawer"'),
)


def audit() -> dict[str, object]:
    legacy_hits: list[dict[str, object]] = []
    honesty_hits: list[dict[str, object]] = []
    clutter_hits: list[dict[str, object]] = []
    a11y_errors: list[str] = []

    for rel_name in ASSET_FILES:
        path = PROTOTYPE_DIR / rel_name
        if not path.exists():
            a11y_errors.append(f"missing required prototype file: {rel_name}")
            continue
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in LEGACY_PATTERNS:
                if pattern.search(line):
                    legacy_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            for rule, pattern in HONESTY_PATTERNS:
                if pattern.search(line):
                    honesty_hits.append({"file": rel_name, "line": line_no, "rule": rule})
            if rel_name in ("index.html", "styles.css"):
                for rule, pattern in CLUTTER_PATTERNS:
                    if pattern.search(line):
                        clutter_hits.append({"file": rel_name, "line": line_no, "rule": rule})

    html_path = PROTOTYPE_DIR / "index.html"
    html_text = html_path.read_text(encoding="utf-8") if html_path.exists() else ""

    covered_views = [name for name, marker in CORE_VIEWS if marker in html_text]
    missing_views = [name for name, marker in CORE_VIEWS if marker not in html_text]

    for required_token in (
        '<html lang="en">',
        "<header",
        '<nav aria-label="Primary"',
        "<main>",
        'aria-current="page"',
    ):
        if required_token not in html_text:
            a11y_errors.append(f"missing accessibility/semantic token in index.html: {required_token}")

    passed = (
        len(legacy_hits) == 0
        and len(honesty_hits) == 0
        and len(clutter_hits) == 0
        and len(missing_views) == 0
        and len(a11y_errors) == 0
    )

    return {
        "passed": passed,
        "core_view_prototype_coverage": {
            "covered": len(covered_views),
            "total": len(CORE_VIEWS),
            "percent": round(100.0 * len(covered_views) / len(CORE_VIEWS), 1),
            "views": covered_views,
            "missing": missing_views,
        },
        "legacy_naming_count": len(legacy_hits),
        "legacy_naming_hits": legacy_hits,
        "honesty_violation_count": len(honesty_hits),
        "honesty_violations": honesty_hits,
        "decorative_clutter_count": len(clutter_hits),
        "decorative_clutter_hits": clutter_hits,
        "a11y_error_count": len(a11y_errors),
        "a11y_errors": a11y_errors,
    }


def main() -> int:
    report = audit()
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
