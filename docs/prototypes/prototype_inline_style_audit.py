#!/usr/bin/env python3
"""Inline-style regression gate for Ordinality workbench prototypes.

Fails on inline `style=` attributes, `<style>` tags, `setAttribute('style', ...)`,
or `.cssText` mutations in `docs/prototypes/index.html` and `docs/prototypes/*.js`
while allowing CSP Level 3 CSSOM `.style.*` property writes.
"""

from __future__ import annotations

import re
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent

INLINE_STYLE_PATTERNS = (
    ("inline_style_attr", re.compile(r"""(?<![a-zA-Z0-9_-])style\s*=\s*\\?["']""", re.IGNORECASE)),
    ("inline_style_tag", re.compile(r"<\s*style\b", re.IGNORECASE)),
    ("set_attribute_style", re.compile(r"""setAttribute\s*\(\s*['"]style['"]""", re.IGNORECASE)),
    ("css_text_mutation", re.compile(r"\.cssText\b")),
)


def audit_inline_styles(prototype_dir: Path = PROTOTYPE_DIR) -> dict[str, object]:
    """Fail on inline style= attributes, <style> tags, setAttribute('style', ...), or .cssText in index.html and *.js."""
    targets: list[Path] = []
    index_html = prototype_dir / "index.html"
    if index_html.is_file():
        targets.append(index_html)
    targets.extend(sorted(p for p in prototype_dir.glob("*.js") if p.is_file()))

    errors: list[str] = []
    for path in targets:
        rel_name = path.relative_to(prototype_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule, pattern in INLINE_STYLE_PATTERNS:
                if pattern.search(line):
                    errors.append(
                        f"{rel_name}:{line_no}: forbidden {rule}; use shared CSS utility classes in interactive-readouts.css instead"
                    )

    return {
        "passed": len(errors) == 0,
        "files_checked": len(targets),
        "error_count": len(errors),
        "errors": errors,
    }
