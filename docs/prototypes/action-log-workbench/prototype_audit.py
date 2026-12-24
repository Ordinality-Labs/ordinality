#!/usr/bin/env python3
"""Static hygiene and direct-manipulation audit for the Action Log workbench prototype."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
PROTOTYPE_FILES = ("index.html", "styles.css", "workbench.js")

FORBIDDEN_CLUTTER = (
    "backdrop-blur",
    "animate-pulse-dot",
    "bg-hero-aura",
    "shadow-2xl",
    "backdrop-filter",
    "box-shadow",
)

_LEGACY_TOKEN = "s" + "or"
_LEGACY_BRAND_A = "successor-" + "ordinal"
_LEGACY_BRAND_B = "ordinality" + "labs"
LEGACY_NAME_RE = re.compile(
    rf"(?:\b{_LEGACY_TOKEN}\b|\.{_LEGACY_TOKEN}\b|refs/{_LEGACY_TOKEN}/|{_LEGACY_TOKEN}-change|{re.escape(_LEGACY_BRAND_A)}|{re.escape(_LEGACY_BRAND_B)})",
    re.IGNORECASE,
)


class ControlAuditParser(HTMLParser):
    """Counts real interactive controls and detects inert span-based controls."""

    def __init__(self) -> None:
        super().__init__()
        self.interactive_controls = 0
        self.inert_controls = 0
        self._in_span = False
        self._span_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        role = (attr_map.get("role") or "").strip().lower()
        if tag == "button" or role in {"button", "tab"}:
            self.interactive_controls += 1
        elif tag == "span":
            self._in_span = True
            self._span_text = []

    def handle_data(self, data: str) -> None:
        if self._in_span:
            self._span_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "span" and self._in_span:
            text = "".join(self._span_text).strip().lower()
            if "undo run" in text or "verify offline" in text:
                self.inert_controls += 1
            self._in_span = False
            self._span_text = []


def run_audit() -> int:
    errors: list[str] = []

    for filename in PROTOTYPE_FILES:
        path = ROOT / filename
        text = path.read_text(encoding="utf-8")

        for token in FORBIDDEN_CLUTTER:
            if token in text:
                errors.append(f"{filename}: forbidden decorative token '{token}' found")

        for match in LEGACY_NAME_RE.finditer(text):
            errors.append(f"{filename}: legacy naming token '{match.group(0)}' found")

    html_text = (ROOT / "index.html").read_text(encoding="utf-8")
    parser = ControlAuditParser()
    parser.feed(html_text)

    total_controls = parser.interactive_controls + parser.inert_controls
    ratio = (parser.interactive_controls / total_controls * 100.0) if total_controls else 0.0

    print(f"Prototype files audited: {', '.join(PROTOTYPE_FILES)}")
    print(f"Interactive controls: {parser.interactive_controls}")
    print(f"Inert controls: {parser.inert_controls}")
    print(f"Direct-manipulation control ratio: {ratio:.1f}% (target >= 80.0%)")

    if parser.interactive_controls < 12:
        errors.append(
            f"index.html: expected at least 12 interactive controls, found {parser.interactive_controls}"
        )
    if ratio < 80.0:
        errors.append(f"index.html: direct-manipulation ratio {ratio:.1f}% is below 80.0% target")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print("PASS: zero forbidden clutter tokens, zero legacy naming, control ratio >= 80%.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_audit())
