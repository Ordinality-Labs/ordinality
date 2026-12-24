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
OUTDATED_CRYPTO_RE = re.compile(
    r"(?:\bEd25519\b|\bBLAKE3\b|(?<![#\w])b3:)",
    re.IGNORECASE,
)


class ControlAuditParser(HTMLParser):
    """Counts real interactive controls and audits structural accessibility invariants."""

    _HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}

    def __init__(self) -> None:
        super().__init__()
        self.interactive_controls = 0
        self.inert_controls = 0
        self._in_span = False
        self._span_text: list[str] = []
        self._in_body = False
        self._main_depth = 0
        self._button_depth = 0
        self._nav_stack: list[dict[str, object]] = []

        self.first_focusable: dict[str, str] | None = None
        self.main_elements: list[dict[str, str]] = []
        self.aside_in_main_count = 0
        self.div_in_button_count = 0
        self.linkless_navs: list[str] = []
        self.headings: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        role = attr_map.get("role", "").strip().lower()

        if tag_l == "body":
            self._in_body = True

        if self._in_body and self.first_focusable is None:
            tabindex = attr_map.get("tabindex", "")
            is_focusable = (
                (tag_l == "a" and "href" in attr_map)
                or tag_l in {"button", "input", "select", "textarea"}
                or (tabindex != "" and tabindex != "-1")
            )
            if is_focusable:
                self.first_focusable = {
                    "tag": tag_l,
                    "class": attr_map.get("class", ""),
                    "href": attr_map.get("href", ""),
                }

        if tag_l == "main":
            self.main_elements.append(
                {
                    "id": attr_map.get("id", ""),
                    "tabindex": attr_map.get("tabindex", ""),
                }
            )
            self._main_depth += 1

        if tag_l == "aside" and self._main_depth > 0:
            self.aside_in_main_count += 1

        if tag_l == "div" and self._button_depth > 0:
            self.div_in_button_count += 1

        if tag_l == "button":
            self._button_depth += 1

        if tag_l == "nav":
            self._nav_stack.append(
                {
                    "label": attr_map.get("aria-label", "") or attr_map.get("class", "") or "nav",
                    "has_interactive": False,
                }
            )
        elif self._nav_stack and ((tag_l == "a" and "href" in attr_map) or tag_l == "button"):
            for nav in self._nav_stack:
                nav["has_interactive"] = True

        if tag_l in self._HEADING_TAGS:
            self.headings.append(self._HEADING_TAGS[tag_l])

        if tag_l == "button" or role in {"button", "tab"}:
            self.interactive_controls += 1
        elif tag_l == "span":
            self._in_span = True
            self._span_text = []

    def handle_data(self, data: str) -> None:
        if self._in_span:
            self._span_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "span" and self._in_span:
            text = "".join(self._span_text).strip().lower()
            if "undo run" in text or "verify offline" in text:
                self.inert_controls += 1
            self._in_span = False
            self._span_text = []
        elif tag_l == "main" and self._main_depth > 0:
            self._main_depth -= 1
        elif tag_l == "button" and self._button_depth > 0:
            self._button_depth -= 1
        elif tag_l == "nav" and self._nav_stack:
            nav = self._nav_stack.pop()
            if not nav["has_interactive"]:
                self.linkless_navs.append(str(nav["label"]))
        elif tag_l == "body":
            self._in_body = False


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

        for match in OUTDATED_CRYPTO_RE.finditer(text):
            errors.append(f"{filename}: outdated crypto primitive '{match.group(0)}' found")

    html_text = (ROOT / "index.html").read_text(encoding="utf-8")
    workbench_js_text = (ROOT / "workbench.js").read_text(encoding="utf-8")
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

    first = parser.first_focusable
    if (
        first is None
        or first["tag"] != "a"
        or "skip-link" not in first["class"].split()
        or first["href"] != "#main-content"
    ):
        errors.append(
            "index.html: first focusable element in <body> must be "
            '<a class="skip-link" href="#main-content">'
        )

    if len(parser.main_elements) != 1:
        errors.append(f"index.html: expected exactly 1 <main>, found {len(parser.main_elements)}")
    else:
        main_el = parser.main_elements[0]
        if main_el["id"] != "main-content" or main_el["tabindex"] != "-1":
            errors.append('index.html: <main> must have id="main-content" and tabindex="-1"')

    if parser.aside_in_main_count > 0:
        errors.append(
            f"index.html: found {parser.aside_in_main_count} <aside> element(s) nested inside <main>"
        )

    if parser.linkless_navs:
        errors.append(f"index.html: linkless <nav> found: {', '.join(parser.linkless_navs)}")

    if parser.div_in_button_count > 0:
        errors.append(
            f"index.html: found {parser.div_in_button_count} <div> element(s) nested inside <button>"
        )

    if parser.headings.count(1) != 1:
        errors.append(f"index.html: expected exactly 1 <h1>, found {parser.headings.count(1)}")
    elif parser.headings[0] != 1:
        errors.append(
            f"index.html: <h1> must precede all other headings, first heading is <h{parser.headings[0]}>"
        )
    for prev, curr in zip(parser.headings, parser.headings[1:]):
        if curr > prev + 1:
            errors.append(f"index.html: heading level skipped from <h{prev}> to <h{curr}>")

    if "topbarVerifyLabel" not in workbench_js_text or "Offline Verified" not in workbench_js_text:
        errors.append("workbench.js: renderInspector() must sync #topbar-verify-label with action.id")
    if "tabBtnProof.focus()" not in workbench_js_text:
        errors.append("workbench.js: #topbar-verify-btn click handler must move focus to #tab-btn-proof")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        "PASS: zero forbidden clutter tokens, zero legacy naming, control ratio >= 80%, "
        "and structural accessibility checks passed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(run_audit())
