"""Focused CSS parity, target-size, and 1240px topbar checks for the HTML rehearsal viewer."""

from __future__ import annotations

import re

_MIN_TARGET_PX = 24.0
_REHEARSE_LIGHT_COLOR_PARITY: tuple[tuple[str, str], ...] = (
    ("--bg", "#F8FAFC"),
    ("--surface-subtle", "#F2F4F6"),
    ("--text", "#0F172A"),
)
_REHEARSE_RADIUS_PARITY: tuple[tuple[str, str], ...] = (
    ("--radius-sm", "2px"),
    ("--radius-md", "4px"),
)
_TARGET_SIZE_SELECTORS: tuple[str, ...] = (".copy-btn", ".deferred-clear-btn")
_PX_VALUE_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)px$", re.IGNORECASE)


def _extract_selector_body(cleaned_css: str, selector: str) -> str:
    pattern = re.compile(
        rf"(?<![a-zA-Z0-9_-]){re.escape(selector)}\s*\{{([^}}]*)\}}",
        re.DOTALL,
    )
    return "\n".join(pattern.findall(cleaned_css))


def _check_min_dimension(body: str, prop: str) -> bool:
    matches = re.findall(rf"\b{re.escape(prop)}\s*:\s*([^;]+);", body)
    if not matches:
        return False
    val = matches[-1].strip()
    if val == "var(--target-size-min)":
        return True
    px_match = _PX_VALUE_RE.match(val)
    return bool(px_match and float(px_match.group(1)) >= _MIN_TARGET_PX)


def check_rehearse_viewer_css_parity(
    css_text: str,
    cleaned_css: str,
    light_tokens: dict[str, str],
    token_errors: list[str],
    a11y_errors: list[str],
) -> None:
    """Enforce 24px button targets, 1240px single-row topbar, reflow, and tokens.css flat parity."""
    for tok_name, expected_hex in _REHEARSE_LIGHT_COLOR_PARITY:
        raw = light_tokens.get(tok_name, "").strip().upper()
        if raw != expected_hex:
            token_errors.append(
                f"rehearse/html_export/styles.rs: light {tok_name} must match tokens.css ({expected_hex}), got {raw or 'missing'}"
            )

    for tok_name, expected_val in _REHEARSE_RADIUS_PARITY:
        raw = light_tokens.get(tok_name, "").strip().lower()
        if raw != expected_val:
            token_errors.append(
                f"rehearse/html_export/styles.rs: {tok_name} must match tokens.css ({expected_val}), got {raw or 'missing'}"
            )

    splitter_body = _extract_selector_body(cleaned_css, ".splitter::after")
    if "border-radius: var(--radius-sm)" not in splitter_body or "999px" in splitter_body:
        token_errors.append(
            "rehearse/html_export/styles.rs: .splitter::after must use border-radius: var(--radius-sm) (no 999px)"
        )

    for selector in _TARGET_SIZE_SELECTORS:
        body = _extract_selector_body(cleaned_css, selector)
        if not body:
            a11y_errors.append(f"rehearse/html_export/styles.rs: missing {selector} rule")
            continue
        if not _check_min_dimension(body, "min-height"):
            a11y_errors.append(
                f"rehearse/html_export/styles.rs: {selector} must declare min-height >= 24px or var(--target-size-min)"
            )
        if not _check_min_dimension(body, "min-width"):
            a11y_errors.append(
                f"rehearse/html_export/styles.rs: {selector} must declare min-width >= 24px or var(--target-size-min)"
            )

    if not re.search(r"(?<![a-zA-Z0-9_-])\.topbar\s*\{[^}]*flex-wrap\s*:\s*wrap", cleaned_css, re.DOTALL):
        a11y_errors.append("rehearse/html_export/styles.rs: .topbar must declare flex-wrap: wrap")
    if re.search(r"(?<![a-zA-Z0-9_-])\.topbar\s*\{[^}]*overflow\s*:\s*hidden", cleaned_css, re.DOTALL):
        a11y_errors.append("rehearse/html_export/styles.rs: .topbar must not clip controls with overflow: hidden")
    if "min(140px, 100%)" not in css_text:
        a11y_errors.append("rehearse/html_export/styles.rs: .search-input must use width: min(140px, 100%)")

    desktop_media_match = re.search(
        r"@media\s*\(\s*min-width\s*:\s*1240px\s*\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}",
        cleaned_css,
        re.DOTALL,
    )
    if not desktop_media_match:
        a11y_errors.append(
            "rehearse/html_export/styles.rs: missing @media (min-width: 1240px) single-row topbar block"
        )
    else:
        desktop_css = desktop_media_match.group(1)
        if not re.search(r"(?<![a-zA-Z0-9_-])\.topbar\s*\{[^}]*flex-wrap\s*:\s*nowrap\b", desktop_css, re.DOTALL):
            a11y_errors.append(
                "rehearse/html_export/styles.rs: @media (min-width: 1240px) .topbar must set flex-wrap: nowrap"
            )

    shortcut_guide_blocks = re.findall(r"(?<![a-zA-Z0-9_-])\.shortcut-guide\s*\{([^}]*)\}", cleaned_css)
    shortcut_guide_css = "\n".join(shortcut_guide_blocks)
    if not re.search(r"\bmax-height\s*:", shortcut_guide_css) or not re.search(
        r"\boverflow-y\s*:\s*auto\b", shortcut_guide_css
    ):
        a11y_errors.append(
            "rehearse/html_export/styles.rs: .shortcut-guide must declare max-height and overflow-y: auto"
        )

    narrow_media_match = re.search(
        r"@media\s*\(\s*max-width\s*:\s*960px\s*\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}",
        cleaned_css,
        re.DOTALL,
    )
    if not narrow_media_match:
        a11y_errors.append("rehearse/html_export/styles.rs: missing @media (max-width: 960px) reflow block")
    else:
        narrow_css = narrow_media_match.group(1)
        if not re.search(r"\.workspace\s*\{[^}]*overflow\s*:\s*visible\b", narrow_css, re.DOTALL):
            a11y_errors.append(
                "rehearse/html_export/styles.rs: @media (max-width: 960px) .workspace must set overflow: visible"
            )
