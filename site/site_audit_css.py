#!/usr/bin/env python3
"""CSS cascade, mobile reflow, and control contrast audits for site/."""

from __future__ import annotations

import re
from pathlib import Path


def _extract_media_blocks(css_text: str) -> list[tuple[str, str]]:
    """Return ordered list of (media_query, block_body) from CSS text."""
    blocks: list[tuple[str, str]] = []
    # Strip CSS block comments before scanning.
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    idx = 0
    length = len(cleaned)
    while idx < length:
        match = re.search(r"@media\s*([^{]+)\{", cleaned[idx:])
        if not match:
            break
        query = re.sub(r"\s+", " ", match.group(1)).strip()
        body_start = idx + match.end()
        depth = 1
        pos = body_start
        while pos < length and depth > 0:
            ch = cleaned[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            pos += 1
        blocks.append((query, cleaned[body_start : pos - 1]))
        idx = pos
    return blocks


def audit_mobile_css(site_dir: Path) -> list[str]:
    errors: list[str] = []
    css_path = site_dir / "site.css"
    if not css_path.is_file():
        return ["missing site/site.css"]

    css_text = css_path.read_text(encoding="utf-8")
    for extra_css in ("site-sandbox.css", "site-pages.css", "site-chart.css", "site-portal.css"):
        extra_css_path = site_dir / extra_css
        if extra_css_path.is_file():
            css_text = f"{css_text}\n{extra_css_path.read_text(encoding='utf-8')}"
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    blocks = _extract_media_blocks(css_text)
    narrow_index: int | None = None
    narrow_nav_ok = False
    mobile_60rem_bodies: list[str] = []
    mobile_38rem_bodies: list[str] = []
    mobile_36rem_bodies: list[str] = []

    for i, (query, body) in enumerate(blocks):
        if "(max-width: 60rem)" in query:
            mobile_60rem_bodies.append(body)
        elif "(max-width: 38rem)" in query:
            mobile_38rem_bodies.append(body)
        elif "(max-width: 36rem)" in query:
            mobile_36rem_bodies.append(body)
            nav_match = re.search(r"\bnav\s+ul\s*\{([^}]*)\}", body)
            if nav_match:
                narrow_index = i
                decls = re.sub(r"\s+", " ", nav_match.group(1)).strip()
                if "justify-content: space-between" in decls and (
                    "gap: 0 .25rem" in decls or "gap: 0 var(--space-1)" in decls
                ):
                    narrow_nav_ok = True
                else:
                    errors.append(
                        f"site/site.css: @media (max-width: 36rem) nav ul missing expected spacing ({decls})"
                    )
        elif "(max-width: 54rem)" in query and narrow_index is not None and i > narrow_index:
            if re.search(r"\bnav\s+ul\s*\{", body):
                errors.append(
                    "site/site.css: @media (max-width: 54rem) defines nav ul after @media (max-width: 36rem), overriding narrow mobile navigation"
                )

    if narrow_index is None:
        errors.append("site/site.css: missing @media (max-width: 36rem) nav ul rule")
    elif not narrow_nav_ok and not any("36rem" in e for e in errors):
        errors.append("site/site.css: @media (max-width: 36rem) nav ul rule incomplete")

    workflow_h1_match = re.search(r"\.workflow-intro\s+h1\s*\{([^}]*)\}", cleaned)
    if not workflow_h1_match:
        errors.append("site/site.css: missing .workflow-intro h1 rule")
    else:
        wf_h1_decls = re.sub(r"\s+", " ", workflow_h1_match.group(1)).strip()
        if not re.search(r"\bfont-size\s*:\s*var\(--text-heading-xl\)", wf_h1_decls):
            errors.append(
                "site/site.css: .workflow-intro h1 must use var(--text-heading-xl) to stay strictly larger than h2"
            )

    for body in mobile_36rem_bodies:
        for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
            selectors = [re.sub(r"\s+", " ", s.strip()) for s in rule_match.group(1).split(",")]
            if any(sel in (".intro h1", ".workflow-intro h1") for sel in selectors):
                errors.append(
                    "site/site.css: @media (max-width: 36rem) must scope .intro:not(.workflow-intro) h1 so it does not override .workflow-intro h1"
                )

    try_head_match = re.search(r"\.try-output-head\s*\{([^}]*)\}", cleaned)
    if not try_head_match:
        errors.append("site/site.css: missing .try-output-head rule")
    else:
        head_decls = re.sub(r"\s+", " ", try_head_match.group(1)).strip()
        if not re.search(r"\bflex-wrap\s*:\s*wrap\b", head_decls):
            errors.append("site/site.css: .try-output-head must set flex-wrap: wrap to prevent mobile overflow")

    try_pill_match = re.search(r"\.try-status-pill\s*\{([^}]*)\}", cleaned)
    if not try_pill_match:
        errors.append("site/site.css: missing .try-status-pill rule")
    else:
        pill_decls = re.sub(r"\s+", " ", try_pill_match.group(1)).strip()
        if re.search(r"\bwhite-space\s*:\s*nowrap\b", pill_decls):
            errors.append("site/site.css: .try-status-pill must not set white-space: nowrap")
        if re.search(r"\bflex-shrink\s*:\s*0\b", pill_decls):
            errors.append("site/site.css: .try-status-pill must not set flex-shrink: 0")
        if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", pill_decls):
            errors.append("site/site.css: .try-status-pill must set max-width: 100%")

    if not mobile_60rem_bodies:
        errors.append("site/site-sandbox.css: missing @media (max-width: 60rem) block")
    else:
        mobile_60rem_body = "\n".join(mobile_60rem_bodies)
        sandbox_grid_match = re.search(r"(?:^|[\s}])\.sandbox-grid\s*\{([^}]*)\}", mobile_60rem_body)
        if not sandbox_grid_match:
            errors.append("site/site-sandbox.css: @media (max-width: 60rem) missing .sandbox-grid rule")
        else:
            grid_decls = re.sub(r"\s+", " ", sandbox_grid_match.group(1)).strip()
            if not re.search(r"\bgrid-template-columns\s*:\s*minmax\(\s*0\s*,\s*1fr\s*\)(?:\s*;|\s*$)", grid_decls):
                errors.append(
                    "site/site-sandbox.css: @media (max-width: 60rem) .sandbox-grid must use grid-template-columns: minmax(0, 1fr)"
                )

    inspector_hint_match = re.search(r"\.sales-inspector-hint\s*\{([^}]*)\}", cleaned)
    if not inspector_hint_match:
        errors.append("site/site-chart.css: missing .sales-inspector-hint rule")
    else:
        hint_decls = re.sub(r"\s+", " ", inspector_hint_match.group(1)).strip()
        if re.search(r"\bwhite-space\s*:\s*nowrap\b", hint_decls):
            errors.append("site/site-chart.css: .sales-inspector-hint must not set white-space: nowrap")
        if re.search(r"\bflex-shrink\s*:\s*0\b", hint_decls):
            errors.append("site/site-chart.css: .sales-inspector-hint must not set flex-shrink: 0")
        if not re.search(r"\bmin-width\s*:\s*0(?:\s*;|\s*$)", hint_decls):
            errors.append("site/site-chart.css: .sales-inspector-hint must set min-width: 0")
        if not re.search(r"\boverflow-wrap\s*:\s*break-word(?:\s*;|\s*$)", hint_decls):
            errors.append("site/site-chart.css: .sales-inspector-hint must set overflow-wrap: break-word")

    if re.search(r"\.directory\s+li\s+a\s+span\s*\{", cleaned):
        errors.append(
            'site/site.css: .directory li a span must be scoped to .directory li a > span[aria-hidden="true"]'
        )

    dir_arrow_match = re.search(
        r"""\.directory\s+li\s+a\s*>\s*span\[aria-hidden=["']true["']\]\s*\{([^}]*)\}""",
        cleaned,
    )
    if not dir_arrow_match:
        errors.append('site/site.css: missing scoped .directory li a > span[aria-hidden="true"] arrow rule')
    else:
        arrow_decls = re.sub(r"\s+", " ", dir_arrow_match.group(1)).strip()
        if not re.search(r"\bflex-shrink\s*:\s*0(?:\s*;|\s*$)", arrow_decls):
            errors.append(
                'site/site.css: .directory li a > span[aria-hidden="true"] must set flex-shrink: 0'
            )

    dir_label_match = re.search(r"\.directory\s+li\s+a\s+\.dir-label\s*\{([^}]*)\}", cleaned)
    if not dir_label_match:
        errors.append("site/site.css: missing .directory li a .dir-label rule")
    else:
        label_decls = re.sub(r"\s+", " ", dir_label_match.group(1)).strip()
        if not re.search(r"\bmin-width\s*:\s*0(?:\s*;|\s*$)", label_decls):
            errors.append("site/site.css: .directory li a .dir-label must set min-width: 0")
        if not re.search(r"\boverflow-wrap\s*:\s*break-word(?:\s*;|\s*$)", label_decls):
            errors.append("site/site.css: .directory li a .dir-label must set overflow-wrap: break-word")

    for selector in (".switch", ".families"):
        ctrl_match = re.search(rf"(?:^|[\s}}]){re.escape(selector)}\s*\{{([^}}]*)\}}", cleaned)
        if not ctrl_match:
            errors.append(f"site/site.css: missing {selector} rule")
        else:
            ctrl_decls = re.sub(r"\s+", " ", ctrl_match.group(1)).strip()
            if not re.search(r"\bflex-wrap\s*:\s*wrap\b", ctrl_decls):
                errors.append(f"site/site.css: {selector} must set flex-wrap: wrap to prevent mobile overflow")
            if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", ctrl_decls):
                errors.append(f"site/site.css: {selector} must set max-width: 100%")

    avail_cell_match = re.search(r"\.availability\s+:is\(th,\s*td\)\s*\{([^}]*)\}", cleaned)
    if avail_cell_match:
        avail_decls = re.sub(r"\s+", " ", avail_cell_match.group(1)).strip()
        if re.search(r"\boverflow-wrap\s*:\s*anywhere\b", avail_decls):
            errors.append("site/site.css: .availability :is(th, td) must use overflow-wrap: break-word instead of anywhere")

    for sel, pattern, label, reqs in (
        (
            ".availability td a",
            r"\.availability\s+td\s+a\s*\{([^}]*)\}",
            "site/site.css: .availability td a",
            (
                (r"\bcolor\s*:\s*var\(--cobalt\)", "color: var(--cobalt)"),
                (r"\btext-decoration\s*:\s*underline\b", "text-decoration: underline"),
            ),
        ),
        (
            ".availability td a:hover",
            r"\.availability\s+td\s+a:hover\s*\{([^}]*)\}",
            "site/site.css: .availability td a:hover",
            ((r"\bcolor\s*:\s*var\(--cobalt-hover\)", "color: var(--cobalt-hover)"),),
        ),
        (
            ".availability td a code",
            r"\.availability\s+td\s+a\s+code\s*\{([^}]*)\}",
            "site/site.css: .availability td a code",
            ((r"\bcolor\s*:\s*inherit\b", "color: inherit"),),
        ),
    ):
        match = re.search(pattern, cleaned)
        if not match:
            errors.append(f"site/site.css: missing {sel} rule")
        else:
            decls = re.sub(r"\s+", " ", match.group(1)).strip()
            for req_pat, req_desc in reqs:
                if not re.search(req_pat, decls):
                    errors.append(f"{label} must set {req_desc}")

    if not mobile_38rem_bodies:
        errors.append("site/site.css: missing @media (max-width: 38rem) block")
    else:
        mobile_38rem_body = "\n".join(mobile_38rem_bodies)
        picker_match = re.search(r"(?:^|[\s}])\.system-picker\s*\{([^}]*)\}", mobile_38rem_body)
        if not picker_match:
            errors.append("site/site.css: @media (max-width: 38rem) missing .system-picker responsive rule")
        else:
            picker_decls = re.sub(r"\s+", " ", picker_match.group(1)).strip()
            if not (
                re.search(r"\bdisplay\s*:\s*flex\b", picker_decls)
                and re.search(r"\bwidth\s*:\s*100%(?:\s*;|\s*$)", picker_decls)
            ):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker must set display: flex and width: 100%"
                )
        picker_btn_match = re.search(r"(?:^|[\s}])\.system-picker\s+button\s*\{([^}]*)\}", mobile_38rem_body)
        if not picker_btn_match:
            errors.append("site/site.css: @media (max-width: 38rem) missing .system-picker button responsive rule")
        else:
            picker_btn_decls = re.sub(r"\s+", " ", picker_btn_match.group(1)).strip()
            if not re.search(r"\bflex\s*:\s*1\s+1\s+auto\b", picker_btn_decls):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker button must set flex: 1 1 auto"
                )
            if not re.search(r"\bmin-height\s*:\s*2\.75rem\b", picker_btn_decls):
                errors.append(
                    "site/site.css: @media (max-width: 38rem) .system-picker button must preserve min-height: 2.75rem"
                )
        if re.search(r"\.availability\s+th:first-child\s*\{[^}]*width\s*:\s*\d+%", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability rows instead of setting a narrow th:first-child percentage width"
            )
        if not re.search(r"\.availability\b[^{]*\{[^}]*\bdisplay\s*:\s*block\b", mobile_38rem_body):
            errors.append(
                "site/site.css: @media (max-width: 38rem) must stack .availability table rows with display: block"
            )

    portal_css_path = site_dir / "site-portal.css"
    if not portal_css_path.is_file():
        errors.append("missing site/site-portal.css")
    else:
        portal_css_text = portal_css_path.read_text(encoding="utf-8")
        portal_cleaned = re.sub(r"/\*.*?\*/", "", portal_css_text, flags=re.DOTALL)
        pricing_cta_btn_match = re.search(r"\.pricing-cta\s+\.btn\s*\{([^}]*)\}", portal_cleaned)
        if not pricing_cta_btn_match:
            errors.append("site/site-portal.css: missing .pricing-cta .btn rule")
        else:
            cta_btn_decls = re.sub(r"\s+", " ", pricing_cta_btn_match.group(1)).strip()
            if not re.search(r"\bmax-width\s*:\s*100%(?:\s*;|\s*$)", cta_btn_decls):
                errors.append("site/site-portal.css: .pricing-cta .btn must set max-width: 100%")
            if not re.search(r"\btext-align\s*:\s*center(?:\s*;|\s*$)", cta_btn_decls):
                errors.append("site/site-portal.css: .pricing-cta .btn must set text-align: center")
            if not re.search(r"\boverflow-wrap\s*:\s*anywhere(?:\s*;|\s*$)", cta_btn_decls):
                errors.append("site/site-portal.css: .pricing-cta .btn must set overflow-wrap: anywhere")
        portal_blocks = _extract_media_blocks(portal_css_text)
        portal_36rem_indices: list[int] = []
        portal_collapsed_36rem: set[str] = set()
        for idx, (query, body) in enumerate(portal_blocks):
            if "(max-width: 36rem)" in query:
                portal_36rem_indices.append(idx)
                for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
                    decls = re.sub(r"\s+", " ", rule_match.group(2)).strip()
                    if re.search(
                        r"\bgrid-template-columns\s*:\s*(?:1fr|minmax\(\s*0\s*,\s*1fr\s*\))(?:\s*;|\s*$)",
                        decls,
                    ):
                        portal_collapsed_36rem.update(
                            re.sub(r"\s+", " ", sel.strip())
                            for sel in rule_match.group(1).split(",")
                        )
            elif "(max-width: 60rem)" in query and portal_36rem_indices:
                if re.search(r"\.(?:pricing-grid|form-field-split)\b", body):
                    errors.append(
                        "site/site-portal.css: @media (max-width: 60rem) defines .pricing-grid or .form-field-split after @media (max-width: 36rem), overriding narrow mobile reflow"
                    )
        if not portal_36rem_indices:
            errors.append("site/site-portal.css: missing @media (max-width: 36rem) mobile reflow block")
        else:
            for sel in (".pricing-grid", ".form-field-split"):
                if sel not in portal_collapsed_36rem:
                    errors.append(
                        f"site/site-portal.css: @media (max-width: 36rem) must collapse {sel} to grid-template-columns: 1fr"
                    )

    wb_css_paths = [
        site_dir.parent / "docs" / "prototypes" / "workbench-layout.css",
        site_dir.parent / "docs" / "prototypes" / "workbench-extensions.css",
    ]
    missing_wb = [p for p in wb_css_paths if not p.is_file()]
    if missing_wb:
        for p in missing_wb:
            errors.append(f"missing docs/prototypes/{p.name}")
    else:
        mobile_wb_found = False
        file_tree_height_reserved = False
        for wb_css_path in wb_css_paths:
            wb_blocks = _extract_media_blocks(wb_css_path.read_text(encoding="utf-8"))
            for query, body in wb_blocks:
                if "(max-width: 960px)" not in query:
                    continue
                mobile_wb_found = True
                for rule_match in re.finditer(r"([^{}]+)\{([^{}]*)\}", body):
                    selectors = [s.strip() for s in rule_match.group(1).split(",")]
                    if ".file-tree-panel" not in selectors:
                        continue
                    decls = re.sub(r"\s+", " ", rule_match.group(2)).strip()
                    if re.search(r"\b(?:min-)?height\s*:\s*(?:auto|0(?:[a-z%]+)?)\b", decls):
                        file_tree_height_reserved = False
                    elif re.search(r"\b(?:min-)?height\s*:\s*[1-9]\d*(?:\.\d+)?(?:px|rem|em|vh|dvh|svh)\b", decls):
                        file_tree_height_reserved = True
        if not mobile_wb_found:
            errors.append(
                "docs/prototypes/workbench-*.css: missing @media (max-width: 960px) mobile breakpoint"
            )
        elif not file_tree_height_reserved:
            errors.append(
                "docs/prototypes/workbench-*.css: @media (max-width: 960px) missing explicit height reservation for .file-tree-panel"
            )

    return errors


def audit_control_states_completeness(site_dir: Path) -> list[str]:
    prototype_dir = site_dir.parent / "docs" / "prototypes"
    from docs.prototypes.prototype_control_states_audit import audit_control_states

    report = audit_control_states(prototype_dir=prototype_dir, site_dir=site_dir)
    return list(report["errors"])


def audit_control_border_contrast_check(site_dir: Path) -> list[str]:
    prototype_dir = site_dir.parent / "docs" / "prototypes"
    tokens_path = prototype_dir / "tokens.css"
    site_css_path = site_dir / "site.css"
    if not tokens_path.exists():
        return [f"control border contrast check: missing {tokens_path}"]
    if not site_css_path.exists():
        return [f"control border contrast check: missing {site_css_path}"]
    from docs.prototypes.prototype_border_contrast_audit import audit_control_border_contrast

    css_sources = {"site/site.css": site_css_path.read_text(encoding="utf-8")}
    for extra_css in ("site-sandbox.css", "site-pages.css", "site-chart.css", "site-portal.css"):
        extra_css_path = site_dir / extra_css
        if extra_css_path.exists():
            css_sources[f"site/{extra_css}"] = extra_css_path.read_text(encoding="utf-8")
    return audit_control_border_contrast(
        tokens_path.read_text(encoding="utf-8"),
        css_sources,
        required_selectors=(
            ".history-item",
            '.form-field input[type="text"]',
            '.form-field input[type="email"]',
            '.form-field input[type="number"]',
        ),
    )


LAYERED_SITE_CSS_FILES: tuple[str, ...] = (
    "site.css",
    "site-sandbox.css",
    "site-pages.css",
    "site-try.css",
    "site-chart.css",
    "site-portal.css",
)
EXPECTED_LAYER_ORDER = "@layer control-primitives, site-base, control-states, site-overrides;"
_ALLOWED_TOP_LEVEL_LAYERS = frozenset({"site-base", "site-overrides"})


def _find_unlayered_top_level_headers(css_text: str) -> tuple[set[str], list[str]]:
    """Return (declared_layer_blocks, unlayered_rule_headers) from top-level CSS."""
    cleaned = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    declared_layers: set[str] = set()
    unlayered: list[str] = []
    idx = 0
    length = len(cleaned)
    while idx < length:
        while idx < length and cleaned[idx].isspace():
            idx += 1
        if idx >= length:
            break
        start = idx
        in_quote: str | None = None
        while idx < length:
            ch = cleaned[idx]
            if in_quote:
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                idx += 1
                continue
            if ch in ('"', "'"):
                in_quote = ch
                idx += 1
                continue
            if ch in ("{", ";"):
                break
            idx += 1
        header = re.sub(r"\s+", " ", cleaned[start:idx]).strip()
        if idx >= length:
            if header:
                unlayered.append(header[:80])
            break
        delim = cleaned[idx]
        idx += 1
        if delim == ";":
            if header and not header.startswith("@layer "):
                unlayered.append(header[:80])
            continue
        depth = 1
        in_quote = None
        while idx < length and depth > 0:
            ch = cleaned[idx]
            if in_quote:
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                idx += 1
                continue
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        layer_match = re.fullmatch(r"@layer\s+([a-zA-Z0-9_-]+)", header)
        if layer_match and layer_match.group(1) in _ALLOWED_TOP_LEVEL_LAYERS:
            declared_layers.add(layer_match.group(1))
        else:
            unlayered.append(header[:80])
    return declared_layers, unlayered


def audit_css_layer_order(site_dir: Path) -> list[str]:
    """Verify explicit @layer ordering so @layer control-states beats site-base rules."""
    errors: list[str] = []
    for builder_name in ("build_bundles.mjs", "build.mjs", "build_standalone.mjs"):
        builder_path = site_dir / builder_name
        if not builder_path.is_file():
            errors.append(f"missing site/{builder_name}")
            continue
        builder_text = builder_path.read_text(encoding="utf-8")
        if EXPECTED_LAYER_ORDER not in builder_text:
            errors.append(
                f"site/{builder_name}: must declare explicit cascade order `{EXPECTED_LAYER_ORDER}`"
            )

    for css_name in LAYERED_SITE_CSS_FILES:
        css_path = site_dir / css_name
        if not css_path.is_file():
            errors.append(f"missing site/{css_name}")
            continue
        css_text = css_path.read_text(encoding="utf-8")
        declared_layers, unlayered = _find_unlayered_top_level_headers(css_text)
        if "site-base" not in declared_layers:
            errors.append(f"site/{css_name}: must wrap base styles inside `@layer site-base`")
        for header in unlayered:
            errors.append(
                f"site/{css_name}: unlayered top-level CSS rule overrides `@layer control-states`: {header}"
            )

    pages_css_path = site_dir / "site-pages.css"
    if pages_css_path.is_file():
        pages_cleaned = re.sub(
            r"/\*.*?\*/", "", pages_css_path.read_text(encoding="utf-8"), flags=re.DOTALL
        )
        for redundant in (
            r"\.wb-views-cats\s+\.filter-btn\[aria-pressed=",
            r"\.status-filter-cats\s+\.filter-btn\[aria-pressed=",
        ):
            if re.search(redundant, pages_cleaned):
                errors.append(
                    f"site/site-pages.css: redundant filter-btn [aria-pressed] override should be handled by `@layer control-states` ({redundant})"
                )

    return errors


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CUSTOM_PROP_DECL_RE = re.compile(r"(?:^|[;{\s])(--[a-zA-Z0-9-]+)\s*:", re.MULTILINE)
_VAR_NAME_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)")
_JS_SET_PROP_RE = re.compile(r"setProperty\(\s*['\"](--[a-zA-Z0-9-]+)['\"]")


def audit_undefined_css_vars(site_dir: Path) -> list[str]:
    """Fail when any site/*.css or docs/prototypes/*.css references an undefined var(--*) token."""
    css_sources: list[tuple[str, str]] = []
    defined: set[str] = set()

    if site_dir.is_dir():
        for css_path in sorted(site_dir.glob("*.css"), key=lambda p: p.name):
            text = css_path.read_text(encoding="utf-8")
            css_sources.append((f"site/{css_path.name}", text))
            defined.update(_CUSTOM_PROP_DECL_RE.findall(_CSS_COMMENT_RE.sub("", text)))
        for pattern in ("*.js", "*.mjs", "*.html"):
            for src_path in site_dir.glob(pattern):
                if src_path.is_file():
                    defined.update(_JS_SET_PROP_RE.findall(src_path.read_text(encoding="utf-8")))

    proto_dir = site_dir.parent / "docs" / "prototypes"
    if proto_dir.is_dir():
        for css_path in sorted(proto_dir.rglob("*.css"), key=lambda p: p.as_posix()):
            text = css_path.read_text(encoding="utf-8")
            rel = f"docs/prototypes/{css_path.relative_to(proto_dir).as_posix()}"
            css_sources.append((rel, text))
            defined.update(_CUSTOM_PROP_DECL_RE.findall(_CSS_COMMENT_RE.sub("", text)))
        for pattern in ("*.js", "*.mjs", "*.html"):
            for src_path in proto_dir.rglob(pattern):
                if src_path.is_file():
                    defined.update(_JS_SET_PROP_RE.findall(src_path.read_text(encoding="utf-8")))

    errors: list[str] = []
    for rel_name, css_text in css_sources:
        cleaned = _CSS_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), css_text)
        for line_no, line in enumerate(cleaned.splitlines(), start=1):
            for match in _VAR_NAME_RE.finditer(line):
                token_name = match.group(1).strip()
                if token_name not in defined:
                    errors.append(f"{rel_name}:{line_no}: undefined CSS custom property {token_name}")

    return errors