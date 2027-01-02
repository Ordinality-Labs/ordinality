#!/usr/bin/env python3
"""Automated CSS interactive control state-completeness audit for site/ and docs/prototypes/.

Verifies:
  1. Canonical interactive state tokens exist in `docs/prototypes/tokens.css`.
  2. Shared control primitives (`.btn`, `.tab`, `.pill-control`, `.icon-btn`, `.input-control`)
     are defined in `docs/prototypes/control-states.css` using zero-specificity `:where()`
     selectors, linked via `site/layout.html` (not `@import`ed in `site/site.css`), and
     imported by `docs/prototypes/styles.css` and `docs/prototypes/walkthrough-chrome.css`.
  3. Explicit workbench CSS cascade layer ordering (`@layer control-primitives, workbench-base,
     control-states, workbench-overrides;`) is declared in `site/build_workbench.mjs` and
     `docs/prototypes/index.html`, and no unlayered workbench CSS rules can override
     `@layer control-states`.
  4. Every interactive control across `site/site.css` and `docs/prototypes/*.css` defines or
     inherits all four explicit visual states:
       - hover (`:hover`)
       - focus_visible (`:focus-visible`)
       - active_or_selected (`:active`, `[aria-pressed="true"]`, `[aria-selected="true"]`,
         `[aria-current="page"]`, `.is-active`, `.is-selected`)
       - disabled (both `:disabled` and `[aria-disabled="true"]`, with `cursor: not-allowed`)

Usage:
    python3 docs/prototypes/prototype_control_states_audit.py
    python3 docs/prototypes/prototype_control_states_audit.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
SITE_DIR = REPO_ROOT / "site"

WORKBENCH_LAYER_ORDER = (
    "@layer control-primitives, workbench-base, control-states, workbench-overrides;"
)
_ALLOWED_WORKBENCH_LAYERS: frozenset[str] = frozenset({"workbench-base", "workbench-overrides"})

REQUIRED_STATE_TOKENS: tuple[str, ...] = (
    "--control-hover-bg",
    "--control-border-hover",
    "--control-active-bg",
    "--control-border-active",
    "--control-primary-active-bg",
    "--control-selected-bg",
    "--control-selected-fg",
    "--control-selected-border",
    "--focus-ring-color",
    "--focus-ring-width",
    "--focus-ring-offset",
    "--control-disabled-bg",
    "--control-disabled-fg",
    "--control-disabled-border",
)

REQUIRED_PRIMITIVES: tuple[str, ...] = (
    ".btn",
    ".tab",
    ".pill-control",
    ".icon-btn",
    ".input-control",
)

CONTROL_STATE_CONTRAST_PAIRS: tuple[tuple[str, str, float], ...] = (
    ("--control-border-hover", "--control-hover-bg", 3.0),
    ("--control-border-active", "--control-active-bg", 3.0),
    ("--control-disabled-border", "--panel", 3.0),
    ("--control-disabled-border", "--control-disabled-bg", 3.0),
    ("--focus-ring-color", "--panel", 3.0),
    ("--focus-ring-color", "--canvas", 3.0),
    ("--ink", "--control-hover-bg", 4.5),
    ("--ink", "--control-active-bg", 4.5),
    ("--control-selected-fg", "--control-selected-bg", 4.5),
    ("--control-selected-fg", "--control-primary-active-bg", 4.5),
    ("--control-disabled-fg", "--control-disabled-bg", 4.5),
)

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_IMPORT_RE = re.compile(r"""@import\s+(?:url\()?["']([^"']+)["']\)?\s*;""")

# Selectors that identify an interactive control subject (anchored to end of class name).
_INTERACTIVE_SUBJECT_RE = re.compile(
    r"^(?:"
    r"\.[a-z0-9_-]*(?:-btn|-tab|-pill|-chip|-toggle|-picker|-select|-selector|-input|-checkbox|-stepper|-scrubber|-trigger|-summary|-copy|-editor)"
    r"|\.(?:btn|tab|pill-control|icon-btn|input-control|copy|history-item|pr-list-item|dag-node|log-tree-node|tree-card|tree-node|stage-card|ref-card|action-card-select|ord-sig-profile-card|ord-stage-card|proof-sync-banner-link|affected-file-row|mobile-nav-toggle)"
    r")$",
    re.IGNORECASE,
)

# Non-interactive container, readout, or static badge classes that match broad keywords.
_NON_INTERACTIVE_CLASSES: frozenset[str] = frozenset({
    ".bridge-diff-tabs",
    ".candidate-label",
    ".card-summary",
    ".card-summary-muted",
    ".checkbox-label",
    ".cli-entry-cmd",
    ".cli-quick-chips",
    ".cmd-status-code",
    ".code-chip",
    ".dry-run-cmd",
    ".fault-chip-group",
    ".filter-pills",
    ".hosted-pin-summary",
    ".hunk-patch-summary",
    ".hunk-select-label",
    ".hunk-status-pill",
    ".inline-stepper",
    ".inspector-tabs",
    ".lifecycle-inputs-row",
    ".log-path-tabs",
    ".log-tree-node-scope",
    ".ord-badge-chip",
    ".ord-badge-chip--desktop",
    ".ord-deck-tabs",
    ".ord-preview-pill",
    ".pr-comments-filter-label",
    ".pr-forge-toggle",
    ".pr-option-label",
    ".pr-stack-pill",
    ".pr-sync-gate-pill",
    ".repo-pill",
    ".sandbox-tabs",
    ".selected-revision-summary",
    ".setup-tabs",
    ".shell-footer-copy",
    ".switch",
    ".system-picker",
    ".try-status-pill",
    ".workflow-intro-copy",
})

_MODIFIER_CLASSES: frozenset[str] = frozenset({
    ".is-active",
    ".is-selected",
    ".is-disabled",
    ".is-open",
    ".is-staged",
    ".is-reverted",
    ".is-highlighted",
    ".is-highlighted-incomplete",
    ".is-highlighted-refused",
    ".is-clean",
    ".is-conflict",
    ".is-overlap",
    ".is-error",
    ".is-ok",
    ".is-off",
    ".is-draft",
    ".is-primary",
    ".is-revealed",
    ".is-sync-gated",
    ".is-enabled",
    ".is-local-only",
    ".is-single",
    ".is-fail",
    ".has-active",
    ".active",
    ".selected",
    ".disabled",
    ".ord-text-cobalt",
})


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text by sep while respecting balanced parentheses and brackets."""
    parts: list[str] = []
    depth_paren = 0
    depth_bracket = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_bracket += 1
        elif ch == "]":
            depth_bracket = max(0, depth_bracket - 1)
        elif ch == sep and depth_paren == 0 and depth_bracket == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _expand_is_where(selector: str) -> list[str]:
    """Expand :is(...) and :where(...) selector lists into flat equivalent selectors."""
    match = re.search(r":(?:is|where)\(", selector)
    if not match:
        return [selector]
    open_idx = match.end() - 1
    depth = 1
    pos = open_idx + 1
    while pos < len(selector) and depth > 0:
        if selector[pos] == "(":
            depth += 1
        elif selector[pos] == ")":
            depth -= 1
        pos += 1
    if depth != 0:
        return [selector]
    prefix = selector[: match.start()]
    inner = selector[open_idx + 1 : pos - 1]
    suffix = selector[pos:]
    expanded: list[str] = []
    for branch in _split_top_level(inner, ","):
        combined = f"{prefix}{branch}{suffix}"
        expanded.extend(_expand_is_where(combined))
    return expanded


def _is_zero_specificity_selector(selector: str) -> bool:
    """Return True iff selector has (0,0,0) specificity (composed solely of :where(...) groups, no :is())."""
    s = selector.strip()
    if not s or ":is(" in s:
        return False
    pos = 0
    n = len(s)
    while pos < n:
        while pos < n and s[pos].isspace():
            pos += 1
        if pos >= n:
            break
        if not s.startswith(":where(", pos):
            return False
        pos += len(":where(")
        depth = 1
        while pos < n and depth > 0:
            if s[pos] == "(":
                depth += 1
            elif s[pos] == ")":
                depth -= 1
            pos += 1
        if depth != 0:
            return False
    return True


def _parse_css_rules(css_text: str) -> list[tuple[str, str]]:
    """Parse CSS rules (recursing into @media/@supports/@layer) returning (selector_header, body) pairs."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    rules: list[tuple[str, str]] = []
    n = len(cleaned)

    def walk(start: int, end: int) -> None:
        pos = start
        while pos < end:
            while pos < end and cleaned[pos].isspace():
                pos += 1
            if pos >= end:
                break
            brace = cleaned.find("{", pos, end)
            semi = cleaned.find(";", pos, end)
            if semi != -1 and (brace == -1 or semi < brace):
                pos = semi + 1
                continue
            if brace == -1:
                break
            header = cleaned[pos:brace].strip()
            depth = 1
            j = brace + 1
            while j < end and depth > 0:
                if cleaned[j] == "{":
                    depth += 1
                elif cleaned[j] == "}":
                    depth -= 1
                j += 1
            if header.startswith("@media") or header.startswith("@supports") or header.startswith("@layer"):
                walk(brace + 1, j - 1)
            elif not header.startswith("@"):
                rules.append((header, cleaned[brace + 1 : j - 1]))
            pos = j

    walk(0, n)
    return rules


def _find_unlayered_workbench_headers(css_text: str) -> tuple[set[str], list[str]]:
    """Return (declared_layer_blocks, unlayered_rule_headers) from top-level workbench CSS."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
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
            if header and not (header.startswith("@layer ") or header.startswith("@import ")):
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
        if layer_match and layer_match.group(1) in _ALLOWED_WORKBENCH_LAYERS:
            declared_layers.add(layer_match.group(1))
        else:
            unlayered.append(header[:80])
    return declared_layers, unlayered


def audit_workbench_cascade_layers(
    prototype_dir: Path = PROTOTYPE_DIR,
    site_dir: Path = SITE_DIR,
) -> list[str]:
    """Fail when workbench CSS cascade layer order is missing or unlayered rules can override @layer control-states."""
    errors: list[str] = []

    build_workbench_path = site_dir / "build_workbench.mjs"
    if not build_workbench_path.is_file():
        errors.append("missing site/build_workbench.mjs")
    else:
        build_wb_text = build_workbench_path.read_text(encoding="utf-8")
        if WORKBENCH_LAYER_ORDER not in build_wb_text:
            errors.append(
                f"site/build_workbench.mjs: must declare explicit cascade order `{WORKBENCH_LAYER_ORDER}`"
            )

    layers_css_path = prototype_dir / "workbench-layers.css"
    if not layers_css_path.is_file():
        errors.append("missing docs/prototypes/workbench-layers.css")
    else:
        layers_text = layers_css_path.read_text(encoding="utf-8")
        if WORKBENCH_LAYER_ORDER not in layers_text:
            errors.append(
                f"docs/prototypes/workbench-layers.css: must declare explicit cascade order `{WORKBENCH_LAYER_ORDER}`"
            )
        _declared, layers_unlayered = _find_unlayered_workbench_headers(layers_text)
        for header in layers_unlayered:
            errors.append(
                f"docs/prototypes/workbench-layers.css: unlayered top-level CSS rule overrides `@layer control-states`: {header}"
            )

    index_html_path = prototype_dir / "index.html"
    if not index_html_path.is_file():
        errors.append("missing docs/prototypes/index.html")
    else:
        index_text = index_html_path.read_text(encoding="utf-8")
        layers_link_pos = index_text.find('href="./workbench-layers.css"')
        first_link_pos = index_text.find('<link rel="stylesheet"')
        if layers_link_pos == -1:
            errors.append(
                'docs/prototypes/index.html: must link ./workbench-layers.css before other stylesheets'
            )
        elif first_link_pos != -1 and layers_link_pos > index_text.find('href="./tokens.css"'):
            errors.append(
                "docs/prototypes/index.html: ./workbench-layers.css must load before ./tokens.css and other stylesheets"
            )

    layered_targets: list[tuple[str, Path]] = []
    if prototype_dir.is_dir():
        for css_path in sorted(prototype_dir.glob("*.css")):
            if css_path.name in {"tokens.css", "control-states.css", "workbench-layers.css"}:
                continue
            layered_targets.append((f"docs/prototypes/{css_path.name}", css_path))
    masthead_css_path = site_dir / "workbench-masthead.css"
    if masthead_css_path.is_file():
        layered_targets.append(("site/workbench-masthead.css", masthead_css_path))
    else:
        errors.append("missing site/workbench-masthead.css")

    for label, css_path in layered_targets:
        declared_layers, unlayered = _find_unlayered_workbench_headers(
            css_path.read_text(encoding="utf-8")
        )
        if "workbench-base" not in declared_layers:
            errors.append(f"{label}: must wrap base styles inside `@layer workbench-base`")
        for header in unlayered:
            errors.append(
                f"{label}: unlayered top-level CSS rule overrides `@layer control-states`: {header}"
            )

    return errors


def _parse_root_tokens(css_text: str) -> dict[str, str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    tokens: dict[str, str] = {}
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, value in _CUSTOM_PROP_RE.findall(block):
            tokens[name.strip()] = value.strip()
    return tokens


def _extract_state_flags(sel: str, body: str) -> set[str]:
    flags: set[str] = set()
    if ":hover" in sel:
        flags.add("hover")
    if ":focus-visible" in sel:
        flags.add("focus_visible")
    if (
        ":active" in sel
        or '[aria-pressed="true"]' in sel
        or "[aria-pressed='true']" in sel
        or '[aria-selected="true"]' in sel
        or "[aria-selected='true']" in sel
        or '[aria-current="page"]' in sel
        or "[aria-current='page']" in sel
        or ".is-active" in sel
        or ".is-selected" in sel
    ):
        flags.add("active_or_selected")
    if ":disabled" in sel:
        flags.add("disabled_native")
    if '[aria-disabled="true"]' in sel or "[aria-disabled='true']" in sel:
        flags.add("disabled_aria")
    if (":disabled" in sel or "aria-disabled" in sel) and re.search(
        r"cursor\s*:\s*not-allowed", body, re.IGNORECASE
    ):
        flags.add("disabled_cursor")
    return flags


def _normalize_control_key(raw_sel: str) -> str | None:
    """Return canonical control key for an interactive selector, or None if not an interactive control."""
    if "::" in raw_sel:
        return None
    s = " ".join(raw_sel.strip().split())
    # Remove :not(...) clauses and state pseudo-classes/attributes
    s = re.sub(r":not\([^)]*\)", "", s)
    s = re.sub(
        r":(?:hover|focus-visible|focus|active|disabled|enabled|checked|first-child|last-child|nth-child\([^)]*\))\b",
        "",
        s,
    )
    s = re.sub(r"\[(?:aria-(?:pressed|selected|current|disabled|expanded)|hidden)(?:=[^\]]+)?\]", "", s)
    for mod in _MODIFIER_CLASSES:
        s = re.sub(rf"{re.escape(mod)}(?![a-zA-Z0-9_-])", "", s)
    s = " ".join(s.split()).strip()
    if not s:
        return None

    # Skip bare tag resets or layout-only combinator selectors
    if s in {"*", "html", "body", "a", "p", "div", "span", "li", "ul", "ol", "button", "input", "select", "textarea", "summary"}:
        return None

    parts = [p for p in re.split(r"[\s>+~]+", s) if p]
    if not parts:
        return None
    subject = parts[-1]

    # Strip leading tag qualifier on class subjects like `textarea.hunk-card-editor` or `input[type="range"].timeline-scrubber`
    cls_matches = re.findall(r"\.[a-zA-Z0-9_-]+", subject)
    if cls_matches:
        primary_cls = cls_matches[0]
        if primary_cls in _NON_INTERACTIVE_CLASSES:
            return None
        # Preserve multi-part site selectors where the class is generic (e.g. `.snippet .copy`, `.btn.outline`, `.sandbox-btn.primary`)
        if primary_cls == ".copy" and ".snippet" in s:
            return ".snippet .copy"
        if primary_cls == ".btn" and ".outline" in cls_matches:
            return ".btn.outline"
        if primary_cls == ".sandbox-btn" and ".primary" in cls_matches:
            return ".sandbox-btn.primary"
        if primary_cls == ".sandbox-btn" and ".outline" in cls_matches:
            return ".sandbox-btn.outline"
        if _INTERACTIVE_SUBJECT_RE.search(primary_cls):
            return primary_cls
        return None

    # Descendant element controls like `.commands button`, `.families button`, `.switch button`, `.setup-tabs button`, `.system-picker button`, `.sandbox-tabs [role="tab"]`
    if subject in {"button", '[role="tab"]'} and len(parts) >= 2:
        parent = parts[-2]
        if parent in {".commands", ".families", ".switch", ".setup-tabs", ".system-picker", ".sandbox-tabs"}:
            return f"{parent} {subject}"

    return None


def audit_control_states(
    prototype_dir: Path = PROTOTYPE_DIR,
    site_dir: Path = SITE_DIR,
) -> dict[str, Any]:
    """Audit canonical state tokens, shared primitives, and 100% state slot coverage."""
    errors: list[str] = []

    tokens_path = prototype_dir / "tokens.css"
    control_states_path = prototype_dir / "control-states.css"
    styles_path = prototype_dir / "styles.css"
    walkthrough_path = prototype_dir / "walkthrough-chrome.css"
    site_css_path = site_dir / "site.css"

    if not tokens_path.is_file():
        errors.append(f"missing {tokens_path}")
    else:
        tokens = _parse_root_tokens(tokens_path.read_text(encoding="utf-8"))
        for tok in REQUIRED_STATE_TOKENS:
            if tok not in tokens:
                errors.append(f"docs/prototypes/tokens.css: missing required state token {tok}")

    if not control_states_path.is_file():
        errors.append("missing docs/prototypes/control-states.css")
    else:
        for header, _body in _parse_css_rules(control_states_path.read_text(encoding="utf-8")):
            for raw_sel in _split_top_level(header, ","):
                if not _is_zero_specificity_selector(raw_sel):
                    snippet = " ".join(raw_sel.split())[:80]
                    errors.append(
                        f"docs/prototypes/control-states.css: selector must use zero-specificity :where(): {snippet}"
                    )

    site_layout_path = site_dir / "layout.html"
    if not site_layout_path.is_file():
        errors.append("missing site/layout.html")
    else:
        layout_text = site_layout_path.read_text(encoding="utf-8")
        controls_pos = layout_text.find('href="/assets/control-states.css"')
        site_pos = layout_text.find('href="/assets/site.css"')
        if "{{styles}}" in layout_text:
            build_mjs_path = site_dir / "build.mjs"
            if not build_mjs_path.is_file():
                errors.append("site/build.mjs: missing build script for inline {{styles}} control-states.css")
            else:
                build_text = build_mjs_path.read_text(encoding="utf-8")
                if not re.search(
                    r"<style>\$\{[^\n]*controlStatesCss[^\n]*siteCss[^\n]*\}</style>",
                    build_text,
                ):
                    errors.append(
                        "site/build.mjs: inline {{styles}} must include control-states.css before site.css"
                    )
        elif controls_pos == -1:
            errors.append('site/layout.html: must link shared /assets/control-states.css')
        elif site_pos != -1 and controls_pos > site_pos:
            errors.append('site/layout.html: /assets/control-states.css must load before /assets/site.css')

    if not site_css_path.is_file():
        errors.append("missing site/site.css")
    else:
        site_imports = _IMPORT_RE.findall(_CSS_COMMENT_RE.sub("", site_css_path.read_text(encoding="utf-8")))
        if any(imp.endswith("control-states.css") for imp in site_imports):
            errors.append(
                "site/site.css: must not @import control-states.css (already linked via site/layout.html)"
            )

    for importer_label, importer_path in (
        ("docs/prototypes/styles.css", styles_path),
        ("docs/prototypes/walkthrough-chrome.css", walkthrough_path),
    ):
        if not importer_path.is_file():
            errors.append(f"missing {importer_label}")
            continue
        imports = _IMPORT_RE.findall(_CSS_COMMENT_RE.sub("", importer_path.read_text(encoding="utf-8")))
        if not any(imp.endswith("control-states.css") for imp in imports):
            errors.append(f"{importer_label}: must @import shared control-states.css")

    errors.extend(audit_workbench_cascade_layers(prototype_dir, site_dir))

    css_files: list[Path] = []
    if site_css_path.is_file():
        css_files.append(site_css_path)
    if prototype_dir.is_dir():
        css_files.extend(
            sorted(
                p for p in prototype_dir.glob("*.css") if p.name != "tokens.css"
            )
        )

    control_states: dict[str, set[str]] = {prim: set() for prim in REQUIRED_PRIMITIVES}
    control_sources: dict[str, set[str]] = {}

    for css_path in css_files:
        text = css_path.read_text(encoding="utf-8")
        rel = css_path.relative_to(REPO_ROOT).as_posix() if css_path.is_relative_to(REPO_ROOT) else css_path.name
        for header, body in _parse_css_rules(text):
            for raw_sel in _split_top_level(header, ","):
                for expanded in _expand_is_where(raw_sel):
                    key = _normalize_control_key(expanded)
                    if key is None:
                        continue
                    flags = _extract_state_flags(expanded, body)
                    control_states.setdefault(key, set()).update(flags)
                    control_sources.setdefault(key, set()).add(rel)

    missing_states: list[dict[str, Any]] = []
    slots_filled = 0
    controls_complete = 0

    for control in sorted(control_states):
        flags = control_states[control]
        has_hover = "hover" in flags
        has_focus = "focus_visible" in flags
        has_active = "active_or_selected" in flags
        has_disabled = (
            "disabled_native" in flags
            and "disabled_aria" in flags
            and "disabled_cursor" in flags
        )
        missing: list[str] = []
        if has_hover:
            slots_filled += 1
        else:
            missing.append("hover")
        if has_focus:
            slots_filled += 1
        else:
            missing.append("focus-visible")
        if has_active:
            slots_filled += 1
        else:
            missing.append("active/selected")
        if has_disabled:
            slots_filled += 1
        else:
            missing.append("disabled(:disabled + [aria-disabled='true'] + cursor:not-allowed)")

        if not missing:
            controls_complete += 1
        else:
            missing_states.append({
                "control": control,
                "missing": missing,
                "sources": sorted(control_sources.get(control, set())),
            })
            errors.append(f"control '{control}' missing required state(s): {', '.join(missing)}")

    controls_audited = len(control_states)
    slots_total = controls_audited * 4
    completeness_percent = round(100.0 * slots_filled / slots_total, 2) if slots_total else 0.0

    return {
        "passed": len(errors) == 0 and len(missing_states) == 0,
        "controls_audited": controls_audited,
        "controls_complete": controls_complete,
        "slots_filled": slots_filled,
        "slots_total": slots_total,
        "completeness_percent": completeness_percent,
        "missing_states": missing_states,
        "error_count": len(errors),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit CSS interactive control state completeness across site/ and docs/prototypes/."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON audit report.")
    args = parser.parse_args(argv)

    report = audit_control_states()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"CONTROL STATES AUDIT: controls={report['controls_complete']}/{report['controls_audited']}, "
            f"slots={report['slots_filled']}/{report['slots_total']} ({report['completeness_percent']}%), "
            f"errors={report['error_count']}"
        )
        for err in report["errors"]:
            print(f"  FAIL: {err}", file=sys.stderr)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
