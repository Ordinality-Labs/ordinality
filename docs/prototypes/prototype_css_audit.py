"""Static CSS token hygiene and @media cascade audit helpers for docs/prototypes/."""

from __future__ import annotations

from pathlib import Path
import re

try:
    from docs.prototypes.prototype_border_contrast_audit import audit_control_border_contrast
except ModuleNotFoundError:
    from prototype_border_contrast_audit import audit_control_border_contrast  # type: ignore[import-not-found,no-redef]

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_ROOT_BLOCK_RE = re.compile(r":root\s*\{([^}]*)\}", re.DOTALL)
_CUSTOM_PROP_RE = re.compile(r"(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);")
_VAR_FULL_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)(?:\s*,\s*([^)]+))?\s*\)")
_VAR_WITH_FALLBACK_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)\s*,\s*([^)]+)\)")
_VAR_STRIP_RE = re.compile(r"var\([^()]*\)")
_BARE_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b|rgba?\([^)]+\)", re.IGNORECASE)
_CSS_RULE_BLOCK_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")


def _strip_comments_keep_lines(css_text: str) -> str:
    return _CSS_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), css_text)


def _normalize_css_value(raw: str) -> str:
    return " ".join(raw.strip().split()).lower()


def _parse_root_tokens(css_text: str) -> dict[str, str]:
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    tokens: dict[str, str] = {}
    for block in _ROOT_BLOCK_RE.findall(cleaned):
        for name, value in _CUSTOM_PROP_RE.findall(block):
            tokens[name.strip()] = value.strip()
    return tokens


def _resolve_canonical_token(
    token_name: str,
    tokens: dict[str, str],
    _seen: set[str] | None = None,
) -> str | None:
    seen = set() if _seen is None else set(_seen)
    if token_name in seen or token_name not in tokens:
        return None
    seen.add(token_name)
    raw = tokens[token_name].strip()
    match = _VAR_FULL_RE.fullmatch(raw)
    if match:
        resolved = _resolve_canonical_token(match.group(1), tokens, seen)
        if resolved is not None:
            return resolved
        return match.group(2).strip() if match.group(2) else None
    return raw


def _strip_var_calls(line: str) -> str:
    prev = None
    cur = line
    while cur != prev:
        prev = cur
        cur = _VAR_STRIP_RE.sub("", cur)
    return cur


def audit_css_token_hygiene(
    tokens_css_text: str,
    css_files: dict[str, str],
) -> list[str]:
    """Fail on bare hex/rgb()/rgba() color literals and drifted var() fallbacks outside tokens.css."""
    errors: list[str] = []
    tokens = _parse_root_tokens(tokens_css_text)

    for rel_name, css_text in sorted(css_files.items()):
        if rel_name == "tokens.css":
            continue
        cleaned = _strip_comments_keep_lines(css_text)
        for line_no, line in enumerate(cleaned.splitlines(), start=1):
            for match in _VAR_WITH_FALLBACK_RE.finditer(line):
                token_name = match.group(1).strip()
                fallback = match.group(2).strip()
                canonical = _resolve_canonical_token(token_name, tokens)
                if canonical is not None and _normalize_css_value(fallback) != _normalize_css_value(canonical):
                    errors.append(
                        f"{rel_name}:{line_no}: drifted var() fallback for {token_name}: "
                        f"{fallback!r} != canonical {canonical!r} in tokens.css"
                    )

            stripped = _strip_var_calls(line)
            for color_match in _BARE_COLOR_RE.finditer(stripped):
                errors.append(
                    f"{rel_name}:{line_no}: bare color literal {color_match.group(0)!r} outside tokens.css; "
                    f"use a var() token from tokens.css"
                )

    return errors


def _parse_decls(body: str) -> list[tuple[str, str]]:
    decls: list[tuple[str, str]] = []
    for part in body.split(";"):
        if ":" not in part:
            continue
        prop, val = part.split(":", 1)
        prop_clean = prop.strip().lower()
        val_clean = " ".join(val.strip().split())
        if prop_clean and val_clean:
            decls.append((prop_clean, val_clean))
    return decls


def audit_css_media_cascade(css_files: dict[str, str]) -> list[str]:
    """Fail when an un-media-queried base rule overrides an earlier @media declaration for the same selector/property."""
    errors: list[str] = []

    for rel_name, css_text in sorted(css_files.items()):
        cleaned = _CSS_COMMENT_RE.sub("", css_text)
        seen_media: dict[tuple[str, str], tuple[str, str]] = {}
        i = 0
        length = len(cleaned)

        while i < length:
            while i < length and cleaned[i].isspace():
                i += 1
            if i >= length:
                break
            start = i
            while i < length and cleaned[i] not in "{};":
                i += 1
            if i >= length:
                break
            if cleaned[i] == ";":
                i += 1
                continue

            header = " ".join(cleaned[start:i].strip().split())
            depth = 1
            i += 1
            body_start = i
            while i < length and depth > 0:
                if cleaned[i] == "{":
                    depth += 1
                elif cleaned[i] == "}":
                    depth -= 1
                i += 1
            body = cleaned[body_start : i - 1]

            if header.lower().startswith("@media"):
                for sel_group, decl_body in _CSS_RULE_BLOCK_RE.findall(body):
                    decls = _parse_decls(decl_body)
                    for raw_sel in sel_group.split(","):
                        sel = " ".join(raw_sel.strip().split())
                        if not sel:
                            continue
                        for prop, val in decls:
                            seen_media[(sel, prop)] = (header, val)
            elif header.startswith("@"):
                continue
            else:
                decls = _parse_decls(body)
                for raw_sel in header.split(","):
                    sel = " ".join(raw_sel.strip().split())
                    if not sel:
                        continue
                    for prop, val in decls:
                        prior = seen_media.get((sel, prop))
                        if prior is not None and _normalize_css_value(val) != _normalize_css_value(prior[1]):
                            errors.append(
                                f"{rel_name}: base rule '{sel}' ({prop}: {val}) overrides earlier "
                                f"{prior[0]} ({prop}: {prior[1]})"
                            )

    return errors


def audit_prototype_css(
    prototype_dir: Path,
    style_files: tuple[str, ...],
    tokens_css_text: str,
) -> list[str]:
    """Run border contrast, token hygiene, and @media cascade audits across all prototype stylesheets."""
    style_sources = {
        name: (prototype_dir / name).read_text(encoding="utf-8")
        for name in style_files
        if name != "tokens.css" and (prototype_dir / name).exists()
    }
    errors: list[str] = []
    errors.extend(audit_control_border_contrast(tokens_css_text, style_sources))
    errors.extend(audit_css_token_hygiene(tokens_css_text, style_sources))
    errors.extend(audit_css_media_cascade(style_sources))
    return errors
