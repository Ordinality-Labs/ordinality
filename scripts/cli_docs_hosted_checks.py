#!/usr/bin/env python3
"""Targeted hosted CLI and offline diagnostic guide parity checks.

Re-exported by `scripts/cli_docs_guide_checks.py` and invoked by
`scripts/cli_docs_drift.py` (stdlib-only, zero external deps).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_NEXT_H3_OR_HIGHER_RE = re.compile(r"^#{1,3}\s+", re.MULTILINE)
_RUST_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_RUST_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_HOSTED_HEADING_RE = re.compile(r"^###\s+`ord\s+hosted\s+<([^>`]+)>`\s*$", re.MULTILINE)
_HOSTED_WRITE_LOCK_BULLET_RE = re.compile(
    r"^-\s+Exclusive write lock\b[^\n]*(?:\n(?:  |\t)[^\n]*)*",
    re.MULTILINE,
)
_M2_MUTATING_HOSTED_RE = re.compile(
    r"mutating\s+`ord\s+hosted`\s+subcommands\s*\(([^)]+)\)",
    re.IGNORECASE,
)
_M2_DOCTOR_HEADING_RE = re.compile(r"^###\s+`ord\s+doctor\b[^\n]*$", re.MULTILINE)
_M3_BUGREPORT_HEADING_RE = re.compile(r"^###\s+`ord\s+bugreport\b[^\n]*$", re.MULTILINE)
_DOCTOR_CHECK_NAME_RE = re.compile(
    r'DoctorCheck\s*\{[^}]*\bname\s*:\s*"([a-z0-9_]+)"',
    re.DOTALL,
)
_BUGREPORT_MD_HEADING_RE = re.compile(r'writeln!\s*\(\s*out\s*,\s*"(##\s+Hosted\s+State[^"]*)"')
_BUGREPORT_JSON_FIELD_RE = re.compile(r'\bobj\.field_[a-z0-9_]+\s*\(\s*"([a-z0-9_]+)"')
_HOSTED_FN_RE = re.compile(r"\bfn\s+hosted\s*\(")
_LOCK_MATCH_RE = re.compile(r"\blet\s+mode\s*=\s*match\s+command\s*\{")
_HOSTED_VARIANT_RE = re.compile(r"\bHostedCommand::([A-Z][A-Za-z0-9_]*)")
_HOSTED_CLIENT_CFG_RE = re.compile(r'#\[cfg\([^]]*feature\s*=\s*"hosted-client"[^]]*\)\]')


def _strip_comments(source: str) -> str:
    text = _RUST_BLOCK_COMMENT_RE.sub("", source) if "/*" in source else source
    return _RUST_LINE_COMMENT_RE.sub("", text) if "//" in text else text


def _extract_balanced(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return ""


def _extract_section(markdown_text: str, heading_re: re.Pattern[str]) -> str | None:
    match = heading_re.search(markdown_text)
    if not match:
        return None
    after = markdown_text[match.end() :]
    stop = _NEXT_H3_OR_HIGHER_RE.search(after)
    return after[: stop.start()] if stop else after


def _pascal_to_kebab(ident: str) -> str:
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", ident)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", step1).lower()


def _parse_hosted_write_lock_subcommands(hosted_rs_text: str) -> tuple[list[str], list[str]]:
    """Return (default_write_subs, feature_gated_write_subs) from `fn hosted` in `hosted.rs`."""
    stripped = _strip_comments(hosted_rs_text)
    fn_m = _HOSTED_FN_RE.search(stripped)
    if not fn_m:
        raise ValueError("could not locate `fn hosted` in hosted.rs")
    match_m = _LOCK_MATCH_RE.search(stripped, fn_m.end())
    if not match_m:
        raise ValueError("could not locate `let mode = match command { ... }` in hosted.rs")
    body = _extract_balanced(stripped, match_m.end() - 1)

    default_write: list[str] = []
    gated_write: list[str] = []
    for raw_arm in body.split(","):
        arm = raw_arm.strip()
        if "LockMode::Write" not in arm or "=>" not in arm:
            continue
        lhs = arm.split("=>", 1)[0]
        is_gated = bool(_HOSTED_CLIENT_CFG_RE.search(lhs))
        target = gated_write if is_gated else default_write
        for variant in _HOSTED_VARIANT_RE.findall(lhs):
            sub = _pascal_to_kebab(variant)
            if sub not in target:
                target.append(sub)
    return default_write, gated_write


def check_hosted_guide_subcommands_parity(
    proofs_and_hosted_md: Path,
    m2_readme: Path,
    hosted_rs: Path,
    commands: Mapping[str, Any],
) -> list[str]:
    """Verify `ord hosted` subcommands and write-lock lists match in proofs-and-hosted.md and m2/README.md."""
    spec = commands.get("hosted")
    if spec is None:
        return []
    visible_subs = sorted(
        sub
        for sub, sspec in getattr(spec, "subcommands", {}).items()
        if not getattr(sspec, "hidden", False) and not getattr(sspec, "is_alias", False)
    )
    if not visible_subs:
        return []

    for label, path in (
        ("docs/guides/proofs-and-hosted.md", proofs_and_hosted_md),
        ("docs/m2/README.md", m2_readme),
        ("crates/pqvcs-cli-hosted/src/hosted.rs", hosted_rs),
    ):
        if not path.is_file():
            return [f"Expected file not found for hosted guide parity check ({label}): {path.as_posix()}"]

    guide_text = proofs_and_hosted_md.read_text(encoding="utf-8")
    heading_m = _HOSTED_HEADING_RE.search(guide_text)
    if not heading_m:
        return ["docs/guides/proofs-and-hosted.md is missing the `### `ord hosted <...>`` heading."]

    heading_subs = {tok.strip() for tok in heading_m.group(1).split("|") if tok.strip()}
    section = _extract_section(guide_text, _HOSTED_HEADING_RE) or ""
    errors: list[str] = []

    for sub in visible_subs:
        if sub not in heading_subs:
            errors.append(
                f"docs/guides/proofs-and-hosted.md `### `ord hosted <...>`` heading omits subcommand `{sub}`."
            )
        if not re.search(rf"^-\s+`ord\s+hosted\s+{re.escape(sub)}(?:\s|`)", section, re.MULTILINE):
            errors.append(
                f"docs/guides/proofs-and-hosted.md `ord hosted` section omits subcommand entry `ord hosted {sub}`."
            )

    default_write, gated_write = _parse_hosted_write_lock_subcommands(
        hosted_rs.read_text(encoding="utf-8")
    )
    lock_m = _HOSTED_WRITE_LOCK_BULLET_RE.search(section)
    if not lock_m:
        errors.append(
            "docs/guides/proofs-and-hosted.md `ord hosted` section is missing the `Exclusive write lock` bullet."
        )
    else:
        lock_blob = lock_m.group(0)
        for sub in (*default_write, *gated_write):
            if not re.search(rf"`{re.escape(sub)}`", lock_blob):
                errors.append(
                    f"docs/guides/proofs-and-hosted.md `Exclusive write lock` list omits `ord hosted` subcommand `{sub}`."
                )

    m2_text = m2_readme.read_text(encoding="utf-8")
    m2_m = _M2_MUTATING_HOSTED_RE.search(m2_text)
    if not m2_m:
        errors.append(
            "docs/m2/README.md is missing the mutating `ord hosted` subcommands lock list."
        )
    else:
        m2_blob = m2_m.group(1)
        for sub in default_write:
            if not re.search(rf"`{re.escape(sub)}`", m2_blob):
                errors.append(
                    f"docs/m2/README.md mutating `ord hosted` subcommands list omits `{sub}`."
                )

    return errors


def check_hosted_diagnostics_docs_parity(
    doctor_hosted_rs: Path,
    bugreport_hosted_rs: Path,
    m2_readme: Path,
    m3_readme: Path,
) -> list[str]:
    """Verify offline hosted diagnostic checks in `ord doctor` (m2) and `ord bugreport` (m3)."""
    for label, path in (
        ("doctor/hosted.rs", doctor_hosted_rs),
        ("bugreport/hosted.rs", bugreport_hosted_rs),
        ("docs/m2/README.md", m2_readme),
        ("docs/m3/README.md", m3_readme),
    ):
        if not path.is_file():
            return [f"Expected file not found for hosted diagnostics parity check ({label}): {path.as_posix()}"]

    errors: list[str] = []

    doctor_src = _strip_comments(doctor_hosted_rs.read_text(encoding="utf-8"))
    doctor_checks = list(dict.fromkeys(_DOCTOR_CHECK_NAME_RE.findall(doctor_src)))
    if not doctor_checks:
        errors.append(f"Could not locate `DoctorCheck` names in {doctor_hosted_rs.as_posix()}.")
    else:
        doctor_section = _extract_section(
            m2_readme.read_text(encoding="utf-8"), _M2_DOCTOR_HEADING_RE
        )
        if doctor_section is None:
            errors.append("docs/m2/README.md is missing the `### `ord doctor ...`` section.")
        else:
            for name in doctor_checks:
                if not re.search(rf"(?<![a-z0-9_]){re.escape(name)}(?![a-z0-9_])", doctor_section):
                    errors.append(
                        f"docs/m2/README.md `ord doctor` section omits offline hosted check `{name}`."
                    )

    bugreport_src = _strip_comments(bugreport_hosted_rs.read_text(encoding="utf-8"))
    heading_m = _BUGREPORT_MD_HEADING_RE.search(bugreport_src)
    json_fields = list(dict.fromkeys(_BUGREPORT_JSON_FIELD_RE.findall(bugreport_src)))
    bugreport_section = _extract_section(
        m3_readme.read_text(encoding="utf-8"), _M3_BUGREPORT_HEADING_RE
    )
    if bugreport_section is None:
        errors.append("docs/m3/README.md is missing the `### `ord bugreport ...`` section.")
    else:
        if not heading_m:
            errors.append(
                f"Could not locate Markdown heading in {bugreport_hosted_rs.as_posix()}."
            )
        else:
            expected_heading = heading_m.group(1)
            if expected_heading not in bugreport_section:
                errors.append(
                    f"docs/m3/README.md `ord bugreport` section omits redacted hosted Markdown heading `{expected_heading}`."
                )
        if not json_fields:
            errors.append(
                f"Could not locate JSON fields in {bugreport_hosted_rs.as_posix()}."
            )
        else:
            for field in json_fields:
                if not re.search(rf"(?<![a-z0-9_]){re.escape(field)}(?![a-z0-9_])", bugreport_section):
                    errors.append(
                        f"docs/m3/README.md `ord bugreport` section omits hosted JSON field `{field}`."
                    )

    return errors
