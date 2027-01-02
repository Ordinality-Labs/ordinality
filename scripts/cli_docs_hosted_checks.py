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


_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_CMD_SECTION_HEADING_RE = re.compile(r"^(#{2,4})\s+`ord\s+([a-z][a-z0-9-]*)([^`]*)`(.*)$")
_STANDALONE_LONG_FLAG_RE = re.compile(r"`(--[a-z][a-z0-9-]*)(?:[\s=<][^`]*)?`")
_FLAG_BULLET_LINE_RE = re.compile(r"^\s*-\s+(?:`-[A-Za-z][^`]*`\s*/\s*)?`--[a-z][a-z0-9-]*")
_EXTERNAL_TOOL_FLAGS: frozenset[str] = frozenset({"--features", "--force-with-lease"})
_SHIPPED_AGENT_FLAGS_RE = re.compile(r"^###\s+Shipped\s+`ord\s+agent`\s+flags\s*$", re.MULTILINE)
_PREF_KEYS_RESOLUTION_RE = re.compile(r"^###\s+Preference\s+keys\s+and\s+resolution\s+order\s*$", re.MULTILINE)
_SANDBOX_PRECEDENCE_KEYS: tuple[str, ...] = (
    "sandbox", "network", "network_allowlist", "allow_read", "allow_write", "allow_env",
)
_SANDBOX_PRECEDENCE_FLAGS: tuple[str, ...] = (
    "--sandbox", "--network", "--allow-host", "--allow-read", "--allow-write", "--allow-env",
)


def _collect_all_ord_flags(global_flags: Mapping[str, Any], commands: Mapping[str, Any]) -> set[str]:
    all_flags: set[str] = set(global_flags.keys())
    stack = list(commands.values())
    while stack:
        spec = stack.pop()
        all_flags.update(getattr(spec, "flags", {}).keys())
        stack.extend(getattr(spec, "subcommands", {}).values())
    return all_flags


def check_command_section_standalone_flags(
    guides: tuple[Path, ...],
    root: Path,
    global_flags: Mapping[str, Any],
    commands: Mapping[str, Any],
) -> list[str]:
    """Validate standalone backticked `--flag` references inside command-scoped user guide sections."""
    errors: list[str] = []
    all_ord_flags = _collect_all_ord_flags(global_flags, commands)

    for guide in guides:
        if not guide.is_file():
            continue
        try:
            rel = guide.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = guide.as_posix()

        fence_char: str | None = None
        fence_len = 0
        cur_cmd: str | None = None
        cur_sub: str | None = None
        cur_level = 0

        for lineno, line in enumerate(guide.read_text(encoding="utf-8").splitlines(), start=1):
            fm = _FENCE_LINE_RE.match(line)
            if fm:
                marker = fm.group(1)
                if fence_char is None:
                    fence_char, fence_len = marker[0], len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len and not line[fm.end() :].strip():
                    fence_char, fence_len = None, 0
                continue
            if fence_char is not None:
                continue

            hm = re.match(r"^(#{1,6})\s+(.*)$", line)
            if hm:
                level = len(hm.group(1))
                cm = _CMD_SECTION_HEADING_RE.match(line)
                if cm:
                    cur_cmd = cm.group(2)
                    rest_tokens = cm.group(3).strip().split()
                    spec = commands.get(cur_cmd)
                    first_tok = rest_tokens[0] if rest_tokens else ""
                    cur_sub = first_tok if (spec is not None and first_tok in getattr(spec, "subcommands", {})) else None
                    cur_level = level
                elif cur_cmd is not None and level <= cur_level:
                    cur_cmd, cur_sub, cur_level = None, None, 0
                continue

            if cur_cmd is None:
                continue
            spec = commands.get(cur_cmd)
            if spec is None:
                continue

            allowed: set[str] = set(global_flags.keys()) | set(getattr(spec, "flags", {}).keys())
            if cur_sub is not None and cur_sub in getattr(spec, "subcommands", {}):
                allowed.update(getattr(spec.subcommands[cur_sub], "flags", {}).keys())
            else:
                stack = list(getattr(spec, "subcommands", {}).values())
                while stack:
                    sub_spec = stack.pop()
                    allowed.update(getattr(sub_spec, "flags", {}).keys())
                    stack.extend(getattr(sub_spec, "subcommands", {}).values())

            is_bullet = bool(_FLAG_BULLET_LINE_RE.match(line))
            cmd_label = f"ord {cur_cmd}" + (f" {cur_sub}" if cur_sub else "")
            for bm in _STANDALONE_LONG_FLAG_RE.finditer(line):
                flag = bm.group(1)
                if flag in _EXTERNAL_TOOL_FLAGS or flag in allowed:
                    continue
                if not is_bullet and flag in all_ord_flags:
                    continue
                errors.append(
                    f"{rel}:{lineno}: unknown standalone flag `{flag}` in `{cmd_label}` guide section."
                )
    return errors


def scope_subcommand_section(cmd: str, section_blob: str) -> str:
    """Narrow a top-level command guide blob to a multi-word subcommand heading or bullet."""
    hdr_m = re.search(rf"^#{{2,4}}\s+`ord\s+{re.escape(cmd)}\b[^\n]*$", section_blob, re.MULTILINE)
    if hdr_m:
        after_hdr = section_blob[hdr_m.start() :]
        next_hdr = re.search(r"^#{1,4}\s+", after_hdr[len(hdr_m.group(0)) :], re.MULTILINE)
        return after_hdr[: len(hdr_m.group(0)) + next_hdr.start()] if next_hdr else after_hdr
    sub_m = re.search(rf"^-\s+`ord\s+{re.escape(cmd)}\b[^\n]*(?:\n(?:  |\t)[^\n]*)*", section_blob, re.MULTILINE)
    return sub_m.group(0) if sub_m else section_blob


def _parse_remote_actions_default(agent_policy_rs: Path, agent_prefs_rs: Path) -> tuple[str | None, bool, list[str]]:
    """Return (expected_default_str, has_cli_override, errors) from agent_policy.rs and prefs/agent.rs."""
    policy_src = _strip_comments(agent_policy_rs.read_text(encoding="utf-8"))
    m = re.search(
        r"resolve_layered_field\s*\([^;]*?PrefKey::AgentRemoteActions\s*,\s*AgentProfileField::RemoteActions\s*,\s*RemoteActionsPolicy::([A-Za-z0-9_]+)",
        policy_src,
        re.DOTALL,
    )
    if not m:
        return None, False, [f"Could not locate `PrefKey::AgentRemoteActions` default in {agent_policy_rs.as_posix()}."]
    token = m.group(1)
    has_cli_override = bool(re.search(r"\boverrides\.remote_actions\b", policy_src))
    if token != "DEFAULT":
        return token.lower(), has_cli_override, []
    prefs_src = _strip_comments(agent_prefs_rs.read_text(encoding="utf-8"))
    impl_m = re.search(r"impl\s+RemoteActionsPolicy\s*\{", prefs_src)
    if not impl_m:
        return None, has_cli_override, [f"Could not locate `impl RemoteActionsPolicy` in {agent_prefs_rs.as_posix()}."]
    impl_body = _extract_balanced(prefs_src, impl_m.end() - 1)
    def_m = re.search(r"\bconst\s+DEFAULT\s*:\s*Self\s*=\s*Self::([A-Za-z0-9_]+)\s*;", impl_body)
    if not def_m:
        return None, has_cli_override, [f"Could not locate `RemoteActionsPolicy::DEFAULT` in {agent_prefs_rs.as_posix()}."]
    return def_m.group(1).lower(), has_cli_override, []


def check_agent_workflows_policy_precedence(
    agent_policy_rs: Path,
    agent_prefs_rs: Path,
    agent_workflows_md: Path,
    commands: Mapping[str, Any] | None = None,
    global_flags: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate `docs/guides/agent-workflows.md` standalone flags, `remote_actions` default, and sandbox precedence."""
    for label, path in (
        ("agent_policy.rs", agent_policy_rs),
        ("prefs/agent.rs", agent_prefs_rs),
        ("docs/guides/agent-workflows.md", agent_workflows_md),
    ):
        if not path.is_file():
            return [f"Expected file not found for agent policy precedence check ({label}): {path.as_posix()}"]

    expected_default, has_cli_override, errors = _parse_remote_actions_default(agent_policy_rs, agent_prefs_rs)
    if expected_default is None:
        return errors

    guide_text = agent_workflows_md.read_text(encoding="utf-8")
    pref_section = _extract_section(guide_text, _PREF_KEYS_RESOLUTION_RE)
    if pref_section is None:
        return ["docs/guides/agent-workflows.md is missing the `### Preference keys and resolution order` section."]

    if commands is not None and "agent" in commands:
        agent_allowed = set((global_flags or {}).keys()) | set(getattr(commands["agent"], "flags", {}).keys()) | {"--json", "--quiet", "--verbose", "--help", "--version"}
        for sec_label, heading_re in (
            ("`### Shipped `ord agent` flags`", _SHIPPED_AGENT_FLAGS_RE),
            ("`### Preference keys and resolution order`", _PREF_KEYS_RESOLUTION_RE),
        ):
            sec_text = _extract_section(guide_text, heading_re)
            if not sec_text:
                continue
            in_fence = False
            for line in sec_text.splitlines():
                if _FENCE_LINE_RE.match(line):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                for bm in _STANDALONE_LONG_FLAG_RE.finditer(line):
                    flag = bm.group(1)
                    if flag not in agent_allowed:
                        errors.append(
                            f"docs/guides/agent-workflows.md {sec_label} lists unknown `ord agent` flag `{flag}`."
                        )

    prec_m = re.search(r"Resolution precedence[\s\S]*?(?=\n\nDeny paths|\Z)", pref_section)
    if not prec_m:
        errors.append("docs/guides/agent-workflows.md `### Preference keys and resolution order` is missing the resolution precedence list.")
        return errors
    prec_block = prec_m.group(0)

    def_item_m = re.search(r"^1\.\s+Built-in defaults\b[^\n]*(?:\n(?:   |\t)[^\n]*)*", prec_block, re.MULTILINE)
    if not def_item_m:
        errors.append("docs/guides/agent-workflows.md resolution precedence is missing item `1. Built-in defaults`.")
    else:
        def_blob = def_item_m.group(0)
        ra_m = re.search(r"`remote_actions`\s*:\s*`([a-z]+)`", def_blob)
        if not ra_m:
            errors.append(
                f"docs/guides/agent-workflows.md built-in defaults must explicitly document `` `remote_actions`: `{expected_default}` ``."
            )
        elif ra_m.group(1) != expected_default:
            errors.append(
                f"docs/guides/agent-workflows.md documents `remote_actions` default `{ra_m.group(1)}`, "
                f"but agent_policy.rs resolves `RemoteActionsPolicy::DEFAULT` to `{expected_default}`."
            )
        for key, val in (("sandbox", "workspace"), ("network", "off")):
            if not re.search(rf"`{key}`\s*:\s*`{val}`", def_blob):
                errors.append(
                    f"docs/guides/agent-workflows.md built-in defaults omits `` `{key}`: `{val}` ``."
                )

    for key in _SANDBOX_PRECEDENCE_KEYS:
        if not re.search(rf"(?<![a-z0-9_]){re.escape(key)}(?![a-z0-9_])", prec_block):
            errors.append(
                f"docs/guides/agent-workflows.md resolution precedence omits sandbox/network key `{key}`."
            )
    for flag in _SANDBOX_PRECEDENCE_FLAGS:
        if not re.search(rf"(?<![a-z0-9-]){re.escape(flag)}(?![a-z0-9-])", prec_block):
            errors.append(
                f"docs/guides/agent-workflows.md resolution precedence omits CLI flag `{flag}`."
            )
    if not has_cli_override and "--remote-actions" in prec_block:
        errors.append(
            "docs/guides/agent-workflows.md resolution precedence lists nonexistent `--remote-actions` flag."
        )

    return errors


def check_agent_checkpoint_and_mcp_parity(
    root: Path,
    *,
    commands: Mapping[str, Any] | None = None,
) -> list[str]:
    """Verify nested `ord agent checkpoint` subcommands and `AGENT_TOOLS` appear in agent guides."""
    errors: list[str] = []
    m2_readme = root / "docs" / "m2" / "README.md"
    agent_workflows = root / "docs" / "guides" / "agent-workflows.md"
    toolsets_rs = root / "sidecars" / "ord-mcp" / "src" / "toolsets.rs"
    guide_texts: dict[str, str] = {}
    for label, path in (("docs/m2/README.md", m2_readme), ("docs/guides/agent-workflows.md", agent_workflows)):
        if not path.is_file():
            errors.append(f"Expected agent guide not found: {path.as_posix()}")
        else:
            guide_texts[label] = path.read_text(encoding="utf-8")

    agent_spec = commands.get("agent") if commands else None
    cp_spec = getattr(agent_spec, "subcommands", {}).get("checkpoint") if agent_spec is not None else None
    visible_cp_subs = sorted(
        sub for sub, sspec in getattr(cp_spec, "subcommands", {}).items()
        if not getattr(sspec, "hidden", False) and not getattr(sspec, "is_alias", False)
    )
    for sub in visible_cp_subs:
        pat = re.compile(rf"\bord\s+agent\s+checkpoint\s+{re.escape(sub)}\b")
        for label, text in guide_texts.items():
            if not pat.search(text):
                errors.append(f"Nested subcommand `ord agent checkpoint {sub}` is missing from {label}.")

    if not toolsets_rs.is_file():
        errors.append(f"Expected MCP toolsets source not found: {toolsets_rs.as_posix()}")
    elif "docs/guides/agent-workflows.md" in guide_texts:
        stripped = _strip_comments(toolsets_rs.read_text(encoding="utf-8"))
        m = re.search(r"\bconst\s+AGENT_TOOLS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", stripped, re.DOTALL)
        if not m:
            errors.append(f"Could not locate `const AGENT_TOOLS` in {toolsets_rs.as_posix()}.")
        else:
            aw_text = guide_texts["docs/guides/agent-workflows.md"]
            for tool in re.findall(r'"([a-z][a-z0-9_]*)"', m.group(1)):
                if not re.search(rf"(?<![a-z0-9_]){re.escape(tool)}(?![a-z0-9_])", aw_text):
                    errors.append(f"Agent MCP tool `{tool}` from `AGENT_TOOLS` is missing from docs/guides/agent-workflows.md.")
    return errors