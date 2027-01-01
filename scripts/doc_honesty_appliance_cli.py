#!/usr/bin/env python3
"""Offline CLI flag parity and loopback --server-name audits for pqvcs-appliance docs."""

from __future__ import annotations

import html as html_lib
import re
import shlex
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
APPLIANCE_README_REL_PATH = Path("deploy/appliance/README.md")
LICENSE_INSTALL_CLI_REL_PATH = Path(
    "crates/pqvcs-hosted-service/src/appliance/license_install_cli.rs"
)
SAML_CLI_REL_PATH = Path("crates/pqvcs-hosted-service/src/appliance/saml_cli.rs")

_RUN_LICENSE_INSTALL_RE = re.compile(r"\bpub\s+fn\s+run_license_install_cli\b")
_IMPL_REMOTE_FLAGS_RE = re.compile(r"\bimpl\s+RemoteFlags\b")
_TRY_PARSE_RE = re.compile(r"\bpub\s+fn\s+try_parse\b")
_MATCH_ARGS_RE = re.compile(r"\bmatch\s+args\[\*?i\]\.as_str\(\)\s*\{")
_FLAG_LITERAL_RE = re.compile(r'"(--[a-z0-9-]+|-[a-zA-Z])"')
_HTML_PRE_CODE_RE = re.compile(
    r"<pre\b[^>]*>\s*<code\b[^>]*>(.*?)</code>\s*</pre>",
    re.DOTALL | re.IGNORECASE,
)
_SHELL_OPERATORS = frozenset({"&&", "||", ";", "|"})


def _skip_rust_string_or_comment(text: str, idx: int) -> int | None:
    """If text[idx:] starts a Rust comment or string literal, return the index after it."""
    length = len(text)
    if text.startswith("//", idx):
        nl = text.find("\n", idx + 2)
        return length if nl == -1 else nl + 1
    if text.startswith("/*", idx):
        depth = 1
        pos = idx + 2
        while pos < length and depth > 0:
            if text.startswith("/*", pos):
                depth += 1
                pos += 2
            elif text.startswith("*/", pos):
                depth -= 1
                pos += 2
            else:
                pos += 1
        return pos
    if text[idx] == '"':
        pos = idx + 1
        while pos < length:
            ch = text[pos]
            if ch == "\\":
                pos += 2
            elif ch == '"':
                return pos + 1
            else:
                pos += 1
        return length
    if text[idx] == "r" and (idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_")):
        hashes = 0
        pos = idx + 1
        while pos < length and text[pos] == "#":
            hashes += 1
            pos += 1
        if pos < length and text[pos] == '"':
            end_delim = '"' + "#" * hashes
            end_pos = text.find(end_delim, pos + 1)
            return length if end_pos == -1 else end_pos + len(end_delim)
    return None


def _extract_brace_block(text: str, open_brace_idx: int) -> str | None:
    """Return the inner text of `{ ... }` starting at open_brace_idx."""
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return None
    depth = 0
    idx = open_brace_idx
    length = len(text)
    while idx < length:
        skipped = _skip_rust_string_or_comment(text, idx)
        if skipped is not None:
            idx = skipped
            continue
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : idx]
        idx += 1
    return None


def _extract_match_arm_flags(match_body: str) -> tuple[frozenset[str], frozenset[str]]:
    """Extract (all_flags, value_flags) from top-level arms of a Rust `match` body."""
    arms: list[str] = []
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    arm_start = 0
    seen_arrow = False
    idx = 0
    length = len(match_body)

    while idx < length:
        skipped = _skip_rust_string_or_comment(match_body, idx)
        if skipped is not None:
            idx = skipped
            continue
        ch = match_body[idx]
        if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and match_body.startswith("=>", idx):
            seen_arrow = True
            idx += 2
            continue
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and seen_arrow:
                arms.append(match_body[arm_start : idx + 1])
                arm_start = idx + 1
                seen_arrow = False
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth -= 1
        elif ch == "," and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and seen_arrow:
            arms.append(match_body[arm_start:idx])
            arm_start = idx + 1
            seen_arrow = False
        idx += 1

    tail = match_body[arm_start:].strip()
    if tail:
        arms.append(tail)

    all_flags: set[str] = set()
    value_flags: set[str] = set()
    for arm in arms:
        arrow_idx = arm.find("=>")
        if arrow_idx == -1:
            continue
        pattern = arm[:arrow_idx]
        body = arm[arrow_idx + 2 :]
        arm_flags = _FLAG_LITERAL_RE.findall(pattern)
        if not arm_flags:
            continue
        all_flags.update(arm_flags)
        if "next_arg(" in body:
            value_flags.update(arm_flags)

    return frozenset(all_flags), frozenset(value_flags)


def _extract_flags_from_rust_match(
    source_path: Path,
    anchor_patterns: tuple[re.Pattern[str], ...],
    label: str,
) -> tuple[frozenset[str], frozenset[str], str | None]:
    if not source_path.is_file():
        return frozenset(), frozenset(), f"missing Rust CLI parser source `{label}`"
    text = source_path.read_text(encoding="utf-8")
    search_start = 0
    for pattern in anchor_patterns:
        match = pattern.search(text, search_start)
        if not match:
            return (
                frozenset(),
                frozenset(),
                f"{label}: could not locate `{pattern.pattern}`",
            )
        search_start = match.end()
    match_stmt = _MATCH_ARGS_RE.search(text, search_start)
    if not match_stmt:
        return (
            frozenset(),
            frozenset(),
            f"{label}: could not locate `match args[...].as_str()` block",
        )
    block = _extract_brace_block(text, match_stmt.end() - 1)
    if block is None:
        return (
            frozenset(),
            frozenset(),
            f"{label}: unbalanced braces in `match args[...].as_str()` block",
        )
    flags, value_flags = _extract_match_arm_flags(block)
    if not flags:
        return (
            frozenset(),
            frozenset(),
            f"{label}: no CLI flags extracted from `match args[...].as_str()`",
        )
    return flags, value_flags, None


def extract_license_install_cli_flags(
    repo_root: Path,
) -> tuple[frozenset[str], frozenset[str], list[str]]:
    """Extract accepted flags for `pqvcs-appliance license-install` from Rust CLI sources."""
    effective_root = repo_root
    if (
        repo_root.resolve() != REPO_ROOT.resolve()
        and not (repo_root / LICENSE_INSTALL_CLI_REL_PATH).is_file()
        and not (repo_root / SAML_CLI_REL_PATH).is_file()
        and (REPO_ROOT / LICENSE_INSTALL_CLI_REL_PATH).is_file()
        and (REPO_ROOT / SAML_CLI_REL_PATH).is_file()
    ):
        effective_root = REPO_ROOT

    errors: list[str] = []
    local_flags, local_value_flags, err1 = _extract_flags_from_rust_match(
        effective_root / LICENSE_INSTALL_CLI_REL_PATH,
        (_RUN_LICENSE_INSTALL_RE,),
        LICENSE_INSTALL_CLI_REL_PATH.as_posix(),
    )
    if err1:
        errors.append(err1)
    remote_flags, remote_value_flags, err2 = _extract_flags_from_rust_match(
        effective_root / SAML_CLI_REL_PATH,
        (_IMPL_REMOTE_FLAGS_RE, _TRY_PARSE_RE),
        SAML_CLI_REL_PATH.as_posix(),
    )
    if err2:
        errors.append(err2)
    return local_flags | remote_flags, local_value_flags | remote_value_flags, errors


def iter_shell_block_commands(block_text: str, start_line: int = 1) -> list[tuple[int, str]]:
    """Split a shell snippet block into logical commands (joining backslash continuations)."""
    commands: list[tuple[int, str]] = []
    cmd_start_line: int | None = None
    cmd_parts: list[str] = []

    def flush() -> None:
        nonlocal cmd_start_line, cmd_parts
        if cmd_start_line is not None and cmd_parts:
            commands.append((cmd_start_line, " ".join(cmd_parts)))
        cmd_start_line = None
        cmd_parts = []

    for offset, raw_line in enumerate(block_text.splitlines()):
        lineno = start_line + offset
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            flush()
            continue
        if cmd_start_line is None:
            cmd_start_line = lineno
        if stripped.endswith("\\"):
            part = stripped[:-1].rstrip()
            if part:
                cmd_parts.append(part)
        else:
            cmd_parts.append(stripped)
            flush()

    flush()
    return commands


def _tokenize_shell_command(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


def _split_shell_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in _SHELL_OPERATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _extract_appliance_invocation(segment: list[str]) -> tuple[str, list[str]] | None:
    for idx, tok in enumerate(segment):
        if tok == "pqvcs-appliance" or tok.endswith("/pqvcs-appliance"):
            if idx + 1 < len(segment):
                return segment[idx + 1], segment[idx + 2 :]
    return None


def _is_loopback_127_url(endpoint: str) -> bool:
    parsed = urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    return parsed.hostname == "127.0.0.1"


def _parse_endpoint_port(endpoint: str) -> int | None:
    parsed = urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
    try:
        return parsed.port
    except ValueError:
        return None


def validate_appliance_command(
    source_label: str,
    lineno: int,
    cmd: str,
    allowed_license_install_flags: frozenset[str],
    value_flags: frozenset[str],
) -> list[str]:
    """Validate `pqvcs-appliance license-install` flags and loopback `--server-name` usage."""
    violations: list[str] = []
    tokens = _tokenize_shell_command(cmd)
    for segment in _split_shell_segments(tokens):
        invocation = _extract_appliance_invocation(segment)
        if invocation is None:
            continue
        subcommand, args = invocation

        if subcommand == "license-install":
            idx = 0
            while idx < len(args):
                tok = args[idx]
                if tok == "--":
                    break
                if tok.startswith("-") and tok != "-":
                    if tok not in allowed_license_install_flags:
                        allowed_str = ", ".join(sorted(allowed_license_install_flags))
                        violations.append(
                            f"{source_label}:{lineno}: unsupported `pqvcs-appliance license-install` "
                            f"flag `{tok}`; accepted flags from license_install_cli.rs and saml_cli.rs "
                            f"are: {allowed_str}"
                        )
                    elif tok in value_flags:
                        idx += 1
                idx += 1

        admin_endpoint: str | None = None
        has_server_name = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "--":
                break
            if tok == "--admin-endpoint" and idx + 1 < len(args):
                admin_endpoint = args[idx + 1]
                idx += 1
            elif tok.startswith("--admin-endpoint="):
                admin_endpoint = tok.split("=", 1)[1]
            elif tok == "--server-name" and idx + 1 < len(args):
                if args[idx + 1].strip():
                    has_server_name = True
                idx += 1
            elif tok.startswith("--server-name="):
                if tok.split("=", 1)[1].strip():
                    has_server_name = True
            idx += 1

        if admin_endpoint is not None:
            admin_port = _parse_endpoint_port(admin_endpoint)
            if admin_port != 8448:
                violations.append(
                    f"{source_label}:{lineno}: remote `pqvcs-appliance {subcommand}` snippet "
                    f"`--admin-endpoint {admin_endpoint}` must target HTTPS admin port 8448 "
                    "(not mTLS port 8443)"
                )
            if _is_loopback_127_url(admin_endpoint) and not has_server_name:
                violations.append(
                    f"{source_label}:{lineno}: remote `pqvcs-appliance {subcommand}` snippet targets "
                    f"loopback `{admin_endpoint}` without `--server-name`; pass "
                    "`--server-name appliance.ordinality.local` for TLS verification"
                )

    return violations


def check_appliance_license_install_and_loopback(
    repo_root: Path,
    iter_shell_commands: Callable[[str], list[tuple[int, str]]],
) -> list[str]:
    """Validate `pqvcs-appliance license-install` flags and loopback `--server-name` in appliance README."""
    readme_path = repo_root / APPLIANCE_README_REL_PATH
    if not readme_path.is_file():
        return []
    allowed_flags, value_flags, errors = extract_license_install_cli_flags(repo_root)
    if errors:
        return errors
    text = readme_path.read_text(encoding="utf-8")
    violations: list[str] = []
    for lineno, cmd in iter_shell_commands(text):
        violations.extend(
            validate_appliance_command(
                APPLIANCE_README_REL_PATH.as_posix(),
                lineno,
                cmd,
                allowed_flags,
                value_flags,
            )
        )
    return violations


def check_html_appliance_commands(
    html_path: Path,
    rel_label: str,
    repo_root: Path,
) -> list[str]:
    """Validate `pqvcs-appliance` `<pre><code>` snippets inside an HTML file."""
    if not html_path.is_file():
        return [f"missing {rel_label}"]
    allowed_flags, value_flags, errors = extract_license_install_cli_flags(repo_root)
    if errors:
        return errors
    html_text = html_path.read_text(encoding="utf-8")
    violations: list[str] = []
    for match in _HTML_PRE_CODE_RE.finditer(html_text):
        start_line = html_text[: match.start(1)].count("\n") + 1
        code = html_lib.unescape(match.group(1))
        for lineno, cmd in iter_shell_block_commands(code, start_line=start_line):
            violations.extend(
                validate_appliance_command(
                    rel_label,
                    lineno,
                    cmd,
                    allowed_flags,
                    value_flags,
                )
            )
    return violations


def make_appliance_cli_honesty_test_case(
    scan_repository: Callable[[Path], list[str]],
    iter_shell_commands: Callable[[str], list[tuple[int, str]]],
) -> type[unittest.TestCase]:
    """Build a unittest.TestCase covering pqvcs-appliance CLI flag parity and loopback checks."""

    class ApplianceCliHonestyTests(unittest.TestCase):
        def test_extracts_license_install_and_remote_flags_from_rust_sources(self) -> None:
            allowed, value_flags, errors = extract_license_install_cli_flags(REPO_ROOT)
            self.assertEqual(errors, [])
            for expected in (
                "--license-file",
                "--license",
                "--appliance-dir",
                "--promote-production",
                "--json",
                "--admin-endpoint",
                "--credentials",
                "--ca-cert",
                "--admin-token",
                "--admin-token-env",
                "--server-name",
            ):
                self.assertIn(expected, allowed)
            self.assertNotIn("--admin-token-file", allowed)
            self.assertIn("--license-file", value_flags)
            self.assertIn("--credentials", value_flags)
            self.assertNotIn("--promote-production", value_flags)

        def test_rejects_unsupported_license_install_flag_and_bare_loopback_in_readme(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                readme = root / APPLIANCE_README_REL_PATH

                # Unsupported --admin-token-file and missing --server-name on 127.0.0.1 both fail.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "pqvcs-appliance license-install \\\n"
                    "  --license-file /path/to/license.txt \\\n"
                    "  --admin-endpoint https://127.0.0.1:8448 \\\n"
                    "  --ca-cert /var/lib/ordinality/tls/ca.der \\\n"
                    "  --admin-token-file /var/lib/ordinality/secrets/operator.secret\n"
                    "```\n",
                    encoding="utf-8",
                )
                violations = check_appliance_license_install_and_loopback(root, iter_shell_commands)
                self.assertEqual(len(violations), 2, violations)
                self.assertTrue(any("--admin-token-file" in v for v in violations), violations)
                self.assertTrue(any("--server-name" in v for v in violations), violations)
                self.assertEqual(len(scan_repository(root)), 2)

                # Other remote pqvcs-appliance subcommands on 127.0.0.1 without --server-name fail.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "pqvcs-appliance repo-add \\\n"
                    "  --admin-endpoint https://127.0.0.1:8448 \\\n"
                    "  --credentials ./operator-credentials.conf \\\n"
                    "  --ca-cert ./ca.der \\\n"
                    "  --target refs/heads/main\n"
                    "```\n",
                    encoding="utf-8",
                )
                violations = check_appliance_license_install_and_loopback(root, iter_shell_commands)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("--server-name", violations[0])

                # Valid local --appliance-dir, valid remote loopback with --server-name,
                # and --endpoint 127.0.0.1:8443 (non-admin bundle endpoint) all pass.
                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "pqvcs-appliance license-install \\\n"
                    "  --license-file /path/to/license.txt \\\n"
                    "  --appliance-dir /var/lib/ordinality \\\n"
                    "  --promote-production\n"
                    "\n"
                    "pqvcs-appliance license-install \\\n"
                    "  --license-file /path/to/license.txt \\\n"
                    "  --admin-endpoint https://127.0.0.1:8448 \\\n"
                    "  --server-name appliance.ordinality.local \\\n"
                    "  --credentials ./operator-credentials.conf \\\n"
                    "  --ca-cert /var/lib/ordinality/tls/ca.der\n"
                    "\n"
                    "pqvcs-appliance policy-publish \\\n"
                    "  --bundle /var/lib/ordinality/enrollment-bundle.txt \\\n"
                    "  --credentials /var/lib/ordinality/operator-credentials.conf \\\n"
                    "  --endpoint 127.0.0.1:8443\n"
                    "```\n",
                    encoding="utf-8",
                )
                self.assertEqual(
                    check_appliance_license_install_and_loopback(root, iter_shell_commands),
                    [],
                )
                self.assertEqual(scan_repository(root), [])

        def test_html_appliance_command_audit_catches_unsupported_flag(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                html_path = Path(tmp) / "portal.html"
                html_path.write_text(
                    "<div class=\"snippet\"><pre><code>pqvcs-appliance license-install \\\n"
                    "  --license-file ./license.txt \\\n"
                    "  --admin-endpoint https://appliance.internal:8448 \\\n"
                    "  --admin-token-file /etc/ordinality/operator.secret</code></pre></div>\n",
                    encoding="utf-8",
                )
                violations = check_html_appliance_commands(html_path, "site/portal.html", REPO_ROOT)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("--admin-token-file", violations[0])

                html_path.write_text(
                    "<div class=\"snippet\"><pre><code>pqvcs-appliance license-install \\\n"
                    "  --license-file ./license.txt \\\n"
                    "  --admin-endpoint https://appliance.internal:8443 \\\n"
                    "  --credentials /etc/ordinality/operator-credentials.conf</code></pre></div>\n",
                    encoding="utf-8",
                )
                port_violations = check_html_appliance_commands(html_path, "site/portal.html", REPO_ROOT)
                self.assertEqual(len(port_violations), 1, port_violations)
                self.assertIn("8448", port_violations[0])

    return ApplianceCliHonestyTests
