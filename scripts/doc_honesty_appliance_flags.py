#!/usr/bin/env python3
"""Validate `pqvcs-appliance` CLI subcommands and flags in appliance documentation."""

from __future__ import annotations

import re
import shlex
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
APPLIANCE_BIN_REL_PATH = Path("crates/pqvcs-hosted-service/src/bin/pqvcs_appliance.rs")
APPLIANCE_MOD_REL_DIR = Path("crates/pqvcs-hosted-service/src/appliance")
APPLIANCE_README_REL_PATH = Path("deploy/appliance/README.md")

_LINE_COMMENT_OR_STRING_RE = re.compile(r'("(?:\\[\s\S]|[^"\\])*(?:"|$))|//[^\n]*')
_RUN_FN_RE = re.compile(r"\bfn\s+run\s*\(\s*\)\s*->\s*Result<\(\),\s*String>\s*\{")
_SUBCMD_ARM_RE = re.compile(r'"([a-z][a-z0-9-]*)"\s*=>\s*([a-z_][a-z0-9_]*)\s*\(')
_FN_DEF_RE = re.compile(r"\bfn\s+([a-z_][a-z0-9_]*)\s*\(")
_REMOTE_FLAGS_IMPL_RE = re.compile(r"\bimpl\s+RemoteFlags\s*\{")
_TRY_PARSE_FN_RE = re.compile(r"\bfn\s+try_parse\s*\(")
_USAGE_FN_RE = re.compile(r"\bfn\s+usage\s*\(")
_HELP_ARM_RE = re.compile(
    r'^\s*(?:"--help"\s*\|\s*"-h"|"-h"\s*\|\s*"--help"|"(?:--help|-h)")\s*=>\s*\{',
    re.MULTILINE,
)
_RUST_STRING_LITERAL_RE = re.compile(r'"((?:\\[\s\S]|[^"\\])*)"')
_LONG_FLAG_TOKEN_RE = re.compile(r"--[a-zA-Z0-9-]+")
_MATCH_FLAG_ARM_RE = re.compile(
    r'^\s*((?:"--?[a-zA-Z0-9-]+"(?:\s*\|\s*"--?[a-zA-Z0-9-]+")*))\s*=>',
    re.MULTILINE,
)
_QUOTED_FLAG_RE = re.compile(r'"(--?[a-zA-Z0-9-]+)"')
_SHELL_STOP_TOKENS = frozenset({"--", "&&", "||", ";", "|", ">", ">>", "2>&1"})


def _strip_line_comments(source: str) -> str:
    return _LINE_COMMENT_OR_STRING_RE.sub(r"\1", source)


def _extract_braced_block(text: str, open_brace_idx: int) -> str:
    depth = 1
    pos = open_brace_idx + 1
    n = len(text)
    in_str = False
    while pos < n and depth > 0:
        ch = text[pos]
        if in_str:
            if ch == "\\" and pos + 1 < n:
                pos += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        pos += 1
    return text[open_brace_idx + 1 : pos - 1]


def _extract_fn_body(stripped: str, start_idx: int) -> str:
    brace_idx = stripped.find("{", start_idx)
    if brace_idx == -1:
        return ""
    return _extract_braced_block(stripped, brace_idx)


def _extract_flags_from_body(body: str) -> set[str]:
    flags: set[str] = set()
    for match in _MATCH_FLAG_ARM_RE.finditer(body):
        flags.update(_QUOTED_FLAG_RE.findall(match.group(1)))
    return flags


def _load_appliance_cli_sources(
    repo_root: Path,
) -> tuple[dict[str, str], dict[str, str], set[str], str]:
    """Load subcommand dispatch map, handler bodies, remote flags, and RemoteFlags::usage text."""
    bin_path = repo_root / APPLIANCE_BIN_REL_PATH
    if not bin_path.is_file():
        return {}, {}, set(), ""

    bin_stripped = _strip_line_comments(bin_path.read_text(encoding="utf-8"))
    run_match = _RUN_FN_RE.search(bin_stripped)
    if not run_match:
        return {}, {}, set(), ""
    run_body = _extract_braced_block(bin_stripped, run_match.end() - 1)
    dispatch: dict[str, str] = {
        m.group(1): m.group(2) for m in _SUBCMD_ARM_RE.finditer(run_body)
    }

    sources: list[str] = [bin_stripped]
    mod_dir = repo_root / APPLIANCE_MOD_REL_DIR
    if mod_dir.is_dir():
        for rs_file in sorted(mod_dir.glob("*.rs")):
            sources.append(_strip_line_comments(rs_file.read_text(encoding="utf-8")))

    remote_flags: set[str] = set()
    remote_usage_parts: list[str] = []
    fn_bodies: dict[str, str] = {}
    for src in sources:
        impl_match = _REMOTE_FLAGS_IMPL_RE.search(src)
        if impl_match:
            impl_body = _extract_braced_block(src, impl_match.end() - 1)
            tp_match = _TRY_PARSE_FN_RE.search(impl_body)
            if tp_match:
                remote_flags.update(_extract_flags_from_body(_extract_fn_body(impl_body, tp_match.end())))
            usage_match = _USAGE_FN_RE.search(impl_body)
            if usage_match:
                usage_body = _extract_fn_body(impl_body, usage_match.end())
                remote_usage_parts.extend(_RUST_STRING_LITERAL_RE.findall(usage_body))
        for fn_match in _FN_DEF_RE.finditer(src):
            fn_name = fn_match.group(1)
            if fn_name in dispatch.values():
                fn_bodies[fn_name] = _extract_fn_body(src, fn_match.end())

    return dispatch, fn_bodies, remote_flags, " ".join(remote_usage_parts)


def extract_appliance_cli_flags(repo_root: Path) -> dict[str, set[str]]:
    """Parse `pqvcs-appliance` Rust sources into `{subcommand: {accepted_flags}}`."""
    dispatch, fn_bodies, remote_flags, _ = _load_appliance_cli_sources(repo_root)
    schema: dict[str, set[str]] = {}
    for subcmd, fn_name in dispatch.items():
        body = fn_bodies.get(fn_name, "")
        flags = _extract_flags_from_body(body)
        if "remote.try_parse(" in body:
            flags.update(remote_flags)
        schema[subcmd] = flags
    return schema


def check_appliance_help_flag_parity(repo_root: Path) -> list[str]:
    """Verify every `pqvcs-appliance` subcommand handles `--help`/`-h` and documents all parsed flags."""
    dispatch, fn_bodies, remote_flags, remote_usage_text = _load_appliance_cli_sources(repo_root)
    if not dispatch:
        return []

    violations: list[str] = []
    for subcmd, fn_name in sorted(dispatch.items()):
        body = fn_bodies.get(fn_name, "")
        flags = _extract_flags_from_body(body)
        if "remote.try_parse(" in body:
            flags.update(remote_flags)
        if "--help" not in flags or "-h" not in flags:
            violations.append(
                f"{APPLIANCE_BIN_REL_PATH.as_posix()}: `pqvcs-appliance {subcmd}` ({fn_name}) "
                "is missing a `--help` / `-h` match arm"
            )
            continue

        help_match = _HELP_ARM_RE.search(body)
        if not help_match:
            violations.append(
                f"{APPLIANCE_BIN_REL_PATH.as_posix()}: `pqvcs-appliance {subcmd}` ({fn_name}) "
                "could not locate `--help` / `-h` arm block"
            )
            continue

        help_block = _extract_braced_block(body, help_match.end() - 1)
        help_parts = _RUST_STRING_LITERAL_RE.findall(help_block)
        if "RemoteFlags::usage(" in help_block:
            help_parts.append(remote_usage_text)
        documented_flags = set(_LONG_FLAG_TOKEN_RE.findall(" ".join(help_parts)))
        expected_flags = {flag for flag in flags if flag.startswith("--") and flag != "--help"}
        missing = sorted(expected_flags - documented_flags)
        if missing:
            violations.append(
                f"{APPLIANCE_BIN_REL_PATH.as_posix()}: `pqvcs-appliance {subcmd}` ({fn_name}) "
                f"`--help` output omits accepted flag(s): {', '.join(missing)}"
            )
    return violations


def _tokenize_shell_cmd(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd)
    except ValueError:
        return cmd.split()


def check_appliance_cli_flags(
    repo_root: Path,
    iter_shell_commands: Callable[[str], list[tuple[int, str]]],
    *,
    skip_subcommands: frozenset[str] = frozenset(),
) -> list[str]:
    """Verify every `pqvcs-appliance` shell example in `deploy/appliance/README.md` uses valid flags."""
    readme_path = repo_root / APPLIANCE_README_REL_PATH
    if not readme_path.is_file():
        return []

    schema_root = repo_root if (repo_root / APPLIANCE_BIN_REL_PATH).is_file() else REPO_ROOT
    schema = extract_appliance_cli_flags(schema_root)
    if not schema:
        return []

    violations: list[str] = []
    text = readme_path.read_text(encoding="utf-8")
    for lineno, cmd in iter_shell_commands(text):
        tokens = _tokenize_shell_cmd(cmd)
        try:
            idx = tokens.index("pqvcs-appliance")
        except ValueError:
            continue
        rest = tokens[idx + 1 :]
        if not rest:
            continue
        subcmd = rest[0]
        if subcmd in ("--help", "-h", "help") or subcmd in skip_subcommands:
            continue
        if subcmd not in schema:
            violations.append(
                f"{APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: unknown `pqvcs-appliance` subcommand `{subcmd}`"
            )
            continue
        allowed = schema[subcmd]
        for tok in rest[1:]:
            if tok in _SHELL_STOP_TOKENS:
                break
            if tok.startswith("--"):
                flag = tok.split("=", 1)[0]
                if flag not in allowed:
                    violations.append(
                        f"{APPLIANCE_README_REL_PATH.as_posix()}:{lineno}: "
                        f"unknown `pqvcs-appliance {subcmd}` flag `{flag}` (not accepted by pqvcs-appliance CLI)"
                    )
    return violations


def make_discovery_and_appliance_flags_test_case(
    repo_root: Path,
    rust_cli_doc_dirs: tuple[Path, ...],
    iter_rust_cli_files: Callable[[Path], list[Path]],
    iter_public_html_files: Callable[[Path], list[Path]],
    scan_repository: Callable[[Path], list[str]],
    scan_paths: Callable[[Path, list[str]], list[str]],
    iter_shell_commands: Callable[[str], list[tuple[int, str]]],
):
    """Build a unittest.TestCase covering discovery parity and `pqvcs-appliance` CLI flag validation."""

    class DiscoveryAndApplianceFlagsTests(unittest.TestCase):
        def test_iter_rust_cli_files_matches_rust_cli_doc_dirs_including_schema_and_sidecars(self) -> None:
            for expected_dir in (
                Path("crates/pqvcs-sign-cli-schema/src"),
                Path("sidecars/ord-tui/src"),
                Path("sidecars/ord-mcp/src"),
            ):
                self.assertIn(expected_dir, rust_cli_doc_dirs)

            expected_files = [
                p.relative_to(repo_root)
                for rel_dir in rust_cli_doc_dirs
                if (repo_root / rel_dir).is_dir()
                for p in sorted((repo_root / rel_dir).rglob("*.rs"))
            ]
            self.assertEqual(iter_rust_cli_files(repo_root), expected_files)

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                targets = (
                    "crates/pqvcs-sign-cli-schema/src/lib.rs",
                    "sidecars/ord-tui/src/main.rs",
                    "sidecars/ord-mcp/src/main.rs",
                )
                for rel in targets:
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text("/// Certified CNSA 2.0 compliant.\npub fn x() {}\n", encoding="utf-8")
                discovered = iter_rust_cli_files(root)
                for rel in targets:
                    self.assertIn(Path(rel), discovered)
                repo_v = scan_repository(root)
                for rel in targets:
                    self.assertTrue(any(v.startswith(f"{rel}:1:") and "CNSA 2.0" in v for v in repo_v), (rel, repo_v))
                    path_v = scan_paths(root, [rel])
                    self.assertTrue(any(v.startswith(f"{rel}:1:") and "CNSA 2.0" in v for v in path_v), (rel, path_v))

        def test_dynamic_site_html_discovery_scans_portal_pricing_and_new_templates_excluding_dist(self) -> None:
            discovered = iter_public_html_files(repo_root)
            self.assertIn(Path("site/portal.html"), discovered)
            self.assertIn(Path("site/pricing.html"), discovered)
            self.assertFalse(any("dist" in p.parts for p in discovered), discovered)

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "site/dist").mkdir(parents=True)
                (root / "site/portal.html").write_text(
                    '<input type="email" placeholder="ops@company.com">\n', encoding="utf-8"
                )
                (root / "site/pricing.html").write_text(
                    '<input type="email" placeholder="security@company.com">\n', encoding="utf-8"
                )
                (root / "site/new-landing.html").write_text(
                    "<p>Ordinality is CNSA 2.0 compliant.</p>\n", encoding="utf-8"
                )
                (root / "site/dist/generated.html").write_text(
                    "<p>Ordinality is CNSA 2.0 compliant.</p>\n", encoding="utf-8"
                )
                repo_v = scan_repository(root)
                self.assertTrue(any(v.startswith("site/portal.html:1:") and "company.com" in v for v in repo_v), repo_v)
                self.assertTrue(any(v.startswith("site/pricing.html:1:") and "company.com" in v for v in repo_v), repo_v)
                self.assertTrue(any(v.startswith("site/new-landing.html:1:") and "CNSA 2.0" in v for v in repo_v), repo_v)
                self.assertFalse(any("site/dist/" in v for v in repo_v), repo_v)

                self.assertEqual(scan_paths(root, ["site/dist/generated.html"]), [])
                self.assertEqual(
                    sorted(scan_paths(root, ["site/portal.html", "site/pricing.html", "site/new-landing.html"])),
                    sorted(repo_v),
                )

        def test_validates_pqvcs_appliance_cli_flags_in_appliance_readme(self) -> None:
            schema = extract_appliance_cli_flags(repo_root)
            self.assertIn("license-install", schema)
            self.assertIn("--admin-token-env", schema["license-install"])
            self.assertNotIn("--admin-token-file", schema["license-install"])
            self.assertEqual(check_appliance_cli_flags(repo_root, iter_shell_commands), [])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "deploy/appliance").mkdir(parents=True)
                readme = root / "deploy/appliance/README.md"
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
                violations = check_appliance_cli_flags(root, iter_shell_commands)
                self.assertEqual(len(violations), 1, violations)
                self.assertIn("deploy/appliance/README.md:6:", violations[0])
                self.assertIn("--admin-token-file", violations[0])
                self.assertTrue(any("--admin-token-file" in v for v in scan_repository(root)))
                self.assertTrue(any("--admin-token-file" in v for v in scan_paths(root, ["deploy/appliance/README.md"])))

                readme.write_text(
                    "# Appliance\n\n> **Early developer preview.**\n\n"
                    "```sh\n"
                    "pqvcs-appliance license-install \\\n"
                    "  --license-file /path/to/license.txt \\\n"
                    "  --admin-endpoint https://127.0.0.1:8448 \\\n"
                    "  --server-name appliance.ordinality.local \\\n"
                    "  --ca-cert /var/lib/ordinality/tls/ca.der \\\n"
                    "  --admin-token-env PQVCS_ADMIN_TOKEN\n"
                    "```\n",
                    encoding="utf-8",
                )
                self.assertEqual(check_appliance_cli_flags(root, iter_shell_commands), [])
                self.assertEqual(scan_repository(root), [])
                self.assertEqual(scan_paths(root, ["deploy/appliance/README.md"]), [])

        def test_validates_pqvcs_appliance_help_flag_parity(self) -> None:
            self.assertEqual(check_appliance_help_flag_parity(repo_root), [])

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bin_file = root / APPLIANCE_BIN_REL_PATH
                bin_file.parent.mkdir(parents=True)
                bin_file.write_text(
                    'fn run() -> Result<(), String> {\n'
                    '    match args[0].as_str() {\n'
                    '        "alpha" => run_alpha(&args[1..]),\n'
                    '        "beta" => run_beta(&args[1..]),\n'
                    '        _ => Ok(()),\n'
                    '    }\n'
                    '}\n'
                    'fn run_alpha(args: &[String]) -> Result<(), String> {\n'
                    '    match args[0].as_str() {\n'
                    '        "--bundle" => Ok(()),\n'
                    '        _ => Ok(()),\n'
                    '    }\n'
                    '}\n'
                    'fn run_beta(args: &[String]) -> Result<(), String> {\n'
                    '    match args[0].as_str() {\n'
                    '        "--help" | "-h" => {\n'
                    '            println!("pqvcs-appliance beta --known <VAL>");\n'
                    '            return Ok(());\n'
                    '        }\n'
                    '        "--known" => Ok(()),\n'
                    '        "--undocumented-flag" => Ok(()),\n'
                    '        _ => Ok(()),\n'
                    '    }\n'
                    '}\n',
                    encoding="utf-8",
                )
                violations = check_appliance_help_flag_parity(root)
                self.assertEqual(len(violations), 2, violations)
                self.assertTrue(
                    any("`pqvcs-appliance alpha`" in v and "--help" in v for v in violations),
                    violations,
                )
                self.assertTrue(
                    any("`pqvcs-appliance beta`" in v and "--undocumented-flag" in v for v in violations),
                    violations,
                )

    return DiscoveryAndApplianceFlagsTests
