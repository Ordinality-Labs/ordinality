#!/usr/bin/env python3
"""Static parity checks between Neovim Lua sources and Neovim documentation."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import tempfile
import unittest

NEOVIM_PLUGIN_REL_PATH = Path("editors/neovim/plugin/ordinality.lua")
NEOVIM_CONFIG_REL_PATH = Path("editors/neovim/lua/ordinality/config.lua")
NEOVIM_INIT_REL_PATH = Path("editors/neovim/lua/ordinality/init.lua")
NEOVIM_CONFLICT_INLINE_REL_PATH = Path("editors/neovim/lua/ordinality/conflict_inline.lua")
NEOVIM_README_REL_PATH = Path("editors/neovim/README.md")
NEOVIM_VIMDOC_REL_PATH = Path("editors/neovim/doc/ordinality.txt")

_USER_CMD_RE = re.compile(r'nvim_create_user_command\(\s*["\'](Ord[A-Za-z0-9_]+)["\']')
_PREFIX_DEFAULT_RE = re.compile(r'local\s+p\s*=\s*km\.prefix\s+or\s+["\']([^"\']+)["\']')
_KEYMAP_PREFIXED_RE = re.compile(r'vim\.keymap\.set\(\s*["\']n["\']\s*,\s*p\s*\.\.\s*["\']([^"\']+)["\']')
_KEYMAP_LITERAL_RE = re.compile(r'vim\.keymap\.set\(\s*["\']n["\']\s*,\s*["\']([^"\']+)["\']')
_CONFLICT_KEYMAP_LITERAL_RE = re.compile(r'local\s+\w+_lhs\s*=.*\bor\s+["\']([^"\']+)["\']')
_CONFLICT_KEYMAP_PREFIXED_RE = re.compile(r'local\s+\w+_lhs\s*=.*\bor\s+\(\s*prefix\s*\.\.\s*["\']([^"\']+)["\']\s*\)')
_ORD_CMD_TOKEN_RE = re.compile(r":Ord[A-Za-z0-9_]+")
_README_KEYMAP_ITEM_RE = re.compile(r"^\s*-\s+`([^`]+)`")
_VIMDOC_KEYMAP_ROW_RE = re.compile(r"^\s+`([^`]+)`\s+\S")
_VIMDOC_CMD_LINE_RE = re.compile(r"^(:Ord[A-Za-z0-9_]+)\b")
_LUA_FENCE_RE = re.compile(r"```lua\s*\n(.*?)```", re.DOTALL)
_SUBDIR_FIELD_RE = re.compile(r"^\s*subdir\s*=")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _extract_lua_function_body(lua_text: str, header_pattern: str) -> str:
    match = re.search(header_pattern, lua_text, flags=re.MULTILINE)
    if not match:
        return ""
    rest = lua_text[match.end() :]
    end_match = re.search(r"^end\b", rest, flags=re.MULTILINE)
    return rest[: end_match.start()] if end_match else rest


def _extract_markdown_section(markdown_text: str, heading: str) -> str:
    pattern = rf"^##\s+{re.escape(heading)}\s*$"
    match = re.search(pattern, markdown_text, flags=re.MULTILINE)
    if not match:
        return ""
    rest = markdown_text[match.end() :]
    next_heading = re.search(r"^##\s+", rest, flags=re.MULTILINE)
    return rest[: next_heading.start()] if next_heading else rest


def _extract_vimdoc_section(vimdoc_text: str, start_marker: str, end_marker: str) -> str:
    start_idx = vimdoc_text.find(start_marker)
    if start_idx == -1:
        return ""
    rest = vimdoc_text[start_idx:]
    end_idx = rest.find(end_marker)
    return rest[:end_idx] if end_idx != -1 else rest


def _strip_lua_comments_and_strings_for_keys(table_body: str) -> set[str]:
    """Parse a Lua table body (starting right after `{`) and return dotted key paths."""
    keys: set[str] = set()
    prefix_stack: list[str] = []
    idx = 0
    length = len(table_body)
    expecting_key = True
    pending_key: str | None = None

    while idx < length:
        ch = table_body[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch == "-" and idx + 1 < length and table_body[idx + 1] == "-":
            newline = table_body.find("\n", idx)
            if newline == -1:
                break
            idx = newline + 1
            continue
        if ch in ("'", '"'):
            quote = ch
            idx += 1
            while idx < length:
                cur = table_body[idx]
                if cur == "\\":
                    idx += 2
                    continue
                idx += 1
                if cur == quote:
                    break
            continue
        if ch == "{":
            if pending_key is not None:
                prefix_stack.append(pending_key)
                pending_key = None
            else:
                prefix_stack.append("")
            expecting_key = True
            idx += 1
            continue
        if ch == "}":
            if not prefix_stack:
                break
            prefix_stack.pop()
            pending_key = None
            expecting_key = False
            idx += 1
            continue
        if ch in (",", ";"):
            pending_key = None
            expecting_key = True
            idx += 1
            continue
        if expecting_key:
            ident_match = _IDENT_RE.match(table_body, idx)
            if ident_match:
                lookahead = ident_match.end()
                while lookahead < length and table_body[lookahead].isspace():
                    lookahead += 1
                if (
                    lookahead < length
                    and table_body[lookahead] == "="
                    and (lookahead + 1 >= length or table_body[lookahead + 1] != "=")
                ):
                    key = ident_match.group(0)
                    active_prefix = [part for part in prefix_stack if part]
                    dotted = ".".join((*active_prefix, key))
                    keys.add(dotted)
                    pending_key = key
                    expecting_key = False
                    idx = lookahead + 1
                    continue
        idx += 1

    return keys


def extract_lua_table_keys(lua_text: str, anchor_pattern: str) -> set[str]:
    match = re.search(anchor_pattern, lua_text, flags=re.MULTILINE)
    if not match:
        return set()
    return _strip_lua_comments_and_strings_for_keys(lua_text[match.end() :])


def extract_lua_commands(plugin_lua_text: str) -> set[str]:
    return {f":{name}" for name in _USER_CMD_RE.findall(plugin_lua_text)}


def extract_lua_default_keymaps(init_lua_text: str, conflict_inline_lua_text: str) -> set[str]:
    keymaps: set[str] = set()
    init_body = _extract_lua_function_body(init_lua_text, r"^local\s+function\s+register_default_keymaps\s*\(\)")
    prefix_match = _PREFIX_DEFAULT_RE.search(init_body)
    prefix = prefix_match.group(1) if prefix_match else "<leader>o"
    for suffix in _KEYMAP_PREFIXED_RE.findall(init_body):
        keymaps.add(f"{prefix}{suffix}")
    for literal in _KEYMAP_LITERAL_RE.findall(init_body):
        keymaps.add(literal)

    conflict_body = _extract_lua_function_body(conflict_inline_lua_text, r"^function\s+M\.register_keymaps\s*\(")
    for literal in _CONFLICT_KEYMAP_LITERAL_RE.findall(conflict_body):
        keymaps.add(literal)
    for suffix in _CONFLICT_KEYMAP_PREFIXED_RE.findall(conflict_body):
        keymaps.add(f"{prefix}{suffix}")
    return keymaps


def extract_lua_config_keys(config_lua_text: str) -> set[str]:
    return extract_lua_table_keys(config_lua_text, r"\bM\.defaults\s*=\s*\{")


def extract_readme_commands(readme_text: str) -> set[str]:
    section = _extract_markdown_section(readme_text, "Commands")
    commands: set[str] = set()
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not cells:
            continue
        for cmd in _ORD_CMD_TOKEN_RE.findall(cells[0]):
            commands.add(cmd)
    return commands


def extract_vimdoc_commands(vimdoc_text: str) -> set[str]:
    section = _extract_vimdoc_section(vimdoc_text, "4. USER COMMANDS", "5. KEYMAPS")
    commands: set[str] = set()
    for line in section.splitlines():
        match = _VIMDOC_CMD_LINE_RE.match(line)
        if match:
            commands.add(match.group(1))
    return commands


def extract_readme_keymaps(readme_text: str) -> set[str]:
    section = _extract_markdown_section(readme_text, "Optional Default Keymaps")
    keymaps: set[str] = set()
    for line in section.splitlines():
        match = _README_KEYMAP_ITEM_RE.match(line)
        if match:
            keymaps.add(match.group(1))
    return keymaps


def extract_vimdoc_keymaps(vimdoc_text: str) -> set[str]:
    section = _extract_vimdoc_section(vimdoc_text, "5. KEYMAPS", "6. GUTTER DIFF SIGNS")
    keymaps: set[str] = set()
    for line in section.splitlines():
        match = _VIMDOC_KEYMAP_ROW_RE.match(line)
        if match:
            keymaps.add(match.group(1))
    return keymaps


def extract_setup_config_keys(doc_text: str) -> set[str]:
    return extract_lua_table_keys(doc_text, r'require\(["\']ordinality["\']\)\.setup\(\s*\{')


def check_lazy_nvim_install_snippet(readme_text: str) -> list[str]:
    violations: list[str] = []
    install_section = _extract_markdown_section(readme_text, "Installation")
    lua_blocks = _LUA_FENCE_RE.findall(install_section)
    lazy_blocks = [block for block in lua_blocks if "Ordinality-Labs/ordinality" in block]
    if not lazy_blocks:
        return ["editors/neovim/README.md: missing lazy.nvim Lua installation snippet"]
    for block in lazy_blocks:
        for line in block.splitlines():
            code = line.split("--", 1)[0]
            if _SUBDIR_FIELD_RE.match(code):
                violations.append(
                    'editors/neovim/README.md: lazy.nvim snippet uses unsupported `subdir` field; append `plugin.dir .. "/editors/neovim"` to `vim.opt.rtp` instead'
                )
        if "vim.opt.rtp:append" not in block or "editors/neovim" not in block:
            violations.append(
                'editors/neovim/README.md: lazy.nvim snippet must append `plugin.dir .. "/editors/neovim"` to `vim.opt.rtp`'
            )
    return violations


def _diff_sets(label: str, expected: set[str], documented: set[str]) -> list[str]:
    violations: list[str] = []
    missing = sorted(expected - documented)
    extra = sorted(documented - expected)
    if missing:
        violations.append(f"{label}: missing from docs: {', '.join(missing)}")
    if extra:
        violations.append(f"{label}: documented but not in Lua source: {', '.join(extra)}")
    return violations


def check_neovim_doc_parity(repo_root: Path) -> list[str]:
    plugin_text = (repo_root / NEOVIM_PLUGIN_REL_PATH).read_text(encoding="utf-8")
    config_text = (repo_root / NEOVIM_CONFIG_REL_PATH).read_text(encoding="utf-8")
    init_text = (repo_root / NEOVIM_INIT_REL_PATH).read_text(encoding="utf-8")
    conflict_text = (repo_root / NEOVIM_CONFLICT_INLINE_REL_PATH).read_text(encoding="utf-8")
    readme_text = (repo_root / NEOVIM_README_REL_PATH).read_text(encoding="utf-8")
    vimdoc_text = (repo_root / NEOVIM_VIMDOC_REL_PATH).read_text(encoding="utf-8")

    expected_commands = extract_lua_commands(plugin_text)
    expected_keymaps = extract_lua_default_keymaps(init_text, conflict_text)
    expected_config = extract_lua_config_keys(config_text)

    violations: list[str] = []
    violations.extend(check_lazy_nvim_install_snippet(readme_text))
    violations.extend(_diff_sets("editors/neovim/README.md commands", expected_commands, extract_readme_commands(readme_text)))
    violations.extend(_diff_sets("editors/neovim/doc/ordinality.txt commands", expected_commands, extract_vimdoc_commands(vimdoc_text)))
    violations.extend(_diff_sets("editors/neovim/README.md keymaps", expected_keymaps, extract_readme_keymaps(readme_text)))
    violations.extend(_diff_sets("editors/neovim/doc/ordinality.txt keymaps", expected_keymaps, extract_vimdoc_keymaps(vimdoc_text)))
    violations.extend(_diff_sets("editors/neovim/README.md setup config", expected_config, extract_setup_config_keys(readme_text)))
    violations.extend(_diff_sets("editors/neovim/doc/ordinality.txt setup config", expected_config, extract_setup_config_keys(vimdoc_text)))
    return violations


def make_neovim_doc_parity_test_case(repo_root: Path) -> type[unittest.TestCase]:
    class NeovimDocParityTests(unittest.TestCase):
        def test_neovim_docs_match_lua_sources(self) -> None:
            plugin_text = (repo_root / NEOVIM_PLUGIN_REL_PATH).read_text(encoding="utf-8")
            config_text = (repo_root / NEOVIM_CONFIG_REL_PATH).read_text(encoding="utf-8")
            init_text = (repo_root / NEOVIM_INIT_REL_PATH).read_text(encoding="utf-8")
            conflict_text = (repo_root / NEOVIM_CONFLICT_INLINE_REL_PATH).read_text(encoding="utf-8")
            commands = extract_lua_commands(plugin_text)
            keymaps = extract_lua_default_keymaps(init_text, conflict_text)
            config_keys = extract_lua_config_keys(config_text)
            self.assertGreaterEqual(len(commands), 34)
            self.assertGreaterEqual(len(keymaps), 20)
            self.assertGreaterEqual(len(config_keys), 40)
            self.assertIn("blame.show_provenance", config_keys)
            self.assertIn(":OrdAgentRollback", commands)
            self.assertIn("<leader>ox", keymaps)
            violations = check_neovim_doc_parity(repo_root)
            self.assertEqual(violations, [], "Neovim doc parity violations:\n" + "\n".join(violations))

        def test_detects_lazy_nvim_subdir_and_doc_drift(self) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_root = Path(tmp)
                for rel in (
                    NEOVIM_PLUGIN_REL_PATH,
                    NEOVIM_CONFIG_REL_PATH,
                    NEOVIM_INIT_REL_PATH,
                    NEOVIM_CONFLICT_INLINE_REL_PATH,
                    NEOVIM_README_REL_PATH,
                    NEOVIM_VIMDOC_REL_PATH,
                ):
                    dst = tmp_root / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(repo_root / rel, dst)

                readme_path = tmp_root / NEOVIM_README_REL_PATH
                readme_text = readme_path.read_text(encoding="utf-8")
                readme_text = readme_text.replace(
                    '  config = function(plugin)\n    vim.opt.rtp:append(plugin.dir .. "/editors/neovim")\n',
                    '  subdir = "editors/neovim",\n  config = function()\n',
                )
                readme_text = readme_text.replace("      status_debounce_ms = 100,\n", "")
                readme_text = readme_text.replace(
                    "| `:OrdSigns [on\\|off\\|toggle]` | Toggle asynchronous gutter diff signs against parent revision `@-` |\n",
                    "",
                )
                readme_text = readme_text.replace("- `<leader>ox` — Pick conflict hunk side at cursor (`:OrdConflictPick`)\n", "")
                readme_path.write_text(readme_text, encoding="utf-8")

                vimdoc_path = tmp_root / NEOVIM_VIMDOC_REL_PATH
                vimdoc_text = vimdoc_path.read_text(encoding="utf-8").replace("      show_provenance = true,\n", "")
                vimdoc_path.write_text(vimdoc_text, encoding="utf-8")

                violations = check_neovim_doc_parity(tmp_root)
                for expected_fragment in (
                    "unsupported `subdir`",
                    "vim.opt.rtp",
                    ":OrdSigns",
                    "<leader>ox",
                    "status_debounce_ms",
                    "blame.show_provenance",
                ):
                    self.assertTrue(
                        any(expected_fragment in item for item in violations),
                        f"expected {expected_fragment!r} in {violations}",
                    )

    return NeovimDocParityTests
