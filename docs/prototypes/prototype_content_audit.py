#!/usr/bin/env python3
"""Recursive crypto-honesty and `ord` CLI syntax audit helpers for Ordinality prototypes.

Sourced directly from:
  - `crates/pqvcs-build-firewall/src/firewall.rs` (`is_secondary_crypto`)
  - `crates/pqvcs-cli/src/cli.rs` and the split `crates/pqvcs-cli*/src` command crates (`clap` definitions)
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
import shlex

PROTOTYPE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPE_DIR.parent.parent
README_MD = REPO_ROOT / "README.md"
FIREWALL_RS = REPO_ROOT / "crates" / "pqvcs-build-firewall" / "src" / "firewall.rs"
WIRE_CHANGE_PROOF_RS = REPO_ROOT / "crates" / "pqvcs-wire-proofs" / "src" / "change_proof" / "mod.rs"
ORD_CLI_BUILDERS_JS = PROTOTYPE_DIR / "ord-cli-builders.js"

try:
    from docs.prototypes.prototype_clap_manual import (
        collect_manual_clap_impls as _collect_manual_clap_impls, extract_brace_block as _extract_brace_block,
        sibling_cli_args_path as _sibling_cli_args_path, strip_rust_comments as _strip_rust_comments,
    )
    from docs.prototypes.prototype_docs_audit import (
        CLI_SCAN_EXTENSIONS, PROTOTYPE_TEXT_EXTENSIONS, audit_distribution_honesty,
        audit_readme_anchors, collect_prototype_files, github_heading_slugs,
    )
    from docs.prototypes.prototype_json_envelope_audit import audit_json_envelopes
    from docs.prototypes.prototype_live_audit import (
        audit_live_prototype_execution, extract_tryit_installer_invocations,
        extract_tryit_quickstart_sequences,
    )
except ModuleNotFoundError:
    from prototype_clap_manual import (  # type: ignore[import-not-found,no-redef]
        collect_manual_clap_impls as _collect_manual_clap_impls, extract_brace_block as _extract_brace_block,
        sibling_cli_args_path as _sibling_cli_args_path, strip_rust_comments as _strip_rust_comments,
    )
    from prototype_docs_audit import (  # type: ignore[import-not-found,no-redef]
        CLI_SCAN_EXTENSIONS, PROTOTYPE_TEXT_EXTENSIONS, audit_distribution_honesty,
        audit_readme_anchors, collect_prototype_files, github_heading_slugs,
    )
    from prototype_json_envelope_audit import audit_json_envelopes  # type: ignore[import-not-found,no-redef]
    from prototype_live_audit import (  # type: ignore[import-not-found,no-redef]
        audit_live_prototype_execution, extract_tryit_installer_invocations,
        extract_tryit_quickstart_sequences,
    )
CLI_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs"
CLI_COMMANDS_DIR = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "commands"
CLI_COMMAND_DIRS: tuple[Path, ...] = (
    CLI_COMMANDS_DIR,
    REPO_ROOT / "crates" / "pqvcs-cli-agent" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-engine" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-hosted" / "src",
    REPO_ROOT / "crates" / "pqvcs-cli-inspect" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-mutate" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "commands",
    REPO_ROOT / "crates" / "pqvcs-cli-runtime" / "src" / "commands",
)

HOME_STAGING_PATTERNS = (
    ("git_stage_hunk_label", re.compile(r"\b(?:Un)?Stage\s+Hunk\b", re.IGNORECASE)),
    ("git_stage_checkbox", re.compile(r"(?:data-)?stage-checkbox(?:-target)?", re.IGNORECASE)),
    ("git_staged_counter", re.compile(r"\bstaged-counter\b", re.IGNORECASE)),
    ("git_staged_term", re.compile(r"\b(?:un)?staged\b", re.IGNORECASE)),
)

# Shipped Ordinality primitives (ML-DSA-87 + ECDSA P-384 + SHA-384 via aws-lc-rs) and
# generic short English tokens from firewall.rs crate names that are not secondary crypto claims in prose.
_FIREWALL_TOKEN_EXCLUSIONS = frozenset({
    "ml-dsa",
    "ecdsa",
    "p384",
    "idea",
    "ring",
    "des",
    "ctr",
    "cbc",
    "ecb",
    "ofb",
    "boring",
})

_EXTRA_FORBIDDEN_CRYPTO_PATTERNS = (
    ("forbidden_crypto_blake3_prefix", re.compile(r"(?<![a-zA-Z0-9_-])blake3:", re.IGNORECASE)),
    ("forbidden_crypto_b3_prefix", re.compile(r"(?<![a-zA-Z0-9_-])b3:[0-9a-f]{4,}", re.IGNORECASE)),
)

_NON_COMMAND_ORD_SECOND_TOKENS = frozenset({
    "is", "are", "was", "were", "will", "can", "could", "does", "do", "has", "have",
    "in", "on", "to", "for", "with", "and", "or", "the", "a", "an", "of", "at", "by", "from",
    "binary", "cli", "command", "commands", "verb", "verbs", "workflow", "workflows",
    "prototype", "prototypes", "repository", "repositories", "repo", "operation", "operations",
    "output", "outputs", "snapshot", "snapshots", "working", "local", "proofs", "receipt",
    "change", "changes", "tree", "graph", "bridge", "colocation", "colocated", "syntax",
    "unknown-cmd", "signers", "runs", "history", "metadata", "policy",
})
_PROSE_ORD_STOP_RE = re.compile(
    r"\s+(?:or|and|to|for|with|from|into|below|above|in|on|at|as|if|when|while|before|after|"
    r"without|instead|then|that|which|completed|finished|succeeded|failed|"
    r"output|command|commands|Resolve|to\s+clear|does\s+not\s+support)\b"
    r"|\s+[\u2014(]|\s+--\s+|`|[.,;:?!)]+(?:\s|$)"
)
_DYNAMIC_SUBCMD_PARENTS = frozenset({
    "agent", "branch", "config", "file", "git", "hosted", "key", "op", "pr",
    "proof", "rehearse", "shelve", "stash", "tag", "workspace",
})


def _pascal_to_kebab(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1).lower()


def load_forbidden_crypto_tokens(firewall_path: Path = FIREWALL_RS) -> list[str]:
    """Parse forbidden secondary crypto tokens from crates/pqvcs-build-firewall/src/firewall.rs."""
    if not firewall_path.exists():
        raise FileNotFoundError(f"Build firewall source not found: {firewall_path}")
    text = _strip_rust_comments(firewall_path.read_text(encoding="utf-8"))
    fn_match = re.search(r"fn\s+is_secondary_crypto\s*\([^)]*\)\s*->\s*bool\s*\{", text)
    if not fn_match:
        raise ValueError(f"Could not locate fn is_secondary_crypto in {firewall_path}")
    body = _extract_brace_block(text, fn_match.end() - 1)
    tokens: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r'"([a-zA-Z0-9_-]+)"', body):
        token = match.group(1).lower()
        if token in _FIREWALL_TOKEN_EXCLUSIONS or token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return tokens


def audit_forbidden_crypto(
    prototype_dir: Path = PROTOTYPE_DIR,
    firewall_path: Path = FIREWALL_RS,
) -> dict[str, object]:
    """Recursively scan prototype assets for forbidden secondary crypto identifiers."""
    tokens = load_forbidden_crypto_tokens(firewall_path)
    token_set = frozenset(tokens)
    sorted_tokens = sorted(tokens, key=len, reverse=True)
    branches = [
        r"(?P<blake3_prefix>blake3:)",
        r"(?P<b3_prefix>b3:[0-9a-f]{4,})",
    ]
    if sorted_tokens:
        token_alt = "|".join(re.escape(token) for token in sorted_tokens)
        branches.append(rf"(?P<token>{token_alt})(?![a-zA-Z0-9_-])")
    use_word_boundary = all(token[0] != "-" for token in sorted_tokens)
    prefix = r"\b" if use_word_boundary else r"(?<![a-zA-Z0-9_-])"
    combined_pattern = re.compile(
        rf"{prefix}(?:{'|'.join(branches)})",
        re.IGNORECASE,
    )

    ident_token_re = re.compile(r"[a-z0-9_-]+")

    violations: list[dict[str, object]] = []
    scanned_files: list[str] = []
    for path in collect_prototype_files(prototype_dir, PROTOTYPE_TEXT_EXTENSIONS):
        rel = path.relative_to(prototype_dir).as_posix()
        scanned_files.append(rel)
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        if (
            "blake3:" not in lowered
            and "b3:" not in lowered
            and not (token_set and token_set.intersection(ident_token_re.findall(lowered)))
        ):
            continue
        line_no = 1
        prev_pos = 0
        for match in combined_pattern.finditer(text):
            start = match.start()
            if use_word_boundary and start > 0 and text[start - 1] == "-":
                continue
            line_no += text.count("\n", prev_pos, start)
            prev_pos = start
            group = match.lastgroup
            matched_text = match.group(0)
            if group == "blake3_prefix":
                if "blake3" in token_set:
                    violations.append({"file": rel, "line": line_no, "rule": "forbidden_crypto_blake3", "match": matched_text[:-1]})
                violations.append({"file": rel, "line": line_no, "rule": "forbidden_crypto_blake3_prefix", "match": matched_text})
            elif group == "b3_prefix":
                violations.append({"file": rel, "line": line_no, "rule": "forbidden_crypto_b3_prefix", "match": matched_text})
            else:
                violations.append({"file": rel, "line": line_no, "rule": f"forbidden_crypto_{matched_text.lower()}", "match": matched_text})

    return {"passed": len(violations) == 0, "scanned_file_count": len(scanned_files), "token_count": len(tokens), "violation_count": len(violations), "violations": violations}


@dataclass
class _StructSpec:
    flags: dict[str, bool]  # flag string ("--foo" or "-f") -> takes_value
    has_positional: bool
    positional_requires: str | None
    subcommand_enum: str | None
    flattened_structs: list[str]
    required_flags: tuple[frozenset[str], ...] = ()
    requires_positional: bool = False


@dataclass
class CommandSpec:
    name: str
    flags: dict[str, bool]  # "--flag" / "-f" -> takes_value
    has_positional: bool
    positional_requires: str | None
    subcommands: dict[str, "CommandSpec"]
    required_flags: tuple[frozenset[str], ...] = ()
    requires_positional: bool = False
    hidden: bool = False


_STRUCT_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_ENUM_DEF_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?enum\s+([A-Z][A-Za-z0-9_]*)\s*\{")
_FIELD_DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:r#)?([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(.+)$",
    re.DOTALL,
)
_WHITESPACE_RE = re.compile(r"\s+")
_CMD_SUBCOMMAND_RE = re.compile(r"#\[command\([^)]*\bsubcommand\b")
_CMD_HIDE_RE = re.compile(r"#\[command\([^)]*\bhide\s*=\s*true\b")
_CMD_FLATTEN_RE = re.compile(r"#\[command\([^)]*\bflatten\b")
_CMD_HIDE_RE = re.compile(r"#\[command\([^)]*\bhide\s*=\s*true\b")
_CMD_NAME_RE = re.compile(r'#\[command\([^)]*\bname\s*=\s*"([^"]+)"')
_CMD_ALIAS_RE = re.compile(r'#\[command\([^)]*\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_SUBCMD_TYPE_RE = re.compile(r"(?:Option\s*<\s*)?(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_BOX_TYPE_RE = re.compile(r"(?:Box\s*<\s*)?([A-Z][A-Za-z0-9_]*)")
_IDENT_TYPE_RE = re.compile(r"([A-Z][A-Za-z0-9_]*)")
_ARG_ATTR_RE = re.compile(r"#\[arg\((.*?)\)\]", flags=re.DOTALL)
_ARG_LONG_VAL_RE = re.compile(r'\blong\s*=\s*"([^"]+)"')
_ARG_LONG_FLAG_RE = re.compile(r'(?<![a-zA-Z0-9_])long(?![a-zA-Z0-9_="])')
_ARG_ALIAS_RE = re.compile(r'\b(?:visible_)?alias\s*=\s*"([^"]+)"')
_ARG_SHORT_VAL_RE = re.compile(r"\bshort\s*=\s*'([^'])'")
_ARG_SHORT_FLAG_RE = re.compile(r"(?<![a-zA-Z0-9_])short(?![a-zA-Z0-9_='])")
_ARG_BOOL_ACTION_RE = re.compile(r"ArgAction::(?:SetTrue|SetFalse|Count)")
_ARG_REQUIRES_RE = re.compile(r'\brequires\s*=\s*"([^"]+)"')
_ARG_DEFAULT_RE = re.compile(r"\bdefault_value(?:s)?(?:_os)?(?:_t)?\b")
_ARG_COND_REQ_RE = re.compile(r"\brequired_(?:unless|if)_")
_ARG_REQUIRED_TRUE_RE = re.compile(r"\brequired\s*=\s*true\b")
_ARG_REQUIRED_FALSE_RE = re.compile(r"\brequired\s*=\s*false\b")
_VARIANT_DECL_RE = re.compile(r"^([A-Z][A-Za-z0-9_]*)\s*(?:\(([^)]*)\)|\{(.*)\})?$", re.DOTALL)


def _parse_rust_structs_and_enums(
    cli_rs: Path,
    commands_dir: Path | Sequence[Path],
) -> tuple[dict[str, _StructSpec], dict[str, dict[str, tuple[str | None, bool, bool]]]]:
    """Parse clap Parser/Args structs and Subcommand enums from the CLI crates."""
    dirs = (commands_dir,) if isinstance(commands_dir, Path) else tuple(commands_dir)
    rust_files = [cli_rs]
    sib = _sibling_cli_args_path(cli_rs)
    if sib is not None:
        rust_files.append(sib)
    for directory in dirs:
        if directory.is_dir():
            rust_files.extend(sorted(directory.rglob("*.rs")))
    structs: dict[str, _StructSpec] = {}
    enums: dict[str, dict[str, tuple[str | None, bool, bool]]] = {}
    manual_structs: dict[str, object] = {}
    manual_enums: dict[str, dict[str, tuple[str | None, bool, bool]]] = {}

    for rs_path in rust_files:
        if not rs_path.exists():
            continue
        text = _strip_rust_comments(rs_path.read_text(encoding="utf-8"))

        def parse_struct(struct_name: str, body: str) -> None:
            flags: dict[str, bool] = {}
            has_positional = False
            positional_requires: str | None = None
            subcommand_enum: str | None = None
            flattened: list[str] = []
            required_flags: list[frozenset[str]] = []
            requires_positional = False

            attrs: list[str] = []
            idx = 0
            n = len(body)
            while idx < n:
                while idx < n and body[idx].isspace():
                    idx += 1
                if idx >= n:
                    break
                if body.startswith("#[", idx):
                    depth = 0
                    start = idx
                    while idx < n:
                        if body[idx] == "[":
                            depth += 1
                        elif body[idx] == "]":
                            depth -= 1
                            if depth == 0:
                                idx += 1
                                break
                        idx += 1
                    attrs.append(body[start:idx])
                    continue

                start = idx
                angle = 0
                paren = 0
                while idx < n:
                    ch = body[idx]
                    if ch == "<":
                        angle += 1
                    elif ch == ">":
                        angle = max(0, angle - 1)
                    elif ch == "(":
                        paren += 1
                    elif ch == ")":
                        paren = max(0, paren - 1)
                    elif ch == "," and angle == 0 and paren == 0:
                        idx += 1
                        break
                    idx += 1
                field_decl = body[start:idx].strip().rstrip(",").strip()
                attr_blob = "\n".join(attrs)
                attrs = []

                fm = _FIELD_DECL_RE.match(field_decl)
                if not fm:
                    continue
                field_name = fm.group(1)
                field_type = _WHITESPACE_RE.sub(" ", fm.group(2).strip())

                if "subcommand" in attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob):
                    tm = _SUBCMD_TYPE_RE.search(field_type)
                    if tm:
                        subcommand_enum = tm.group(1)
                    continue

                if "flatten" in attr_blob and _CMD_FLATTEN_RE.search(attr_blob):
                    tm = _IDENT_TYPE_RE.search(field_type)
                    if tm:
                        flattened.append(tm.group(1))
                    continue

                arg_attrs = _ARG_ATTR_RE.findall(attr_blob) if "#[arg(" in attr_blob else []
                combined_arg = ", ".join(arg_attrs)

                longs: set[str] = set()
                shorts: set[str] = set()

                if combined_arg:
                    for lm in _ARG_LONG_VAL_RE.finditer(combined_arg):
                        longs.add("--" + lm.group(1))
                    if _ARG_LONG_FLAG_RE.search(combined_arg):
                        longs.add("--" + field_name.replace("_", "-"))

                    for am in _ARG_ALIAS_RE.finditer(combined_arg):
                        alias = am.group(1)
                        longs.add("--" + alias if not alias.startswith("-") else alias)

                    for shm in _ARG_SHORT_VAL_RE.finditer(combined_arg):
                        shorts.add("-" + shm.group(1))
                    if _ARG_SHORT_FLAG_RE.search(combined_arg):
                        shorts.add("-" + field_name[0])

                is_bool_action = bool(
                    (combined_arg and _ARG_BOOL_ACTION_RE.search(combined_arg))
                    or field_type == "bool"
                )
                takes_value = not is_bool_action
                is_opt_type = is_bool_action or field_type.startswith(
                    ("Option<", "Option <", "Vec<", "Vec <")
                )
                is_req = (
                    (not is_opt_type or bool(combined_arg and _ARG_REQUIRED_TRUE_RE.search(combined_arg)))
                    and not (combined_arg and _ARG_DEFAULT_RE.search(combined_arg))
                    and not (combined_arg and _ARG_COND_REQ_RE.search(combined_arg))
                    and not (combined_arg and _ARG_REQUIRED_FALSE_RE.search(combined_arg))
                )

                if longs or shorts:
                    flag_group = longs | shorts
                    for flag in flag_group:
                        flags[flag] = takes_value
                    if is_req:
                        required_flags.append(frozenset(flag_group))
                else:
                    has_positional = True
                    if is_req:
                        requires_positional = True
                    if combined_arg:
                        req_match = _ARG_REQUIRES_RE.search(combined_arg)
                        if req_match:
                            positional_requires = "--" + req_match.group(1).replace("_", "-")

            structs[struct_name] = _StructSpec(
                flags=flags,
                has_positional=has_positional,
                positional_requires=positional_requires,
                subcommand_enum=subcommand_enum,
                flattened_structs=flattened,
                required_flags=tuple(required_flags),
                requires_positional=requires_positional,
            )

        for sm in _STRUCT_DEF_RE.finditer(text):
            parse_struct(sm.group(1), _extract_brace_block(text, sm.end() - 1))

        for em in _ENUM_DEF_RE.finditer(text):
            enum_name = em.group(1)
            body = _extract_brace_block(text, em.end() - 1)
            variants: dict[str, tuple[str | None, bool]] = {}

            attrs = []
            idx = 0
            n = len(body)
            while idx < n:
                while idx < n and body[idx].isspace():
                    idx += 1
                if idx >= n:
                    break
                if body.startswith("#[", idx):
                    depth = 0
                    start = idx
                    while idx < n:
                        if body[idx] == "[":
                            depth += 1
                        elif body[idx] == "]":
                            depth -= 1
                            if depth == 0:
                                idx += 1
                                break
                        idx += 1
                    attrs.append(body[start:idx])
                    continue

                start = idx
                paren = 0
                brace = 0
                while idx < n:
                    ch = body[idx]
                    if ch == "(":
                        paren += 1
                    elif ch == ")":
                        paren = max(0, paren - 1)
                    elif ch == "{":
                        brace += 1
                    elif ch == "}":
                        brace = max(0, brace - 1)
                    elif ch == "," and paren == 0 and brace == 0:
                        idx += 1
                        break
                    idx += 1
                variant_decl = body[start:idx].strip().rstrip(",").strip()
                attr_blob = "\n".join(attrs)
                attrs = []

                vm = _VARIANT_DECL_RE.match(variant_decl)
                if not vm:
                    continue
                variant_ident = vm.group(1)
                payload_raw = (vm.group(2) or "").strip()

                name_override = _CMD_NAME_RE.search(attr_blob) if attr_blob else None
                cmd_name = name_override.group(1) if name_override else _pascal_to_kebab(variant_ident)
                is_subcmd = bool(attr_blob and _CMD_SUBCOMMAND_RE.search(attr_blob))
                is_hidden = bool(attr_blob and _CMD_HIDE_RE.search(attr_blob))

                payload_type: str | None = None
                if vm.group(3) is not None:
                    payload_type = f"{enum_name}::{variant_ident}"
                    parse_struct(payload_type, vm.group(3))
                elif payload_raw:
                    pm = _BOX_TYPE_RE.search(payload_raw)
                    if pm:
                        payload_type = pm.group(1)

                variants[cmd_name] = (payload_type, is_subcmd, is_hidden)
                if attr_blob and "alias" in attr_blob:
                    for am in _CMD_ALIAS_RE.finditer(attr_blob):
                        variants[am.group(1)] = (payload_type, is_subcmd, is_hidden)

            if variants:
                enums[enum_name] = variants

        _collect_manual_clap_impls(text, _StructSpec, manual_structs, manual_enums)

    structs.update(manual_structs)  # type: ignore[arg-type]
    enums.update(manual_enums)
    return structs, enums


@lru_cache(maxsize=None)
def _load_ord_cli_schema_cached(
    cli_rs: Path,
    commands_dirs: tuple[Path, ...],
) -> tuple[dict[str, bool], dict[str, CommandSpec]]:
    structs, enums = _parse_rust_structs_and_enums(cli_rs, commands_dirs)

    def resolve_struct(
        struct_name: str, seen: set[str] | None = None
    ) -> tuple[dict[str, bool], bool, str | None, str | None, tuple[frozenset[str], ...], bool]:
        visited = set() if seen is None else set(seen)
        if struct_name in visited or struct_name not in structs:
            return {}, False, None, None, (), False
        visited.add(struct_name)
        spec = structs[struct_name]
        merged_flags = dict(spec.flags)
        has_pos = spec.has_positional
        pos_req = spec.positional_requires
        sub_enum = spec.subcommand_enum
        req_flags = list(spec.required_flags)
        req_pos = spec.requires_positional
        for flat in spec.flattened_structs:
            fflags, fpos, fpos_req, fsub, freq_flags, freq_pos = resolve_struct(flat, visited)
            merged_flags.update(fflags)
            has_pos = has_pos or fpos
            if pos_req is None:
                pos_req = fpos_req
            if sub_enum is None:
                sub_enum = fsub
            req_flags.extend(freq_flags)
            req_pos = req_pos or freq_pos
        return merged_flags, has_pos, pos_req, sub_enum, tuple(req_flags), req_pos

    global_flags: dict[str, bool] = {"-h": False, "--help": False, "-V": False, "--version": False}
    if "Cli" in structs:
        cli_flags, _, _, _, _, _ = resolve_struct("Cli")
        global_flags.update(cli_flags)

    def build_enum_commands(enum_name: str, seen_enums: set[str] | None = None) -> dict[str, CommandSpec]:
        visited = set() if seen_enums is None else set(seen_enums)
        if enum_name in visited or enum_name not in enums:
            return {}
        visited.add(enum_name)
        result: dict[str, CommandSpec] = {}
        for cmd_name, (payload_type, is_subcmd, is_hidden) in enums[enum_name].items():
            if payload_type is None:
                result[cmd_name] = CommandSpec(cmd_name, {}, False, None, {}, hidden=is_hidden)
            elif is_subcmd and payload_type in enums:
                result[cmd_name] = CommandSpec(
                    cmd_name, {}, False, None, build_enum_commands(payload_type, visited), hidden=is_hidden
                )
            elif payload_type in structs:
                sflags, spos, spos_req, ssub, sreq_flags, sreq_pos = resolve_struct(payload_type)
                subcmds = build_enum_commands(ssub, visited) if ssub else {}
                result[cmd_name] = CommandSpec(
                    cmd_name, sflags, spos, spos_req, subcmds, sreq_flags, sreq_pos, is_hidden
                )
            else:
                result[cmd_name] = CommandSpec(cmd_name, {}, True, None, {}, hidden=is_hidden)
        return result

    return global_flags, build_enum_commands("Command")


def load_ord_cli_schema(
    cli_rs: Path = CLI_RS,
    commands_dir: Path | Sequence[Path] = CLI_COMMAND_DIRS,
) -> tuple[dict[str, bool], dict[str, CommandSpec]]:
    """Build the authoritative `ord` CLI schema from the CLI crates."""
    if not cli_rs.exists():
        raise FileNotFoundError(f"CLI definition not found: {cli_rs}")
    raw_dirs = (commands_dir,) if isinstance(commands_dir, Path) else tuple(commands_dir)
    resolved_dirs = tuple(directory.resolve() for directory in raw_dirs)
    return _load_ord_cli_schema_cached(cli_rs.resolve(), resolved_dirs)


def _expand_help_brackets(cmd: str) -> list[str]:
    variants = [cmd]
    while True:
        nxt: list[str] = []
        changed = False
        for variant in variants:
            bm = re.search(r"\[([^\[\]]+)\]", variant)
            if not bm:
                nxt.append(variant)
                continue
            changed = True
            parts = [p.strip() for p in bm.group(1).split("|") if p.strip()]
            choices = parts if len(parts) > 1 and any(p.startswith(("-", "<")) for p in parts[1:]) else parts[:1] or [""]
            nxt.extend(variant[: bm.start()] + c + variant[bm.end() :] for c in choices)
        variants = nxt
        if not changed:
            return variants


def extract_ord_commands_from_text(path: Path, text: str) -> list[tuple[int, str]]:
    """Extract `ord ...` CLI invocations from HTML, JS, or Markdown prototype files."""
    ext = path.suffix.lower()
    extracted: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()

    def record(line_no: int, raw: str) -> None:
        cleaned = raw.strip()
        cleaned = re.sub(r"^\$\s*", "", cleaned)
        cleaned = cleaned.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
        cleaned = re.sub(r"\$\{[^}]+\}", "PLACEHOLDER", cleaned)
        for segment in re.split(r"\s*(?:&&|;|\|)\s*", cleaned):
            seg = re.sub(r"\s+#.*$", "", segment).strip()
            if not re.match(r"^ord\s+", seg):
                continue
            seg = seg.rstrip(".,;:)").strip()
            if seg.endswith("'") and seg.count("'") % 2 == 1:
                seg = seg[:-1].strip()
            if seg.endswith('"') and seg.count('"') % 2 == 1:
                seg = seg[:-1].strip()
            parts = seg.split()
            if len(parts) < 2:
                continue
            second = parts[1].lower()
            if second in _NON_COMMAND_ORD_SECOND_TOKENS:
                continue
            if re.search(r"\bexited\s+\d+\b", seg):
                continue
            if second.startswith("<") or second.startswith("...") or re.match(r"^v?\d+\.\d+", second):
                continue
            key = (line_no, seg)
            if key not in seen:
                seen.add(key)
                extracted.append(key)

    def _unescape_js(raw: str) -> str:
        out: list[str] = []
        idx = 0
        length = len(raw)
        while idx < length:
            ch = raw[idx]
            if ch == "\\" and idx + 1 < length:
                nxt = raw[idx + 1]
                if nxt == "n":
                    out.append("\n")
                elif nxt == "r":
                    out.append("\r")
                elif nxt == "t":
                    out.append("\t")
                elif nxt in ("'", '"', "`", "\\"):
                    out.append(nxt)
                else:
                    out.append("\\")
                    out.append(nxt)
                idx += 2
            else:
                out.append(ch)
                idx += 1
        return "".join(out)

    if ext == ".html":
        for m in re.finditer(r"""data-(?:ord-|quick-)?(?:cmd|command)\s*=\s*(["'])([^"']+)\1""", text):
            line_no = text.count("\n", 0, m.start()) + 1
            record(line_no, m.group(2))
        for m in re.finditer(r"""\bplaceholder\s*=\s*(["'])([^"']+)\1""", text, flags=re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            placeholder_val = m.group(2)
            for frag in re.split(r"[,()]+", placeholder_val):
                cleaned_frag = re.sub(r"^(?:e\.g\.|for\s+example:?)\s*", "", frag.strip(), flags=re.IGNORECASE)
                cleaned_frag = re.sub(r"\.\.\.$", "", cleaned_frag).strip()
                if re.match(r"^(?:\$\s*)?ord\s+", cleaned_frag):
                    record(line_no, cleaned_frag)
        for m in re.finditer(r"<(code|pre)\b[^>]*>(.*?)</\1>", text, flags=re.DOTALL | re.IGNORECASE):
            base_line = text.count("\n", 0, m.start()) + 1
            inner = re.sub(r"<[^>]+>", "", m.group(2))
            for offset, line in enumerate(inner.splitlines()):
                stripped = line.strip()
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(base_line + offset, stripped)
        for m in re.finditer(
            r"""<span\b[^>]*\bclass\s*=\s*(["'])[^"']*\bcode-chip\b[^"']*\1[^>]*>(.*?)</span>""",
            text,
            flags=re.DOTALL | re.IGNORECASE,
        ):
            base_line = text.count("\n", 0, m.start()) + 1
            inner = re.sub(r"<[^>]+>", "", m.group(2)).strip()
            if re.match(r"^(?:\$\s*)?ord\s+", inner):
                record(base_line, inner)
        js_lit_re = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""")
        for sm in re.finditer(r"<script\b[^>]*>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE):
            script_base = text.count("\n", 0, sm.start()) + 1
            script_body = sm.group(1)
            for lm in js_lit_re.finditer(script_body):
                raw_lit = lm.group(1) if lm.group(1) is not None else (lm.group(2) if lm.group(2) is not None else lm.group(3))
                if not raw_lit or "ord " not in raw_lit:
                    continue
                lit_line = script_base + script_body.count("\n", 0, lm.start())
                decoded = _unescape_js(raw_lit)
                if "<" in decoded and ">" in decoded:
                    decoded = re.sub(r"</(?:div|p|pre|li|tr)>|<br\s*/?>", "\n", decoded, flags=re.IGNORECASE)
                    decoded = re.sub(r"<[^>]+>", "", decoded)
                for offset, sub_line in enumerate(decoded.splitlines()):
                    stripped = sub_line.strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", stripped) or re.search(r"(?:&&|;)\s*ord\s+", stripped):
                        record(lit_line + (offset if "\n" in raw_lit else 0), stripped)

    elif ext == ".js":
        js_str_re = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\\n]|\\.)*)`""")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for lm in js_str_re.finditer(line):
                raw_lit = lm.group(1) if lm.group(1) is not None else (lm.group(2) if lm.group(2) is not None else lm.group(3))
                if not raw_lit or "ord " not in raw_lit:
                    continue
                after = line[lm.end() :].lstrip()
                before = line[: lm.start()].rstrip()
                stripped_lit = raw_lit.strip()
                if re.match(r"^(?:\$\s*)?ord\s+", stripped_lit):
                    candidate = raw_lit
                    if lm.group(3) is not None and "${" in candidate:
                        candidate = re.sub(r"\$\{[^}]*\}", "PLACEHOLDER", candidate)
                    if "<" in candidate and ">" in candidate:
                        candidate = re.sub(r"<[^>]+>", "", candidate)
                    tokens_so_far = re.sub(r"^\$\s*", "", candidate.strip()).split()
                    ends_with_flag = bool(tokens_so_far and tokens_so_far[-1].startswith("-"))
                    if after.startswith("+"):
                        if (len(tokens_so_far) == 1 and tokens_so_far[0] == "ord") or (
                            len(tokens_so_far) == 2 and tokens_so_far[1] in _DYNAMIC_SUBCMD_PARENTS and candidate.endswith(" ")
                        ):
                            continue
                        parts, rest = [candidate], after
                        while rest.startswith("+"):
                            rest = rest[1:].lstrip()
                            m_lit = js_str_re.match(rest)
                            if m_lit:
                                parts.append(next(g for g in m_lit.groups() if g is not None))
                                rest = rest[m_lit.end() :].lstrip()
                            else:
                                m_end = re.search(r"[+;,)}\]]", rest)
                                expr = rest[: m_end.start()] if m_end else rest
                                rest = rest[m_end.start() :].lstrip() if m_end else ""
                                if not expr.strip():
                                    break
                                parts.append("PLACEHOLDER")
                        candidate = "".join(parts)
                    elif candidate.endswith(" ") and ends_with_flag and (before.endswith("indexOf(") or before.endswith("startsWith(")):
                        candidate = candidate + "PLACEHOLDER"
                    record(line_no, candidate)
                elif re.search(r"(?:commands|try|executed|usage)\s*:\s*(?:\$\s*)?ord\s+|\s\|\s+ord\s+", raw_lit, flags=re.IGNORECASE):
                    first_line = raw_lit.split("\\n", 1)[0]
                    for part in re.split(r"\s+\|\s+|,\s+(?=ord\s+)", first_line):
                        om = re.search(r"\bord\s+.+$", part)
                        if om:
                            seg = re.sub(r"\s*\([^)]*\)\s*$", "", om.group(0)).strip()
                            for expanded in _expand_help_brackets(seg):
                                record(line_no, expanded)
                else:
                    clean_lit = re.sub(r"<[^>]+>", " ", raw_lit) if ("<" in raw_lit and ">" in raw_lit) else raw_lit
                    for pm in re.finditer(r"(?<![A-Za-z0-9_.-])(?:\$\s*)?(ord\s+[a-z][a-z0-9-]*[^\n]*)", clean_lit):
                        frag = pm.group(1)
                        q = clean_lit[pm.start() - 1] if pm.start() > 0 and clean_lit[pm.start() - 1] in "'\"`" else ""
                        frag = frag[: frag.index(q)] if q and q in frag else frag
                        stop = _PROSE_ORD_STOP_RE.search(frag)
                        frag = frag[: stop.start()] if stop else frag
                        if re.match(r"""^[`'"]?\s+does\s+not\s+support\b""", clean_lit[pm.start(1) + len(frag) :]):
                            continue
                        if frag.strip() and "[" not in frag and "<" not in frag:
                            record(line_no, frag.strip())

    elif ext == ".md":
        in_fence = False
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                if re.match(r"^(?:\$\s*)?ord\s+", stripped):
                    record(line_no, stripped)
            else:
                for bm in re.finditer(r"`([^`\n]+)`", line):
                    inner = bm.group(1).strip()
                    if re.match(r"^(?:\$\s*)?ord\s+", inner):
                        record(line_no, inner)

    return extracted


def validate_ord_command(
    command: str,
    global_flags: dict[str, bool],
    commands: dict[str, CommandSpec],
    *,
    reject_hidden: bool = False,
    warranted: bool = False,
) -> str | None:
    """Validate a single `ord ...` invocation against the parsed CLI schema. Returns error string or None."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    if not tokens or tokens[0] != "ord" or len(tokens) < 2:
        return None
    args, idx = tokens[1:], 0
    while idx < len(args) and args[idx].startswith("-"):
        tok = args[idx]
        if tok in ("-h", "--help", "-V", "--version"):
            return None
        flag_name = tok.split("=", 1)[0]
        if flag_name not in global_flags:
            return f"unknown global flag `{flag_name}` in `{command}`"
        if global_flags[flag_name] and "=" not in tok:
            if idx + 1 >= len(args):
                return f"global flag `{flag_name}` requires a value in `{command}`"
            idx += 2
        else:
            idx += 1
    if idx >= len(args):
        return None
    sub_name = args[idx]
    if sub_name not in commands:
        return f"unknown `ord` subcommand `{sub_name}` in `{command}`"
    spec = commands[sub_name]
    if reject_hidden and spec.hidden:
        return f"hidden/deprecated `ord` subcommand `{sub_name}` in `{command}`"
    cmd_path, idx = [sub_name], idx + 1
    if spec.subcommands and idx < len(args) and not args[idx].startswith("-"):
        child_name = args[idx]
        if child_name not in spec.subcommands:
            return f"unknown `{sub_name}` subcommand `{child_name}` in `{command}`"
        spec = spec.subcommands[child_name]
        if reject_hidden and spec.hidden:
            return f"hidden/deprecated `{sub_name}` subcommand `{child_name}` in `{command}`"
        cmd_path.append(child_name)
        idx += 1
    elif spec.subcommands and not spec.flags and not spec.has_positional:
        if idx < len(args) and args[idx] not in ("-h", "--help"):
            return f"missing `{sub_name}` subcommand before `{args[idx]}` in `{command}`"
        if idx >= len(args):
            return f"missing required subcommand for `ord {sub_name}` in `{command}`"
    allowed_flags = {**global_flags, **spec.flags}
    seen_flags: set[str] = set()
    positionals: list[str] = []
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            positionals.extend(args[idx + 1 :])
            break
        if tok.startswith("--"):
            flag_name = tok.split("=", 1)[0]
            if flag_name not in allowed_flags:
                return f"unknown flag `{flag_name}` for `ord {sub_name}` in `{command}`"
            seen_flags.add(flag_name)
            if allowed_flags[flag_name] and "=" not in tok:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        elif tok.startswith("-") and len(tok) > 1:
            flag_name = tok[:2]
            if flag_name not in allowed_flags:
                return f"unknown short flag `{flag_name}` for `ord {sub_name}` in `{command}`"
            seen_flags.add(flag_name)
            if allowed_flags[flag_name] and len(tok) == 2:
                if idx + 1 >= len(args) or args[idx + 1] == "--":
                    return f"flag `{flag_name}` requires a value in `{command}`"
                idx += 2
            else:
                idx += 1
        elif spec.subcommands and tok in spec.subcommands:
            spec = spec.subcommands[tok]
            if reject_hidden and spec.hidden:
                return f"hidden/deprecated `{sub_name}` subcommand `{tok}` in `{command}`"
            allowed_flags = {**global_flags, **spec.flags}
            idx += 1
        else:
            if not spec.has_positional:
                return f"unexpected positional argument `{tok}` for `ord {sub_name}` in `{command}`"
            positionals.append(tok)
            idx += 1
    if positionals and spec.positional_requires and spec.positional_requires not in seen_flags:
        return f"positional argument `{positionals[0]}` for `ord {sub_name}` requires `{spec.positional_requires}` in `{command}`"
    if "-h" not in seen_flags and "--help" not in seen_flags:
        for req_group in spec.required_flags:
            if not (req_group & seen_flags):
                return f"missing required flag `{sorted(req_group)[0]}` for `ord {' '.join(cmd_path)}` in `{command}`"
        if spec.requires_positional and not positionals:
            return f"missing required positional argument for `ord {' '.join(cmd_path)}` in `{command}`"
        if cmd_path == ["proof", "verify"]:
            if not ({"--trust-anchors", "--repo"} & seen_flags):
                return f"`ord proof verify` requires `--trust-anchors` or `--repo` in `{command}`"
            is_warranted_target = warranted or any(
                re.search(r"(?:warrant|agent|\.acw\b)", pos, re.IGNORECASE) for pos in positionals
            )
            if is_warranted_target and "--evaluation-time" not in seen_flags:
                return f"warranted `ord proof verify` requires `--evaluation-time` in `{command}`"
        if cmd_path == ["proof", "create"] and warranted and "--warrant" not in seen_flags:
            return f"warranted `ord proof create` requires `--warrant` in `{command}`"
        if cmd_path == ["undo"] and "--run" in seen_flags and "--json" in seen_flags and not ({"--yes", "-y"} & seen_flags):
            return f"`ord undo --run --json` requires `--yes` in `{command}`"
        if cmd_path == ["resolve"] and "--take" in seen_flags and re.search(r"#\s*(?:combined\s+)?hunk\b", command, re.IGNORECASE):
            return f"`ord resolve --take` uses a shell comment instead of `--hunk` in `{command}`"
    return None


def audit_wire_constant_parity(builders_js: Path = ORD_CLI_BUILDERS_JS, wire_rs: Path = WIRE_CHANGE_PROOF_RS) -> dict[str, object]:
    """Compare shared JS PCC_MAX_BYTES against crates/pqvcs-wire-proofs/src/change_proof/mod.rs."""
    errors: list[dict[str, object]] = []
    rust_val: int | None = None
    js_val: int | None = None
    if not wire_rs.exists():
        errors.append({"file": str(wire_rs), "line": 1, "command": "PCC_MAX_BYTES", "error": f"Rust wire source not found: {wire_rs}"})
    elif (rust_m := re.search(r"pub\s+const\s+PCC_MAX_BYTES\s*:\s*usize\s*=\s*([0-9_]+)\s*;", wire_rs.read_text(encoding="utf-8"))):
        rust_val = int(rust_m.group(1).replace("_", ""))
    else:
        errors.append({"file": str(wire_rs), "line": 1, "command": "PCC_MAX_BYTES", "error": "Could not parse pub const PCC_MAX_BYTES in change_proof/mod.rs"})
    if not builders_js.exists():
        errors.append({"file": builders_js.name, "line": 1, "command": "PCC_MAX_BYTES", "error": f"Shared JS builders module not found: {builders_js}"})
    elif (js_m := re.search(r"\bPCC_MAX_BYTES\s*=\s*([0-9_]+)\s*;", builders_js.read_text(encoding="utf-8"))):
        js_val = int(js_m.group(1).replace("_", ""))
    else:
        errors.append({"file": builders_js.name, "line": 1, "command": "PCC_MAX_BYTES", "error": "Could not parse PCC_MAX_BYTES in ord-cli-builders.js"})
    if rust_val is not None and js_val is not None and rust_val != js_val:
        errors.append({"file": builders_js.name, "line": 1, "command": "PCC_MAX_BYTES", "error": f"JS PCC_MAX_BYTES ({js_val}) != Rust PCC_MAX_BYTES ({rust_val})"})
    return {"passed": len(errors) == 0, "rust_pcc_max_bytes": rust_val, "js_pcc_max_bytes": js_val, "error_count": len(errors), "errors": errors}


def audit_cli_commands(
    prototype_dir: Path = PROTOTYPE_DIR, cli_rs: Path = CLI_RS,
    commands_dir: Path | Sequence[Path] = CLI_COMMAND_DIRS, exec_ord_bin: Path | None = None, repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Extract and validate all `ord` CLI invocations recursively across prototype files."""
    if cli_rs == CLI_RS and commands_dir == CLI_COMMAND_DIRS:
        try:
            from docs.prototypes.prototype_site_audit import audit_prototype_cli_contract
        except ModuleNotFoundError:
            from prototype_site_audit import audit_prototype_cli_contract  # type: ignore[import-not-found,no-redef]
        shared = audit_prototype_cli_contract(prototype_dir, repo_root=REPO_ROOT)
        errors: list[dict[str, object]] = [{**e, "file": str(e["file"]).removeprefix("docs/prototypes/")} for e in shared.get("errors", []) if "command" in e and "flag" not in e]  # type: ignore[union-attr]
        checked_count = int(shared.get("checked_command_count", 0))  # type: ignore[arg-type]
    else:
        global_flags, commands = load_ord_cli_schema(cli_rs, commands_dir)
        errors, checked_count = [], 0
        for path in collect_prototype_files(prototype_dir, CLI_SCAN_EXTENSIONS):
            rel = path.relative_to(prototype_dir).as_posix()
            is_interactive = path.suffix.lower() != ".md" and path.name not in {"TryIt.html", "HowItWorks.html", "Home.html"}
            for line_no, cmd in extract_ord_commands_from_text(path, path.read_text(encoding="utf-8")):
                checked_count += 1
                err = validate_ord_command(cmd, global_flags, commands, reject_hidden=is_interactive)
                if err is not None:
                    errors.append({"file": rel, "line": line_no, "command": cmd, "error": err})
    builders_path, wire_path = prototype_dir / "ord-cli-builders.js", repo_root / "crates" / "pqvcs-wire-proofs" / "src" / "change_proof" / "mod.rs"
    parity_report = audit_wire_constant_parity(builders_path, wire_path) if builders_path.exists() and wire_path.exists() else None
    live_report = audit_live_prototype_execution(exec_ord_bin, prototype_dir=prototype_dir, repo_root=repo_root) if exec_ord_bin is not None else None
    for extra in (parity_report, live_report):
        if extra is not None:
            errors.extend(extra["errors"])  # type: ignore[arg-type]
    report: dict[str, object] = {"passed": len(errors) == 0, "checked_command_count": checked_count, "error_count": len(errors), "errors": errors}
    return {**report, **({"wire_constant_parity": parity_report} if parity_report is not None else {}), **({"live_execution": live_report} if live_report is not None else {})}


if __name__ == "__main__":
    import sys as _sys
    _parity, _crypto, _cli = audit_wire_constant_parity(), audit_forbidden_crypto(), audit_cli_commands()
    print(f"CONTENT AUDIT: pcc_max_bytes={_parity['js_pcc_max_bytes']}, parity_errors={_parity['error_count']}, crypto_violations={_crypto['violation_count']}, cli_errors={_cli['error_count']}")
    if not (_parity["passed"] and _crypto["passed"] and _cli["passed"]):
        for _err in [*_parity["errors"], *_crypto["violations"], *_cli["errors"]]:  # type: ignore[misc]
            print(f"  FAIL: {_err}", file=_sys.stderr)
        raise SystemExit(1)
