#!/usr/bin/env python3
"""Enforce a per-crate unreferenced `pub` visibility ratchet on unpublished workspace crates.

Usage:
    python3 scripts/check-visibility-ratchet.py
    python3 scripts/check-visibility-ratchet.py --report
    python3 scripts/check-visibility-ratchet.py --check-slack
    python3 scripts/check-visibility-ratchet.py --tighten-baseline
    python3 scripts/check-visibility-ratchet.py --write-baseline

Fails when:
  - any unpublished workspace library crate has more unreferenced or
    own-test-only `pub` items than its recorded baseline budget (new crates
    default to a budget of 0 for both), or
  - with `--check-slack`, any baseline crate is missing from the workspace or
    its recorded `unreferenced_pub` or `own_test_only_pub` budget exceeds the
    current count by more than `--slack-tolerance` (default 0).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import multiprocessing
import os
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

try:
    from scripts.guard_git import ratchet_visibility_caps, resolve_comparison_ref
    from scripts.rust_lexer import (
        skip_balanced as _skip_balanced, skip_item as _skip_item,
        tokenize_rust as _shared_tokenize_rust, tokenize_rust_structural as _tokenize_rust_structural,
    )
except ModuleNotFoundError:
    from guard_git import ratchet_visibility_caps, resolve_comparison_ref
    from rust_lexer import (
        skip_balanced as _skip_balanced, skip_item as _skip_item,
        tokenize_rust as _shared_tokenize_rust, tokenize_rust_structural as _tokenize_rust_structural,
    )

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "visibility-ratchet-baseline.json"
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
TIGHTEN_HINT = (
    "Run 'python3 scripts/check-visibility-ratchet.py --tighten-baseline' "
    "to lower per-crate caps and prune stale baseline entries."
)
_ITEM_KEYWORDS = frozenset({"mod", "fn", "struct", "enum", "trait", "type", "const", "static"})
_FN_MODIFIERS = frozenset({"async", "const", "unsafe", "extern"})

# Single-pass scanner that strips comments and string/char literals while capturing identifiers.
_IDENT_STRIP_RE = re.compile(
    r"//[^\n]*"
    r'|/\*[\s\S]*?\*/'
    r'|[bc]?r(#*)"[\s\S]*?"\1'
    r'|[bc]?"(?:\\.|[^"\\])*"'
    r"|b?'(?:\\.|[^'\\])'"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
)


@dataclass(frozen=True)
class PubItem:
    kind: str
    name: str
    rel_path: str
    lineno: int


@dataclass
class CrateInfo:
    name: str
    ident: str
    root_dir: Path
    lib_rs: Path | None
    bin_paths: set[Path] = field(default_factory=set)
    unpublished: bool = True
    deps: set[str] = field(default_factory=set)


@dataclass
class CrateAudit:
    name: str
    total_pub: int = 0
    external_pub: int = 0
    own_test_only_pub: int = 0
    unreferenced_pub: int = 0
    own_test_only_items: list[PubItem] = field(default_factory=list)
    unreferenced_items: list[PubItem] = field(default_factory=list)


@dataclass
class RatchetResult:
    audits: dict[str, CrateAudit] = field(default_factory=dict)
    violations: list[str] = field(default_factory=list)
    slack_violations: list[str] = field(default_factory=list)

    @property
    def all_violations(self) -> list[str]:
        return [*self.violations, *self.slack_violations]


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table in {path}")
    return data


def _is_unpublished(pkg_table: dict, workspace_publish: bool) -> bool:
    publish = pkg_table.get("publish")
    if publish is None:
        return not workspace_publish
    if isinstance(publish, bool):
        return not publish
    if isinstance(publish, list):
        return len(publish) == 0
    if isinstance(publish, dict) and publish.get("workspace") is True:
        return not workspace_publish
    return False


def _extract_manifest_deps(manifest: dict, ws_dep_pkg_map: dict[str, str]) -> set[str]:
    """Extract dependency package names from standard and target-specific Cargo.toml tables."""
    deps: set[str] = set()

    def _collect(table: object) -> None:
        if not isinstance(table, dict):
            return
        for dep_key, spec in table.items():
            if not isinstance(dep_key, str):
                continue
            if isinstance(spec, dict):
                pkg_name = spec.get("package")
                if isinstance(pkg_name, str) and pkg_name:
                    deps.add(pkg_name)
                elif spec.get("workspace") is True:
                    deps.add(ws_dep_pkg_map.get(dep_key, dep_key))
                else:
                    deps.add(dep_key)
            else:
                deps.add(dep_key)

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        _collect(manifest.get(section))

    targets = manifest.get("target")
    if isinstance(targets, dict):
        for target_cfg in targets.values():
            if isinstance(target_cfg, dict):
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    _collect(target_cfg.get(section))

    return deps


def discover_workspace_crates(root: Path) -> list[CrateInfo]:
    """Discover all workspace member crates from the root Cargo.toml."""
    root_manifest = _load_toml(root / "Cargo.toml")
    workspace = root_manifest.get("workspace", {})
    ws_pkg = workspace.get("package", {})
    ws_publish_raw = ws_pkg.get("publish", True)
    workspace_publish = bool(ws_publish_raw) if isinstance(ws_publish_raw, bool) else bool(ws_publish_raw)

    ws_dep_pkg_map: dict[str, str] = {}
    ws_deps = workspace.get("dependencies", {})
    if isinstance(ws_deps, dict):
        for dep_key, spec in ws_deps.items():
            if isinstance(dep_key, str) and isinstance(spec, dict) and isinstance(spec.get("package"), str):
                ws_dep_pkg_map[dep_key] = spec["package"]

    members = workspace.get("members", [])
    crates: list[CrateInfo] = []
    for member in members:
        crate_dir = (root / member).resolve()
        manifest_path = crate_dir / "Cargo.toml"
        if not manifest_path.is_file():
            continue
        manifest = _load_toml(manifest_path)
        pkg = manifest.get("package", {})
        name = pkg.get("name")
        if not isinstance(name, str):
            continue

        lib_cfg = manifest.get("lib", {})
        if isinstance(lib_cfg, dict) and isinstance(lib_cfg.get("path"), str):
            lib_candidate = (crate_dir / lib_cfg["path"]).resolve()
        else:
            lib_candidate = (crate_dir / "src" / "lib.rs").resolve()
        lib_rs = lib_candidate if lib_candidate.is_file() else None

        bin_paths: set[Path] = set()
        default_main = (crate_dir / "src" / "main.rs").resolve()
        if default_main.is_file():
            bin_paths.add(default_main)
        src_bin_dir = crate_dir / "src" / "bin"
        if src_bin_dir.is_dir():
            for child in src_bin_dir.rglob("*.rs"):
                if child.is_file():
                    bin_paths.add(child.resolve())
        for bin_entry in manifest.get("bin", []):
            if isinstance(bin_entry, dict) and isinstance(bin_entry.get("path"), str):
                bp = (crate_dir / bin_entry["path"]).resolve()
                if bp.is_file():
                    bin_paths.add(bp)

        crates.append(
            CrateInfo(
                name=name,
                ident=name.replace("-", "_"),
                root_dir=crate_dir,
                lib_rs=lib_rs,
                bin_paths=bin_paths,
                unpublished=_is_unpublished(pkg, workspace_publish),
                deps=_extract_manifest_deps(manifest, ws_dep_pkg_map),
            )
        )

    workspace_names = {c.name for c in crates}
    for crate in crates:
        crate.deps &= workspace_names

    crates.sort(key=lambda c: c.name)
    return crates


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments, inner attributes, and string/char literals."""
    return _shared_tokenize_rust(
        source,
        skip_inner_attrs=True,
        emit_attrs=True,
        emit_strings=False,
        coalesce_double_colon=True,
    )


def _parse_use_names(tokens: list[tuple[str, str, int]], start: int, end: int, parent: str | None = None) -> list[str]:
    """Extract exported identifier names from a `pub use ...;` token slice."""
    names: list[str] = []
    i = start
    last_ident: str | None = None

    while i < end:
        kind, val, _ = tokens[i]
        if kind == "IDENT":
            if val == "as" and i + 1 < end and tokens[i + 1][0] == "IDENT":
                alias = tokens[i + 1][1]
                if alias != "_":
                    names.append(alias)
                last_ident = None
                i += 2
                continue
            last_ident = val
            i += 1
            continue
        if kind == "PUNCT" and val == "{":
            close_idx = _skip_balanced(tokens, i, "{", "}")
            names.extend(_parse_use_names(tokens, i + 1, close_idx - 1, parent=last_ident))
            last_ident = None
            i = close_idx
            continue
        if kind == "PUNCT" and val == ",":
            if last_ident == "self" and parent and parent != "_":
                names.append(parent)
            elif last_ident and last_ident not in ("self", "super", "crate", "_"):
                names.append(last_ident)
            last_ident = None
            i += 1
            continue
        i += 1

    if last_ident == "self" and parent and parent != "_":
        names.append(parent)
    elif last_ident and last_ident not in ("self", "super", "crate", "_"):
        names.append(last_ident)
    return names


def _resolve_child_mod(current_file: Path, mod_name: str, is_root_mod: bool) -> Path | None:
    """Resolve `mod <mod_name>;` from `current_file` using standard Rust module layout."""
    if is_root_mod or current_file.name in ("lib.rs", "mod.rs"):
        base_dir = current_file.parent
    else:
        base_dir = current_file.parent / current_file.stem
    direct = base_dir / f"{mod_name}.rs"
    if direct.is_file():
        return direct
    nested = base_dir / mod_name / "mod.rs"
    if nested.is_file():
        return nested
    return None


def _is_test_filename(path: Path) -> bool:
    return path.name == "tests.rs" or path.name.endswith("_tests.rs") or "tests" in path.parts


def _collect_pub_items_from_tokens(
    tokens: list[tuple[str, str, int]],
    start: int,
    end: int,
    current_file: Path,
    rel_path: str,
    is_root_mod: bool,
    items: list[PubItem],
    visited_files: set[Path],
    root: Path,
    file_texts: dict[Path, str] | None = None,
) -> None:
    """Collect module-level unrestricted `pub` items from a token range."""
    i = start
    while i < end:
        kind, val, lineno = tokens[i]

        if kind == "ATTR" and TEST_CFG_RE.match(val):
            i = _skip_item(tokens, i + 1)
            continue

        # Skip block bodies of non-pub items (e.g. impl, fn, struct, mod) at module level.
        if kind == "PUNCT" and val == "{":
            i = _skip_balanced(tokens, i, "{", "}")
            continue

        if kind == "IDENT" and val == "pub":
            j = i + 1
            # Restricted visibility: pub(crate), pub(super), pub(in ...)
            if j < end and tokens[j][0] == "PUNCT" and tokens[j][1] == "(":
                i = _skip_item(tokens, _skip_balanced(tokens, j, "(", ")"))
                continue

            if j >= end:
                break

            # `pub use ...;`
            if tokens[j][0] == "IDENT" and tokens[j][1] == "use":
                k = j + 1
                while k < end and not (tokens[k][0] == "PUNCT" and tokens[k][1] == ";"):
                    if tokens[k][0] == "PUNCT" and tokens[k][1] == "{":
                        k = _skip_balanced(tokens, k, "{", "}")
                        continue
                    k += 1
                for exported in _parse_use_names(tokens, j + 1, k):
                    items.append(PubItem("use", exported, rel_path, lineno))
                i = k + 1
                continue

            # Skip optional qualifiers: async / const / unsafe / extern [abi] / default
            k = j
            while k < end and tokens[k][0] == "IDENT" and tokens[k][1] in _FN_MODIFIERS:
                if tokens[k][1] == "const" and k + 1 < end and tokens[k + 1][0] == "IDENT" and tokens[k + 1][1] not in ("fn", "unsafe", "extern"):
                    break
                k += 1

            if k < end and tokens[k][0] == "IDENT" and tokens[k][1] in _ITEM_KEYWORDS:
                item_kind = tokens[k][1]
                name_idx = k + 1
                if item_kind == "static" and name_idx < end and tokens[name_idx] == ("IDENT", "mut", tokens[name_idx][2]):
                    name_idx += 1
                if name_idx < end and tokens[name_idx][0] == "IDENT":
                    item_name = tokens[name_idx][1]
                    items.append(PubItem(item_kind, item_name, rel_path, lineno))

                    if item_kind == "mod":
                        after = name_idx + 1
                        if after < end and tokens[after][0] == "PUNCT" and tokens[after][1] == ";":
                            child = _resolve_child_mod(current_file, item_name, is_root_mod)
                            if child is not None and child not in visited_files and not _is_test_filename(child):
                                visited_files.add(child)
                                child_text = file_texts.get(child) if file_texts is not None else None
                                if child_text is None:
                                    child_text = child.read_text(encoding="utf-8")
                                if "pub" not in child_text:
                                    continue
                                child_tokens = _tokenize_rust_structural(child_text)
                                try:
                                    child_rel = child.relative_to(root).as_posix()
                                except ValueError:
                                    child_rel = child.as_posix()
                                _collect_pub_items_from_tokens(
                                    child_tokens, 0, len(child_tokens), child, child_rel,
                                    False, items, visited_files, root, file_texts,
                                )
                            i = after + 1
                            continue
                        if after < end and tokens[after][0] == "PUNCT" and tokens[after][1] == "{":
                            close_idx = _skip_balanced(tokens, after, "{", "}")
                            _collect_pub_items_from_tokens(
                                tokens, after + 1, close_idx - 1, current_file, rel_path,
                                False, items, visited_files, root,
                            )
                            i = close_idx
                            continue

                    i = _skip_item(tokens, name_idx + 1)
                    continue

        i += 1


def collect_crate_pub_items(
    root: Path,
    crate: CrateInfo,
    file_texts: dict[Path, str] | None = None,
) -> list[PubItem]:
    """Collect all module-level unrestricted `pub` items reachable from `crate.lib_rs`."""
    if crate.lib_rs is None or not crate.lib_rs.is_file():
        return []
    visited: set[Path] = {crate.lib_rs}
    items: list[PubItem] = []
    lib_text = file_texts.get(crate.lib_rs) if file_texts is not None else None
    if lib_text is None:
        lib_text = crate.lib_rs.read_text(encoding="utf-8")
    if "pub" not in lib_text:
        return []
    tokens = _tokenize_rust_structural(lib_text)
    try:
        rel = crate.lib_rs.relative_to(root).as_posix()
    except ValueError:
        rel = crate.lib_rs.as_posix()
    _collect_pub_items_from_tokens(
        tokens, 0, len(tokens), crate.lib_rs, rel, True, items, visited, root, file_texts,
    )
    return items


def extract_identifiers(source: str) -> set[str]:
    """Extract identifier tokens from Rust source while ignoring comments and literals."""
    return {ident for _, ident in _IDENT_STRIP_RE.findall(source) if ident}


def _collect_rs_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.rglob("*.rs") if p.is_file())


def _default_jobs() -> int:
    return min(os.cpu_count() or 1, 8)


def _get_mp_context() -> multiprocessing.context.BaseContext | None:
    methods = multiprocessing.get_all_start_methods()
    if "fork" in methods:
        return multiprocessing.get_context("fork")
    if "spawn" in methods and __name__ == "__main__":
        return multiprocessing.get_context("spawn")
    return None


def _scan_crate(
    args: tuple[Path, CrateInfo, bool],
) -> tuple[str, list[set[str]], list[set[str]], list[set[str]], list[PubItem]]:
    """Scan one crate's Rust files and optionally collect its `pub` items in a worker process."""
    resolved_root, crate, collect_pub = args
    bin_set = crate.bin_paths
    lib_list: list[set[str]] = []
    test_list: list[set[str]] = []
    bin_list: list[set[str]] = []
    cache_src = collect_pub and crate.unpublished and crate.lib_rs is not None
    file_texts: dict[Path, str] = {}

    for rs_file in _collect_rs_files(crate.root_dir / "src"):
        text = rs_file.read_text(encoding="utf-8", errors="ignore")
        if cache_src:
            file_texts[rs_file] = text
        idents = extract_identifiers(text)
        (bin_list if rs_file in bin_set else lib_list).append(idents)

    for subdir in ("tests", "benches", "examples"):
        for rs_file in _collect_rs_files(crate.root_dir / subdir):
            idents = extract_identifiers(rs_file.read_text(encoding="utf-8", errors="ignore"))
            (bin_list if rs_file in bin_set else test_list).append(idents)

    pub_items = collect_crate_pub_items(resolved_root, crate, file_texts) if cache_src else []
    return crate.name, lib_list, test_list, bin_list, pub_items


def _resolve_scoped_target_crates(
    resolved_root: Path,
    crates: list[CrateInfo],
    paths: Sequence[Path | str] | None,
    baseline_path: Path | None = None,
) -> set[str] | None:
    """Map changed paths to owning unpublished library crates, or return None for a full workspace audit."""
    if not paths:
        return None

    full_audit_triggers = {
        (resolved_root / "Cargo.toml").resolve(),
        (resolved_root / "scripts" / "visibility-ratchet-baseline.json").resolve(),
        (resolved_root / "scripts" / "check-visibility-ratchet.py").resolve(),
        (resolved_root / "scripts" / "check_visibility_ratchet.py").resolve(),
        (resolved_root / "scripts" / "rust_lexer.py").resolve(),
    }
    if baseline_path is not None:
        full_audit_triggers.add(baseline_path.resolve())

    ordered_crates = sorted(crates, key=lambda c: len(c.root_dir.parts), reverse=True)
    target_names: set[str] = set()
    for raw_path in paths:
        candidate = Path(raw_path)
        resolved = candidate.resolve() if candidate.is_absolute() else (resolved_root / candidate).resolve()
        if resolved in full_audit_triggers:
            return None
        for crate in ordered_crates:
            if resolved == crate.root_dir or crate.root_dir in resolved.parents:
                if crate.unpublished and crate.lib_rs is not None:
                    target_names.add(crate.name)
                break
    return target_names


def audit_workspace(
    root: Path,
    jobs: int | None = None,
    paths: Sequence[Path | str] | None = None,
    baseline_path: Path | None = None,
) -> dict[str, CrateAudit]:
    """Audit unpublished workspace library crates for unreferenced `pub` items.

    When `paths` is provided (and does not touch root Cargo.toml, the baseline,
    or the ratchet scripts), only the owning unpublished library crates are
    audited, scanning those target crates, their direct reverse dependencies,
    and root `examples/`.
    """
    resolved_root = root.resolve()
    crates = discover_workspace_crates(resolved_root)
    target_names = _resolve_scoped_target_crates(resolved_root, crates, paths, baseline_path=baseline_path)

    if target_names is not None:
        if not target_names:
            return {}
        reverse_deps: dict[str, list[CrateInfo]] = {c.name: [] for c in crates}
        for crate in crates:
            for dep in crate.deps:
                if dep != crate.name and dep in reverse_deps:
                    reverse_deps[dep].append(crate)

        scan_crate_names = set(target_names)
        for name in target_names:
            for rdep in reverse_deps.get(name, ()):
                scan_crate_names.add(rdep.name)
        crates_to_scan = [c for c in crates if c.name in scan_crate_names]
        scan_tasks = [(resolved_root, c, c.name in target_names) for c in crates_to_scan]
    else:
        reverse_deps = {}
        crates_to_scan = crates
        scan_tasks = [(resolved_root, c, True) for c in crates_to_scan]

    workers = _default_jobs() if jobs is None else max(1, jobs)

    scan_results: list[tuple[str, list[set[str]], list[set[str]], list[set[str]], list[PubItem]]] | None = None
    mp_ctx = _get_mp_context() if (workers > 1 and len(scan_tasks) >= 4) else None
    if mp_ctx is not None:
        try:
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=min(workers, len(scan_tasks)), mp_context=mp_ctx
            ) as executor:
                scan_results = list(executor.map(_scan_crate, scan_tasks))
        except (OSError, PermissionError):
            scan_results = None
    if scan_results is None:
        scan_results = [_scan_crate(task) for task in scan_tasks]

    crate_lib_idents: dict[str, list[set[str]]] = {}
    crate_own_test_idents: dict[str, list[set[str]]] = {}
    crate_own_bin_idents: dict[str, list[set[str]]] = {}
    crate_pub_items: dict[str, list[PubItem]] = {}
    for crate_name, lib_list, test_list, bin_list, pub_items in scan_results:
        crate_lib_idents[crate_name] = lib_list
        crate_own_test_idents[crate_name] = test_list
        crate_own_bin_idents[crate_name] = bin_list
        crate_pub_items[crate_name] = pub_items

    root_example_idents = [
        extract_identifiers(p.read_text(encoding="utf-8", errors="ignore"))
        for p in _collect_rs_files(resolved_root / "examples")
    ]

    audits: dict[str, CrateAudit] = {}
    for crate in crates:
        if not crate.unpublished or crate.lib_rs is None:
            continue
        if target_names is not None and crate.name not in target_names:
            continue
        pub_items = crate_pub_items[crate.name]

        external_peers = reverse_deps[crate.name] if target_names is not None else crates
        ext_idents: set[str] = set()
        for other in external_peers:
            if other.name == crate.name:
                continue
            for file_idents in (
                crate_lib_idents[other.name] + crate_own_test_idents[other.name] + crate_own_bin_idents[other.name]
            ):
                if crate.ident in file_idents:
                    ext_idents.update(file_idents)
        for file_idents in crate_own_bin_idents[crate.name] + root_example_idents:
            if crate.ident in file_idents:
                ext_idents.update(file_idents)

        own_test_idents: set[str] = set()
        for file_idents in crate_own_test_idents[crate.name]:
            if crate.ident in file_idents:
                own_test_idents.update(file_idents)

        audit = CrateAudit(name=crate.name, total_pub=len(pub_items))
        for item in pub_items:
            if item.name in ext_idents:
                audit.external_pub += 1
            elif item.name in own_test_idents:
                audit.own_test_only_pub += 1
                audit.own_test_only_items.append(item)
            else:
                audit.unreferenced_pub += 1
                audit.unreferenced_items.append(item)

        audits[crate.name] = audit

    return audits


def _parse_baseline(data: bytes, path: Path) -> dict[str, dict[str, int]]:
    raw = json.loads(data)
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    crates_raw = raw.get("crates")
    if not isinstance(crates_raw, dict):
        raise ValueError(f"Baseline {path} 'crates' must be a JSON object")
    parsed: dict[str, dict[str, int]] = {}
    for crate_name, entry in crates_raw.items():
        if not isinstance(crate_name, str) or not isinstance(entry, dict):
            raise ValueError(f"Invalid crate entry in {path}: {crate_name!r}")
        unref = entry.get("unreferenced_pub")
        own_test = entry.get("own_test_only_pub", 0)
        if not isinstance(unref, int) or isinstance(unref, bool) or unref < 0:
            raise ValueError(f"Invalid unreferenced_pub for {crate_name} in {path}: {unref!r}")
        if not isinstance(own_test, int) or isinstance(own_test, bool) or own_test < 0:
            raise ValueError(f"Invalid own_test_only_pub for {crate_name} in {path}: {own_test!r}")
        parsed[crate_name] = {"unreferenced_pub": unref, "own_test_only_pub": own_test}
    return parsed


def load_baseline(path: Path) -> dict[str, dict[str, int]]:
    return _parse_baseline(path.read_bytes(), path)


def _save_baseline(baseline_path: Path, crates: dict[str, dict[str, int]]) -> None:
    payload = {"schema_version": 1, "crates": dict(sorted(crates.items()))}
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8", newline="\n")


def write_baseline(root: Path, baseline_path: Path, jobs: int | None = None) -> int:
    audits = audit_workspace(root, jobs=jobs)
    entries = {
        name: {"unreferenced_pub": a.unreferenced_pub, "own_test_only_pub": a.own_test_only_pub}
        for name, a in sorted(audits.items())
    }
    _save_baseline(baseline_path, entries)
    total_unref = sum(a.unreferenced_pub for a in audits.values())
    total_own = sum(a.own_test_only_pub for a in audits.values())
    print(
        f"Wrote visibility ratchet baseline to {baseline_path} "
        f"({len(entries)} unpublished crates; {total_unref} unreferenced pub, "
        f"{total_own} own-test-only pub)."
    )
    return 0


def tighten_baseline(root: Path, baseline_path: Path, jobs: int | None = None) -> int:
    """Lower existing per-crate unreferenced_pub and own_test_only_pub caps and prune stale crates."""
    existing = load_baseline(baseline_path)
    audits = audit_workspace(root, jobs=jobs)
    updated: dict[str, dict[str, int]] = {}
    removed = lowered = unref_slack = own_slack = 0

    for name, entry in sorted(existing.items()):
        if name not in audits:
            removed += 1
            continue
        cur = audits[name]
        old_unref, old_own = entry["unreferenced_pub"], entry["own_test_only_pub"]
        new_unref = min(old_unref, cur.unreferenced_pub)
        new_own = min(old_own, cur.own_test_only_pub)
        if new_unref < old_unref or new_own < old_own:
            lowered += 1
            unref_slack += old_unref - new_unref
            own_slack += old_own - new_own
        updated[name] = {"unreferenced_pub": new_unref, "own_test_only_pub": new_own}

    _save_baseline(baseline_path, updated)
    print(
        f"Tightened visibility ratchet baseline at {baseline_path}: "
        f"removed {removed} stale crate(s), lowered {lowered} crate(s) "
        f"(-{unref_slack} unreferenced, -{own_slack} own-test-only pub slack); "
        f"{len(updated)} crate entries remain."
    )
    return 0


def check_ratchet(
    root: Path,
    baseline_path: Path,
    check_slack: bool = False,
    slack_tolerance: int = 0,
    jobs: int | None = None,
    paths: Sequence[Path | str] | None = None,
    base_ref: str | None = None,
    explicit_base_ref: bool = True,
) -> RatchetResult:
    """Check unpublished workspace library crates against the visibility ratchet baseline."""
    if paths and check_slack:
        raise ValueError("--check-slack cannot be combined with scoped file paths.")
    baseline = load_baseline(baseline_path)
    audits = audit_workspace(root, jobs=jobs, paths=paths, baseline_path=baseline_path)
    effective_baseline = baseline
    cap_violations: list[str] = []
    if base_ref is not None:
        effective_baseline, cap_violations = ratchet_visibility_caps(
            root, baseline_path, base_ref, baseline, audits,
            parse_baseline=_parse_baseline, extract_deps=_extract_manifest_deps,
            audit_fn=audit_workspace, jobs=jobs, explicit_base_ref=explicit_base_ref,
        )
    result = RatchetResult(audits=audits, violations=list(cap_violations))

    def _samples(items: list[PubItem]) -> str:
        return ", ".join(f"{it.kind} {it.name} ({it.rel_path}:{it.lineno})" for it in items[:5])

    for name, audit in sorted(audits.items()):
        entry = effective_baseline.get(name)
        for label, actual, cap, items in (
            ("unreferenced", audit.unreferenced_pub, 0 if entry is None else entry["unreferenced_pub"], audit.unreferenced_items),
            ("own-test-only", audit.own_test_only_pub, 0 if entry is None else entry["own_test_only_pub"], audit.own_test_only_items),
        ):
            if actual > cap:
                if entry is None:
                    result.violations.append(
                        f"{name}: {actual} {label} `pub` item(s) in new unpublished crate "
                        f"(budget 0; narrow to `pub(crate)` or private). Sample: {_samples(items)}"
                    )
                else:
                    result.violations.append(
                        f"{name}: {actual} {label} `pub` item(s) exceeds baseline cap of {cap} "
                        f"(+{actual - cap}; narrow new internal items to `pub(crate)`). Sample: {_samples(items)}"
                    )

    if check_slack:
        for name, entry in sorted(baseline.items()):
            if name not in audits:
                result.slack_violations.append(
                    f"{name}: stale baseline entry no longer matches an unpublished workspace library crate"
                )
                continue
            for key, label, cur in (
                ("unreferenced_pub", "unreferenced", audits[name].unreferenced_pub),
                ("own_test_only_pub", "own-test-only", audits[name].own_test_only_pub),
            ):
                cap = entry[key]
                if cap - cur > slack_tolerance:
                    result.slack_violations.append(
                        f"{name}: baseline cap {cap} exceeds current {cur} {label} `pub` item(s) by {cap - cur} "
                        f"(slack tolerance {slack_tolerance})"
                    )

    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan.")
    parser.add_argument("--baseline", type=Path, default=None, help="Path to baseline JSON (defaults to <root>/scripts/visibility-ratchet-baseline.json).")
    parser.add_argument("--base-ref", help="Git comparison commit in --root (defaults to the merge base with origin/main or HEAD^1).")
    parser.add_argument("--check-slack", action="store_true", help="Fail if any baseline entry is stale or has unused slack above --slack-tolerance.")
    parser.add_argument("--slack-tolerance", type=int, default=0, help="Maximum allowed slack per crate when --check-slack is enabled (default: 0).")
    parser.add_argument("--tighten-baseline", action="store_true", help="Lower existing per-crate caps and remove stale entries without ever raising caps.")
    parser.add_argument("--write-baseline", action="store_true", help="Regenerate the baseline JSON from current workspace counts.")
    parser.add_argument("--report", action="store_true", help="Print per-crate visibility breakdown.")
    parser.add_argument("--jobs", type=int, default=_default_jobs(), help="Number of worker processes for per-crate scanning (default: min(cpu_count, 8); 1 for serial).")
    parser.add_argument("paths", nargs="*", type=Path, help="Optional changed file paths to scope the audit to owning crates.")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    baseline_path = args.baseline.resolve() if args.baseline is not None else (root / "scripts" / "visibility-ratchet-baseline.json")

    if args.slack_tolerance < 0:
        print("ERROR: --slack-tolerance must be >= 0.", file=sys.stderr)
        return 2
    if args.jobs < 1:
        print("ERROR: --jobs must be >= 1.", file=sys.stderr)
        return 2
    if args.write_baseline and args.tighten_baseline:
        print("ERROR: --write-baseline and --tighten-baseline cannot be combined.", file=sys.stderr)
        return 2
    if args.base_ref is not None and (args.write_baseline or args.tighten_baseline or args.baseline is not None):
        print("ERROR: --base-ref cannot be combined with baseline overrides or writes.", file=sys.stderr)
        return 2
    if args.paths and (args.write_baseline or args.tighten_baseline or args.check_slack):
        print("ERROR: scoped file paths cannot be combined with --write-baseline, --tighten-baseline, or --check-slack.", file=sys.stderr)
        return 2

    if args.write_baseline:
        return write_baseline(root, baseline_path, jobs=args.jobs)
    if args.tighten_baseline:
        if not baseline_path.is_file():
            print(f"ERROR: visibility ratchet baseline not found: {baseline_path}", file=sys.stderr)
            return 1
        try:
            return tighten_baseline(root, baseline_path, jobs=args.jobs)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to tighten visibility ratchet baseline: {exc}", file=sys.stderr)
            return 1
    if not baseline_path.is_file():
        print(f"ERROR: visibility ratchet baseline not found: {baseline_path}", file=sys.stderr)
        return 1

    try:
        base_ref, shallow = (
            resolve_comparison_ref(root, args.base_ref, label="visibility ratchet")
            if args.base_ref is not None or args.baseline is None
            else (None, False)
        )
        result = check_ratchet(
            root, baseline_path, check_slack=args.check_slack and not shallow,
            slack_tolerance=args.slack_tolerance, jobs=args.jobs,
            paths=args.paths or None, base_ref=base_ref,
            explicit_base_ref=args.base_ref is not None,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to run visibility ratchet: {exc}", file=sys.stderr)
        return 1

    if args.report:
        for name, audit in sorted(result.audits.items(), key=lambda kv: (-kv[1].unreferenced_pub, kv[0])):
            print(
                f"{name:36s} total={audit.total_pub:4d} ext={audit.external_pub:4d} "
                f"own_test={audit.own_test_only_pub:4d} unref={audit.unreferenced_pub:4d}"
            )

    all_violations = result.all_violations
    if all_violations:
        for err in all_violations:
            print(f"ERROR: {err}", file=sys.stderr)
        if result.slack_violations:
            print(f"HINT: {TIGHTEN_HINT}", file=sys.stderr)
        print(
            f"Visibility ratchet failed with {len(all_violations)} violation(s) "
            f"across {len(result.audits)} unpublished crates.",
            file=sys.stderr,
        )
        return 1

    total_unref = sum(a.unreferenced_pub for a in result.audits.values())
    total_own = sum(a.own_test_only_pub for a in result.audits.values())
    print(
        f"Visibility ratchet passed ({len(result.audits)} unpublished crates checked; "
        f"{total_unref} unreferenced pub and {total_own} own-test-only pub within baseline)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
