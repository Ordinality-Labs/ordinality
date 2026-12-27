#!/usr/bin/env python3
"""Verify workspace Cargo.toml manifests contain no unused or test-only normal dependencies.

Usage:
    python3 scripts/check-unused-cargo-deps.py [path ...]

Defaults to scanning all workspace member manifests declared in the repository
root `Cargo.toml`. When paths are passed, only workspace members touched by
those paths (or standalone crate directories passed directly) are scanned.

Rules enforced per crate:
- Every dependency in `[dependencies]` and `[target.<cfg>.dependencies]` must be
  referenced in production Rust source, `[features]`, proc-macro attributes, or
  `INTENTIONAL_ALLOWLIST`. If referenced only in tests/examples/benches, it is
  reported as a test-only dependency that should move to dev-dependencies.
- Every dependency in `[dev-dependencies]` and `[target.<cfg>.dev-dependencies]`
  must be referenced in the crate's Rust source (production, tests, examples, or
  benches) or `INTENTIONAL_ALLOWLIST`.
- Every dependency in `[build-dependencies]` and
  `[target.<cfg>.build-dependencies]` must be referenced in the crate's build
  script (`build.rs` or `package.build`) or `INTENTIONAL_ALLOWLIST`.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

try:
    from scripts.check_wildcard_reexports import (
        TEST_CFG_RE,
        is_test_source,
        skip_balanced,
        skip_item,
        tokenize_rust,
    )
except ModuleNotFoundError:
    from check_wildcard_reexports import (
        TEST_CFG_RE,
        is_test_source,
        skip_balanced,
        skip_item,
        tokenize_rust,
    )

ROOT = Path(__file__).resolve().parents[1]

# Explicit allowlist for dependencies retained solely for intentional Cargo
# feature unification across build-firewall scopes.
# Key: (package_name, dep_kind, dep_key) where dep_kind is "normal" | "dev" | "build".
INTENTIONAL_ALLOWLIST: dict[tuple[str, str, str], str] = {
    (
        "pqvcs-kernel",
        "dev",
        "libc",
    ): "intentional libc@0.2.191 feature unification for interim-clippy build-firewall scope (at_c20_positive.rs)",
}

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_KEY_ASSIGN_RE = re.compile(
    r"""^\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))\s*(?:\.[A-Za-z0-9_-]+)*\s*="""
)
_TARGET_DEP_SECTION_RE = re.compile(
    r"""^target\.(?:'([^']+)'|"([^"]+)"|([^.\s]+))\.(dependencies|dev-dependencies|build-dependencies)(?:\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+)))?$"""
)
_TOP_DEP_SECTION_RE = re.compile(
    r"""^(dependencies|dev-dependencies|build-dependencies)(?:\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+)))?$"""
)


def _rel_to_root(path: Path, root: Path = ROOT) -> Path:
    try:
        return path.relative_to(root)
    except ValueError:
        try:
            return path.resolve().relative_to(root.resolve())
        except ValueError:
            return path


def _dep_kind_from_section(section_name: str) -> str:
    if section_name == "dependencies":
        return "normal"
    if section_name == "dev-dependencies":
        return "dev"
    if section_name == "build-dependencies":
        return "build"
    raise ValueError(f"unsupported dependency section: {section_name}")


def index_manifest_dep_lines(toml_text: str) -> dict[tuple[str, str], int]:
    """Map `(section_header, dep_key)` to 1-based line numbers in a Cargo.toml."""
    lines_map: dict[tuple[str, str], int] = {}
    current_section: str | None = None

    for lineno, raw_line in enumerate(toml_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        header_match = _SECTION_HEADER_RE.match(raw_line)
        if header_match:
            header = header_match.group(1).strip()
            current_section = None

            top_match = _TOP_DEP_SECTION_RE.match(header)
            if top_match:
                section_name = top_match.group(1)
                sub_dep = top_match.group(2) or top_match.group(3) or top_match.group(4)
                if sub_dep:
                    lines_map.setdefault((section_name, sub_dep), lineno)
                else:
                    current_section = section_name
                continue

            tgt_match = _TARGET_DEP_SECTION_RE.match(header)
            if tgt_match:
                cfg_expr = tgt_match.group(1) or tgt_match.group(2) or tgt_match.group(3)
                section_name = tgt_match.group(4)
                sub_dep = tgt_match.group(5) or tgt_match.group(6) or tgt_match.group(7)
                canonical = f"target.'{cfg_expr}'.{section_name}"
                if sub_dep:
                    lines_map.setdefault((canonical, sub_dep), lineno)
                else:
                    current_section = canonical
                continue
            continue

        if current_section is not None:
            key_match = _KEY_ASSIGN_RE.match(raw_line)
            if key_match:
                dep_key = key_match.group(1) or key_match.group(2) or key_match.group(3)
                lines_map.setdefault((current_section, dep_key), lineno)

    return lines_map


def collect_feature_dep_refs(manifest: dict[str, object]) -> set[str]:
    """Return dependency keys referenced in `[features]`."""
    refs: set[str] = set()
    features = manifest.get("features")
    if not isinstance(features, dict):
        return refs
    for items in features.values():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, str):
                continue
            if "/" in item:
                dep_part = item.split("/", 1)[0].rstrip("?")
                if dep_part.startswith("dep:"):
                    dep_part = dep_part[4:]
                if dep_part:
                    refs.add(dep_part)
            elif item.startswith("dep:"):
                refs.add(item[4:])
            else:
                refs.add(item)
    return refs


def collect_declared_deps(
    manifest: dict[str, object],
) -> list[tuple[str, str, str, str]]:
    """Return `(dep_kind, section_label, dev_section_label, dep_key)` tuples."""
    entries: list[tuple[str, str, str, str]] = []

    for section_name in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = manifest.get(section_name)
        if isinstance(table, dict):
            kind = _dep_kind_from_section(section_name)
            for dep_key in table:
                entries.append((kind, section_name, "dev-dependencies", dep_key))

    targets = manifest.get("target")
    if isinstance(targets, dict):
        for cfg_expr, target_data in targets.items():
            if not isinstance(target_data, dict):
                continue
            for section_name in ("dependencies", "dev-dependencies", "build-dependencies"):
                table = target_data.get(section_name)
                if isinstance(table, dict):
                    kind = _dep_kind_from_section(section_name)
                    section_label = f"target.'{cfg_expr}'.{section_name}"
                    dev_label = f"target.'{cfg_expr}'.dev-dependencies"
                    for dep_key in table:
                        entries.append((kind, section_label, dev_label, dep_key))

    return entries


def extract_idents_from_tokens(
    tokens: list[tuple[str, str, int]],
    *,
    in_test: bool,
) -> tuple[set[str], set[str]]:
    """Split Rust identifiers (including those inside attributes) into (prod, test)."""
    prod: set[str] = set()
    test: set[str] = set()

    def _scan(toks: list[tuple[str, str, int]], scope_in_test: bool) -> None:
        i = 0
        n = len(toks)
        brace_depth = 0
        while i < n:
            kind, val, _ = toks[i]

            if not scope_in_test and kind == "INNER_ATTR" and TEST_CFG_RE.match(val):
                if brace_depth == 0:
                    scope_in_test = True
                i += 1
                continue

            if not scope_in_test and kind == "PUNCT" and val == "{":
                j = i + 1
                has_inner_test_cfg = False
                while j < n and toks[j][0] == "INNER_ATTR":
                    if TEST_CFG_RE.match(toks[j][1]):
                        has_inner_test_cfg = True
                    j += 1
                if has_inner_test_cfg:
                    block_end = skip_balanced(toks, i, "{", "}")
                    _scan(toks[i + 1 : block_end - 1], True)
                    i = block_end
                    continue
                brace_depth += 1
                i += 1
                continue

            if kind == "PUNCT" and val == "}" and brace_depth > 0:
                brace_depth -= 1
                i += 1
                continue

            if not scope_in_test and kind == "ATTR" and TEST_CFG_RE.match(val):
                item_start = i + 1
                item_end = skip_item(toks, item_start)
                _scan(toks[item_start:item_end], True)
                i = item_end
                continue

            target_set = test if scope_in_test else prod
            if kind == "IDENT":
                target_set.add(val)
            elif kind in ("ATTR", "INNER_ATTR"):
                for match in _IDENT_RE.finditer(val):
                    target_set.add(match.group(0))

            i += 1

    _scan(tokens, in_test)
    return prod, test


def _explicit_bin_paths(crate_dir: Path, manifest: dict[str, object]) -> set[Path]:
    paths: set[Path] = set()
    bins = manifest.get("bin")
    if isinstance(bins, list):
        for entry in bins:
            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                paths.add((crate_dir / entry["path"]).resolve())
    return paths


def _build_script_path(crate_dir: Path, manifest: dict[str, object]) -> Path | None:
    pkg = manifest.get("package")
    if isinstance(pkg, dict):
        build_field = pkg.get("build")
        if build_field is False:
            return None
        if isinstance(build_field, str):
            return (crate_dir / build_field).resolve()
    default_build = crate_dir / "build.rs"
    if default_build.is_file():
        return default_build.resolve()
    return None


def _is_dev_only_target_path(rel: Path, resolved: Path, bin_paths: set[Path]) -> bool:
    if resolved in bin_paths:
        return False
    if is_test_source(rel, rel):
        return True
    parts = rel.parts
    return bool(parts) and parts[0] in ("examples", "benches")


def collect_crate_idents(
    crate_dir: Path,
    manifest: dict[str, object],
) -> tuple[set[str], set[str], set[str]]:
    """Return `(prod_idents, test_idents, build_idents)` across all `.rs` files in `crate_dir`."""
    prod_idents: set[str] = set()
    test_idents: set[str] = set()
    build_idents: set[str] = set()

    bin_paths = _explicit_bin_paths(crate_dir, manifest)
    build_path = _build_script_path(crate_dir, manifest)

    for rs_path in sorted(crate_dir.rglob("*.rs")):
        if not rs_path.is_file():
            continue
        rel = rs_path.relative_to(crate_dir)
        if "target" in rel.parts:
            continue
        resolved = rs_path.resolve()
        source = rs_path.read_text(encoding="utf-8", errors="surrogateescape")
        tokens = tokenize_rust(source)

        if build_path is not None and resolved == build_path:
            p, t = extract_idents_from_tokens(tokens, in_test=False)
            build_idents.update(p)
            build_idents.update(t)
            continue

        in_test = _is_dev_only_target_path(rel, resolved, bin_paths)
        p, t = extract_idents_from_tokens(tokens, in_test=in_test)
        prod_idents.update(p)
        test_idents.update(t)

    return prod_idents, test_idents, build_idents


def check_crate(
    crate_dir: Path,
    *,
    root: Path = ROOT,
    allowlist: dict[tuple[str, str, str], str] | None = None,
) -> list[str]:
    """Check one crate's `Cargo.toml` and return formatted violation strings."""
    manifest_path = crate_dir / "Cargo.toml"
    if not manifest_path.is_file():
        return []

    raw_toml = manifest_path.read_text(encoding="utf-8")
    manifest = tomllib.loads(raw_toml)
    pkg = manifest.get("package")
    pkg_name = pkg.get("name") if isinstance(pkg, dict) else crate_dir.name
    if not isinstance(pkg_name, str):
        pkg_name = crate_dir.name

    effective_allowlist = INTENTIONAL_ALLOWLIST if allowlist is None else allowlist
    line_index = index_manifest_dep_lines(raw_toml)
    feature_refs = collect_feature_dep_refs(manifest)
    declared = collect_declared_deps(manifest)
    if not declared:
        return []

    prod_idents, test_idents, build_idents = collect_crate_idents(crate_dir, manifest)
    rel_manifest = _rel_to_root(manifest_path, root).as_posix()
    violations: list[str] = []

    for kind, section_label, dev_section_label, dep_key in declared:
        if (pkg_name, kind, dep_key) in effective_allowlist:
            continue

        ident = dep_key.replace("-", "_")
        lineno = line_index.get((section_label, dep_key), 1)

        if kind == "normal":
            if ident in prod_idents or dep_key in feature_refs:
                continue
            if ident in test_idents:
                violations.append(
                    f"{rel_manifest}:{lineno}: test-only dependency `{dep_key}` in "
                    f"[{section_label}] (move to [{dev_section_label}])"
                )
            else:
                violations.append(
                    f"{rel_manifest}:{lineno}: unused dependency `{dep_key}` in "
                    f"[{section_label}] (no references in production or test code)"
                )
        elif kind == "dev":
            if ident in prod_idents or ident in test_idents:
                continue
            violations.append(
                f"{rel_manifest}:{lineno}: unused dev-dependency `{dep_key}` in "
                f"[{section_label}] (no references in crate)"
            )
        elif kind == "build":
            if ident in build_idents:
                continue
            violations.append(
                f"{rel_manifest}:{lineno}: unused build-dependency `{dep_key}` in "
                f"[{section_label}] (no references in build script)"
            )

    return violations


def load_workspace_member_dirs(root: Path = ROOT) -> list[Path]:
    """Return resolved workspace member directories declared in `<root>/Cargo.toml`."""
    root_manifest = root / "Cargo.toml"
    data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        return []
    members = workspace.get("members")
    if not isinstance(members, list):
        return []
    dirs: list[Path] = []
    for member in members:
        if isinstance(member, str):
            member_dir = root / member
            if (member_dir / "Cargo.toml").is_file():
                dirs.append(member_dir)
    return dirs


def resolve_target_crates(args: list[str], *, root: Path = ROOT) -> list[Path]:
    """Resolve CLI path arguments to a deduplicated list of crate directories."""
    member_dirs = load_workspace_member_dirs(root)
    if not args:
        return member_dirs

    resolved_members = [(m.resolve(), m) for m in member_dirs]
    selected: dict[Path, Path] = {}

    for raw in args:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = root / candidate
        if not candidate.exists():
            print(f"error: path not found: {raw}", file=sys.stderr)
            sys.exit(2)

        resolved = candidate.resolve()

        # Root Cargo.toml changes affect all workspace members.
        if resolved == (root / "Cargo.toml").resolve():
            for res_m, orig_m in resolved_members:
                selected[res_m] = orig_m
            continue

        matched_member = False
        for res_m, orig_m in resolved_members:
            if resolved == res_m or res_m in resolved.parents:
                selected[res_m] = orig_m
                matched_member = True
                break
            if candidate.is_dir() and resolved in res_m.parents:
                selected[res_m] = orig_m
                matched_member = True

        if not matched_member:
            # Support standalone crate directory or Cargo.toml passed directly (e.g. unit tests).
            if candidate.is_dir() and (candidate / "Cargo.toml").is_file():
                selected[resolved] = candidate
            elif candidate.is_file() and candidate.name == "Cargo.toml":
                selected[resolved.parent] = candidate.parent

    return list(selected.values())


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify workspace Cargo.toml manifests contain no unused or "
            "test-only normal dependencies."
        )
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional files or directories to scope scanning (defaults to all workspace members).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parsed = _parse_args(argv)
    crate_dirs = resolve_target_crates(parsed.paths, root=ROOT)

    violations: list[str] = []
    for crate_dir in crate_dirs:
        violations.extend(check_crate(crate_dir, root=ROOT))

    if violations:
        for item in violations:
            print(item, file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} unused or misplaced Cargo dependency "
            f"entry(ies) across {len(crate_dirs)} crate(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: scanned {len(crate_dirs)} workspace crate manifest(s) with no "
        "unused or test-only normal dependencies."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
