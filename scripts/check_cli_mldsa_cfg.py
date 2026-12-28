#!/usr/bin/env python3
"""Fail-closed static guard for Pass 3 Clippy (--no-default-features) narrowing.

Pass 3 Clippy only lints the three crates with `mldsa-context` conditional
compilation (`pqvcs-kernel`, `pqvcs-sign`, `pqvcs-keystore`). This guard
enforces two invariants across `crates/`:

1. None of the CLI crates (`pqvcs-cli-core`, `pqvcs-cli-runtime`,
   `pqvcs-cli-hosted`, `pqvcs-cli-wc`, `pqvcs-cli-git`, `pqvcs-cli-engine`,
   `pqvcs-cli-proof`, `pqvcs-cli-rehearse`, `pqvcs-cli-agent`,
   `pqvcs-cli-inspect`, `pqvcs-cli-mutate`, `pqvcs-cli`) or
   `crates/pqvcs-kernel/tests/unit_core/` may contain `mldsa-context` feature
   gates (`#[cfg(... feature = "mldsa-context" ...)]`, `#[cfg_attr(...)]`,
   `cfg!(...)`, or `CARGO_FEATURE_MLDSA_CONTEXT`).
2. `AwsLcSysContextBackend` (the only public `mldsa-context`-gated item in
   `pqvcs-kernel`) may not be referenced outside `crates/pqvcs-kernel/` or
   inside `crates/pqvcs-kernel/tests/unit_core/`.

Usage:
    python3 scripts/check-cli-mldsa-cfg.py [--repo-root <dir>] [path ...]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    from scripts.rust_lexer import tokenize_rust as _shared_tokenize_rust
except ModuleNotFoundError:
    from rust_lexer import tokenize_rust as _shared_tokenize_rust

ROOT = Path(__file__).resolve().parents[1]
CLI_CRATES = frozenset(
    {
        "pqvcs-cli-core",
        "pqvcs-cli-bridge-api",
        "pqvcs-cli-runtime",
        "pqvcs-cli-hosted",
        "pqvcs-cli-wc",
        "pqvcs-cli-git",
        "pqvcs-cli-engine",
        "pqvcs-cli-proof",
        "pqvcs-cli-rehearse",
        "pqvcs-cli-agent",
        "pqvcs-cli-inspect",
        "pqvcs-cli-mutate",
        "pqvcs-cli",
    }
)
KERNEL_CRATE = "pqvcs-kernel"
KERNEL_UNIT_CORE_PREFIX = f"crates/{KERNEL_CRATE}/tests/unit_core/"
GATED_FEATURE = "mldsa-context"
GATED_ENV_VAR = "CARGO_FEATURE_MLDSA_CONTEXT"
GATED_BACKEND_IDENT = "AwsLcSysContextBackend"


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments.

    Returns `(kind, value, lineno)` tuples where `kind` is one of:
    - `IDENT`: identifier or keyword
    - `STRING`: unquoted contents of a normal or raw string literal
    - `PUNCT`: single punctuation character
    """
    return _shared_tokenize_rust(
        source,
        skip_inner_attrs=False,
        emit_attrs=False,
        emit_strings=True,
        coalesce_double_colon=False,
    )


def crate_name_for_path(
    path: Path,
    repo_root: Path,
    resolved_root: Path | None = None,
) -> tuple[str | None, str]:
    """Return `(crate_name, display_rel_path)` for a file under `crates/`."""
    root = resolved_root if resolved_root is not None else repo_root.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError:
        try:
            rel = path.resolve().relative_to(root)
        except ValueError:
            return None, path.as_posix()

    parts = rel.parts
    if len(parts) >= 2 and parts[0] == "crates":
        return parts[1], rel.as_posix()
    return None, rel.as_posix()


def is_kernel_unit_core_rel(rel: str) -> bool:
    """Return True if a normalized relative path falls under `crates/pqvcs-kernel/tests/unit_core/`."""
    return rel.replace("\\", "/").startswith(KERNEL_UNIT_CORE_PREFIX)


def iter_target_files(repo_root: Path, raw_paths: list[str]) -> list[Path]:
    """Collect target `.rs` files, failing closed if expected paths are missing."""
    if not raw_paths:
        crates_dir = repo_root / "crates"
        if not crates_dir.is_dir():
            print(f"error: expected crates directory at {crates_dir}", file=sys.stderr)
            sys.exit(2)
        missing_cli = [c for c in sorted(CLI_CRATES) if not (crates_dir / c).is_dir()]
        if missing_cli:
            print(
                f"error: expected CLI crate directory(ies) missing under {crates_dir}: "
                f"{', '.join(missing_cli)}",
                file=sys.stderr,
            )
            sys.exit(2)
        unit_core_dir = crates_dir / KERNEL_CRATE / "tests" / "unit_core"
        if not unit_core_dir.is_dir():
            print(
                f"error: expected {KERNEL_CRATE} unit_core test directory missing at {unit_core_dir}",
                file=sys.stderr,
            )
            sys.exit(2)
        return sorted(p for p in crates_dir.rglob("*.rs") if p.is_file())

    files: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        if not path.is_absolute():
            path = repo_root / path
        if path.is_file():
            if path.suffix == ".rs":
                files.append(path)
        elif path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.rs") if p.is_file()))
        else:
            print(f"error: path not found: {raw}", file=sys.stderr)
            sys.exit(2)
    return files


def check_file(
    path: Path,
    repo_root: Path,
    resolved_root: Path | None = None,
) -> list[str]:
    """Check one Rust source file against CLI and `unit_core` `mldsa-context` cfg/backend rules."""
    crate_name, rel = crate_name_for_path(path, repo_root, resolved_root)
    if crate_name is None:
        return []
    is_kernel_unit_core = crate_name == KERNEL_CRATE and is_kernel_unit_core_rel(rel)
    if crate_name == KERNEL_CRATE and not is_kernel_unit_core:
        return []

    check_cfg = crate_name in CLI_CRATES or is_kernel_unit_core
    raw = path.read_bytes()
    has_backend_b = b"AwsLcSysContextBackend" in raw
    has_cfg_b = check_cfg and (b"mldsa" in raw or b"MLDSA" in raw)
    if not has_backend_b and not has_cfg_b:
        return []
    source = raw.decode("utf-8", errors="surrogateescape")
    tokens = tokenize_rust(source)
    violations: list[str] = []

    n = len(tokens)
    for idx, (kind, value, lineno) in enumerate(tokens):
        if kind == "IDENT" and value == GATED_BACKEND_IDENT:
            if is_kernel_unit_core:
                violations.append(
                    f"{rel}:{lineno}: disallowed reference to `{GATED_BACKEND_IDENT}` in "
                    f"`{KERNEL_UNIT_CORE_PREFIX}` (use `MlDsaBackend`, move to "
                    f"`tests/unit_backend/`, or add `--test unit_core` back to Pass 3 Clippy "
                    f"in scripts/check.sh and scripts/check.ps1)"
                )
            else:
                violations.append(
                    f"{rel}:{lineno}: disallowed reference to `{GATED_BACKEND_IDENT}` outside "
                    f"`crates/{KERNEL_CRATE}/` (use `MlDsaBackend` or add `-p {crate_name}` to "
                    f"Pass 3 Clippy in scripts/check.sh and scripts/check.ps1)"
                )
            continue

        if check_cfg:
            if (
                kind == "IDENT"
                and value == "feature"
                and idx + 2 < n
                and tokens[idx + 1][0] == "PUNCT"
                and tokens[idx + 1][1] == "="
                and tokens[idx + 2][0] == "STRING"
                and tokens[idx + 2][1] == GATED_FEATURE
            ):
                if is_kernel_unit_core:
                    violations.append(
                        f"{rel}:{lineno}: disallowed `{GATED_FEATURE}` cfg gate in "
                        f"`{KERNEL_UNIT_CORE_PREFIX}` (move to `tests/unit_backend/` or add "
                        f"`--test unit_core` back to Pass 3 Clippy in scripts/check.sh and "
                        f"scripts/check.ps1, and update scripts/check-cli-mldsa-cfg.py)"
                    )
                else:
                    violations.append(
                        f"{rel}:{lineno}: disallowed `{GATED_FEATURE}` cfg gate in CLI crate "
                        f"`{crate_name}` (add `-p {crate_name}` and its targets back to Pass 3 "
                        f"Clippy in scripts/check.sh and scripts/check.ps1, and update "
                        f"scripts/check-cli-mldsa-cfg.py)"
                    )
            elif kind == "STRING" and value == GATED_ENV_VAR:
                if is_kernel_unit_core:
                    violations.append(
                        f"{rel}:{lineno}: disallowed `{GATED_ENV_VAR}` check in "
                        f"`{KERNEL_UNIT_CORE_PREFIX}` (move to `tests/unit_backend/` or add "
                        f"`--test unit_core` back to Pass 3 Clippy in scripts/check.sh and "
                        f"scripts/check.ps1, and update scripts/check-cli-mldsa-cfg.py)"
                    )
                else:
                    violations.append(
                        f"{rel}:{lineno}: disallowed `{GATED_ENV_VAR}` check in CLI crate "
                        f"`{crate_name}` (add `-p {crate_name}` and its targets back to Pass 3 "
                        f"Clippy in scripts/check.sh and scripts/check.ps1, and update "
                        f"scripts/check-cli-mldsa-cfg.py)"
                    )

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify CLI crates and `crates/pqvcs-kernel/tests/unit_core/` contain no "
            "`mldsa-context` cfg gates and `AwsLcSysContextBackend` is not referenced "
            "outside `crates/pqvcs-kernel/` or inside `crates/pqvcs-kernel/tests/unit_core/`."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=str(ROOT),
        help="Repository root directory (default: detected from script path).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional file or directory paths to scan (defaults to all crates/**/*.rs).",
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    files = iter_target_files(repo_root, args.paths)
    violations: list[str] = []
    for path in files:
        violations.extend(check_file(path, repo_root, resolved_root=repo_root))

    if violations:
        for item in violations:
            print(f"ERROR: {item}", file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} CLI mldsa-context cfg / backend guard "
            f"violation(s) across {len(files)} Rust file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"CLI mldsa-context cfg guard passed (0 violations across {len(files)} Rust files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
