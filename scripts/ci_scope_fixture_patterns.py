#!/usr/bin/env python3
"""Fixture-to-crate patterns shared by CI scope classification and tests."""

from __future__ import annotations

import fnmatch

# Non-crate paths explicitly excluded from CRATE_FIXTURE_PATTERNS (pure docs).
CRATE_FIXTURE_EXCLUDE_PATTERNS: tuple[str, ...] = (
    "docs/m7/wire-vectors/README.md",
    "docs/format-spec/README.md",
)

# Subset of CRATE_FIXTURE_PATTERNS embedded at compile time via include_str!/include_bytes!.
COMPILE_EMBEDDED_FIXTURE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json",
        ("pqvcs-evidence-gate-adapter",),
    ),
    (
        "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json",
        ("pqvcs-evidence-gate-adapter",),
    ),
    (
        "artifacts/public-release-gate/public-release-packet.schema.json",
        ("pqvcs-evidence-gate-adapter",),
    ),
    (
        "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json",
        ("pqvcs-evidence-gate-adapter",),
    ),
    ("docs/m4/operations-guide.md", ("pqvcs-server-hosted-lifecycle",)),
)

# Non-crate fixture paths consumed by one or more crates' tests/.
CRATE_FIXTURE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("docs/onramp/format.md", ("pqvcs-sign",)),
    ("docs/onramp/schemas/*", ("pqvcs-sign",)),
    ("artifacts/*/*.schema.json", ("pqvcs-evidence-gate-adapter",)),
    ("docs/format-spec/*", ("pqvcs-kernel",)),
    ("docs/m2/format.md", ("pqvcs-kernel", "pqvcs-kernel-store")),
    ("docs/m3/format.md", ("pqvcs-kernel",)),
    ("docs/m4/approved-wire-table.json", ("pqvcs-server-sim",)),
    ("docs/m4/operations-guide.md", ("pqvcs-server-hosted-lifecycle",)),
    ("docs/m4/standalone-format/*.json", ("pqvcs-server-sim",)),
    ("docs/m5/demo_contract.py", ("pqvcs-server-sim",)),
    ("docs/harness_common.py", ("pqvcs-server-sim",)),
    ("docs/m6/local_baseline.py", ("pqvcs-server-sim",)),
    ("docs/m7/candidate-wire-table.json", ("pqvcs-server-proofs",)),
    ("docs/m7/roster-transition-wire-table.json", ("pqvcs-server-proofs",)),
    ("docs/m7/wire-vectors/*", ("pqvcs-wire-proofs", "pqvcs-server-proofs-witness")),
    (
        "docs/m7/roster-transition-vectors/*",
        ("pqvcs-wire", "pqvcs-server-proofs-witness", "pqvcs-hosted-service"),
    ),
    ("docs/m9/schemas/*", ("pqvcs-cli",)),
)

# Files inside one crate that another crate's tests embed via include_str!. These
# scope the consumers in addition to the crate that owns the file.
CROSS_CRATE_VECTOR_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("crates/pqvcs-kernel/vectors/pack/*.txt", ("pqvcs-kernel-store",)),
    ("crates/pqvcs-kernel/vectors/objects/loose-framing.txt", ("pqvcs-kernel-store",)),
)

SINGLE_CRATE_FIXTURE_PATTERNS: tuple[tuple[str, str], ...] = tuple(
    (pat, crates[0]) for pat, crates in CRATE_FIXTURE_PATTERNS if len(crates) == 1
)


def _matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(path, pat) for pat in patterns)


def _match_fixture_crates(path: str) -> tuple[str, ...]:
    if _matches_any(path, CRATE_FIXTURE_EXCLUDE_PATTERNS):
        return ()
    for pat, crate_names in CRATE_FIXTURE_PATTERNS:
        if fnmatch.fnmatchcase(path, pat):
            return crate_names
    return ()


def _match_cross_crate_vector_consumers(path: str) -> tuple[str, ...]:
    for pat, crate_names in CROSS_CRATE_VECTOR_PATTERNS:
        if fnmatch.fnmatchcase(path, pat):
            return crate_names
    return ()


def _match_compile_embedded_fixture_crates(path: str) -> tuple[str, ...]:
    if _matches_any(path, CRATE_FIXTURE_EXCLUDE_PATTERNS):
        return ()
    for pat, crate_names in COMPILE_EMBEDDED_FIXTURE_PATTERNS:
        if fnmatch.fnmatchcase(path, pat):
            return crate_names
    return ()


def _is_compile_embedded_fixture(path: str) -> bool:
    return bool(_match_compile_embedded_fixture_crates(path))


def _match_single_crate_fixture(path: str) -> str | None:
    crates = _match_fixture_crates(path)
    return crates[0] if crates else None
