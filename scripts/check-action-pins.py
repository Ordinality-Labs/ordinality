#!/usr/bin/env python3
"""Verify that all external GitHub Actions in workflows and composite actions
are pinned to full 40-character commit SHAs.

Usage:
    python3 scripts/check-action-pins.py [path ...]

Defaults to scanning `.github/workflows` and `actions` relative to the
repository root. Allows local `./` action paths and `docker://` references
pinned by `@sha256:<64-hex>` digest.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ModuleNotFoundError:
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRS = (ROOT / ".github" / "workflows", ROOT / "actions")

PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$"
)
PINNED_DOCKER_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")


def iter_yaml_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            if path.suffix in (".yml", ".yaml"):
                files.append(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix in (".yml", ".yaml"):
                    files.append(child)
    return files


def scalar_mapping_items(node: Any) -> list[tuple[Any, Any]]:
    if not isinstance(node, yaml.MappingNode):
        return []
    return [
        (key_node, value_node)
        for key_node, value_node in node.value
        if isinstance(key_node, yaml.ScalarNode)
    ]


def uses_entry(key_node: Any, value_node: Any) -> tuple[int, str]:
    value = value_node.value if isinstance(value_node, yaml.ScalarNode) else ""
    return key_node.start_mark.line + 1, value


def iter_step_uses(steps_node: Any) -> list[tuple[int, str]]:
    uses: list[tuple[int, str]] = []
    if not isinstance(steps_node, yaml.SequenceNode):
        return uses
    for step_node in steps_node.value:
        for key_node, value_node in scalar_mapping_items(step_node):
            if key_node.value == "uses":
                uses.append(uses_entry(key_node, value_node))
    return uses


def iter_job_uses(job_node: Any) -> list[tuple[int, str]]:
    uses: list[tuple[int, str]] = []
    for key_node, value_node in scalar_mapping_items(job_node):
        if key_node.value == "uses":
            uses.append(uses_entry(key_node, value_node))
        elif key_node.value == "steps":
            uses.extend(iter_step_uses(value_node))
    return uses


def iter_uses_values(document: Any) -> list[tuple[int, str]]:
    uses: list[tuple[int, str]] = []
    for key_node, value_node in scalar_mapping_items(document):
        if key_node.value == "jobs" and isinstance(value_node, yaml.MappingNode):
            for _, job_node in scalar_mapping_items(value_node):
                uses.extend(iter_job_uses(job_node))
        elif key_node.value == "runs":
            for runs_key, runs_value in scalar_mapping_items(value_node):
                if runs_key.value == "steps":
                    uses.extend(iter_step_uses(runs_value))
    return uses


def invalid_yaml_error(rel: Path, exc: object) -> str:
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
    if mark is not None:
        return f"{rel}:{mark.line + 1}: invalid YAML: {problem}"
    return f"{rel}: invalid YAML: {problem}"


def check_file(path: Path) -> tuple[int, list[str]]:
    external_count = 0
    errors: list[str] = []

    try:
        rel = path.resolve().relative_to(ROOT)
    except ValueError:
        rel = path

    if yaml is None:
        return 0, [f"{rel}: PyYAML is required (install python3-yaml or PyYAML)"]

    try:
        documents = list(yaml.compose_all(path.read_text(encoding="utf-8")))
    except yaml.YAMLError as exc:
        return 0, [invalid_yaml_error(rel, exc)]

    for document in documents:
        if document is None:
            continue
        for lineno, uses_val in iter_uses_values(document):
            if not uses_val:
                errors.append(f"{rel}:{lineno}: empty uses: directive")
                continue

            if uses_val.startswith("./"):
                continue

            if uses_val.startswith("docker://"):
                if not PINNED_DOCKER_RE.match(uses_val):
                    errors.append(
                        f"{rel}:{lineno}: unpinned docker action '{uses_val}' "
                        "(must pin to @sha256:<64-hex>)"
                    )
                continue

            external_count += 1
            if not PINNED_ACTION_RE.match(uses_val):
                errors.append(
                    f"{rel}:{lineno}: unpinned external action '{uses_val}' "
                    "(must pin to a 40-character commit SHA)"
                )

    return external_count, errors


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv] if argv else list(DEFAULT_DIRS)
    files = iter_yaml_files(targets)

    total_external = 0
    all_errors: list[str] = []

    for path in files:
        count, errors = check_file(path)
        total_external += count
        all_errors.extend(errors)

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"Action pin check passed ({total_external} external uses directives "
        f"checked across {len(files)} YAML files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
