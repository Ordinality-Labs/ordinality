"""YAML parsing helpers shared by scripts/automation/test_required_checks.py."""

from __future__ import annotations

import re

try:
    from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, strip_yaml_scalar


def extract_mergify_conditions(text: str, section_name: str) -> list[str]:
    lines = text.splitlines()
    pattern = re.compile(rf"^(?P<indent>\s*){re.escape(section_name)}:\s*(?:#.*)?$")
    for idx, line in enumerate(lines):
        match = pattern.match(line)
        if not match:
            continue
        header_indent = len(match.group("indent"))
        block = extract_indented_block(lines, idx, header_indent)
        items: list[str] = []
        for item_line in block:
            stripped = item_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- "):
                items.append(strip_yaml_scalar(stripped[2:]))
        return items
    raise AssertionError(f"missing {section_name} section in .mergify.yml")


def extract_mergify_check_names(conditions: list[str]) -> list[str]:
    names: list[str] = []
    for cond in conditions:
        match = re.match(r"^check-success\s*=\s*(.+)$", cond)
        if match:
            names.append(match.group(1).strip())
    return names


def extract_workflow_job_ids(text: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(r"^  (?P<job_id>[A-Za-z0-9_-]+):\s*(?:#.*)?$")
    job_ids: list[str] = []
    for line in jobs_block:
        match = job_pattern.match(line)
        if match:
            job_ids.append(match.group("job_id"))
    return job_ids


def extract_workflow_job_block(text: str, job_id: str) -> list[str]:
    lines = text.splitlines()
    jobs_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_idx = idx
            break
    if jobs_idx is None:
        raise AssertionError("missing top-level jobs: section in workflow")

    jobs_block = extract_indented_block(lines, jobs_idx, 0)
    job_pattern = re.compile(rf"^(?P<indent> +){re.escape(job_id)}:\s*(?:#.*)?$")
    for idx, line in enumerate(jobs_block):
        match = job_pattern.match(line)
        if not match:
            continue
        indent = len(match.group("indent"))
        if indent != 2:
            continue
        return extract_indented_block(jobs_block, idx, indent)
    raise AssertionError(f"missing job {job_id!r} in workflow")


def extract_job_property(job_block: list[str], key: str) -> str | None:
    pattern = re.compile(rf"^    {re.escape(key)}:\s*(?P<value>.+?)\s*$")
    for line in job_block:
        match = pattern.match(line)
        if match:
            return strip_yaml_scalar(match.group("value"))
    return None


def extract_trigger_block(text: str, trigger_name: str) -> list[str]:
    lines = text.splitlines()
    on_idx = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_idx = idx
            break
    if on_idx is None:
        raise AssertionError("missing top-level on: section in workflow")

    on_block = extract_indented_block(lines, on_idx, 0)
    trigger_pattern = re.compile(
        rf"^(?P<indent> +){re.escape(trigger_name)}:\s*(?:#.*)?$"
    )
    for idx, line in enumerate(on_block):
        match = trigger_pattern.match(line)
        if not match:
            continue
        return extract_indented_block(on_block, idx, len(match.group("indent")))
    raise AssertionError(f"missing {trigger_name} trigger under on:")


def extract_pull_request_trigger_block(text: str) -> list[str]:
    return extract_trigger_block(text, "pull_request")


def extract_trigger_paths(trigger_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            paths_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            paths: list[str] = []
            for item_line in paths_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    paths.append(strip_yaml_scalar(stripped[2:]))
            return paths
    return []


def extract_trigger_branches(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            branches_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            branches: list[str] = []
            for item_line in branches_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    branches.append(strip_yaml_scalar(stripped[2:]))
            return branches
    return []


def extract_trigger_types(pr_block: list[str]) -> list[str]:
    inline_re = re.compile(r"^\s+types:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(r"^(?P<indent>\s+)types:\s*(?:#.*)?$")
    for idx, line in enumerate(pr_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            types_block = extract_indented_block(
                pr_block, idx, len(block_match.group("indent"))
            )
            types: list[str] = []
            for item_line in types_block:
                stripped = item_line.strip()
                if stripped.startswith("- "):
                    types.append(strip_yaml_scalar(stripped[2:]))
            return types
    return []


def has_path_filters(pr_block: list[str]) -> bool:
    for line in pr_block:
        if re.match(r"^\s+paths(?:-ignore)?:\s*", line):
            return True
    return False
