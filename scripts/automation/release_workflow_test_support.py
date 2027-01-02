"""Shared contract-test helpers for release.yml and preview-release.yml."""

from __future__ import annotations

import fnmatch
import re
import unittest
from pathlib import Path

try:
    from scripts.automation import ghcr_attestation_test_support as ghcr_support, release_guard_test_support as guard_support, vscode_publish_bundle_test_support as vscode_bundle_support
except ModuleNotFoundError:
    import ghcr_attestation_test_support as ghcr_support, release_guard_test_support as guard_support, vscode_publish_bundle_test_support as vscode_bundle_support


def extract_push_tag_filters(workflow_text: str) -> tuple[list[str], list[str]]:
    """Return ``(tags, tags_ignore)`` lists declared under ``on.push``."""
    push_match = re.search(
        r"^  push:\n(.*?)(?=^  [A-Za-z0-9_-]+:|^[A-Za-z0-9_-]+:|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if push_match is None:
        return [], []
    push_block = push_match.group(1)

    def _parse_list(key: str) -> list[str]:
        inline = re.search(
            rf"^    {re.escape(key)}:\s*\[([^\]]*)\]",
            push_block,
            flags=re.MULTILINE,
        )
        if inline:
            return [
                item.strip().strip("'\"")
                for item in inline.group(1).split(",")
                if item.strip()
            ]
        block = re.search(
            rf"^    {re.escape(key)}:\s*\n((?:      -\s*[^\n]+\n?)*)",
            push_block,
            flags=re.MULTILINE,
        )
        if not block:
            return []
        patterns: list[str] = []
        for raw_line in block.group(1).splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("- "):
                patterns.append(stripped[2:].split("#", 1)[0].strip().strip("'\""))
        return patterns

    return _parse_list("tags"), _parse_list("tags-ignore")


def matches_push_tag_filters(tag: str, tags: list[str], tags_ignore: list[str]) -> bool:
    """Evaluate GitHub Actions push tag filter matching for ``tag``."""
    if tags and tags_ignore:
        raise AssertionError("GitHub Actions forbids specifying both tags and tags-ignore under on.push")
    if tags:
        matched = False
        for pattern in tags:
            if pattern.startswith("!"):
                if fnmatch.fnmatchcase(tag, pattern[1:]):
                    matched = False
            elif fnmatch.fnmatchcase(tag, pattern):
                matched = True
        return matched
    if tags_ignore:
        ignored = False
        for pattern in tags_ignore:
            if pattern.startswith("!"):
                if fnmatch.fnmatchcase(tag, pattern[1:]):
                    ignored = False
            elif fnmatch.fnmatchcase(tag, pattern):
                ignored = True
        return not ignored
    return True


def extract_job_block(workflow_text: str, job_name: str) -> str:
    """Return the indented body of ``jobs.<job_name>``."""
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"missing job '{job_name}'")
    return match.group(1)


def extract_job_needs(job_body: str) -> list[str]:
    """Return the upstream job names declared under ``needs`` in a job body."""
    inline_list = re.search(
        r"^    needs:\s*\[([^\]]*)\]",
        job_body,
        flags=re.MULTILINE,
    )
    if inline_list:
        return [
            item.strip().strip("'\"")
            for item in inline_list.group(1).split(",")
            if item.strip()
        ]
    inline_scalar = re.search(
        r"^    needs:\s*([A-Za-z0-9_-]+)\s*(?:#.*)?$",
        job_body,
        flags=re.MULTILINE,
    )
    if inline_scalar:
        return [inline_scalar.group(1)]
    block = re.search(
        r"^    needs:\s*\n((?:      -\s*[^\n]+\n?)*)",
        job_body,
        flags=re.MULTILINE,
    )
    if block:
        items: list[str] = []
        for raw_line in block.group(1).splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("- "):
                items.append(stripped[2:].split("#", 1)[0].strip().strip("'\""))
        return items
    return []


def extract_job_permissions(job_body: str) -> set[str] | None:
    """Extract the permission lines declared inside a job body, or None if omitted."""
    match = re.search(
        r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
        job_body,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        return None
    return {
        line.split("#", 1)[0].strip()
        for line in match.group(1).splitlines()
        if line.split("#", 1)[0].strip()
    }


def extract_step_block(job_body: str, step_name: str) -> str:
    """Return the body of a named step inside a job."""
    match = re.search(
        rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
        job_body,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"missing step '{step_name}'")
    return match.group(1)


def assert_release_preview_tag_disjointness(
    test_case: unittest.TestCase,
    release_text: str,
    preview_text: str,
) -> None:
    """Assert release.yml and preview-release.yml push tag triggers are strictly disjoint."""
    rel_tags, rel_ignore = extract_push_tag_filters(release_text)
    prev_tags, prev_ignore = extract_push_tag_filters(preview_text)

    test_case.assertFalse(
        rel_tags and rel_ignore,
        "release.yml must not combine tags and tags-ignore under on.push",
    )
    test_case.assertIn("v*.*.*", rel_tags)
    test_case.assertIn("!v*-*", rel_tags)
    test_case.assertEqual(prev_tags, ["v0.1.0-preview.*"])
    test_case.assertEqual(prev_ignore, [])

    for stable_tag in ("v0.1.0", "v1.2.3"):
        test_case.assertTrue(
            matches_push_tag_filters(stable_tag, rel_tags, rel_ignore),
            f"release.yml must trigger on stable tag {stable_tag}",
        )
        test_case.assertFalse(
            matches_push_tag_filters(stable_tag, prev_tags, prev_ignore),
            f"preview-release.yml must not trigger on stable tag {stable_tag}",
        )

    for preview_tag in ("v0.1.0-preview.1", "v0.1.0-preview.2"):
        test_case.assertFalse(
            matches_push_tag_filters(preview_tag, rel_tags, rel_ignore),
            f"release.yml must not trigger on preview tag {preview_tag}",
        )
        test_case.assertTrue(
            matches_push_tag_filters(preview_tag, prev_tags, prev_ignore),
            f"preview-release.yml must trigger on preview tag {preview_tag}",
        )

    for prerelease_tag in ("v0.1.0-rc.1", "v0.1.0-alpha.1", "v0.2.0-beta.3"):
        test_case.assertFalse(
            matches_push_tag_filters(prerelease_tag, rel_tags, rel_ignore),
            f"release.yml must not trigger on pushed prerelease tag {prerelease_tag}",
        )
        test_case.assertFalse(
            matches_push_tag_filters(prerelease_tag, prev_tags, prev_ignore),
            f"preview-release.yml must not trigger on non-preview prerelease tag {prerelease_tag}",
        )


def _assert_appliance_buildx_steps(
    test_case: unittest.TestCase,
    job_body: str,
    build_step_name: str,
    smoke_step_name: str,
    secondary_tag: str,
) -> None:
    setup_step = extract_step_block(job_body, "Set up Docker Buildx")
    test_case.assertIn("uses: docker/setup-buildx-action@", setup_step)
    build_step = extract_step_block(job_body, build_step_name)
    for expected in (
        "uses: docker/build-push-action@",
        "context: .",
        "file: deploy/appliance/Dockerfile",
        "load: true",
        "ghcr.io/ordinality-labs/ordinality-appliance:${{ needs.resolve.outputs.tag }}",
        f"ghcr.io/ordinality-labs/ordinality-appliance:{secondary_tag}",
        "org.opencontainers.image.revision=${{ github.sha }}",
        "org.opencontainers.image.version=${{ needs.resolve.outputs.tag }}",
    ):
        test_case.assertIn(expected, build_step)
    test_case.assertNotIn("cache-from:", build_step)
    test_case.assertNotIn("cache-to:", build_step)
    test_case.assertNotIn("needs.resolve.outputs.publish == 'true'", build_step)
    smoke_step = extract_step_block(job_body, smoke_step_name)
    test_case.assertIn("TAG: ${{ needs.resolve.outputs.tag }}", smoke_step)
    test_case.assertIn("docker run --rm --entrypoint /usr/local/bin/pqvcs-appliance", smoke_step)
    test_case.assertNotIn("needs.resolve.outputs.publish == 'true'", smoke_step)


def assert_release_workflow_publish_isolation(
    test_case: unittest.TestCase,
    release_text: str,
) -> None:
    """Assert release.yml splits read-only dry-run packaging from write-scoped publishing."""
    resolve_body, build_body = extract_job_block(release_text, "resolve"), extract_job_block(release_text, "build")
    build_windows_body = extract_job_block(release_text, "build_windows")
    verify_repro_body = extract_job_block(release_text, "verify_repro")
    build_vscode_body = extract_job_block(release_text, "build_vscode")
    package_body = extract_job_block(release_text, "package")
    publish_body = extract_job_block(release_text, "publish")

    for name, body in (
        ("resolve", resolve_body), ("build", build_body), ("build_windows", build_windows_body),
        ("verify_repro", verify_repro_body), ("build_vscode", build_vscode_body), ("package", package_body),
    ):
        perms = extract_job_permissions(body)
        test_case.assertEqual(
            perms,
            {"contents: read"},
            f"{name} job must be read-only (contents: read)",
        )
        test_case.assertNotIn(": write", body, f"{name} job must not request write permissions")

    test_case.assertIn("is_prerelease:", resolve_body)
    for body in (build_body, build_windows_body, build_vscode_body):
        test_case.assertIn("needs: [resolve]", body)
    test_case.assertIn("needs: [build, build_windows]", verify_repro_body)
    test_case.assertIn("needs: [resolve, build, build_windows, verify_repro, build_vscode]", package_body)
    test_case.assertIn("render-homebrew-formula.py", package_body)
    test_case.assertIn("ruby -c dist/ordinality.rb", package_body)
    test_case.assertIn("name: release-dist-bundle", package_body)
    test_case.assertNotIn("actions/attest-build-provenance@", package_body)
    test_case.assertNotIn("gh release", package_body)
    test_case.assertNotIn("HOMEBREW_TAP_TOKEN", package_body)

    test_case.assertIn("needs: [package]", publish_body)
    test_case.assertRegex(
        publish_body,
        r"(?m)^    if: needs\.package\.outputs\.publish == 'true'$",
        "publish job must declare job-level if: needs.package.outputs.publish == 'true'",
    )
    test_case.assertEqual(
        extract_job_permissions(publish_body),
        {"contents: write", "id-token: write", "attestations: write"},
    )

    attest_step = extract_step_block(publish_body, "Attest build provenance")
    test_case.assertIn("if: needs.package.outputs.publish == 'true'", attest_step)
    test_case.assertIn("actions/attest-build-provenance@", attest_step)
    test_case.assertIn("subject-checksums: dist/SHA256SUMS", attest_step)

    brew_step = extract_step_block(publish_body, "Update Homebrew tap repository")
    test_case.assertRegex(
        brew_step,
        r"(?m)^        if: needs\.package\.outputs\.publish == 'true' && needs\.package\.outputs\.is_prerelease != 'true'$",
        "Update Homebrew tap repository must not gate if: on step-local env.HOMEBREW_TAP_TOKEN",
    )
    test_case.assertRegex(
        brew_step,
        r'if \[\[ -z "\$\{HOMEBREW_TAP_TOKEN:-\}" \]\]; then[\s\S]*?exit 0',
        "Update Homebrew tap repository must skip cleanly in bash when HOMEBREW_TAP_TOKEN is empty",
    )
    test_case.assertIn(
        'git clone --depth 1 "https://github.com/${HOMEBREW_TAP_REPO}.git" "$tap_dir"',
        brew_step,
    )
    test_case.assertNotIn("${HOMEBREW_TAP_TOKEN}@", brew_step)
    test_case.assertNotIn("x-access-token:${HOMEBREW_TAP_TOKEN}", brew_step)
    test_case.assertIn("GIT_ASKPASS", brew_step)
    test_case.assertIn("GIT_TERMINAL_PROMPT=0", brew_step)
    test_case.assertIn("trap ", brew_step)
    test_case.assertEqual(
        find_step_local_env_in_if_violations(release_text),
        [],
        "release.yml must not reference step-local env vars inside step if: expressions",
    )

    build_appliance_body = extract_job_block(release_text, "build_appliance_image")
    test_case.assertIn("needs: [resolve, package]", build_appliance_body)
    test_case.assertEqual(
        extract_job_permissions(build_appliance_body),
        {"contents: read"},
        "build_appliance_image job must be read-only (contents: read)",
    )
    test_case.assertNotIn(": write", build_appliance_body, "build_appliance_image must not request write permissions")
    test_case.assertNotIn("Resolve appliance image metadata", build_appliance_body)
    test_case.assertNotIn("steps.meta.outputs", build_appliance_body)
    test_case.assertNotIn("docker push", build_appliance_body)
    test_case.assertNotIn("actions/attest-build-provenance@", build_appliance_body)

    _assert_appliance_buildx_steps(
        test_case,
        build_appliance_body,
        "Build self-hosted appliance image",
        "Smoke-test self-hosted appliance image",
        "latest",
    )

    appliance_export_step = extract_step_block(build_appliance_body, "Export appliance image archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", appliance_export_step)
    test_case.assertIn("docker save", appliance_export_step)

    appliance_upload_step = extract_step_block(build_appliance_body, "Upload appliance image archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", appliance_upload_step)
    test_case.assertIn("name: release-appliance-image", appliance_upload_step)

    appliance_body = extract_job_block(release_text, "publish_appliance_image")
    test_case.assertEqual(
        extract_job_needs(appliance_body),
        ["resolve", "package", "publish", "build_appliance_image"],
    )
    test_case.assertRegex(
        appliance_body,
        r"(?m)^    if: needs\.resolve\.outputs\.publish == 'true'$",
        "publish_appliance_image must enforce job-level if: needs.resolve.outputs.publish == 'true'",
    )
    test_case.assertEqual(
        extract_job_permissions(appliance_body),
        {"contents: read", "packages: write", "id-token: write", "attestations: write"},
    )
    test_case.assertNotIn("docker build", appliance_body)

    appliance_download_step = extract_step_block(appliance_body, "Download appliance image archive")
    test_case.assertIn("name: release-appliance-image", appliance_download_step)

    ghcr_support.assert_ghcr_publish_job_uses_shared_action(
        test_case, appliance_body, step_name="Push and attest appliance image to GHCR",
        archive_path="${{ runner.temp }}/container-archive/ordinality-appliance-image.tar.gz",
        image="ghcr.io/ordinality-labs/ordinality-appliance",
        secondary_tag="${{ needs.resolve.outputs.is_prerelease != 'true' && 'latest' || '' }}",
    )
    ghcr_support.assert_push_and_attest_ghcr_action_contract(test_case); vscode_bundle_support.assert_release_vscode_publish_verifies_bundle(test_case, release_text, extract_job_block, extract_job_needs, extract_job_permissions, extract_step_block); guard_support.assert_release_dispatch_ref_and_tag_guards(test_case, release_text, extract_job_block, extract_step_block)


_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?[0-9]*$")
_MAPPING_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(.*)$")
_ENV_REF_DOT_RE = re.compile(r"\benv\.([A-Za-z_][A-Za-z0-9_]*)\b")
_ENV_REF_INDEX_RE = re.compile(r"""\benv\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\]""")


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _is_blank_or_comment(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def _is_block_scalar_header(raw_value: str) -> bool:
    value = raw_value.split("#", 1)[0].strip()
    return bool(_BLOCK_SCALAR_RE.fullmatch(value))


def _skip_indented_block(lines: list[str], start_idx: int, parent_indent: int) -> int:
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        if _is_blank_or_comment(line):
            idx += 1
            continue
        if _line_indent(line) <= parent_indent:
            break
        idx += 1
    return idx


def _parse_env_mapping(lines: list[str], start_idx: int, env_indent: int) -> tuple[set[str], int]:
    keys: set[str] = set()
    idx = start_idx
    entry_indent: int | None = None
    while idx < len(lines):
        line = lines[idx]
        if _is_blank_or_comment(line):
            idx += 1
            continue
        indent = _line_indent(line)
        if indent <= env_indent:
            break
        if entry_indent is None:
            entry_indent = indent
        if indent == entry_indent:
            match = _MAPPING_KEY_RE.match(line.lstrip(" "))
            if match:
                keys.add(match.group(1))
                if _is_block_scalar_header(match.group(2)):
                    idx = _skip_indented_block(lines, idx + 1, indent)
                    continue
        idx += 1
    return keys, idx


def _collect_if_expression(lines: list[str], raw_value: str, start_idx: int, key_indent: int) -> tuple[str, int]:
    parts: list[str] = []
    if not _is_block_scalar_header(raw_value):
        parts.append(raw_value.strip())
    idx = start_idx
    while idx < len(lines):
        line = lines[idx]
        if _is_blank_or_comment(line):
            idx += 1
            continue
        if _line_indent(line) <= key_indent:
            break
        parts.append(line.strip())
        idx += 1
    return " ".join(part for part in parts if part), idx


def _parse_steps_block(
    lines: list[str],
    start_idx: int,
    steps_indent: int,
) -> tuple[list[tuple[str, str, set[str]]], int]:
    steps: list[tuple[str, str, set[str]]] = []
    idx = start_idx
    dash_indent: int | None = None
    step_index = 0

    while idx < len(lines):
        line = lines[idx]
        if _is_blank_or_comment(line):
            idx += 1
            continue
        indent = _line_indent(line)
        if indent <= steps_indent:
            break
        stripped = line.lstrip(" ")
        if not stripped.startswith("- ") and stripped != "-":
            idx += 1
            continue
        if dash_indent is None:
            dash_indent = indent
        if indent != dash_indent:
            idx += 1
            continue

        step_index += 1
        step_name = f"step #{step_index}"
        step_if = ""
        step_env: set[str] = set()

        first_body = stripped[2:].lstrip(" ") if stripped.startswith("- ") else ""
        first_key_indent = indent + 2
        idx += 1

        if first_body:
            first_match = _MAPPING_KEY_RE.match(first_body)
            if first_match:
                key, raw_val = first_match.group(1), first_match.group(2)
                if key == "name":
                    step_name = raw_val.strip().strip("'\"") or step_name
                elif key == "if":
                    step_if, idx = _collect_if_expression(lines, raw_val, idx, first_key_indent)
                elif key == "env":
                    step_env, idx = _parse_env_mapping(lines, idx, first_key_indent)
                elif _is_block_scalar_header(raw_val):
                    idx = _skip_indented_block(lines, idx, first_key_indent)

        while idx < len(lines):
            sub_line = lines[idx]
            if _is_blank_or_comment(sub_line):
                idx += 1
                continue
            sub_indent = _line_indent(sub_line)
            if sub_indent <= dash_indent:
                break
            sub_match = _MAPPING_KEY_RE.match(sub_line.lstrip(" "))
            if sub_match and sub_indent == first_key_indent:
                key, raw_val = sub_match.group(1), sub_match.group(2)
                if key == "name":
                    step_name = raw_val.strip().strip("'\"") or step_name
                    idx += 1
                elif key == "if":
                    step_if, idx = _collect_if_expression(lines, raw_val, idx + 1, sub_indent)
                elif key == "env":
                    parsed_env, idx = _parse_env_mapping(lines, idx + 1, sub_indent)
                    step_env |= parsed_env
                elif _is_block_scalar_header(raw_val):
                    idx = _skip_indented_block(lines, idx + 1, sub_indent)
                else:
                    idx += 1
            else:
                idx += 1

        steps.append((step_name, step_if, step_env))

    return steps, idx


def find_step_local_env_in_if_violations(workflow_text: str) -> list[str]:
    """Return violations where a step ``if:`` references an ``env.<NAME>`` defined only in that step."""
    lines = workflow_text.splitlines()
    workflow_env: set[str] = set()
    parsed_jobs: list[tuple[str, set[str], list[tuple[str, str, set[str]]]]] = []

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if _is_blank_or_comment(line):
            idx += 1
            continue
        indent = _line_indent(line)
        if indent != 0:
            idx += 1
            continue
        match = _MAPPING_KEY_RE.match(line)
        if not match:
            idx += 1
            continue
        top_key, raw_val = match.group(1), match.group(2)
        if top_key == "env":
            parsed_env, idx = _parse_env_mapping(lines, idx + 1, 0)
            workflow_env |= parsed_env
        elif top_key == "jobs":
            idx += 1
            job_indent: int | None = None
            while idx < len(lines):
                jline = lines[idx]
                if _is_blank_or_comment(jline):
                    idx += 1
                    continue
                jindent = _line_indent(jline)
                if jindent == 0:
                    break
                if job_indent is None:
                    job_indent = jindent
                if jindent != job_indent:
                    idx += 1
                    continue
                jmatch = _MAPPING_KEY_RE.match(jline.lstrip(" "))
                if not jmatch:
                    idx += 1
                    continue
                job_id = jmatch.group(1)
                job_env: set[str] = set()
                job_steps: list[tuple[str, str, set[str]]] = []
                idx += 1
                job_key_indent: int | None = None
                while idx < len(lines):
                    kline = lines[idx]
                    if _is_blank_or_comment(kline):
                        idx += 1
                        continue
                    kindent = _line_indent(kline)
                    if kindent <= job_indent:
                        break
                    if job_key_indent is None:
                        job_key_indent = kindent
                    if kindent != job_key_indent:
                        idx += 1
                        continue
                    kmatch = _MAPPING_KEY_RE.match(kline.lstrip(" "))
                    if not kmatch:
                        idx += 1
                        continue
                    jkey, jval = kmatch.group(1), kmatch.group(2)
                    if jkey == "env":
                        parsed_env, idx = _parse_env_mapping(lines, idx + 1, kindent)
                        job_env |= parsed_env
                    elif jkey == "steps":
                        parsed_steps, idx = _parse_steps_block(lines, idx + 1, kindent)
                        job_steps.extend(parsed_steps)
                    elif _is_block_scalar_header(jval):
                        idx = _skip_indented_block(lines, idx + 1, kindent)
                    else:
                        idx += 1
                parsed_jobs.append((job_id, job_env, job_steps))
        elif _is_block_scalar_header(raw_val):
            idx = _skip_indented_block(lines, idx + 1, 0)
        else:
            idx += 1

    violations: list[str] = []
    for job_id, job_env, steps in parsed_jobs:
        available_env = workflow_env | job_env
        for step_name, step_if, step_env in steps:
            if not step_if or not step_env:
                continue
            referenced = set(_ENV_REF_DOT_RE.findall(step_if)) | set(_ENV_REF_INDEX_RE.findall(step_if))
            for var_name in sorted(referenced):
                if var_name in step_env and var_name not in available_env:
                    violations.append(
                        f"job '{job_id}' step '{step_name}' references step-local env.{var_name} in if:"
                    )
    return violations


def assert_workflows_have_no_step_local_env_in_if(
    test_case: unittest.TestCase,
    workflows_dir: Path,
) -> None:
    """Assert no workflow in ``workflows_dir`` checks a step-local ``env.<NAME>`` in step ``if:``."""
    workflow_files = sorted(
        path for path in workflows_dir.iterdir() if path.is_file() and path.suffix in {".yml", ".yaml"}
    )
    test_case.assertTrue(workflow_files, f"no workflow files found under {workflows_dir}")
    all_violations: list[str] = []
    for wf_path in workflow_files:
        for violation in find_step_local_env_in_if_violations(wf_path.read_text(encoding="utf-8")):
            all_violations.append(f"{wf_path.name}: {violation}")
    test_case.assertEqual(
        all_violations,
        [],
        "Workflow step if: expressions must not reference step-local env variables:\n"
        + "\n".join(all_violations),
    )


def assert_preview_workflow_publish_isolation(
    test_case: unittest.TestCase,
    preview_text: str,
) -> None:
    """Assert preview-release.yml splits read-only packaging/builds from gated publish jobs."""
    package_release_body = extract_job_block(preview_text, "package_release")
    test_case.assertEqual(
        extract_job_permissions(package_release_body),
        {"contents: read"},
        "package_release job must be read-only (contents: read)",
    )
    test_case.assertNotIn(": write", package_release_body, "package_release must not request write permissions")
    test_case.assertIn("repro-sha256sums-${target}.txt", package_release_body)
    test_case.assertIn("SHA256SUMS", package_release_body)
    test_case.assertIn("release-notes.md", package_release_body)
    test_case.assertIn("name: preview-release-bundle", package_release_body)
    test_case.assertIn("name: preview-release-notes", package_release_body)
    test_case.assertNotIn("actions/attest-build-provenance@", package_release_body)
    test_case.assertNotIn("gh release", package_release_body)

    publish_release_body = extract_job_block(preview_text, "publish_release")
    test_case.assertEqual(
        extract_job_needs(publish_release_body),
        ["resolve", "package_release"],
    )
    test_case.assertRegex(
        publish_release_body,
        r"(?m)^    if: needs\.resolve\.outputs\.publish == 'true'$",
        "publish_release must declare job-level if: needs.resolve.outputs.publish == 'true'",
    )
    test_case.assertEqual(
        extract_job_permissions(publish_release_body),
        {"contents: write", "id-token: write", "attestations: write"},
    )
    test_case.assertIn("name: preview-release-bundle", publish_release_body)
    test_case.assertIn("name: preview-release-notes", publish_release_body)
    attest_step = extract_step_block(publish_release_body, "Attest build provenance for SHA256SUMS")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", attest_step)
    test_case.assertIn("actions/attest-build-provenance@", attest_step)

    gh_release_step = extract_step_block(publish_release_body, "Publish GitHub Prerelease")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", gh_release_step)
    test_case.assertIn("--prerelease", gh_release_step)

    build_container_body = extract_job_block(preview_text, "build_container")
    test_case.assertEqual(
        extract_job_needs(build_container_body),
        ["resolve", "package_release"],
    )
    test_case.assertEqual(
        extract_job_permissions(build_container_body),
        {"contents: read"},
        "build_container job must be read-only (contents: read)",
    )
    test_case.assertNotIn(": write", build_container_body, "build_container must not request write permissions")
    test_case.assertNotIn("docker push", build_container_body)
    test_case.assertNotIn("actions/attest-build-provenance@", build_container_body)
    export_container_step = extract_step_block(build_container_body, "Export evaluation container archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", export_container_step)
    test_case.assertIn("docker save", export_container_step)
    upload_container_step = extract_step_block(build_container_body, "Upload evaluation container archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", upload_container_step)
    test_case.assertIn("name: preview-evaluation-container-image", upload_container_step)

    container_body = extract_job_block(preview_text, "publish_container")
    container_needs = extract_job_needs(container_body)
    for dep in ("resolve", "publish_release", "build_container"):
        test_case.assertIn(dep, container_needs, f"publish_container must depend on {dep}")
    test_case.assertRegex(
        container_body,
        r"(?m)^    if: needs\.resolve\.outputs\.publish == 'true'$",
        "publish_container must declare job-level if: needs.resolve.outputs.publish == 'true'",
    )
    test_case.assertEqual(
        extract_job_permissions(container_body),
        {"contents: read", "packages: write", "id-token: write", "attestations: write"},
    )
    test_case.assertNotIn("docker build", container_body)
    ghcr_support.assert_ghcr_publish_job_uses_shared_action(
        test_case, container_body, step_name="Push and attest evaluation container image to GHCR",
        archive_path="${{ runner.temp }}/container-archive/ordinality-image.tar.gz",
        image="ghcr.io/ordinality-labs/ordinality",
        secondary_tag="preview",
    )

    build_appliance_body = extract_job_block(preview_text, "build_appliance_container")
    test_case.assertEqual(
        extract_job_needs(build_appliance_body),
        ["resolve", "package_release"],
    )
    test_case.assertEqual(
        extract_job_permissions(build_appliance_body),
        {"contents: read"},
        "build_appliance_container job must be read-only (contents: read)",
    )
    test_case.assertNotIn(": write", build_appliance_body, "build_appliance_container must not request write permissions")
    test_case.assertNotIn("docker push", build_appliance_body)
    test_case.assertNotIn("actions/attest-build-provenance@", build_appliance_body)
    _assert_appliance_buildx_steps(
        test_case,
        build_appliance_body,
        "Build appliance container",
        "Smoke-test appliance container",
        "preview",
    )
    export_appliance_step = extract_step_block(build_appliance_body, "Export appliance container archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", export_appliance_step)
    test_case.assertIn("docker save", export_appliance_step)
    upload_appliance_step = extract_step_block(build_appliance_body, "Upload appliance container archive")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", upload_appliance_step)
    test_case.assertIn("name: preview-appliance-container-image", upload_appliance_step)

    appliance_body = extract_job_block(preview_text, "publish_appliance_container")
    appliance_needs = extract_job_needs(appliance_body)
    test_case.assertIn("resolve", appliance_needs, "publish_appliance_container must depend on resolve")
    test_case.assertIn(
        "publish_release",
        appliance_needs,
        "publish_appliance_container must depend on publish_release",
    )
    test_case.assertIn(
        "build_appliance_container",
        appliance_needs,
        "publish_appliance_container must depend on build_appliance_container",
    )
    test_case.assertRegex(
        appliance_body,
        r"(?m)^    if: needs\.resolve\.outputs\.publish == 'true'$",
        "publish_appliance_container must declare job-level if: needs.resolve.outputs.publish == 'true'",
    )
    test_case.assertEqual(
        extract_job_permissions(appliance_body),
        {"contents: read", "packages: write", "id-token: write", "attestations: write"},
    )
    test_case.assertNotIn("docker build", appliance_body)
    ghcr_support.assert_ghcr_publish_job_uses_shared_action(
        test_case, appliance_body, step_name="Push and attest appliance container image to GHCR",
        archive_path="${{ runner.temp }}/container-archive/ordinality-appliance-image.tar.gz",
        image="ghcr.io/ordinality-labs/ordinality-appliance",
        secondary_tag="preview",
    )
    ghcr_support.assert_push_and_attest_ghcr_action_contract(test_case); vscode_bundle_support.assert_preview_vscode_publish_verifies_bundle(test_case, preview_text, extract_job_block, extract_job_needs, extract_job_permissions, extract_step_block); guard_support.assert_preview_dispatch_ref_guard(test_case, preview_text, extract_job_block, extract_step_block)

    test_case.assertNotIn("HOMEBREW_TAP_TOKEN", preview_text)
    test_case.assertNotIn("homebrew-tap", preview_text)


def assert_release_contract_guards_catch_regressions(
    test_case: unittest.TestCase,
    release_text: str,
    preview_text: str,
) -> None:
    """Verify contract helpers fail when trigger isolation or publish guards regress."""
    with test_case.assertRaises(AssertionError):
        assert_release_preview_tag_disjointness(
            test_case,
            release_text.replace("      - '!v*-*'\n", ""),
            preview_text,
        )

    with test_case.assertRaises(AssertionError):
        assert_release_preview_tag_disjointness(
            test_case,
            release_text.replace("      - '!v*-*'\n", "    tags-ignore:\n      - 'v*-*'\n"),
            preview_text,
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace("      contents: read\n    outputs:\n      tag: ${{ needs.resolve.outputs.tag }}", "      contents: write\n    outputs:\n      tag: ${{ needs.resolve.outputs.tag }}"),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace("    if: needs.package.outputs.publish == 'true'\n", "", 1),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "      - name: Attest build provenance\n        if: needs.package.outputs.publish == 'true'\n",
                "      - name: Attest build provenance\n",
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                " && needs.package.outputs.is_prerelease != 'true'",
                "",
            ),
        )

    regressed_step_env_if = release_text.replace(
        "if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true'\n",
        "if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true' && env.HOMEBREW_TAP_TOKEN != ''\n",
    )
    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(test_case, regressed_step_env_if)
    test_case.assertTrue(
        find_step_local_env_in_if_violations(regressed_step_env_if),
        "step-local env guard must reject env.HOMEBREW_TAP_TOKEN in step if:",
    )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                'git clone --depth 1 "https://github.com/${HOMEBREW_TAP_REPO}.git" "$tap_dir"',
                'git clone --depth 1 "https://x-access-token:${HOMEBREW_TAP_TOKEN}@github.com/${HOMEBREW_TAP_REPO}.git" "$tap_dir"',
            ),
        )

    synthetic_bad = (
        "name: Synthetic\n"
        "jobs:\n"
        "  demo:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Bad step\n"
        "        env:\n"
        "          SECRET_TOKEN: ${{ secrets.SECRET_TOKEN }}\n"
        "        if: env.SECRET_TOKEN != ''\n"
        "        run: echo ok\n"
    )
    test_case.assertEqual(
        find_step_local_env_in_if_violations(synthetic_bad),
        ["job 'demo' step 'Bad step' references step-local env.SECRET_TOKEN in if:"],
    )

    synthetic_ok = (
        "name: Synthetic\n"
        "env:\n"
        "  WF_VAR: '1'\n"
        "jobs:\n"
        "  demo:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      JOB_VAR: '1'\n"
        "    steps:\n"
        "      - name: Good step\n"
        "        if: env.WF_VAR == '1' && env.JOB_VAR == '1'\n"
        "        env:\n"
        "          JOB_VAR: '2'\n"
        "        run: echo ok\n"
    )
    test_case.assertEqual(find_step_local_env_in_if_violations(synthetic_ok), [])

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "    needs: [resolve, package, publish, build_appliance_image]\n",
                "    needs: publish\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "  publish_appliance_image:\n    name: publish and attest self-hosted appliance image\n    needs: [resolve, package, publish, build_appliance_image]\n    if: needs.resolve.outputs.publish == 'true'\n",
                "  publish_appliance_image:\n    name: publish and attest self-hosted appliance image\n    needs: [resolve, package, publish, build_appliance_image]\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "            ghcr.io/ordinality-labs/ordinality-appliance:${{ needs.resolve.outputs.tag }}\n",
                "            ghcr.io/ordinality-labs/ordinality-appliance:${{ steps.meta.outputs.tag }}\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "      - name: Push and attest appliance image to GHCR\n        if: needs.resolve.outputs.publish == 'true'\n",
                "      - name: Push and attest appliance image to GHCR\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "        uses: ./actions/push-and-attest-ghcr\n",
                "        if: steps.push.outputs.digest != ''\n        uses: ./actions/push-and-attest-ghcr\n",
                1,
            ),
        )

    mutated_preview_release_if = preview_text.replace(
        "  publish_release:\n    name: attest and publish preview prerelease\n    needs: [resolve, package_release]\n    if: needs.resolve.outputs.publish == 'true'\n",
        "  publish_release:\n    name: attest and publish preview prerelease\n    needs: [resolve, package_release]\n",
        1,
    )
    test_case.assertNotEqual(mutated_preview_release_if, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_preview_release_if)

    mutated_container_needs = preview_text.replace(
        "  publish_container:\n    name: publish and attest GHCR evaluation container\n    needs: [resolve, publish_release, build_container]\n",
        "  publish_container:\n    name: publish and attest GHCR evaluation container\n    needs: [resolve]\n",
        1,
    )
    test_case.assertNotEqual(mutated_container_needs, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_container_needs)

    mutated_appliance_needs = preview_text.replace(
        "  publish_appliance_container:\n    name: publish and attest GHCR self-hosted appliance container\n    needs: [resolve, publish_release, build_appliance_container]\n",
        "  publish_appliance_container:\n    name: publish and attest GHCR self-hosted appliance container\n    needs: [resolve]\n",
        1,
    )
    test_case.assertNotEqual(mutated_appliance_needs, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_appliance_needs)

    mutated_appliance_push = preview_text.replace(
        "      - name: Push and attest appliance container image to GHCR\n        if: needs.resolve.outputs.publish == 'true'\n",
        "      - name: Push and attest appliance container image to GHCR\n",
        1,
    )
    test_case.assertNotEqual(mutated_appliance_push, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_appliance_push)
    ghcr_support.assert_push_and_attest_ghcr_regressions(test_case)
    vscode_bundle_support.assert_vscode_publish_bundle_regressions(test_case, release_text, preview_text, assert_release_fn=assert_release_workflow_publish_isolation, assert_preview_fn=assert_preview_workflow_publish_isolation)
    guard_support.assert_release_and_preview_guard_regressions(test_case, release_text, preview_text, assert_release_fn=assert_release_workflow_publish_isolation, assert_preview_fn=assert_preview_workflow_publish_isolation)

