"""Shared contract-test helpers for release.yml and preview-release.yml."""

from __future__ import annotations

import fnmatch
import re
import unittest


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


def assert_consolidated_release_tag_triggers(
    test_case: unittest.TestCase,
    release_text: str,
) -> None:
    """Assert consolidated release.yml handles both stable and preview semver tags."""
    rel_tags, rel_ignore = extract_push_tag_filters(release_text)

    test_case.assertFalse(
        rel_tags and rel_ignore,
        "release.yml must not combine tags and tags-ignore under on.push",
    )
    test_case.assertEqual(rel_tags, ["v*.*.*"])
    test_case.assertEqual(rel_ignore, [])

    for tag in ("v0.1.0", "v1.2.3", "v0.1.0-preview.1", "v0.1.0-preview.2", "v0.1.0-rc.1"):
        test_case.assertTrue(
            matches_push_tag_filters(tag, rel_tags, rel_ignore),
            f"consolidated release.yml must trigger on tag {tag}",
        )


def assert_release_workflow_publish_isolation(
    test_case: unittest.TestCase,
    release_text: str,
) -> None:
    """Assert release.yml splits read-only dry-run packaging from write-scoped publishing."""
    resolve_body = extract_job_block(release_text, "resolve")
    build_body = extract_job_block(release_text, "build")
    repro_body = extract_job_block(release_text, "build_windows_repro")
    verify_repro_body = extract_job_block(release_text, "verify_windows_repro")
    package_body = extract_job_block(release_text, "package")
    publish_body = extract_job_block(release_text, "publish")
    container_body = extract_job_block(release_text, "publish_container")

    for name, body in (
        ("resolve", resolve_body),
        ("build", build_body),
        ("build_windows_repro", repro_body),
        ("verify_windows_repro", verify_repro_body),
        ("package", package_body),
    ):
        perms = extract_job_permissions(body)
        test_case.assertEqual(
            perms,
            {"contents: read"},
            f"{name} job must be read-only (contents: read)",
        )
        test_case.assertNotIn(": write", body, f"{name} job must not request write permissions")

    test_case.assertIn("is_prerelease:", resolve_body)
    test_case.assertIn("is_preview:", resolve_body)
    test_case.assertIn("needs: [resolve]", build_body)
    test_case.assertIn("needs: [resolve, build, verify_windows_repro]", package_body)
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

    gh_release_step = extract_step_block(publish_body, "Publish GitHub Release")
    test_case.assertIn("if: needs.package.outputs.publish == 'true'", gh_release_step)
    test_case.assertIn("--prerelease", gh_release_step)

    brew_step = extract_step_block(publish_body, "Update Homebrew tap repository")
    test_case.assertIn(
        "if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true' && env.HOMEBREW_TAP_TOKEN != ''",
        brew_step,
    )

    push_step = extract_step_block(container_body, "Push image to GHCR")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", push_step)
    attest_container = extract_step_block(container_body, "Attest container image provenance")
    test_case.assertIn("needs.resolve.outputs.publish == 'true'", attest_container)


def assert_release_contract_guards_catch_regressions(
    test_case: unittest.TestCase,
    release_text: str,
) -> None:
    """Verify contract helpers fail when trigger coverage or publish guards regress."""
    with test_case.assertRaises(AssertionError):
        assert_consolidated_release_tag_triggers(
            test_case,
            release_text.replace("      - 'v*.*.*'\n", "      - 'v*.*.*'\n      - '!v*-*'\n"),
        )

    with test_case.assertRaises(AssertionError):
        assert_consolidated_release_tag_triggers(
            test_case,
            release_text.replace("      - 'v*.*.*'\n", "      - 'v*.*.*'\n    tags-ignore:\n      - 'v*-*'\n"),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "      contents: read\n    outputs:\n      tag: ${{ needs.resolve.outputs.tag }}",
                "      contents: write\n    outputs:\n      tag: ${{ needs.resolve.outputs.tag }}",
            ),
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

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "        if: needs.resolve.outputs.publish == 'true'\n        shell: bash\n        env:\n          GHCR_TOKEN:",
                "        shell: bash\n        env:\n          GHCR_TOKEN:",
            ),
        )

