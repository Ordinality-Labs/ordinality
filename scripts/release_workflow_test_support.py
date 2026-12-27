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


def assert_release_workflow_publish_isolation(
    test_case: unittest.TestCase,
    release_text: str,
) -> None:
    """Assert release.yml splits read-only dry-run packaging from write-scoped publishing."""
    resolve_body = extract_job_block(release_text, "resolve")
    build_body = extract_job_block(release_text, "build")
    package_body = extract_job_block(release_text, "package")
    publish_body = extract_job_block(release_text, "publish")

    for name, body in (("resolve", resolve_body), ("build", build_body), ("package", package_body)):
        perms = extract_job_permissions(body)
        test_case.assertEqual(
            perms,
            {"contents: read"},
            f"{name} job must be read-only (contents: read)",
        )
        test_case.assertNotIn(": write", body, f"{name} job must not request write permissions")

    test_case.assertIn("is_prerelease:", resolve_body)
    test_case.assertIn("needs: [resolve]", build_body)
    test_case.assertIn("needs: [resolve, build]", package_body)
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
    test_case.assertIn(
        "if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true' && env.HOMEBREW_TAP_TOKEN != ''",
        brew_step,
    )

    appliance_body = extract_job_block(release_text, "publish_appliance_image")
    test_case.assertIn("needs: [resolve, package, publish]", appliance_body)
    expected_appliance_if = (
        "always() && !cancelled() && needs.resolve.result == 'success' "
        "&& needs.package.result == 'success' "
        "&& (needs.publish.result == 'success' "
        "|| (needs.package.outputs.publish != 'true' && needs.publish.result == 'skipped'))"
    )
    test_case.assertRegex(
        appliance_body,
        rf"(?m)^    if: {re.escape(expected_appliance_if)}$",
        "publish_appliance_image must run on dry runs when publish is skipped and fail closed otherwise",
    )
    test_case.assertEqual(
        extract_job_permissions(appliance_body),
        {"contents: read", "packages: write", "id-token: write", "attestations: write"},
    )
    test_case.assertNotIn("Resolve appliance image metadata", appliance_body)
    test_case.assertNotIn("steps.meta.outputs", appliance_body)

    appliance_build_step = extract_step_block(
        appliance_body,
        "Build and smoke-test self-hosted appliance image",
    )
    test_case.assertIn("TAG: ${{ needs.resolve.outputs.tag }}", appliance_build_step)
    test_case.assertIn("deploy/appliance/Dockerfile", appliance_build_step)
    test_case.assertNotIn("needs.resolve.outputs.publish == 'true'", appliance_build_step)

    appliance_push_step = extract_step_block(appliance_body, "Push appliance image to GHCR")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", appliance_push_step)
    test_case.assertIn("TAG: ${{ needs.resolve.outputs.tag }}", appliance_push_step)

    appliance_attest_step = extract_step_block(
        appliance_body,
        "Attest appliance container provenance",
    )
    test_case.assertIn(
        "if: needs.resolve.outputs.publish == 'true' && steps.push.outputs.digest != ''",
        appliance_attest_step,
    )
    test_case.assertIn("actions/attest-build-provenance@", appliance_attest_step)


def assert_preview_workflow_publish_isolation(
    test_case: unittest.TestCase,
    preview_text: str,
) -> None:
    """Assert preview-release.yml gates attestation and publishing on publish == 'true'."""
    publish_release_body = extract_job_block(preview_text, "publish_release")
    attest_step = extract_step_block(publish_release_body, "Attest build provenance for SHA256SUMS")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", attest_step)
    test_case.assertIn("actions/attest-build-provenance@", attest_step)

    gh_release_step = extract_step_block(publish_release_body, "Publish GitHub Prerelease")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", gh_release_step)
    test_case.assertIn("--prerelease", gh_release_step)

    container_body = extract_job_block(preview_text, "publish_container")
    container_needs = extract_job_needs(container_body)
    test_case.assertIn("resolve", container_needs, "publish_container must depend on resolve")
    test_case.assertIn(
        "publish_release",
        container_needs,
        "publish_container must depend on publish_release",
    )
    push_step = extract_step_block(container_body, "Push image to GHCR")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", push_step)
    attest_container = extract_step_block(container_body, "Attest container image provenance")
    test_case.assertIn("needs.resolve.outputs.publish == 'true'", attest_container)
    test_case.assertIn("actions/attest-build-provenance@", attest_container)

    appliance_body = extract_job_block(preview_text, "publish_appliance_container")
    appliance_needs = extract_job_needs(appliance_body)
    test_case.assertIn("resolve", appliance_needs, "publish_appliance_container must depend on resolve")
    test_case.assertIn(
        "publish_release",
        appliance_needs,
        "publish_appliance_container must depend on publish_release",
    )
    appliance_push_step = extract_step_block(appliance_body, "Push appliance image to GHCR")
    test_case.assertIn("if: needs.resolve.outputs.publish == 'true'", appliance_push_step)
    appliance_attest_step = extract_step_block(appliance_body, "Attest appliance container provenance")
    test_case.assertIn("needs.resolve.outputs.publish == 'true'", appliance_attest_step)
    test_case.assertIn("actions/attest-build-provenance@", appliance_attest_step)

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

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "    needs: [resolve, package, publish]\n",
                "    needs: publish\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "    if: always() && !cancelled() && needs.resolve.result == 'success' && needs.package.result == 'success' && (needs.publish.result == 'success' || (needs.package.outputs.publish != 'true' && needs.publish.result == 'skipped'))\n",
                "",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "          TAG: ${{ needs.resolve.outputs.tag }}\n          COMMIT_SHA:",
                "          TAG: ${{ steps.meta.outputs.tag }}\n          COMMIT_SHA:",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "      - name: Push appliance image to GHCR\n        id: push\n        if: needs.resolve.outputs.publish == 'true'\n",
                "      - name: Push appliance image to GHCR\n        id: push\n",
                1,
            ),
        )

    with test_case.assertRaises(AssertionError):
        assert_release_workflow_publish_isolation(
            test_case,
            release_text.replace(
                "      - name: Attest appliance container provenance\n        if: needs.resolve.outputs.publish == 'true' && steps.push.outputs.digest != ''\n",
                "      - name: Attest appliance container provenance\n",
                1,
            ),
        )

    mutated_container_needs = preview_text.replace(
        "  publish_container:\n    name: build and publish GHCR evaluation container\n    needs: [resolve, publish_release]\n",
        "  publish_container:\n    name: build and publish GHCR evaluation container\n    needs: [resolve]\n",
        1,
    )
    test_case.assertNotEqual(mutated_container_needs, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_container_needs)

    mutated_appliance_needs = preview_text.replace(
        "  publish_appliance_container:\n    name: build and publish GHCR self-hosted appliance container\n    needs: [resolve, publish_release]\n",
        "  publish_appliance_container:\n    name: build and publish GHCR self-hosted appliance container\n    needs: [resolve]\n",
        1,
    )
    test_case.assertNotEqual(mutated_appliance_needs, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_appliance_needs)

    mutated_appliance_push = preview_text.replace(
        "      - name: Push appliance image to GHCR\n        id: push\n        if: needs.resolve.outputs.publish == 'true'\n",
        "      - name: Push appliance image to GHCR\n        id: push\n",
        1,
    )
    test_case.assertNotEqual(mutated_appliance_push, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_workflow_publish_isolation(test_case, mutated_appliance_push)

