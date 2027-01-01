"""Contract and regression helpers for VS Code publish bundle verification."""

from __future__ import annotations

import re
import unittest
from collections.abc import Callable


def assert_vscode_publish_verifies_bundle(
    test_case: unittest.TestCase,
    workflow_text: str,
    *,
    extract_job_block: Callable[[str, str], str],
    extract_job_needs: Callable[[str], list[str]],
    extract_job_permissions: Callable[[str], set[str]],
    extract_step_block: Callable[[str, str], str],
    job_name: str,
    expected_needs: list[str],
    expected_if: str,
    bundle_artifact: str,
    forbidden_artifact: str,
    bundle_dir: str,
    download_step_name: str,
    verify_step_name: str,
    publish_step_names: tuple[str, str],
) -> None:
    """Assert a VS Code publish job downloads the attested bundle and verifies SHA256SUMS."""
    job_body = extract_job_block(workflow_text, job_name)
    test_case.assertEqual(
        extract_job_needs(job_body),
        expected_needs,
        f"{job_name} must depend on {expected_needs}",
    )
    test_case.assertNotIn("build_vscode", extract_job_needs(job_body))
    test_case.assertRegex(
        job_body,
        rf"(?m)^    if: {re.escape(expected_if)}$",
        f"{job_name} must enforce job-level if: {expected_if}",
    )
    test_case.assertEqual(
        extract_job_permissions(job_body),
        {"contents: read"},
        f"{job_name} must be read-only (contents: read)",
    )
    test_case.assertNotIn(": write", job_body, f"{job_name} must not request write permissions")
    test_case.assertNotIn(forbidden_artifact, job_body, f"{job_name} must not download raw {forbidden_artifact}")
    test_case.assertNotIn("dist-vscode", job_body, f"{job_name} must not publish from raw dist-vscode")

    download_step = extract_step_block(job_body, download_step_name)
    test_case.assertIn("actions/download-artifact@", download_step)
    test_case.assertIn(f"name: {bundle_artifact}", download_step)
    test_case.assertIn(f"path: {bundle_dir}", download_step)

    verify_step = extract_step_block(job_body, verify_step_name)
    test_case.assertIn("TAG: ${{ needs.resolve.outputs.tag }}", verify_step)
    test_case.assertIn(f"cd {bundle_dir}", verify_step)
    test_case.assertIn("sha256sum -c SHA256SUMS", verify_step)
    test_case.assertIn('vsix="ordinality-vscode-${TAG}.vsix"', verify_step)
    test_case.assertIn("SHA256SUMS", verify_step)
    test_case.assertIn("awk -v target=", verify_step)

    download_idx = job_body.index(f"- name: {download_step_name}")
    verify_idx = job_body.index(f"- name: {verify_step_name}")
    test_case.assertLess(
        download_idx,
        verify_idx,
        f"{job_name} must download {bundle_artifact} before verifying SHA256SUMS",
    )

    expected_vsix = f'vsix="${{GITHUB_WORKSPACE}}/{bundle_dir}/ordinality-vscode-${{TAG}}.vsix"'
    for publish_step_name in publish_step_names:
        publish_idx = job_body.index(f"- name: {publish_step_name}")
        test_case.assertLess(
            verify_idx,
            publish_idx,
            f"{job_name} must verify SHA256SUMS before '{publish_step_name}'",
        )
        publish_step = extract_step_block(job_body, publish_step_name)
        test_case.assertIn(expected_vsix, publish_step)


def assert_release_vscode_publish_verifies_bundle(
    test_case: unittest.TestCase,
    release_text: str,
    extract_job_block: Callable[[str, str], str],
    extract_job_needs: Callable[[str], list[str]],
    extract_job_permissions: Callable[[str], set[str]],
    extract_step_block: Callable[[str, str], str],
) -> None:
    """Assert release.yml publish_vscode downloads release-dist-bundle and verifies SHA256SUMS."""
    assert_vscode_publish_verifies_bundle(
        test_case,
        release_text,
        extract_job_block=extract_job_block,
        extract_job_needs=extract_job_needs,
        extract_job_permissions=extract_job_permissions,
        extract_step_block=extract_step_block,
        job_name="publish_vscode",
        expected_needs=["resolve", "package", "publish"],
        expected_if="needs.resolve.outputs.publish == 'true' && needs.resolve.outputs.is_prerelease != 'true'",
        bundle_artifact="release-dist-bundle",
        forbidden_artifact="release-vscode",
        bundle_dir="dist",
        download_step_name="Download verified release bundle",
        verify_step_name="Verify release bundle checksums",
        publish_step_names=("Publish to VS Code Marketplace", "Publish to Open VSX"),
    )


def assert_preview_vscode_publish_verifies_bundle(
    test_case: unittest.TestCase,
    preview_text: str,
    extract_job_block: Callable[[str, str], str],
    extract_job_needs: Callable[[str], list[str]],
    extract_job_permissions: Callable[[str], set[str]],
    extract_step_block: Callable[[str, str], str],
) -> None:
    """Assert preview-release.yml publish_vscode_preview downloads preview-release-bundle and verifies SHA256SUMS."""
    assert_vscode_publish_verifies_bundle(
        test_case,
        preview_text,
        extract_job_block=extract_job_block,
        extract_job_needs=extract_job_needs,
        extract_job_permissions=extract_job_permissions,
        extract_step_block=extract_step_block,
        job_name="publish_vscode_preview",
        expected_needs=["resolve", "package_release", "publish_release"],
        expected_if="needs.resolve.outputs.publish == 'true'",
        bundle_artifact="preview-release-bundle",
        forbidden_artifact="preview-archive-vscode",
        bundle_dir="release-assets",
        download_step_name="Download verified preview release bundle",
        verify_step_name="Verify release bundle checksums",
        publish_step_names=("Publish pre-release to VS Code Marketplace", "Publish pre-release to Open VSX"),
    )


def _replace_in_job(workflow_text: str, job_name: str, old: str, new: str) -> str:
    pattern = rf"(^  {re.escape(job_name)}:\n)(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)"
    match = re.search(pattern, workflow_text, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError(f"missing job '{job_name}' during regression test")
    job_body = match.group(2)
    if old not in job_body:
        raise AssertionError(f"job '{job_name}' did not contain expected snippet {old!r}")
    mutated_body = job_body.replace(old, new, 1)
    return workflow_text[: match.start(2)] + mutated_body + workflow_text[match.end(2) :]


def assert_vscode_publish_bundle_regressions(
    test_case: unittest.TestCase,
    release_text: str,
    preview_text: str,
    *,
    assert_release_fn: Callable[[unittest.TestCase, str], None],
    assert_preview_fn: Callable[[unittest.TestCase, str], None],
) -> None:
    """Verify contract guards catch VS Code bundle and checksum regressions in both workflows."""
    release_mutations = (
        ("needs: [resolve, package, publish]", "needs: [resolve, build_vscode, publish]"),
        ("name: release-dist-bundle", "name: release-vscode"),
        ("sha256sum -c SHA256SUMS", "true"),
        ('vsix="ordinality-vscode-${TAG}.vsix"', 'vsix="ignored.vsix"'),
        ('vsix="${GITHUB_WORKSPACE}/dist/ordinality-vscode-${TAG}.vsix"', 'vsix="${GITHUB_WORKSPACE}/dist-vscode/ordinality-vscode-${TAG}.vsix"'),
    )
    for old, new in release_mutations:
        mutated = _replace_in_job(release_text, "publish_vscode", old, new)
        test_case.assertNotEqual(mutated, release_text)
        with test_case.assertRaises(AssertionError, msg=f"release publish_vscode mutation {old!r} -> {new!r} must fail"):
            assert_release_fn(test_case, mutated)

    preview_mutations = (
        ("needs: [resolve, package_release, publish_release]", "needs: [resolve, build_vscode, publish_release]"),
        ("name: preview-release-bundle", "name: preview-archive-vscode"),
        ("sha256sum -c SHA256SUMS", "true"),
        ('vsix="ordinality-vscode-${TAG}.vsix"', 'vsix="ignored.vsix"'),
        ('vsix="${GITHUB_WORKSPACE}/release-assets/ordinality-vscode-${TAG}.vsix"', 'vsix="${GITHUB_WORKSPACE}/dist-vscode/ordinality-vscode-${TAG}.vsix"'),
    )
    for old, new in preview_mutations:
        mutated = _replace_in_job(preview_text, "publish_vscode_preview", old, new)
        test_case.assertNotEqual(mutated, preview_text)
        with test_case.assertRaises(AssertionError, msg=f"preview publish_vscode_preview mutation {old!r} -> {new!r} must fail"):
            assert_preview_fn(test_case, mutated)
