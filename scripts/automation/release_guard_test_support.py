"""Contract-test helpers for release dispatch ref guards, pre-attestation tag checks, and signer-workflow pinning."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path


def _extract_step_run_script(step_body: str) -> str:
    match = re.search(r"^        run:\s*\|\n(.*?)(?=^        [A-Za-z0-9_-]+:|\Z)", step_body, flags=re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("step is missing a block-scalar run: | script")
    lines = match.group(1).splitlines()
    return "\n".join(line[10:] if line.startswith("          ") else line for line in lines) + "\n"


def _run_resolve_script(script: str, env_vars: dict[str, str]) -> tuple[int, dict[str, str], str]:
    with tempfile.TemporaryDirectory() as tmp:
        gh_out = Path(tmp) / "github_output.txt"
        gh_out.write_text("", encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_OUTPUT": str(gh_out)}
        env.update(env_vars)
        proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
        outputs: dict[str, str] = {}
        for line in gh_out.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k] = v
        return proc.returncode, outputs, proc.stderr


def assert_release_dispatch_ref_and_tag_guards(
    test_case: unittest.TestCase,
    release_text: str,
    extract_job_block: Callable[[str, str], str],
    extract_step_block: Callable[[str, str], str],
) -> None:
    """Assert release.yml guards workflow_dispatch publish refs and verifies tags before attestation."""
    resolve_body = extract_job_block(release_text, "resolve")
    meta_step = extract_step_block(resolve_body, "Resolve and validate release metadata")
    test_case.assertIn("REF: ${{ github.ref }}", meta_step)
    test_case.assertIn('REF" != "refs/tags/${tag}"', meta_step)

    resolve_script = _extract_step_run_script(meta_step)
    rc, out, err = _run_resolve_script(
        resolve_script,
        {"EVENT_NAME": "workflow_dispatch", "REF": "refs/heads/feature", "REF_NAME": "feature", "INPUT_TAG": "v0.1.0", "INPUT_DRY_RUN": "true"},
    )
    test_case.assertEqual(rc, 0, f"dry-run dispatch on feature branch must pass: {err}")
    test_case.assertEqual(out.get("publish"), "false")

    for bad_ref in ("refs/heads/feature", "refs/heads/main", "refs/tags/v0.1.1"):
        rc, _, _ = _run_resolve_script(
            resolve_script,
            {"EVENT_NAME": "workflow_dispatch", "REF": bad_ref, "REF_NAME": bad_ref.rsplit("/", 1)[-1], "INPUT_TAG": "v0.1.0", "INPUT_DRY_RUN": "false"},
        )
        test_case.assertNotEqual(rc, 0, f"release.yml publish dispatch from {bad_ref} must fail")

    rc, out, err = _run_resolve_script(
        resolve_script,
        {"EVENT_NAME": "workflow_dispatch", "REF": "refs/tags/v0.1.0", "REF_NAME": "v0.1.0", "INPUT_TAG": "v0.1.0", "INPUT_DRY_RUN": "false"},
    )
    test_case.assertEqual(rc, 0, f"release.yml publish dispatch from matching tag must pass: {err}")
    test_case.assertEqual(out.get("publish"), "true")

    publish_body = extract_job_block(release_text, "publish")
    verify_step = extract_step_block(publish_body, "Verify target Git tag before attestation")
    test_case.assertIn("if: needs.package.outputs.publish == 'true'", verify_step)
    test_case.assertIn('repos/${REPO}/git/ref/tags/${TAG}', verify_step)
    test_case.assertIn('gh release view "$TAG" --repo "$REPO"', verify_step)
    test_case.assertLess(
        publish_body.index("- name: Verify target Git tag before attestation"),
        publish_body.index("- name: Attest build provenance"),
        "tag verification must run before actions/attest-build-provenance",
    )

    pub_step = extract_step_block(publish_body, "Publish GitHub Release")
    test_case.assertNotIn("--clobber", pub_step, "release.yml must not clobber existing GitHub releases")
    test_case.assertNotIn("gh release upload", pub_step)
    test_case.assertIn('gh release view "$TAG" --repo "$REPO"', pub_step)


def assert_preview_dispatch_ref_guard(
    test_case: unittest.TestCase,
    preview_text: str,
    extract_job_block: Callable[[str, str], str],
    extract_step_block: Callable[[str, str], str],
) -> None:
    """Assert preview-release.yml restricts workflow_dispatch publish to refs/heads/main or refs/tags/<tag>."""
    resolve_body = extract_job_block(preview_text, "resolve")
    meta_step = extract_step_block(resolve_body, "Resolve and validate preview tag")
    test_case.assertIn("REF: ${{ github.ref }}", meta_step)
    test_case.assertIn('REF" != "refs/heads/main"', meta_step)
    test_case.assertIn('REF" != "refs/tags/${tag}"', meta_step)

    resolve_script = _extract_step_run_script(meta_step)
    rc, out, err = _run_resolve_script(
        resolve_script,
        {"EVENT_NAME": "workflow_dispatch", "REF": "refs/heads/feature", "REF_NAME": "feature", "INPUT_TAG": "v0.1.0-preview.1", "INPUT_PUBLISH": "false"},
    )
    test_case.assertEqual(rc, 0, f"dry-run preview dispatch on feature branch must pass: {err}")
    test_case.assertEqual(out.get("publish"), "false")

    for bad_ref in ("refs/heads/feature", "refs/tags/v0.1.0-preview.2"):
        rc, _, _ = _run_resolve_script(
            resolve_script,
            {"EVENT_NAME": "workflow_dispatch", "REF": bad_ref, "REF_NAME": bad_ref.rsplit("/", 1)[-1], "INPUT_TAG": "v0.1.0-preview.1", "INPUT_PUBLISH": "true"},
        )
        test_case.assertNotEqual(rc, 0, f"preview-release.yml publish dispatch from {bad_ref} must fail")

    for good_ref in ("refs/heads/main", "refs/tags/v0.1.0-preview.1"):
        rc, out, err = _run_resolve_script(
            resolve_script,
            {"EVENT_NAME": "workflow_dispatch", "REF": good_ref, "REF_NAME": good_ref.rsplit("/", 1)[-1], "INPUT_TAG": "v0.1.0-preview.1", "INPUT_PUBLISH": "true"},
        )
        test_case.assertEqual(rc, 0, f"preview-release.yml publish dispatch from {good_ref} must pass: {err}")
        test_case.assertEqual(out.get("publish"), "true")


def assert_release_and_preview_guard_regressions(
    test_case: unittest.TestCase,
    release_text: str,
    preview_text: str,
    *,
    assert_release_fn: Callable[[unittest.TestCase, str], None],
    assert_preview_fn: Callable[[unittest.TestCase, str], None],
) -> None:
    """Verify contract checks fail if dispatch ref guards, tag checks, or no-clobber guards regress."""
    mutated_release_ref = release_text.replace(
        '          if [[ "$EVENT_NAME" == "workflow_dispatch" && "$publish" == "true" && "$REF" != "refs/tags/${tag}" ]]; then\n',
        '          if false; then\n',
        1,
    )
    test_case.assertNotEqual(mutated_release_ref, release_text)
    with test_case.assertRaises(AssertionError):
        assert_release_fn(test_case, mutated_release_ref)

    mutated_release_tag_step = release_text.replace(
        "      - name: Verify target Git tag before attestation\n",
        "      - name: Skipped tag check\n",
        1,
    )
    test_case.assertNotEqual(mutated_release_tag_step, release_text)
    with test_case.assertRaises(AssertionError):
        assert_release_fn(test_case, mutated_release_tag_step)

    mutated_release_clobber = release_text.replace(
        '            echo "::error::GitHub Release \'${TAG}\' already exists in \'${REPO}\'; refusing to overwrite existing release assets." >&2\n            exit 1\n          fi\n          gh release create',
        '            gh release upload "$TAG" dist/* --repo "$REPO" --clobber\n          fi\n          gh release create',
        1,
    )
    test_case.assertNotEqual(mutated_release_clobber, release_text)
    with test_case.assertRaises(AssertionError):
        assert_release_fn(test_case, mutated_release_clobber)

    mutated_preview_ref = preview_text.replace(
        '          if [[ "$EVENT_NAME" == "workflow_dispatch" && "$publish" == "true" && "$REF" != "refs/heads/main" && "$REF" != "refs/tags/${tag}" ]]; then\n',
        '          if false; then\n',
        1,
    )
    test_case.assertNotEqual(mutated_preview_ref, preview_text)
    with test_case.assertRaises(AssertionError):
        assert_preview_fn(test_case, mutated_preview_ref)


def assert_preview_tag_signer_workflow(
    test_case: unittest.TestCase,
    *,
    script_path: Path,
    args_builder: Callable[[Path, Path, str], list[str]],
    archive_maker: Callable[[Path, str], tuple[str, str]],
    fake_gh_maker: Callable[[Path, Path], Path],
    expected_repo: str = "Ordinality-Labs/ordinality",
    extra_env: dict[str, str] | None = None,
) -> None:
    """Verify a verifier script pins preview-release.yml when resolving a v0.1.0-preview.* tag."""
    tag = "v0.1.0-preview.1"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        release_dir = root / "release"
        release_dir.mkdir()
        archive_name, sha = archive_maker(release_dir, tag)
        (release_dir / "SHA256SUMS").write_text(f"{sha}  {archive_name}\n", encoding="utf-8")
        gh_dir = root / "fake-gh"
        gh_log = root / "gh.log"
        fake_gh_maker(gh_dir, gh_log)
        dest = root / "out"
        env = {
            "PATH": f"{gh_dir}:/usr/bin:/bin",
            "HOME": str(root),
            "ORD_RELEASE_BASE_URL": release_dir.as_uri(),
        }
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            ["bash", str(script_path), *args_builder(dest, release_dir, tag)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        test_case.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        log_text = gh_log.read_text(encoding="utf-8")
        test_case.assertIn(
            f"{archive_name} --repo {expected_repo} --signer-workflow {expected_repo}/.github/workflows/preview-release.yml",
            log_text,
        )
