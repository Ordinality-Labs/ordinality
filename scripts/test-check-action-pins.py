from __future__ import annotations

import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("check-action-pins.py")
SPEC = importlib.util.spec_from_file_location("check_action_pins", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
check_action_pins = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_action_pins)

PINNED_SHA = "a" * 40


def workflow_with_steps(step_text: str) -> str:
    indented = "".join(f"      {line}" for line in step_text.splitlines(keepends=True))
    return "jobs:\n  test:\n    steps:\n" + indented


class CheckActionPinsTests(unittest.TestCase):
    def check_yaml(self, text: str) -> tuple[int, list[str]]:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "workflow.yml"
            path.write_text(text, encoding="utf-8")
            return check_action_pins.check_file(path)

    def assert_unpinned(self, errors: list[str], uses: str) -> None:
        self.assertTrue(
            any(f"unpinned external action '{uses}'" in error for error in errors),
            errors,
        )

    def test_flow_mapping_uses_is_validated(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps("- {uses: actions/checkout@v4}\n")
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_quoted_mapping_key_is_validated(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps('- "uses": actions/checkout@v4\n')
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_flow_mapping_after_another_key_is_validated(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps("- {with: {}, uses: actions/checkout@v4}\n")
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_multiline_flow_mapping_is_validated(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps(
                "- {\n  uses: actions/checkout@v4,\n  with: {shell: bash}\n}\n"
            )
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_pinned_flow_mapping_passes(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps(f'- {{"uses": "actions/checkout@{PINNED_SHA}"}}\n')
        )
        self.assertEqual(1, count)
        self.assertEqual([], errors)

    def test_comment_pipe_does_not_skip_uses(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps("- uses: actions/checkout@v4 # TODO: |\n")
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_block_scalar_contents_remain_excluded(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps(
                "- run: |\n"
                "    echo before\n"
                "    uses: actions/checkout@v4\n"
                f"- uses: actions/checkout@{PINNED_SHA}\n"
            )
        )
        self.assertEqual(1, count)
        self.assertEqual([], errors)

    def test_commented_block_scalar_contents_remain_excluded(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps(
                "- run: | # shell script\n"
                "    uses: actions/checkout@v4\n"
                f"- uses: actions/checkout@{PINNED_SHA}\n"
            )
        )
        self.assertEqual(1, count)
        self.assertEqual([], errors)

    def test_block_scalar_does_not_swallow_following_mapping_keys(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps(
                "- run: |\n"
                "    echo before\n"
                "  shell: bash\n"
                "- uses: actions/checkout@v4\n"
            )
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_escaped_quoted_mapping_key_is_validated(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps('- "u\\u0073es": actions/checkout@v4\n')
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_multiline_quoted_run_scalar_is_not_a_use(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps('- run: "echo before\n    uses: actions/checkout@v4"\n')
        )
        self.assertEqual(0, count)
        self.assertEqual([], errors)

    def test_reusable_workflow_job_uses_is_validated(self) -> None:
        count, errors = self.check_yaml(
            "jobs:\n"
            "  call:\n"
            "    uses: octo-org/octo-repo/.github/workflows/reuse.yml@main\n"
        )
        self.assertEqual(1, count)
        self.assert_unpinned(
            errors, "octo-org/octo-repo/.github/workflows/reuse.yml@main"
        )

    def test_composite_action_step_uses_is_validated(self) -> None:
        count, errors = self.check_yaml(
            "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"
        )
        self.assertEqual(1, count)
        self.assert_unpinned(errors, "actions/checkout@v4")

    def test_non_action_input_named_uses_is_ignored(self) -> None:
        count, errors = self.check_yaml(
            "on:\n  workflow_call:\n    inputs:\n      uses:\n        type: string\n"
        )
        self.assertEqual(0, count)
        self.assertEqual([], errors)

    def test_invalid_yaml_is_an_error(self) -> None:
        count, errors = self.check_yaml(
            workflow_with_steps("- run: echo {uses: actions/checkout@v4}\n")
        )
        self.assertEqual(0, count)
        self.assertTrue(any("invalid YAML" in error for error in errors), errors)

    def test_bencher_rust_toolchain_pin_has_explicit_stable_toolchain(self) -> None:
        workflow = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "bencher.yml"
        )
        lines = workflow.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines):
            if "uses: dtolnay/rust-toolchain@" not in line:
                continue
            self.assertRegex(line, r"dtolnay/rust-toolchain@[0-9a-f]{40}(?:\s|#|$)")
            following = lines[idx + 1 : idx + 4]
            self.assertTrue(any("with:" in candidate for candidate in following))
            self.assertTrue(
                any(
                    re.match(r"\s+toolchain:\s*stable\s*$", candidate)
                    for candidate in following
                ),
                following,
            )
            return
        self.fail("bencher workflow does not use dtolnay/rust-toolchain")


if __name__ == "__main__":
    unittest.main()
