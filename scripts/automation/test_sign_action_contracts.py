"""Static contract tests for actions/sign cross-platform and build-override guards."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

try:
    from scripts.automation.action_cache_keys_contract_support import (
        SIGN_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
        assert_action_windows_exe_cache_path_contract,
    )
except ImportError:
    from action_cache_keys_contract_support import (
        SIGN_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
        assert_action_windows_exe_cache_path_contract,
    )

ROOT = Path(__file__).resolve().parents[2]


def _sign_action_dir() -> Path:
    by_name = {p.parent.name: p.parent for p in ROOT.glob("actions/*/action.yml")}
    return by_name["sign"]


class SignActionContractsTest(unittest.TestCase):
    def test_sign_action_resolves_windows_pqvcs_sign_exe_cache_path(self) -> None:
        assert_action_windows_exe_cache_path_contract(
            self,
            action_name="sign",
            cache_keys_step_name="Resolve cache keys (opt-in)",
            restore_step_name="Restore pqvcs-sign build cache (opt-in)",
            save_step_name="Save pqvcs-sign build cache (opt-in)",
            build_step_name="Build pqvcs-sign (from source)",
            target_dir="pqvcs-sign-target",
            binary_name="pqvcs-sign",
            feature_tag="https-transport",
            check_no_secrets=True,
        )

    def test_sign_action_skips_fetch_prebuilt_when_build_from_source_is_true(self) -> None:
        text = (_sign_action_dir() / "action.yml").read_text(encoding="utf-8")
        prebuilt_match = re.search(
            r"(?ms)^    - name: Fetch prebuilt pqvcs-sign\n(.*?)(?=^    - name: |\Z)",
            text,
        )
        self.assertIsNotNone(prebuilt_match, "missing 'Fetch prebuilt pqvcs-sign' step")
        assert prebuilt_match is not None
        prebuilt_block = prebuilt_match.group(1)

        self.assertIn("id: prebuilt", prebuilt_block)
        self.assertRegex(
            prebuilt_block,
            r"(?m)^      if:\s+inputs\.build-from-source != 'true'\s*$",
        )
        self.assertIn(
            "env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            prebuilt_block,
        )

    def test_sign_run_sh_reexecs_bash_4_before_secret_unset_and_bash4_features(self) -> None:
        text = (_sign_action_dir() / "run.sh").read_text(encoding="utf-8")

        reexec_if = 'if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then'
        sentinel_check = 'if [ "${PQVCS_SIGN_REEXEC:-0}" != 1 ]; then'
        candidates_loop = "for _bash_candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do"
        reexec_cmd = 'exec env PQVCS_SIGN_REEXEC=1 "$_bash_candidate" "$0" "$@"'
        error_msg = "::error::actions/sign requires Bash 4.0 or newer"
        secret_unset = (
            "unset INPUT_KEY PQVCS_SIGNING_KEY ACTIONS_ID_TOKEN_REQUEST_TOKEN PQVCS_OIDC_TOKEN"
        )

        for token in (
            reexec_if,
            sentinel_check,
            candidates_loop,
            reexec_cmd,
            error_msg,
            secret_unset,
        ):
            self.assertIn(token, text)

        globstar_match = re.search(r"(?m)^\s*shopt -s nullglob globstar\b", text)
        declare_match = re.search(r"(?m)^\s*declare -A\b", text)
        self.assertIsNotNone(globstar_match)
        self.assertIsNotNone(declare_match)
        assert globstar_match is not None and declare_match is not None

        # The Bash 4+ re-exec guard must execute before secret env vars are unset
        # (so the single re-exec handoff preserves INPUT_KEY / OIDC tokens) and
        # before any Bash 4+ syntax (`globstar`, `declare -A`).
        reexec_pos = text.index(reexec_if)
        reexec_cmd_pos = text.index(reexec_cmd)
        unset_pos = text.index(secret_unset)

        self.assertLess(reexec_pos, reexec_cmd_pos)
        self.assertLess(reexec_cmd_pos, unset_pos)
        self.assertLess(unset_pos, globstar_match.start())
        self.assertLess(unset_pos, declare_match.start())

        # Ensure the candidate version probe does not leak signing/OIDC secrets.
        guard_block = text[reexec_pos:unset_pos]
        self.assertIn(
            "env -u PQVCS_SIGNING_KEY -u INPUT_KEY -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u PQVCS_OIDC_TOKEN",
            guard_block,
        )

    def test_sign_action_deps_env_hash_reacts_to_compiler_env_and_missing_cargo_config(self) -> None:
        assert_action_cache_keys_execution_contract(
            self,
            action_name="sign",
            cache_keys_step_name="Resolve cache keys (opt-in)",
            crates=SIGN_SOURCE_BUILD_CRATES,
            target_dir="pqvcs-sign-target",
            binary_name="pqvcs-sign",
            feature_tag="https-transport",
            check_secret_isolation=True,
        )


if __name__ == "__main__":
    unittest.main()
