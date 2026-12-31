"""Shell execution and static contract tests for actions/verify-provenance cache keys."""

from __future__ import annotations

import unittest

try:
    from scripts.automation.action_cache_keys_contract_support import (
        CLI_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
        assert_action_windows_exe_cache_path_contract,
    )
except ImportError:
    from action_cache_keys_contract_support import (
        CLI_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
        assert_action_windows_exe_cache_path_contract,
    )


class VerifyProvenanceActionContractsTest(unittest.TestCase):
    def test_verify_provenance_action_resolves_windows_ord_exe_cache_path(self) -> None:
        assert_action_windows_exe_cache_path_contract(
            self,
            action_name="verify-provenance",
            cache_keys_step_name="Resolve cache keys and toolchain path",
            restore_step_name="Restore pqvcs-cli build cache",
            save_step_name="Save pqvcs-cli build cache",
            build_step_name="Build ord (pqvcs-cli, from source)",
            target_dir="ord-verify-provenance-target",
            binary_name="ord",
            resolve_toolchain=True,
        )

    def test_verify_provenance_action_deps_env_hash_and_build_stamp_react_to_compiler_env_and_cargo_config(
        self,
    ) -> None:
        assert_action_cache_keys_execution_contract(
            self,
            action_name="verify-provenance",
            cache_keys_step_name="Resolve cache keys and toolchain path",
            crates=CLI_SOURCE_BUILD_CRATES,
            target_dir="ord-verify-provenance-target",
            binary_name="ord",
            expect_toolchain_outputs=True,
        )


if __name__ == "__main__":
    unittest.main()
