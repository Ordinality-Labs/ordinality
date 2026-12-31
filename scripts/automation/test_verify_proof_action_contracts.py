"""Shell execution contract tests for actions/verify-proof cache key resolution."""

from __future__ import annotations

import unittest

try:
    from scripts.automation.action_cache_keys_contract_support import (
        CLI_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
    )
except ImportError:
    from action_cache_keys_contract_support import (
        CLI_SOURCE_BUILD_CRATES,
        assert_action_cache_keys_execution_contract,
    )


class VerifyProofActionContractsTest(unittest.TestCase):
    def test_verify_proof_action_deps_env_hash_and_build_stamp_react_to_compiler_env_and_cargo_config(self) -> None:
        assert_action_cache_keys_execution_contract(
            self,
            action_name="verify-proof",
            cache_keys_step_name="Resolve cache keys and toolchain path",
            crates=CLI_SOURCE_BUILD_CRATES,
            target_dir="ord-verify-proof-target",
            binary_name="ord",
            expect_toolchain_outputs=True,
        )


if __name__ == "__main__":
    unittest.main()
