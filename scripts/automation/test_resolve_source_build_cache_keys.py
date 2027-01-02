"""Shared execution contract matrix for actions/resolve-source-build-cache-keys.sh."""

from __future__ import annotations

import unittest

try:
    from scripts.automation.action_cache_keys_contract_support import (
        assert_shared_cache_keys_helper_contract,
        assert_shared_cache_keys_script_execution_contract,
    )
except ImportError:
    from action_cache_keys_contract_support import (
        assert_shared_cache_keys_helper_contract,
        assert_shared_cache_keys_script_execution_contract,
    )


class ResolveSourceBuildCacheKeysTest(unittest.TestCase):
    def test_shared_cache_keys_helper_static_contract(self) -> None:
        assert_shared_cache_keys_helper_contract(self)

    def test_resolve_source_build_cache_keys_execution_matrix(self) -> None:
        assert_shared_cache_keys_script_execution_contract(self)


if __name__ == "__main__":
    unittest.main()
