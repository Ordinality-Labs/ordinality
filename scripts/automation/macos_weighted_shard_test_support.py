"""Synthetic nextest input and paths for weighted-shard tests."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINUX_WEIGHTS_FILE = ROOT / ".config" / "linux-shard-weights.json"
MACOS_WEIGHTS_FILE = ROOT / ".config" / "macos-shard-weights.json"
BASE_NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"
CLI_SHIM = ROOT / "scripts" / "automation" / "macos_weighted_shard.py"


def _make_test_list_payload(suites: dict[str, dict[str, object]], *, test_count: int | None = None) -> dict[str, object]:
    if test_count is None:
        test_count = sum(len(s["testcases"]) for s in suites.values())  # type: ignore[arg-type]
    return {
        "test-count": test_count,
        "rust-suites": suites,
    }


def _tc(ignored: bool = False, status: str = "matches") -> dict[str, object]:
    return {
        "ignored": ignored,
        "filter-match": {"status": status},
    }


def make_test_list_payload(suites: dict[str, dict[str, object]], *, test_count: int | None = None) -> dict[str, object]:
    if test_count is None:
        test_count = sum(len(s["testcases"]) for s in suites.values())  # type: ignore[arg-type]
    return {
        "test-count": test_count,
        "rust-suites": suites,
    }


def test_case(ignored: bool = False, status: str = "matches") -> dict[str, object]:
    return {
        "ignored": ignored,
        "filter-match": {"status": status},
    }


def sample_suites() -> dict[str, dict[str, object]]:
    cli_cases: dict[str, object] = {}
    for idx in range(8):
        cli_cases[f"prop_git_export::exported_history_is_what_git_expects_shard_{idx}"] = test_case()
        cli_cases[f"prop_git_index::index_follows_head_and_staged_work_is_rescued_shard_{idx}"] = test_case()
    for mod in (
        "backend_prop_git_crash",
        "prop_git_import",
        "prop_no_escape",
        "prop_git_agent",
        "prop_git_drift",
        "prop_undo",
        "prop_checkout_safety",
        "prop_roundtrip",
    ):
        for idx in range(3):
            cli_cases[f"{mod}::case_{idx}"] = test_case()
    cli_cases["ignored_suite::manual_case"] = test_case(ignored=True)

    kernel_cases: dict[str, object] = {
        "backend_prop_oplog::crash_replay": test_case(),
        "backend_prop_log::monotonic": test_case(),
        "backend_prop_verify::roundtrip": test_case(),
        "backend_prop_identity::stable": test_case(),
        "unit::fast_a": test_case(),
        "unit::fast_b": test_case(),
        "unit::fast_c": test_case(),
        "unit::ignored_only": test_case(ignored=True, status="mismatch"),
    }
    sign_cases: dict[str, object] = {
        f"sign::case_{i}": test_case() for i in range(12)
    }
    return {
        "pqvcs-cli::cli_git_integration": {
            "package-name": "pqvcs-cli",
            "binary-name": "cli_git_integration",
            "testcases": cli_cases,
        },
        "pqvcs-kernel": {
            "package-name": "pqvcs-kernel",
            "binary-name": "pqvcs_kernel",
            "testcases": kernel_cases,
        },
        "pqvcs-sign": {
            "package-name": "pqvcs-sign",
            "binary-name": "pqvcs_sign",
            "testcases": sign_cases,
        },
    }
