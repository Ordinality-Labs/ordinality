import re
import tomllib
from pathlib import Path
from scripts.automation.harness_helpers import (
    extract_indented_block,
    extract_workflow_job_body,
    read_check_ps1_text,
    strip_yaml_scalar,
)

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
ROOT_CARGO_TOML = ROOT / "Cargo.toml"

# Crates present in MACOS_TESTED_PACKAGES (.github/workflows/check.yml) that are
# intentionally excluded from standard Windows PR core runs (they still run on
# full Windows CI / `full-ci` PRs). Every exclusion must be documented here so
# newly extracted crates cannot silently drift out of Windows PR core coverage.
WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES: dict[str, str] = {
    "pqvcs-path-guard": "low-level path guard; covered transitively by PR core crates and directly on full Windows CI",
    "pqvcs-cli-runtime": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-hosted": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-engine": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-proof": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-rehearse": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-agent": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-inspect": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-mutate": "modular CLI sub-crate exercised end-to-end via pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-cli-bridge-api": "CLI bridge API crate covered transitively by pqvcs-cli on PR core and directly on full Windows CI",
    "pqvcs-wire": "wire protocol crate covered on full Windows CI",
    "pqvcs-wire-proofs": "wire proof crate covered on full Windows CI",
    "pqvcs-hosted-client": "hosted client crate covered on full Windows CI",
    "pqvcs-hosted-net": "hosted networking crate covered on full Windows CI",
    "pqvcs-hosted-service": "hosted service crate covered on full Windows CI",
    "pqvcs-hosted-store": "hosted store crate covered on full Windows CI",
    "pqvcs-platform-signers": "platform signer integration crate covered on full Windows CI",
    "pqvcs-server-error": "server error crate covered on full Windows CI",
    "pqvcs-server-foundation": "server foundation crate covered on full Windows CI",
    "pqvcs-server-hosted-ops": "server hosted-ops crate covered on full Windows CI",
    "pqvcs-server-hosted-runtime": "server hosted-runtime crate covered on full Windows CI",
    "pqvcs-server-identity": "server identity crate covered on full Windows CI",
    "pqvcs-server-ops-core": "server ops-core crate covered on full Windows CI",
    "pqvcs-server-proofs-change": "server change-proofs crate covered on full Windows CI",
    "pqvcs-server-proofs-core": "server core-proofs crate covered on full Windows CI",
    "pqvcs-server-proofs-custody": "server custody-proofs crate covered on full Windows CI",
    "pqvcs-server-proofs-witness": "server witness-proofs crate covered on full Windows CI",
}


def parse_pr_core_packages(check_ps1_text: str) -> list[str]:
    match = re.search(
        r"\$prCorePackages\s*=\s*@\((.*?)\)",
        check_ps1_text,
        flags=re.DOTALL,
    )
    if match is None:
        raise AssertionError("could not locate $prCorePackages in scripts/check.ps1")
    return re.findall(r'"-p",\s*"([^"]+)"', match.group(1))


def parse_macos_tested_packages(workflow_text: str) -> list[str]:
    blocks = re.findall(
        r"MACOS_TESTED_PACKAGES:\s*>-\n((?:\s+-p\s+[A-Za-z0-9_-]+\n)+)",
        workflow_text,
    )
    if not blocks:
        raise AssertionError("could not locate MACOS_TESTED_PACKAGES in .github/workflows/check.yml")
    parsed_blocks = [re.findall(r"-p\s+([A-Za-z0-9_-]+)", block) for block in blocks]
    first = parsed_blocks[0]
    for idx, pkgs in enumerate(parsed_blocks[1:], start=2):
        if pkgs != first:
            raise AssertionError(
                f"MACOS_TESTED_PACKAGES block #{idx} drifted from block #1: {pkgs!r} != {first!r}"
            )
    return first


def parse_workspace_crates(root_cargo_toml_text: str) -> set[str]:
    data = tomllib.loads(root_cargo_toml_text)
    members = data.get("workspace", {}).get("members", [])
    return {Path(member).name for member in members if isinstance(member, str)}


def validate_windows_pr_core_parity(
    pr_core_packages: list[str],
    macos_tested_packages: list[str],
    workspace_crates: set[str],
    excluded_macos_packages: dict[str, str],
) -> list[str]:
    errors: list[str] = []
    pr_core_set = set(pr_core_packages)
    macos_set = set(macos_tested_packages)
    excluded_set = set(excluded_macos_packages)

    if len(pr_core_packages) != len(pr_core_set):
        errors.append(f"$prCorePackages contains duplicate entries: {pr_core_packages!r}")

    unknown_workspace = sorted(pr_core_set - workspace_crates)
    if unknown_workspace:
        errors.append(f"$prCorePackages lists unknown workspace crates: {unknown_workspace}")

    not_in_macos = sorted(pr_core_set - macos_set)
    if not_in_macos:
        errors.append(f"$prCorePackages lists crates absent from MACOS_TESTED_PACKAGES: {not_in_macos}")

    undocumented_omissions = sorted((macos_set - pr_core_set) - excluded_set)
    if undocumented_omissions:
        errors.append(
            "crates in MACOS_TESTED_PACKAGES missing from $prCorePackages without an explicit "
            f"exclusion in WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES: {undocumented_omissions}"
        )

    redundant_exclusions = sorted(excluded_set & pr_core_set)
    if redundant_exclusions:
        errors.append(
            "crates in WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES are now in $prCorePackages "
            f"(remove stale exclusions): {redundant_exclusions}"
        )

    stale_exclusions = sorted(excluded_set - macos_set)
    if stale_exclusions:
        errors.append(
            "crates in WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES are not in MACOS_TESTED_PACKAGES: "
            f"{stale_exclusions}"
        )

    kernel_family = {
        crate
        for crate in workspace_crates
        if (crate == "pqvcs-kernel" or crate.startswith("pqvcs-kernel-"))
        and not crate.endswith("-test-support")
    }
    missing_kernel_family = sorted((kernel_family - pr_core_set) - excluded_set)
    if missing_kernel_family:
        errors.append(
            "kernel-family workspace crates missing from $prCorePackages: "
            f"{missing_kernel_family}"
        )

    return errors


def parse_job_env(workflow_text: str, job_name: str) -> dict[str, str]:
    body_lines = extract_workflow_job_body(workflow_text, job_name).splitlines()
    env_map: dict[str, str] = {}
    for idx, line in enumerate(body_lines):
        if line == "    env:":
            for env_line in extract_indented_block(body_lines, idx, 4):
                stripped = env_line.strip()
                if not stripped or stripped.startswith("#") or ":" not in stripped:
                    continue
                key, raw_value = stripped.split(":", 1)
                env_map[key.strip()] = strip_yaml_scalar(raw_value)
            break
    return env_map


class CheckPs1PrCoreParityMixin:
    def test_check_ps1_pr_core_packages_parity_with_macos_and_kernel_family(self) -> None:
        pr_core_packages = parse_pr_core_packages(read_check_ps1_text(CHECK_PS1))
        macos_tested_packages = parse_macos_tested_packages(CHECK_WORKFLOW.read_text(encoding="utf-8"))
        workspace_crates = parse_workspace_crates(ROOT_CARGO_TOML.read_text(encoding="utf-8"))

        self.assertIn("pqvcs-kernel-store", pr_core_packages)
        errors = validate_windows_pr_core_parity(
            pr_core_packages,
            macos_tested_packages,
            workspace_crates,
            WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES,
        )
        self.assertEqual(errors, [], "\n".join(errors))

    def test_pr_core_parity_guard_rejects_omitted_kernel_store(self) -> None:
        pr_core_packages = parse_pr_core_packages(read_check_ps1_text(CHECK_PS1))
        macos_tested_packages = parse_macos_tested_packages(CHECK_WORKFLOW.read_text(encoding="utf-8"))
        workspace_crates = parse_workspace_crates(ROOT_CARGO_TOML.read_text(encoding="utf-8"))

        without_store = [pkg for pkg in pr_core_packages if pkg != "pqvcs-kernel-store"]
        errors = validate_windows_pr_core_parity(
            without_store,
            macos_tested_packages,
            workspace_crates,
            WINDOWS_PR_CORE_EXCLUDED_MACOS_PACKAGES,
        )
        self.assertTrue(
            any("pqvcs-kernel-store" in err for err in errors),
            f"expected parity guard to reject omitting pqvcs-kernel-store, got: {errors}",
        )

    def test_workflow_shard_jobs_set_ord_test_no_fsync_except_fault_shard(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in (
            "windows_pr_core_shard",
            "windows_secondary_no_default_shard",
            "macos_pr_core_shard",
            "macos_shard",
        ):
            job_env = parse_job_env(workflow_text, job_name)
            self.assertEqual(
                job_env.get("ORD_TEST_NO_FSYNC"),
                "1",
                f"expected {job_name} env to set ORD_TEST_NO_FSYNC: 1, got: {job_env!r}",
            )

        fault_env = parse_job_env(workflow_text, "windows_secondary_fault_shard")
        self.assertNotIn(
            "ORD_TEST_NO_FSYNC",
            fault_env,
            f"windows_secondary_fault_shard must omit ORD_TEST_NO_FSYNC so fault tests run real disk flushes: {fault_env!r}",
        )
