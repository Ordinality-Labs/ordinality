#!/usr/bin/env python3
"""Automated documentation and CLI help honesty checks for Ordinality.

Ensures public documentation and `pqvcs-sign` Rust CLI `///` doc comments do not:
- label any signature profile as CNSA 2.0 compliant,
- imply CNSA 2.0 compliance via a narrow default-only disclaimer that omits the
  strict ML-DSA-87 profile,
- imply a shipped FIPS-validated build or FIPS module without an explicit
  disclaimer that no FIPS-validated build is offered/shipped,
- make unqualified platform support claims (such as Intel macOS, prebuilt
  binaries, notarized packages, Homebrew formulae, or blanket macOS support),
- claim unshipped or unqualified capabilities (such as hardware-backed keys,
  native HSMs / PKCS#11 drivers, native cloud KMS SDKs, cross-platform OS
  keychain support, third-party compliance certifications, `forge --port`, or a
  shipped background daemon or multi-user landing service), or
- claim that CI validates or tests macOS whenever `.github/workflows/check.yml`
  restricts the `macos` job to `workflow_dispatch`.

Factual citations of published NIST algorithm specifications (such as FIPS 204
and FIPS 180-4) are explicitly allowed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts import doc_honesty_appliance as _appliance, doc_honesty_appliance_flags as _appliance_flags, doc_honesty_billing as _billing, doc_honesty_homebrew as _homebrew, doc_honesty_neovim as _neovim, doc_honesty_onboarding as _onboarding
    from scripts.doc_honesty_scanner import (
        APPLE_SILICON_MACOS_RE, BUG_REPORT_TEMPLATE_REL_PATH, CNSA_NEGATION_RE, CNSA_RE,
        FIPS_NEGATION_RE, PREVIEW_RELEASE_WORKFLOW_REL_PATH, PUBLIC_HTML_FILES,
        RELEASE_WORKFLOW_REL_PATH, REPO, RUST_CLI_DOC_DIRS, extract_workflow_targets, is_macos_ci_manual_only,
        iter_issue_template_files, iter_logical_blocks, iter_public_html_files, iter_public_markdown_files,
        iter_rust_cli_files, iter_spec_markdown_files, repo_macos_ci_is_manual_only,
        scan_markdown_text, scan_paths, scan_repository, scan_rust_cli_doc_comments,
        scan_spec_paths,
    )
except ModuleNotFoundError:
    import doc_honesty_appliance as _appliance, doc_honesty_appliance_flags as _appliance_flags, doc_honesty_billing as _billing, doc_honesty_homebrew as _homebrew, doc_honesty_neovim as _neovim, doc_honesty_onboarding as _onboarding  # type: ignore[import-not-found,no-redef]
    from doc_honesty_scanner import (  # type: ignore[import-not-found,no-redef]
        APPLE_SILICON_MACOS_RE, BUG_REPORT_TEMPLATE_REL_PATH, CNSA_NEGATION_RE, CNSA_RE,
        FIPS_NEGATION_RE, PREVIEW_RELEASE_WORKFLOW_REL_PATH, PUBLIC_HTML_FILES,
        RELEASE_WORKFLOW_REL_PATH, REPO, RUST_CLI_DOC_DIRS, extract_workflow_targets, is_macos_ci_manual_only,
        iter_issue_template_files, iter_logical_blocks, iter_public_html_files, iter_public_markdown_files,
        iter_rust_cli_files, iter_spec_markdown_files, repo_macos_ci_is_manual_only,
        scan_markdown_text, scan_paths, scan_repository, scan_rust_cli_doc_comments,
        scan_spec_paths,
    )


class DocHonestyRepositoryTests(unittest.TestCase):
    def test_public_docs_pass_honesty_scan(self) -> None:
        files = iter_public_markdown_files(REPO)
        for rel in (
            "README.md", "CONTRIBUTING.md", "SECURITY.md", "AGENTS.md", "CLAUDE.md", "SUPPORT.md",
            "LICENSE-COMMERCIAL",
            "docs/index.md", "docs/README.md", "docs/SUMMARY.md", "docs/agent-context/architecture.md", "docs/agent-context/conventions.md", "docs/agent-context/m5-map.md",
            "docs/format-spec/03-keys-and-signatures.md",
            "docs/onramp/README.md", "docs/guides/agent-workflows.md", "docs/guides/five-minute-demo.md",
            "docs/guides/integration-and-conflicts.md", "docs/guides/proofs-and-hosted.md",
            "docs/prototypes/README.md", "actions/sign/README.md", "actions/verify-proof/README.md",
            "actions/verify-provenance/README.md",
            "deploy/appliance/README.md", "infra/pulumi/README.md", "sidecars/ord-mcp/README.md",
            "sidecars/sentry-telemetry/README.md", "editors/vscode/README.md", "editors/neovim/README.md", "site/README.md",
        ):
            self.assertIn(Path(rel), files)
        for html_rel in (
            "docs/prototypes/TryIt.html", "docs/prototypes/index.html", "docs/prototypes/Home.html", "docs/prototypes/HowItWorks.html",
            "site/home.html", "site/workflow.html", "site/try.html", "site/docs.html", "site/status.html", "site/layout.html", "site/404.html", "site/portal.html", "site/pricing.html",
        ):
            self.assertIn(Path(html_rel), PUBLIC_HTML_FILES)
            self.assertTrue((REPO / html_rel).is_file(), html_rel)
        self.assertIn(BUG_REPORT_TEMPLATE_REL_PATH, iter_issue_template_files(REPO))
        rust_files = iter_rust_cli_files(REPO)
        for rel in (
            "crates/pqvcs-sign/src/cli/mod.rs", "crates/pqvcs-sign-cli-schema/src/lib.rs", "crates/pqvcs-sign/src/keys.rs", "crates/pqvcs-sign/src/oidc.rs",
            "crates/pqvcs-cli/src/cli.rs", "crates/pqvcs-cli-hosted/src/hosted.rs", "crates/pqvcs-hosted-service/src/bin/pqvcs_billing_service.rs", "crates/pqvcs-hosted-service/src/bin/pqvcs_appliance.rs", "sidecars/ord-tui/src/main.rs", "sidecars/ord-mcp/src/main.rs", "sidecars/sentry-telemetry/src/cli.rs",
        ):
            self.assertIn(Path(rel), rust_files)
        violations = scan_repository(REPO)
        self.assertEqual(violations, [], "Documentation honesty violations found:\n" + "\n".join(violations))

    def test_release_workflows_are_unified_and_documented_in_readme(self) -> None:
        release_text = (REPO / RELEASE_WORKFLOW_REL_PATH).read_text(encoding="utf-8")
        preview_text = (REPO / PREVIEW_RELEASE_WORKFLOW_REL_PATH).read_text(encoding="utf-8")
        release_targets = extract_workflow_targets(release_text)
        preview_targets = extract_workflow_targets(preview_text)
        expected_targets = {
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "aarch64-pc-windows-msvc",
        }
        self.assertEqual(release_targets, expected_targets)
        self.assertEqual(preview_targets, expected_targets)
        self.assertIn("!v*-*", release_text)
        self.assertIn("SHA256SUMS", release_text)
        self.assertIn("SHA256SUMS", preview_text)
        self.assertNotIn("SHA256SUMS.txt", preview_text)

        readme_text = (REPO / "README.md").read_text(encoding="utf-8")
        for target in sorted(expected_targets):
            self.assertIn(target, readme_text, f"README.md must document shipped release target {target}")
        self.assertEqual(_appliance.extract_workflow_archive_prefixes(release_text), _appliance.extract_workflow_archive_prefixes(preview_text))
        self.assertEqual(_appliance.check_release_and_sidecar_doc_parity(REPO), [])

    def test_strict_profile_row_has_no_cnsa_label(self) -> None:
        spec = (REPO / "docs/format-spec/03-keys-and-signatures.md").read_text(encoding="utf-8")
        strict_rows = [line for line in spec.splitlines() if "`pqvcs-profile-strict-v1`" in line]
        self.assertEqual(len(strict_rows), 1)
        self.assertTrue(strict_rows[0].startswith("| Strict |"))
        self.assertNotIn("CNSA", strict_rows[0])

    def test_required_disclaimers_cover_both_profiles_and_no_fips_build(self) -> None:
        for rel in ("README.md", "docs/onramp/README.md"):
            text = (REPO / rel).read_text(encoding="utf-8")
            matching = [" ".join(ln.strip() for _, ln in blk) for blk in iter_logical_blocks(text) if CNSA_RE.search(" ".join(ln.strip() for _, ln in blk))]
            self.assertTrue(matching, f"{rel} must contain an explicit CNSA 2.0 non-compliance disclaimer")
            combined = " ".join(matching)
            self.assertRegex(combined, re.compile(r"\bdefault\b", re.IGNORECASE), rel)
            self.assertRegex(combined, re.compile(r"\bstrict\b", re.IGNORECASE), rel)
            self.assertRegex(combined, CNSA_NEGATION_RE, rel)
            self.assertRegex(combined, FIPS_NEGATION_RE, rel)

    def test_check_workflow_macos_job_is_continuous(self) -> None:
        self.assertFalse(repo_macos_ci_is_manual_only(REPO))

    def test_macos_workflow_trigger_matches_public_disclaimers(self) -> None:
        if repo_macos_ci_is_manual_only(REPO):
            pat = re.compile(r"macOS\s+is\s+not\s+a\s+supported(?:\s+native|\s+or\s+CI-validated)?\s+platform", re.IGNORECASE)
            for rel in ("README.md", "docs/onramp/README.md"):
                self.assertRegex((REPO / rel).read_text(encoding="utf-8"), pat, f"{rel} must state that macOS is not a supported platform while macos CI is manual-only")
        else:
            bug_report = (REPO / BUG_REPORT_TEMPLATE_REL_PATH).read_text(encoding="utf-8")
            self.assertRegex(bug_report, APPLE_SILICON_MACOS_RE, "bug_report.yml must include Apple Silicon macOS")
            for rel in ("README.md", "docs/onramp/README.md"):
                self.assertRegex((REPO / rel).read_text(encoding="utf-8"), re.compile(r"\baarch64-apple-darwin\b"), rel)

    def test_spec_paths_and_links_resolve(self) -> None:
        files = iter_spec_markdown_files(REPO)
        for rel in (
            "README.md", "docs/format-spec/01-encoding.md", "docs/guides/proofs-and-hosted.md",
            "docs/m2/format.md", "docs/m3/format.md", "docs/m4/approved-wire-table.md",
            "docs/m5/verifier-contract.md", "docs/m7/operations-telemetry.md",
            "docs/m8/wire-compatibility.md", "docs/m9/design.md",
            "deploy/appliance/README.md", "actions/sign/README.md",
        ):
            self.assertIn(Path(rel), files)
        violations = scan_spec_paths(REPO)
        self.assertEqual(violations, [], "Spec path-integrity violations found:\n" + "\n".join(violations))

    def test_entry_points_index_self_hosted_appliance_readme(self) -> None:
        self.assertTrue((REPO / "deploy/appliance/README.md").is_file())
        for rel in ("README.md", "docs/README.md", "docs/guides/proofs-and-hosted.md"):
            content = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("deploy/appliance/README.md", content, f"{rel} must link to deploy/appliance/README.md")
            if rel == "docs/README.md":
                self.assertNotIn("ordinality-labs.github.io/ordinality", content)
                for target in ("https://ordinality.dev/", "SUMMARY.md", "prototypes/README.md"):
                    self.assertIn(target, content)


class DocHonestySyntheticTests(unittest.TestCase):
    def test_rejects_strict_cnsa_profile_label(self) -> None:
        sample = (
            "| Profile | Profile ID (ASCII) | Length | Hex | Algorithms |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| Strict (CNSA 2.0) | `pqvcs-profile-strict-v1` | 23 | `7071` | ML-DSA-87 only |\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("03-keys-and-signatures.md:3:", violations[0])
        self.assertIn("CNSA 2.0", violations[0])

    def test_rejects_narrow_default_only_cnsa_disclaimer(self) -> None:
        sample = (
            "- The default composite profile is not represented as CNSA 2.0 compliant, and\n"
            "  no FIPS-validated build or cryptographic certification is offered.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("README.md:1:", violations[0])
        self.assertIn("strict profile", violations[0])

    def test_rejects_unqualified_fips_module_reference(self) -> None:
        sample = (
            "The interim ID exists because some builds (the `aws-lc-rs` backend, and the\n"
            "FIPS module, which ignores ML-DSA context strings) cannot sign with a context.\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("03-keys-and-signatures.md:2:", violations[0])
        self.assertIn("FIPS", violations[0])

    def test_rejects_fips_140_validation_claim(self) -> None:
        sample = "This binary uses a FIPS 140-3 validated module.\n"
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(len(violations), 1)
        self.assertIn("README.md:1:", violations[0])

    def test_allows_factual_fips_algorithm_standards_and_explicit_negations(self) -> None:
        sample = (
            "| `ML-DSA-87` | 9 | Strict | Pure ML-DSA-87 (FIPS 204), empty context |\n"
            "| `sha384` | SHA-384 (FIPS 180-4) | 48 bytes | The default |\n\n"
            "The interim ID exists because upstream FIPS modules ignore ML-DSA context\n"
            "strings; Ordinality does not ship a FIPS-validated build.\n\n"
            "- Neither the default composite profile nor the strict ML-DSA-87 profile is\n"
            "  represented as CNSA 2.0 compliant, and no FIPS-validated build or\n"
            "  cryptographic certification is offered.\n"
        )
        violations = scan_markdown_text("docs/format-spec/03-keys-and-signatures.md", sample)
        self.assertEqual(violations, [])

    def test_scan_repository_reports_violations_in_temp_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/format-spec").mkdir(parents=True)
            (root / "README.md").write_text("- The default composite profile is not represented as CNSA 2.0 compliant.\n", encoding="utf-8")
            (root / "docs/format-spec/03-keys-and-signatures.md").write_text("| Strict (CNSA 2.0) | `pqvcs-profile-strict-v1` |\n", encoding="utf-8")
            violations = scan_repository(root)
            self.assertEqual(len(violations), 2)
            self.assertTrue(any(v.startswith("README.md:1:") for v in violations))
            self.assertTrue(any(v.startswith("docs/format-spec/03-keys-and-signatures.md:1:") for v in violations))

    def test_rejects_unqualified_platform_and_capability_claims_in_expanded_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("docs/guides", "docs/prototypes", "actions/sign", "deploy/appliance", "infra/pulumi"):
                (root / rel).mkdir(parents=True)
            (root / "CONTRIBUTING.md").write_text("Install with `brew install ord` on Intel macOS.\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("Ordinality is SOC 2 certified and uses hardware-backed keys via HSM.\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("Ordinality ships a background daemon.\n", encoding="utf-8")
            (root / "CLAUDE.md").write_text("Uses FIPS 140-3 validated modules.\n", encoding="utf-8")
            (root / "SUPPORT.md").write_text("Start `ord forge --port 9000` for support.\n", encoding="utf-8")
            (root / "actions/sign/README.md").write_text("Certified CNSA 2.0 compliant.\n", encoding="utf-8")
            (root / "deploy/appliance/README.md").write_text("Supports Intel macOS out of the box.\n", encoding="utf-8")
            (root / "infra/pulumi/README.md").write_text("Runs a production hosted service with HSM keys.\n", encoding="utf-8")
            (root / "docs/guides/integration-and-conflicts.md").write_text("Ordinality ships a background daemon and supports Linux, macOS, and Windows.\n", encoding="utf-8")
            (root / "docs/prototypes/README.md").write_text("Start the server with `ord forge --port 8080`.\n", encoding="utf-8")
            violations = scan_repository(root)
            expected = (
                ("CONTRIBUTING.md:1:", ""),
                ("SECURITY.md:1:", "certification"),
                ("SECURITY.md:1:", "hardware-backed"),
                ("AGENTS.md:1:", "daemon"),
                ("CLAUDE.md:1:", "FIPS"),
                ("SUPPORT.md:1:", "forge --port"),
                ("actions/sign/README.md:1:", "CNSA 2.0"),
                ("deploy/appliance/README.md:1:", "platform"),
                ("infra/pulumi/README.md:1:", "hardware-backed"),
                ("docs/guides/integration-and-conflicts.md:1:", "daemon"),
                ("docs/guides/integration-and-conflicts.md:1:", "platform"),
                ("docs/prototypes/README.md:1:", "forge --port"),
            )
            for prefix, needle in expected:
                self.assertTrue(any(v.startswith(prefix) and needle in v for v in violations), violations)

    def test_rejects_unqualified_signer_backends_under_important_limitations(self) -> None:
        sample = (
            "## Important limitations\n\n"
            "- `pqvcs-sign` supports pluggable signer backends (software keys, OS keychain,\n"
            "  PKCS#11 HSM, cloud KMS).\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertTrue(any("PKCS#11" in v or "HSM" in v for v in violations), violations)
        self.assertTrue(any("cloud KMS" in v for v in violations), violations)
        self.assertTrue(any("OS keychain" in v for v in violations), violations)
        self.assertEqual(len(violations), 3, violations)

    def test_allows_qualified_signer_backends_under_important_limitations(self) -> None:
        sample = (
            "## Important limitations\n\n"
            "- `pqvcs-sign` supports native OS keychain storage (macOS Keychain,\n"
            "  Linux Secret Service, and Windows Credential Manager), opt-in native\n"
            "  PKCS#11 module loading via `cryptoki` (`--features pkcs11`) or optional\n"
            "  `PQVCS_PKCS11_HELPER`, and native HTTPS cloud KMS signers (AWS KMS,\n"
            "  GCP KMS, Azure Key Vault; requires `--features https-transport`) or\n"
            "  optional `PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER` bridges.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(violations, [])

    def test_rejects_unqualified_native_cryptoki_pkcs11_in_markdown(self) -> None:
        sample = (
            "- `pqvcs-sign` supports native PKCS#11 module loading via `cryptoki` "
            "or optional `PQVCS_PKCS11_HELPER`.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("--features pkcs11", violations[0])

    def test_allows_helper_only_pkcs11_and_feature_qualified_cryptoki_in_markdown(self) -> None:
        sample = (
            "- `pqvcs-sign` supports PKCS#11 HSMs via `PQVCS_PKCS11_HELPER` by default.\n"
            "- Direct `cryptoki` loading requires the opt-in `pkcs11` feature (`--features pkcs11`).\n"
            "- `ord` device keys are software keys, not hardware-backed keys.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(violations, [])

    def test_rejects_stale_helper_only_and_unix_only_signer_backends_in_markdown(self) -> None:
        sample = (
            "- `--signer-backend`: `os-keychain` is Unix-only (macOS/Linux only; no native Windows keychain).\n"
            "- `--signer-backend`: `pkcs11` delegates to `PQVCS_PKCS11_HELPER` and does not ship native in-process HSM drivers.\n"
            "- `--signer-backend`: `cloud-kms` uses `PQVCS_KMS_HELPER` with no native cloud SDKs.\n"
        )
        violations = scan_markdown_text("docs/onramp/README.md", sample)
        self.assertTrue(any(v.startswith("docs/onramp/README.md:1:") and "Unix-only" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("docs/onramp/README.md:2:") and "PKCS#11" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("docs/onramp/README.md:3:") and "cloud KMS" in v for v in violations), violations)

    def test_rejects_unqualified_signer_backends_in_rust_cli_doc_comments(self) -> None:
        bad_rust = (
            "/// Early developer preview: supports software keys, OS keychain, PKCS#11 HSM,\n"
            "/// and cloud KMS signers.\n"
            "pub struct Cli {}\n\n"
            "/// Trusted PEM CA bundle for HTTPS KMS endpoints.\n"
            "pub struct CaArgs {}\n"
        )
        violations = scan_rust_cli_doc_comments("crates/pqvcs-sign/src/cli/mod.rs", bad_rust)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/cli/mod.rs:1:") and "HSM" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/cli/mod.rs:2:") and "cloud KMS" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/cli/mod.rs:1:") and "OS keychain" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/cli/mod.rs:5:") and "cloud KMS" in v for v in violations), violations)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates/pqvcs-sign/src").mkdir(parents=True)
            (root / "crates/pqvcs-sign/src/keys.rs").write_text(
                "/// PKCS#11 HSM or smart card (`pkcs11:...`).\n"
                "pub enum Backend { Pkcs11 }\n",
                encoding="utf-8",
            )
            repo_violations = scan_repository(root)
            self.assertEqual(len(repo_violations), 1, repo_violations)
            self.assertTrue(repo_violations[0].startswith("crates/pqvcs-sign/src/keys.rs:1:"))

    def test_allows_qualified_signer_backends_in_rust_cli_doc_comments(self) -> None:
        good_rust = (
            "/// Early developer preview: supports local software keys, native OS keychain\n"
            "/// storage (macOS Keychain, Linux Secret Service, Windows Credential Manager),\n"
            "/// native PKCS#11 module loading (`cryptoki`, requires `--features pkcs11`)\n"
            "/// and optional `PQVCS_PKCS11_HELPER`, and native HTTPS cloud KMS signers\n"
            "/// (`--features https-transport`) or optional `PQVCS_KMS_ENDPOINT` /\n"
            "/// `PQVCS_KMS_HELPER` bridges.\n"
            "pub struct Cli {}\n"
        )
        self.assertEqual(scan_rust_cli_doc_comments("crates/pqvcs-sign/src/cli/mod.rs", good_rust), [])

    def test_rejects_unqualified_native_cryptoki_pkcs11_in_rust_cli_doc_comments(self) -> None:
        bad_rust = (
            "/// Native PKCS#11 module loading (`pkcs11:...` via `cryptoki`) or optional\n"
            "/// external helper bridge (`PQVCS_PKCS11_HELPER`).\n"
            "pub enum Backend { Pkcs11 }\n"
        )
        violations = scan_rust_cli_doc_comments("crates/pqvcs-sign/src/keys.rs", bad_rust)
        self.assertEqual(len(violations), 1, violations)
        self.assertTrue(violations[0].startswith("crates/pqvcs-sign/src/keys.rs:1:"), violations)
        self.assertIn("--features pkcs11", violations[0])

    def test_rejects_stale_helper_only_and_unix_only_signer_backends_in_rust_cli_doc_comments(self) -> None:
        stale_rust = (
            "/// Operating-system keychain lookup (native on macOS/Linux only, external helper on Windows).\n"
            "pub struct Keychain {}\n\n"
            "/// External PKCS#11 helper bridge (`PQVCS_PKCS11_HELPER`, no native HSM driver).\n"
            "pub struct Pkcs11 {}\n\n"
            "/// External cloud KMS helper (`PQVCS_KMS_HELPER`, no native cloud SDKs).\n"
            "pub struct CloudKms {}\n\n"
            "/// Select a signer backend (`software`, Unix-only `os-keychain`, external-helper `pkcs11`, or external-helper/HTTPS-proxy `cloud-kms`).\n"
            "pub struct Args {}\n"
        )
        violations = scan_rust_cli_doc_comments("crates/pqvcs-sign/src/keys.rs", stale_rust)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:1:") and "Unix-only" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:4:") and "PKCS#11" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:7:") and "cloud KMS" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:10:") and "Unix-only" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:10:") and "PKCS#11" in v for v in violations), violations)
        self.assertTrue(any(v.startswith("crates/pqvcs-sign/src/keys.rs:10:") and "cloud KMS" in v for v in violations), violations)

    def test_allows_explicit_platform_and_capability_disclaimers(self) -> None:
        sample = (
            "Intel macOS (`x86_64-apple-darwin`), prebuilt binaries, notarized packages, "
            "and Homebrew formulae are not published in this preview.\n\n"
            "Device keys are software keys, not hardware-backed keys.\n\n"
            "Do not claim FIPS validation, CNSA 2.0 compliance, hardware-backed keys, "
            "or SOC 2 certification.\n\n"
            "Ordinality has no server, no background daemon, and no multi-user landing service.\n"
        )
        violations = scan_markdown_text("README.md", sample)
        self.assertEqual(violations, [])

    def test_rejects_stale_source_only_and_no_homebrew_claims_when_release_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (".github/workflows", "packaging/homebrew", "docs/guides"):
                (root / rel).mkdir(parents=True)
            (root / ".github/workflows/release.yml").write_text("name: release\n", encoding="utf-8")
            (root / "packaging/homebrew/ordinality.rb.tmpl").write_text("class Ordinality < Formula\nend\n", encoding="utf-8")
            (root / "docs/guides/proofs-and-hosted.md").write_text(
                "This preview is source-only with no published release binaries and no Homebrew formula.\n",
                encoding="utf-8",
            )
            violations = scan_repository(root)
            self.assertTrue(
                any(v.startswith("docs/guides/proofs-and-hosted.md:1:") and "source-only" in v for v in violations),
                violations,
            )
            self.assertTrue(
                any(v.startswith("docs/guides/proofs-and-hosted.md:1:") and "no-Homebrew" in v for v in violations),
                violations,
            )

    def test_detects_workflow_dispatch_macos_gate(self) -> None:
        manual = "name: check\njobs:\n  macos:\n    needs: [scope]\n    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n    steps:\n      - run: echo ok\n"
        continuous = "name: check\njobs:\n  macos:\n    needs: [scope]\n    if: needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n    steps:\n      - if: github.event_name == 'workflow_dispatch'\n        run: echo ok\n"
        mixed = "name: check\njobs:\n  macos:\n    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch'\n    runs-on: macos-15\n"
        self.assertTrue(is_macos_ci_manual_only(manual))
        self.assertFalse(is_macos_ci_manual_only(continuous))
        self.assertFalse(is_macos_ci_manual_only(mixed))

    def test_rejects_false_macos_ci_claims_when_manual_only(self) -> None:
        readme_sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`), Windows\n"
            "  (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`).\n"
            "  Intel macOS (`x86_64-apple-darwin`) is not supported.\n"
        )
        onramp_sample = (
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux,\n"
            "  Apple Silicon macOS (`macos-15`), and Windows, and tests the GitHub Action on\n"
            "  Linux runners only.\n"
        )
        readme_v = scan_markdown_text("README.md", readme_sample, macos_ci_manual_only=True)
        onramp_v = scan_markdown_text("docs/onramp/README.md", onramp_sample, macos_ci_manual_only=True)
        self.assertEqual(len(readme_v), 1)
        self.assertIn("README.md:2:", readme_v[0])
        self.assertIn("workflow_dispatch", readme_v[0])
        self.assertEqual(len(onramp_v), 1)
        self.assertIn("docs/onramp/README.md:2:", onramp_v[0])
        self.assertIn("workflow_dispatch", onramp_v[0])

    def test_accepts_honest_unsupported_macos_statements_when_manual_only(self) -> None:
        sample = (
            "- Native source builds are validated in CI on Linux (`x86_64`) and Windows\n"
            "  (`x86_64`). macOS is not a supported platform in this preview (the `macos-15`\n"
            "  workflow job runs only on manual dispatch); macOS evaluators should use the\n"
            "  Linux evaluation container.\n\n"
            "- **Supported platforms and tested runners.** CI tests `pqvcs-sign` on Linux\n"
            "  and Windows. macOS is not a supported or CI-validated platform in this\n"
            "  preview (the `macos-15` workflow job runs only on manual dispatch).\n\n"
            "- Only Linux and Windows are targeted; macOS is not supported or tested in CI.\n\n"
            "- On Linux and macOS (Unix), the key directory is created with mode 0700.\n"
        )
        violations = scan_markdown_text("README.md", sample, macos_ci_manual_only=True)
        self.assertEqual(violations, [])

    def test_scan_repository_enforces_macos_ci_honesty_from_check_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "docs/onramp").mkdir(parents=True)
            wf = root / ".github/workflows/check.yml"
            wf.write_text("jobs:\n  macos:\n    if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n", encoding="utf-8")
            (root / "README.md").write_text("- Native source builds are validated in CI on Linux and Apple Silicon macOS (`macos-15`).\n", encoding="utf-8")
            (root / "docs/onramp/README.md").write_text("- CI tests `pqvcs-sign` on Linux and Windows. macOS is not a supported or CI-validated platform in this preview.\n", encoding="utf-8")
            violations = scan_repository(root)
            self.assertEqual(len(violations), 1)
            self.assertTrue(violations[0].startswith("README.md:1:"))
            wf.write_text("jobs:\n  macos:\n    if: needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n", encoding="utf-8")
            continuous_violations = scan_repository(root)
            self.assertEqual(len(continuous_violations), 1)
            self.assertTrue(continuous_violations[0].startswith("docs/onramp/README.md:1:"))
            (root / "docs/onramp/README.md").write_text("- CI tests `pqvcs-sign` on Linux, Apple Silicon macOS (`macos-15`), and Windows. Intel macOS (`x86_64-apple-darwin`) is not supported.\n", encoding="utf-8")
            self.assertEqual(scan_repository(root), [])

    def test_rejects_blanket_unsupported_macos_when_continuous_and_allows_narrow_disclaimers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (".github/workflows", ".github/ISSUE_TEMPLATE", "docs/onramp"):
                (root / rel).mkdir(parents=True)
            (root / ".github/workflows/check.yml").write_text("jobs:\n  macos:\n    if: needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("Note: macOS is not a supported platform for the local `ord` CLI in this preview.\n", encoding="utf-8")
            (root / "docs/onramp/README.md").write_text("Prebuilt macOS binaries are not published in this preview.\n", encoding="utf-8")
            (root / ".github/ISSUE_TEMPLATE/bug_report.yml").write_text("description: Note that macOS is not a supported platform.\noptions:\n  - Linux\n  - Windows\n", encoding="utf-8")
            violations = scan_repository(root)
            self.assertTrue(any(v.startswith("CONTRIBUTING.md:1:") for v in violations), violations)
            self.assertTrue(any(v.startswith("docs/onramp/README.md:1:") for v in violations), violations)
            self.assertTrue(any(v.startswith(".github/ISSUE_TEMPLATE/bug_report.yml:1:") and "blanket" in v for v in violations), violations)
            self.assertTrue(any(v.startswith(".github/ISSUE_TEMPLATE/bug_report.yml:1:") and "omits Apple Silicon" in v for v in violations), violations)
            (root / "CONTRIBUTING.md").write_text("Intel macOS (`x86_64-apple-darwin`) is not supported natively.\n", encoding="utf-8")
            (root / "docs/onramp/README.md").write_text("Apple Silicon macOS (`aarch64-apple-darwin`) preview binaries are ad-hoc signed and not Apple Developer notarized. Intel macOS (`x86_64-apple-darwin`) is not supported.\n", encoding="utf-8")
            (root / ".github/ISSUE_TEMPLATE/bug_report.yml").write_text("description: Intel macOS (`x86_64-apple-darwin`) is not supported natively.\noptions:\n  - Linux\n  - macOS (Apple Silicon)\n  - Windows\n", encoding="utf-8")
            self.assertEqual(scan_repository(root), [])

    def test_rejects_lock_mode_identifiers_in_public_docs(self) -> None:
        sample = (
            "Opens the repository with an exclusive write lock (`LockMode::Write`).\n"
            "Read-only commands take a shared read lock (`LockMode::Read`).\n"
        )
        violations = scan_markdown_text("docs/guides/proofs-and-hosted.md", sample)
        self.assertEqual(len(violations), 2)
        self.assertIn("docs/guides/proofs-and-hosted.md:1:", violations[0])
        self.assertIn("LockMode::", violations[0])
        self.assertIn("docs/guides/proofs-and-hosted.md:2:", violations[1])

    def test_rejects_stray_merge_markers_but_allows_inline_marker_docs(self) -> None:
        violations = scan_markdown_text("docs/m2/README.md", "Some text\n||||||| 1f7e7988\nMore text\n")
        self.assertEqual(len(violations), 1)
        self.assertIn("docs/m2/README.md:2:", violations[0])
        self.assertIn("merge conflict marker", violations[0])
        good = "A text conflict uses marker lines `<<<<<<< current`, `||||||| after agent run`, `=======` and `>>>>>>> before agent run`.\n"
        self.assertEqual(scan_markdown_text("docs/m2/README.md", good), [])

    def test_rejects_demand_test_kit_links_in_public_entry_points_and_guides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/guides").mkdir(parents=True)
            (root / "README.md").write_text("See [demo](docs/m5/demand-test-kit.md).\n", encoding="utf-8")
            (root / "docs/README.md").write_text("- [Demo](m5/demand-test-kit.md)\n", encoding="utf-8")
            (root / "docs/guides/five-minute-demo.md").write_text("Based on docs/m5/demand-test-kit.md.\n", encoding="utf-8")
            violations = scan_repository(root)
            self.assertEqual(len(violations), 3)
            for prefix in ("README.md:1:", "docs/README.md:1:", "docs/guides/five-minute-demo.md:1:"):
                self.assertTrue(any(v.startswith(prefix) for v in violations))

    def test_rejects_internal_milestone_and_planning_jargon_in_public_guides(self) -> None:
        guide_sample = "This format is not frozen until M8.\nName pending decision D5.\nRun `python docs/m9/corpus_tool.py replay`.\n"
        violations = scan_markdown_text("docs/m2/README.md", guide_sample)
        self.assertEqual(len(violations), 3)
        for line_no in (1, 2, 3):
            self.assertIn(f"docs/m2/README.md:{line_no}:", violations[line_no - 1])
        onramp_violations = scan_markdown_text("docs/onramp/format.md", "Uses the M1 canonical encoding.\n")
        self.assertEqual(len(onramp_violations), 1)
        self.assertIn("docs/onramp/format.md:1:", onramp_violations[0])
        self.assertEqual(scan_markdown_text("docs/format-spec/01-encoding.md", "Not frozen until M8.\n"), [])

    def test_spec_path_check_rejects_missing_paths_broken_links_and_forbidden_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("docs/m3", "docs/guides", "docs/m6", "docs/m9", "deploy/appliance", "actions/sign", "crates/demo/src"):
                (root / rel).mkdir(parents=True)
            (root / "crates/demo/src/lib.rs").write_text("", encoding="utf-8")
            (root / "README.md").write_text("See `crates/demo/src/gone.rs`.\n", encoding="utf-8")
            (root / "docs/guides/g.md").write_text("See [broken](../m2/nope.md).\n", encoding="utf-8")
            (root / "docs/m6/spec.md").write_text("See [broken](missing.md).\n", encoding="utf-8")
            (root / "docs/m9/spec.md").write_text("See `crates/demo/src/missing_m9.rs`.\n", encoding="utf-8")
            (root / "deploy/appliance/README.md").write_text("See [broken](missing_deploy.md).\n", encoding="utf-8")
            (root / "actions/sign/README.md").write_text("See [broken](missing_action.md).\n", encoding="utf-8")
            (root / "docs/m3/format.md").write_text(
                "See `crates/demo/src/missing.rs` and [gone](../m2/missing.md).\n"
                "Legacy `.kiro/specs/m3/design.md` and `docs/decisions-log.md`.\n",
                encoding="utf-8",
            )
            violations = scan_spec_paths(root)
            for needle in (
                "README.md:1:",
                "docs/guides/g.md:1:",
                "docs/m6/spec.md:1:",
                "docs/m9/spec.md:1:",
                "deploy/appliance/README.md:1:",
                "actions/sign/README.md:1:",
                "crates/demo/src/missing.rs",
                "../m2/missing.md",
                ".kiro/",
            ):
                self.assertTrue(any(needle in v for v in violations), violations)
            (root / "docs/m3/format.md").write_text("Recorded in `docs/decisions-log.md`.\n", encoding="utf-8")
            decisions_violations = [v for v in scan_spec_paths(root) if v.startswith("docs/m3/format.md:")]
            self.assertEqual(len(decisions_violations), 1)
            self.assertIn("docs/decisions-log.md", decisions_violations[0])

    def test_spec_path_check_skips_fenced_blocks_and_placeholder_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("docs/m2", "docs/m3", "crates/demo/src"):
                (root / rel).mkdir(parents=True)
            (root / "crates/demo/src/lib.rs").write_text("", encoding="utf-8")
            (root / "crates/demo/src/other.rs").write_text("", encoding="utf-8")
            (root / "docs/m2/format.md").write_text("# M2\n", encoding="utf-8")
            (root / "docs/m3/format.md").write_text(
                "Valid `crates/demo/src/lib.rs#L1`, `crates/demo/src/{lib.rs,other.rs}`, and [M2](../m2/format.md#m2).\n"
                "Placeholders `crates/demo/src/<module>.rs`, `crates/*/src/lib.rs`, and [example](../m2/<name>.md).\n"
                "External [link](https://example.com/nonexistent) and [anchor](#top) are ignored.\n"
                "```text\nInside fence: `crates/missing/file.rs` .kiro/specs/foo docs/decisions-log.md [bad](../nope.md)\n```\n"
                "~~~sh\nInside tilde fence: `crates/also/missing.rs` .kiro/bar\n~~~\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_spec_paths(root), [])

    def test_rejects_overclaiming_and_underclaiming_drift_across_docs_actions_and_tryit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                ".github/workflows",
                "actions/verify-proof",
                "actions/sign",
                "docs/prototypes",
            ):
                (root / rel).mkdir(parents=True)

            # Case 1: Over-claiming when workflows do NOT ship x86_64-apple-darwin or binaries.
            (root / ".github/workflows/check.yml").write_text(
                "jobs:\n  macos:\n    if: github.event_name == 'workflow_dispatch'\n    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "Prebuilt binaries support Intel macOS (`x86_64-apple-darwin`) and CI validates macOS.\n",
                encoding="utf-8",
            )
            over_violations = scan_repository(root)
            self.assertTrue(any("platform support" in v for v in over_violations), over_violations)
            self.assertTrue(any("workflow_dispatch" in v for v in over_violations), over_violations)

            # Case 2: Under-claiming when continuous macos-15 CI + 6-target release workflows exist.
            (root / ".github/workflows/check.yml").write_text(
                "jobs:\n  macos:\n    if: needs.scope.outputs.skip != 'true'\n    runs-on: macos-15\n",
                encoding="utf-8",
            )
            (root / ".github/workflows/release.yml").write_text(
                "jobs:\n  build:\n    strategy:\n      matrix:\n        include:\n"
                "          - target: x86_64-unknown-linux-gnu\n"
                "          - target: x86_64-apple-darwin\n"
                "          - target: aarch64-apple-darwin\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                "This preview is source-only with no published release binaries.\n"
                "Intel macOS (`x86_64-apple-darwin`) is not supported natively.\n",
                encoding="utf-8",
            )
            (root / "actions/verify-proof/README.md").write_text(
                "Note: macOS is not a supported platform in this preview.\n",
                encoding="utf-8",
            )
            (root / "actions/sign/README.md").write_text(
                "Ordinality is currently a source-only developer preview.\n",
                encoding="utf-8",
            )
            (root / "docs/prototypes/TryIt.html").write_text(
                "<html><body>\n"
                "<span>TRY ORDINALITY · SOURCE PREVIEW · APACHE 2.0</span>\n\n"
                "<p>Ordinality is currently a source-only developer preview.</p>\n\n"
                "<script>var qsData = { install: '<span>Source-only early preview</span>' };</script>\n"
                "</body></html>\n",
                encoding="utf-8",
            )
            under_violations = scan_repository(root)
            self.assertTrue(any(v.startswith("README.md:1:") and "source-only" in v for v in under_violations), under_violations)
            self.assertTrue(any(v.startswith("README.md:2:") and "Intel macOS" in v for v in under_violations), under_violations)
            self.assertTrue(any(v.startswith("actions/verify-proof/README.md:1:") and "blanket" in v for v in under_violations), under_violations)
            self.assertTrue(any(v.startswith("actions/sign/README.md:1:") and "source-only" in v for v in under_violations), under_violations)
            self.assertTrue(any(v.startswith("docs/prototypes/TryIt.html:2:") and "source-only" in v for v in under_violations), under_violations)
            self.assertTrue(any(v.startswith("docs/prototypes/TryIt.html:6:") and "source-only" in v for v in under_violations), under_violations)

            # Case 3: Aligned docs pass cleanly when x86_64-apple-darwin and binaries are shipped.
            (root / "README.md").write_text(
                "Prebuilt binaries ship for Linux (`x86_64-unknown-linux-gnu`), Apple Silicon macOS (`aarch64-apple-darwin`), and Intel macOS (`x86_64-apple-darwin`).\n",
                encoding="utf-8",
            )
            (root / "actions/verify-proof/README.md").write_text(
                "Tested on Linux and Apple Silicon macOS (`macos-15`).\n",
                encoding="utf-8",
            )
            (root / "actions/sign/README.md").write_text(
                "Downloads prebuilt `pqvcs-sign` verified against `SHA256SUMS`.\n",
                encoding="utf-8",
            )
            (root / "docs/prototypes/TryIt.html").write_text(
                "<html><body><span>TRY ORDINALITY · EARLY DEVELOPER PREVIEW</span>"
                "<p>Install prebuilt binaries for Intel macOS (`x86_64-apple-darwin`) and Apple Silicon macOS.</p>"
                "</body></html>\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_repository(root), [])

    def test_rejects_blanket_ord_hosted_offline_claims_and_missing_appliance_links(self) -> None:
        bad_md = (
            "`ord hosted` commands operate strictly locally on repository metadata "
            "and never contact a server or remote host.\n"
        )
        violations = scan_markdown_text("docs/guides/proofs-and-hosted.md", bad_md)
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("ord hosted", violations[0])

        good_md = (
            "In default offline builds, `ord hosted` never contacts a remote server; "
            "opt-in `--features hosted-client` builds add TLS appliance sync.\n"
        )
        self.assertEqual(scan_markdown_text("docs/guides/proofs-and-hosted.md", good_md), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("deploy/appliance", "docs/prototypes"):
                (root / rel).mkdir(parents=True)
            (root / "deploy/appliance/README.md").write_text("# Appliance\n", encoding="utf-8")
            (root / "README.md").write_text(
                "`ord hosted` (strictly local; never contacts a remote server).\n",
                encoding="utf-8",
            )
            (root / "docs/README.md").write_text("# Docs\n", encoding="utf-8")
            (root / "docs/prototypes/index.html").write_text(
                "<html><body><div class='notice-bar'>Strictly local. "
                "<code>ord hosted</code> never contacts a remote server.</div></body></html>\n",
                encoding="utf-8",
            )
            repo_violations = scan_repository(root)
            self.assertTrue(any(v.startswith("README.md:1:") and "ord hosted" in v for v in repo_violations), repo_violations)
            self.assertTrue(any(v.startswith("README.md:1:") and "deploy/appliance/README.md" in v for v in repo_violations), repo_violations)
            self.assertTrue(any(v.startswith("docs/README.md:1:") and "deploy/appliance/README.md" in v for v in repo_violations), repo_violations)
            self.assertTrue(any(v.startswith("docs/prototypes/index.html:1:") and "ord hosted" in v for v in repo_violations), repo_violations)

    def test_prefilter_matches_unfiltered_scan_across_repo_and_synthetic_inputs(self) -> None:
        sample_files = (
            Path("README.md"), Path("CONTRIBUTING.md"), Path("SECURITY.md"), Path("docs/README.md"),
            Path("docs/onramp/README.md"), Path("docs/guides/proofs-and-hosted.md"),
            Path("actions/sign/README.md"), Path("actions/verify-proof/README.md"), BUG_REPORT_TEMPLATE_REL_PATH,
        )
        macos_ci_manual = repo_macos_ci_is_manual_only(REPO)
        for rel in sample_files:
            text = (REPO / rel).read_text(encoding="utf-8")
            with_pf = scan_markdown_text(rel.as_posix(), text, macos_ci_manual_only=macos_ci_manual, _use_prefilter=True)
            without_pf = scan_markdown_text(rel.as_posix(), text, macos_ci_manual_only=macos_ci_manual, _use_prefilter=False)
            self.assertEqual(with_pf, without_pf, f"Prefilter mismatch on {rel}")

        synthetic_cases = [
            ("README.md", "The strict profile is CNSA 2.0 compliant.\n"),
            ("README.md", "Ordinality ships a FIPS-validated build.\n"),
            ("README.md", "Install via Homebrew on Intel macOS.\n"),
            ("README.md", "Supports native HSMs via PKCS#11 drivers.\n"),
            ("README.md", "CI tests on Linux and macOS.\n"),
            ("README.md", "## Non-goals\n\nHardware-backed keys via HSM are not supported.\n\n## Features\n\nSupports native HSMs via PKCS#11 drivers.\n"),
            ("docs/README.md", "See LockMode::Exclusive and demand-test-kit.md.\n"),
            ("CONTRIBUTING.md", "Plain prose with no trigger keywords at all.\n"),
        ]
        for rel, text in synthetic_cases:
            with_pf = scan_markdown_text(rel, text, macos_ci_manual_only=True, _use_prefilter=True)
            without_pf = scan_markdown_text(rel, text, macos_ci_manual_only=True, _use_prefilter=False)
            self.assertEqual(with_pf, without_pf, f"Prefilter mismatch on synthetic {rel}: {text!r}")

    def test_changed_file_cli_scans_only_requested_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "README.md", "CONTRIBUTING.md", "docs/README.md", "docs/format-spec/01-test.md",
                ".github/workflows/check.yml", ".github/workflows/release.yml", ".github/workflows/preview-release.yml",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / ".github/workflows/check.yml").write_text("jobs:\n  linux:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
            (root / ".github/workflows/release.yml").write_text("target: x86_64-unknown-linux-gnu\n", encoding="utf-8")
            (root / ".github/workflows/preview-release.yml").write_text("target: x86_64-unknown-linux-gnu\n", encoding="utf-8")
            (root / "README.md").write_text("The strict profile is CNSA 2.0 compliant.\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("# Contributing\n\nClean guide.\n", encoding="utf-8")
            (root / "docs/README.md").write_text("# Docs\n\nInternal `LockMode::Exclusive` leak.\n", encoding="utf-8")
            (root / "docs/format-spec/01-test.md").write_text("See `crates/does-not-exist/src/lib.rs`.\n", encoding="utf-8")

            self.assertEqual(scan_paths(root, ["CONTRIBUTING.md", "deleted/file.md"]), [])
            self.assertTrue(any("CNSA 2.0" in v for v in scan_paths(root, ["README.md"])))
            self.assertTrue(any("LockMode::" in v for v in scan_paths(root, ["docs/README.md"])))
            self.assertTrue(any("crates/does-not-exist/src/lib.rs" in v for v in scan_paths(root, ["docs/format-spec/01-test.md"])))

            ok_proc = subprocess.run(
                [sys.executable, str(REPO / "scripts" / "doc_honesty_scanner.py"), "--repo-root", str(root), "--paths-stdin"],
                input="CONTRIBUTING.md\n", text=True, capture_output=True, check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)

            bad_proc = subprocess.run(
                [sys.executable, str(REPO / "scripts" / "doc_honesty_scanner.py"), "--repo-root", str(root), "README.md"],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("CNSA 2.0", bad_proc.stderr)

    def test_demo_stdout_honesty_rejects_misleading_phrases_and_passes_on_repo(self) -> None:
        self.assertEqual(_appliance.scan_demo_contract_stdout(REPO), [])
        bad_text = "\n".join(
            [
                "Ordinality Proof five-minute demand-test transcript",
                "Evidence mode: implementation mode; production evidence",
                "run the frozen M5-0.1 five-minute demo contract",
                "Production evidence: true",
            ]
        )
        violations = _appliance.scan_demo_output_text("demo", bad_text)
        self.assertEqual(len(violations), 4, violations)
        self.assertTrue(any("demand-test" in v for v in violations), violations)
        self.assertTrue(any("production evidence" in v for v in violations), violations)
        self.assertTrue(any("`M5`" in v for v in violations), violations)

        clean_text = "\n".join(
            [
                "Ordinality five-minute demo transcript",
                "Execution mode: compiled ord binary (local preview)",
                "Compiled ord binary verified: true",
                "write m5-demo-summary.json to archive",
            ]
        )
        self.assertEqual(_appliance.scan_demo_output_text("demo", clean_text), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            demo_file = root / "docs/m5/demo_contract.py"
            demo_file.parent.mkdir(parents=True)
            demo_file.write_text(
                "import argparse\n"
                "def render_demand_transcript(summary, positive, negative):\n"
                "    return 'Ordinality Proof five-minute demand-test transcript\\nProduction evidence: true\\n'\n"
                "def render_human(summary, transcript=None):\n"
                "    return 'Ordinality five-minute demo passed (compiled ord binary (local preview))\\n'\n"
                "def build_parser():\n"
                "    return argparse.ArgumentParser(description='run the frozen M5-0.1 five-minute demo contract')\n",
                encoding="utf-8",
            )
            repo_violations = scan_repository(root)
            self.assertTrue(any("demand-test" in v for v in repo_violations), repo_violations)
            self.assertTrue(any("production evidence" in v for v in repo_violations), repo_violations)
            self.assertTrue(any("`M5`" in v for v in repo_violations), repo_violations)

            path_violations = scan_paths(root, ["docs/m5/demo_contract.py"])
            self.assertEqual(path_violations, repo_violations)

    def test_contact_email_domain_allowlist_and_license_commercial_scanning(self) -> None:
        good_doc = (
            "Contact `enterprise@ordinality.dev` for offline ML-DSA-87 Pilot trials.\n"
            "```sh\n"
            "pqvcs-appliance user-revoke --subject alice@example.com\n"
            "git config user.email preview@example.invalid\n"
            "```\n"
            "~~~sh\n"
            "echo bob@unregistered-example.org\n"
            "~~~\n"
        )
        self.assertEqual(scan_markdown_text("SUPPORT.md", good_doc), [])
        self.assertEqual(scan_markdown_text("LICENSE-COMMERCIAL", good_doc), [])

        bad_support = "Email `enterprise@ordinality-labs.org` for a Pilot license.\n"
        bad_license = "Issued by Ordinality Labs (`enterprise@ordinality-labs.org`).\n"
        for rel, content in (("SUPPORT.md", bad_support), ("LICENSE-COMMERCIAL", bad_license)):
            violations = scan_markdown_text(rel, content)
            self.assertEqual(len(violations), 1, violations)
            self.assertIn(f"{rel}:1:", violations[0])
            self.assertIn("ordinality-labs.org", violations[0])
            self.assertIn("ordinality.dev", violations[0])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy/appliance").mkdir(parents=True)
            (root / "SUPPORT.md").write_text(bad_support, encoding="utf-8")
            (root / "LICENSE-COMMERCIAL").write_text(bad_license, encoding="utf-8")
            (root / "deploy/appliance/README.md").write_text(
                "Email `enterprise@ordinality-labs.org` or run:\n```sh\n--subject alice@example.com\n```\n",
                encoding="utf-8",
            )
            repo_violations = scan_repository(root)
            for prefix in ("SUPPORT.md:1:", "LICENSE-COMMERCIAL:1:", "deploy/appliance/README.md:1:"):
                self.assertTrue(
                    any(v.startswith(prefix) and "ordinality-labs.org" in v for v in repo_violations),
                    repo_violations,
                )
            self.assertFalse(any("example.com" in v for v in repo_violations), repo_violations)
            license_path_violations = scan_paths(root, ["LICENSE-COMMERCIAL"])
            self.assertEqual(len(license_path_violations), 1, license_path_violations)
            self.assertIn("LICENSE-COMMERCIAL:1:", license_path_violations[0])

    def test_site_and_prototype_html_scanning_cnsa_negation_and_direct_invocation(self) -> None:
        good_cnsa = (
            "Neither the default composite profile (ML-DSA-87 + ECDSA P-384) nor the strict ML-DSA-87 profile is CNSA 2.0 compliant, "
            "and no FIPS-validated build or cryptographic certification is offered.\n"
        )
        self.assertEqual(scan_markdown_text("site/docs.html", good_cnsa), [])
        self.assertEqual(len(scan_markdown_text("site/docs.html", "The strict profile is CNSA 2.0 compliant.\n")), 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel_dir in ("site", "docs/prototypes", ".github/workflows", "packaging/homebrew"):
                (root / rel_dir).mkdir(parents=True)
            (root / ".github/workflows/release.yml").write_text("target: x86_64-apple-darwin\n", encoding="utf-8")
            (root / "packaging/homebrew/ordinality.rb.tmpl").write_text("# formula\n", encoding="utf-8")
            (root / "site/status.html").write_text("<p>Ordinality is CNSA 2.0 compliant and has no prebuilt binaries.</p>\n", encoding="utf-8")
            (root / "docs/prototypes/HowItWorks.html").write_text("<p>Intel macOS is not supported and no Homebrew formula is published.</p>\n", encoding="utf-8")
            repo_violations = scan_repository(root)
            for prefix, needle in (
                ("site/status.html:1:", "CNSA 2.0"), ("site/status.html:1:", "stale source-only"),
                ("docs/prototypes/HowItWorks.html:1:", "Intel macOS"), ("docs/prototypes/HowItWorks.html:1:", "no-Homebrew"),
            ):
                self.assertTrue(any(v.startswith(prefix) and needle in v for v in repo_violations), repo_violations)
            self.assertEqual(sorted(scan_paths(root, ["site/status.html", "docs/prototypes/HowItWorks.html"])), sorted(repo_violations))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "test_doc_honesty.py"), "DocHonestySyntheticTests.test_rejects_strict_cnsa_profile_label"],
            cwd=str(REPO), env=env, text=True, capture_output=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_expanded_top_level_docs_cli_comments_action_hygiene_and_helm_scan_paths(self) -> None:
        good_rs = "/// Uses ML-DSA-87 (FIPS 204) and SHA-384 (FIPS 180-4).\npub fn ok() {}\n"
        self.assertEqual(scan_rust_cli_doc_comments("crates/pqvcs-cli/src/cli.rs", good_rs), [])
        bad_rs = (
            "/// Uses a FIPS 140-3 validated module and is CNSA 2.0 compliant.\n"
            "/// Supports hardware-backed keys, notarized packages, and ships a background daemon.\n"
            "pub fn bad() {}\n"
        )
        rs_violations = scan_rust_cli_doc_comments("crates/pqvcs-cli-inspect/src/lib.rs", bad_rs)
        for needle in ("CNSA 2.0", "FIPS", "platform", "hardware-backed", "daemon"):
            self.assertTrue(any(needle in v for v in rs_violations), (needle, rs_violations))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel_dir in ("docs", "crates/pqvcs-cli/src", "crates/pqvcs-cli-proof/src", "actions/verify-provenance", "deploy/helm/ordinality-appliance"):
                (root / rel_dir).mkdir(parents=True)
            (root / "docs/index.md").write_text("The strict profile is CNSA 2.0 compliant.\n", encoding="utf-8")
            (root / "docs/decisions-log.md").write_text("Internal note mentioning FIPS 140-3.\n", encoding="utf-8")
            (root / "crates/pqvcs-cli/src/cli.rs").write_text("/// Ships a background daemon.\npub fn main() {}\n", encoding="utf-8")
            (root / "crates/pqvcs-cli-proof/src/lib.rs").write_text("/// Certified CNSA 2.0 compliant.\npub fn p() {}\n", encoding="utf-8")
            (root / "actions/verify-provenance/README.md").write_text("Runs under `LockMode::Read`.\n", encoding="utf-8")
            (root / "deploy/helm/ordinality-appliance/README.md").write_text("# Helm Chart\nDeploys appliance.\n", encoding="utf-8")

            repo_v = scan_repository(root)
            for prefix, needle in (
                ("docs/index.md:1:", "CNSA 2.0"), ("crates/pqvcs-cli/src/cli.rs:1:", "daemon"),
                ("crates/pqvcs-cli-proof/src/lib.rs:1:", "CNSA 2.0"), ("actions/verify-provenance/README.md:1:", "LockMode::"),
                ("deploy/helm/ordinality-appliance/README.md:1:", "early-preview"),
            ):
                self.assertTrue(any(v.startswith(prefix) and needle in v for v in repo_v), (prefix, needle, repo_v))
            self.assertFalse(any(v.startswith("docs/decisions-log.md:") for v in repo_v), repo_v)
            self.assertEqual(scan_paths(root, ["docs/decisions-log.md"]), [])
            for target, needle in (
                ("docs/index.md", "CNSA 2.0"), ("crates/pqvcs-cli/src/cli.rs", "daemon"),
                ("crates/pqvcs-cli-proof/src/lib.rs", "CNSA 2.0"), ("actions/verify-provenance/README.md", "LockMode::"),
                ("deploy/helm/ordinality-appliance/README.md", "early-preview"),
            ):
                path_v = scan_paths(root, [target])
                self.assertTrue(any(needle in v for v in path_v), (target, needle, path_v))


ApplianceAndHostedHonestyTests = _appliance.make_appliance_honesty_test_case(scan_repository)
HomebrewHonestyTests = _homebrew.make_homebrew_honesty_test_case(scan_markdown_text, scan_repository, scan_paths)
DiscoveryAndApplianceFlagsTests = _appliance_flags.make_discovery_and_appliance_flags_test_case(REPO, RUST_CLI_DOC_DIRS, iter_rust_cli_files, iter_public_html_files, scan_repository, scan_paths, _appliance._iter_shell_commands)
site_deploy_billing_mode, repo_site_billing_mode, check_commercial_billing_text, check_commercial_billing_doc_parity = _billing.site_deploy_billing_mode, _billing.repo_site_billing_mode, _billing.check_commercial_billing_text, _billing.check_commercial_billing_doc_parity
CommercialBillingParityTests, NeovimDocParityTests, IncrementalParityAndSurfaceTests = _billing.make_commercial_billing_honesty_test_case(REPO), _neovim.make_neovim_doc_parity_test_case(REPO), _onboarding.make_incremental_parity_test_case(scan_repository, scan_paths, scan_rust_cli_doc_comments)
class GuideDriftParityTests(unittest.TestCase):
    def test_guide_parity_checks_pass_on_repo_and_detect_omissions(self) -> None:
        try:
            from scripts import cli_docs_drift as drift, cli_docs_parity as parity
        except ModuleNotFoundError:
            import cli_docs_drift as drift, cli_docs_parity as parity  # type: ignore[import-not-found,no-redef]
        for cmd in ("apply", "verify", "key import"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)
        prefs_rs, agent_rs = REPO / "crates/pqvcs-cli-core/src/prefs.rs", REPO / "crates/pqvcs-cli-core/src/prefs/agent.rs"
        mcp_main, mcp_res = REPO / "sidecars/ord-mcp/src/main.rs", REPO / "sidecars/ord-mcp/src/resources.rs"
        guide_md, idx_md, readme_md = REPO / "docs/guides/agent-workflows.md", REPO / "docs/index.md", REPO / "docs/README.md"
        self.assertEqual(drift.check_agent_workflows_pref_keys(prefs_rs, agent_rs, guide_md), [])
        self.assertEqual(drift.check_ord_mcp_guide_parity(mcp_main, mcp_res, guide_md), [])
        self.assertEqual(drift.check_docs_editor_links_parity(idx_md, readme_md), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            g = root / "agent-workflows.md"
            g.write_text(guide_md.read_text(encoding="utf-8").replace("agent.default_max_bytes", "").replace("--read-only", "").replace("ord://workspace/{workspace}/log/recent", ""), encoding="utf-8")
            self.assertTrue(any("agent.default_max_bytes" in e for e in drift.check_agent_workflows_pref_keys(prefs_rs, agent_rs, g)))
            mcp_errs = drift.check_ord_mcp_guide_parity(mcp_main, mcp_res, g)
            self.assertTrue(any("--read-only" in e for e in mcp_errs) and any("ord://workspace/{workspace}/log/recent" in e for e in mcp_errs))
            r = root / "README.md"
            r.write_text(readme_md.read_text(encoding="utf-8").replace("../editors/neovim/README.md", "../editors/other/README.md"), encoding="utf-8")
            self.assertTrue(any("../editors/neovim/README.md" in e for e in drift.check_docs_editor_links_parity(idx_md, r)))
        key_spec = parity.CommandFlagsSpec("key", False, {}, {"import": parity.CommandFlagsSpec("import", False, {"--check": False, "--prune": False}, {}, primary_longs=("--check", "--prune"))})
        errs = drift.check_reverse_primary_flags({"key": ["### `ord key`", "- `ord key import <MANIFEST>`: import."]}, {"key": key_spec}, checked_commands=("key import",))
        self.assertTrue(any("--check" in e for e in errs) and any("--prune" in e for e in errs))
        scope = drift.plan_cli_docs_scope(["sidecars/ord-mcp/src/resources.rs"])
        self.assertTrue(scope.check_guide_detail and scope.load_ord_full)
        self.assertFalse(scope.check_pqvcs_sign or scope.check_actions)

if __name__ == "__main__":
    unittest.main()
