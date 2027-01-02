"""Unit tests for scripts/automation/verify_wif_github_vars.py."""

from __future__ import annotations

import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation import verify_wif_github_vars as mod
    from scripts.automation.required_checks_support import (
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_paths,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
except ModuleNotFoundError:
    from required_checks_support import (
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_paths,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]
    import verify_wif_github_vars as mod  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
WIF_VARS_DRIFT_WORKFLOW = ROOT / ".github" / "workflows" / "wif-vars-drift.yml"
PULUMI_DELIVERY_WORKFLOW = ROOT / ".github" / "workflows" / "pulumi-delivery.yml"

VALID_VARS = {
    "GCP_WIF_PROVIDER": (
        "projects/123456789012/locations/global/"
        "workloadIdentityPools/github-actions/providers/ordinality"
    ),
    "GCP_WIF_SERVICE_ACCOUNT": "spannercg-reader@ordinality-spannercg.iam.gserviceaccount.com",
    "GCP_WIF_INDEX_SERVICE_ACCOUNT": (
        "spannercg-index-writer@ordinality-spannercg.iam.gserviceaccount.com"
    ),
    "STITCH_API_URL": "https://stitch.ordinality.dev/v1/snapshots",
}


class VerifyWifGithubVarsTest(unittest.TestCase):
    def test_evaluate_variables_all_valid(self) -> None:
        results = mod.evaluate_variables(VALID_VARS)
        self.assertEqual(len(results), 4)
        for item in results:
            self.assertTrue(item.present, item)
            self.assertTrue(item.valid, item)
            self.assertIsNone(item.reason, item)

    def test_evaluate_variables_detects_missing_vars_and_optional_stitch_url(self) -> None:
        partial = {
            "GCP_WIF_PROVIDER": VALID_VARS["GCP_WIF_PROVIDER"],
            "GCP_WIF_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
        }
        results = {r.name: r for r in mod.evaluate_variables(partial)}
        self.assertTrue(results["GCP_WIF_PROVIDER"].valid)
        self.assertTrue(results["GCP_WIF_SERVICE_ACCOUNT"].valid)
        self.assertFalse(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].present)
        self.assertFalse(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].valid)
        self.assertFalse(results["STITCH_API_URL"].present)
        self.assertTrue(results["STITCH_API_URL"].valid)
        self.assertFalse(results["STITCH_API_URL"].required)

        strict_results = {
            r.name: r for r in mod.evaluate_variables(partial, require_stitch_url=True)
        }
        self.assertFalse(strict_results["STITCH_API_URL"].present)
        self.assertFalse(strict_results["STITCH_API_URL"].valid)
        self.assertTrue(strict_results["STITCH_API_URL"].required)

    def test_evaluate_variables_passes_wif_only_without_stitch_url_by_default(self) -> None:
        wif_only = {
            "GCP_WIF_PROVIDER": VALID_VARS["GCP_WIF_PROVIDER"],
            "GCP_WIF_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_INDEX_SERVICE_ACCOUNT"],
            "STITCH_API_URL": "",
        }
        results = {r.name: r for r in mod.evaluate_variables(wif_only)}
        self.assertTrue(results["GCP_WIF_PROVIDER"].valid)
        self.assertTrue(results["GCP_WIF_SERVICE_ACCOUNT"].valid)
        self.assertTrue(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].valid)
        self.assertFalse(results["STITCH_API_URL"].present)
        self.assertTrue(results["STITCH_API_URL"].valid)
        self.assertFalse(results["STITCH_API_URL"].required)

    def test_evaluate_variables_enforces_read_write_sa_separation(self) -> None:
        same_sa = {
            **VALID_VARS,
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
        }
        results = {r.name: r for r in mod.evaluate_variables(same_sa)}
        self.assertTrue(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].present)
        self.assertFalse(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].valid)
        self.assertIn("distinct", results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].reason or "")

    def test_evaluate_variables_rejects_malformed_and_placeholder_values(self) -> None:
        bad = {
            "GCP_WIF_PROVIDER": "not-a-wif-provider",
            "GCP_WIF_SERVICE_ACCOUNT": "reader@example.com",
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": "writer@example.com",
            "STITCH_API_URL": "https://stitch.example/v1/snapshots",
        }
        results = {r.name: r for r in mod.evaluate_variables(bad)}
        for name in mod.ALL_VARIABLES:
            self.assertTrue(results[name].present)
            self.assertFalse(results[name].valid, f"{name} should fail validation")

        http_url = {**VALID_VARS, "STITCH_API_URL": "http://stitch.ordinality.dev/v1/snapshots"}
        http_results = {r.name: r for r in mod.evaluate_variables(http_url)}
        self.assertFalse(http_results["STITCH_API_URL"].valid)

        creds_url = {
            **VALID_VARS,
            "STITCH_API_URL": "https://user:pass@stitch.ordinality.dev/v1/snapshots",
        }
        creds_results = {r.name: r for r in mod.evaluate_variables(creds_url)}
        self.assertFalse(creds_results["STITCH_API_URL"].valid)
        self.assertIn("credentials", creds_results["STITCH_API_URL"].reason or "")

    def test_fetch_repo_actions_variables_handles_pagination(self) -> None:
        page1 = (
            {
                "total_count": 2,
                "variables": [
                    {"name": "GCP_WIF_PROVIDER", "value": VALID_VARS["GCP_WIF_PROVIDER"]},
                ],
            },
            {"link": '<https://api.github.com/repos/Ordinality-Labs/ordinality/actions/variables?page=2>; rel="next"'},
        )
        page2 = (
            {
                "total_count": 2,
                "variables": [
                    {"name": "STITCH_API_URL", "value": VALID_VARS["STITCH_API_URL"]},
                ],
            },
            {},
        )
        with mock.patch.object(mod, "github_api_get_json", side_effect=[page1, page2]) as get_mock:
            fetched = mod.fetch_repo_actions_variables(
                "Ordinality-Labs/ordinality",
                token="fake-token",
            )
        self.assertEqual(get_mock.call_count, 2)
        self.assertEqual(fetched["GCP_WIF_PROVIDER"], VALID_VARS["GCP_WIF_PROVIDER"])
        self.assertEqual(fetched["STITCH_API_URL"], VALID_VARS["STITCH_API_URL"])

    def test_main_returns_zero_when_all_valid_and_supports_json(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", return_value="fake-token"),
            mock.patch.object(mod, "fetch_repo_actions_variables", return_value=VALID_VARS),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = mod.main(["--repo", "Ordinality-Labs/ordinality", "--json"])
        self.assertEqual(rc, 0, stderr.getvalue())
        parsed = json.loads(stdout.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(parsed["variables"]), 4)

    def test_main_returns_nonzero_when_missing_or_api_error(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", return_value="fake-token"),
            mock.patch.object(mod, "fetch_repo_actions_variables", return_value={}),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = mod.main(["--repo", "Ordinality-Labs/ordinality"])
        self.assertEqual(rc, 1)
        self.assertIn("GCP_WIF_INDEX_SERVICE_ACCOUNT", stdout.getvalue())
        self.assertIn("infra/pulumi/README.md", stderr.getvalue())

        stdout2 = io.StringIO()
        stderr2 = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", side_effect=mod.VerifyWifVarsError("no token")),
            redirect_stdout(stdout2),
            redirect_stderr(stderr2),
        ):
            rc2 = mod.main(["--repo", "Ordinality-Labs/ordinality"])
        self.assertEqual(rc2, 1)
        self.assertIn("no token", stderr2.getvalue())

    def test_main_from_env_and_json_report_pass_without_api_or_leaking_values(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        env = {**VALID_VARS, "STITCH_API_KEY": "super-secret-value-never-log"}
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "nested" / "audit-result.json"
            with (
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(mod, "resolve_token", side_effect=AssertionError("must not call API")),
                mock.patch.object(
                    mod, "fetch_repo_actions_variables", side_effect=AssertionError("must not call API")
                ),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = mod.main(
                    [
                        "--from-env",
                        "--repo",
                        "Ordinality-Labs/ordinality",
                        "--json-report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 0, stderr.getvalue())
            self.assertTrue(report_path.is_file())
            raw_report = report_path.read_text(encoding="utf-8")
            self.assertNotIn("super-secret-value-never-log", raw_report)
            self.assertNotIn(VALID_VARS["GCP_WIF_PROVIDER"], raw_report)
            self.assertNotIn(VALID_VARS["STITCH_API_URL"], raw_report)
            payload = json.loads(raw_report)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["repo"], "Ordinality-Labs/ordinality")
            self.assertEqual(len(payload["variables"]), 4)
            self.assertTrue(all(v["present"] and v["valid"] for v in payload["variables"]))

    def test_main_from_env_passes_without_stitch_url_and_fails_with_require_stitch_url(self) -> None:
        wif_only_env = {
            "GCP_WIF_PROVIDER": VALID_VARS["GCP_WIF_PROVIDER"],
            "GCP_WIF_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_INDEX_SERVICE_ACCOUNT"],
            "STITCH_API_URL": "",
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, wif_only_env, clear=True),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = mod.main(["--from-env", "--repo", "Ordinality-Labs/ordinality"])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertIn("[SKIP] STITCH_API_URL", stdout.getvalue())

        stdout_strict = io.StringIO()
        stderr_strict = io.StringIO()
        with (
            mock.patch.dict(os.environ, wif_only_env, clear=True),
            redirect_stdout(stdout_strict),
            redirect_stderr(stderr_strict),
        ):
            rc_strict = mod.main(
                ["--from-env", "--repo", "Ordinality-Labs/ordinality", "--require-stitch-url"]
            )
        self.assertEqual(rc_strict, 1)
        self.assertIn("[FAIL] STITCH_API_URL", stdout_strict.getvalue())

    def test_main_from_env_and_json_report_fail_on_missing_or_shared_sa(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        env = {
            **VALID_VARS,
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
            "STITCH_API_URL": "",
        }
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "audit-result.json"
            with (
                mock.patch.dict(os.environ, env, clear=True),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = mod.main(
                    [
                        "--from-env",
                        "--repo",
                        "Ordinality-Labs/ordinality",
                        "--require-stitch-url",
                        "--json-report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("infra/pulumi/README.md", stderr.getvalue())
            self.assertTrue(report_path.is_file())
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["require_stitch_url"])
            by_name = {entry["name"]: entry for entry in payload["variables"]}
            self.assertTrue(by_name["GCP_WIF_PROVIDER"]["valid"])
            self.assertTrue(by_name["GCP_WIF_SERVICE_ACCOUNT"]["valid"])
            self.assertFalse(by_name["GCP_WIF_INDEX_SERVICE_ACCOUNT"]["valid"])
            self.assertIn("distinct", by_name["GCP_WIF_INDEX_SERVICE_ACCOUNT"]["reason"] or "")
            self.assertFalse(by_name["STITCH_API_URL"]["present"])
            self.assertFalse(by_name["STITCH_API_URL"]["valid"])

    def test_json_report_not_written_on_api_error(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "audit-result.json"
            with (
                mock.patch.object(mod, "resolve_token", side_effect=mod.VerifyWifVarsError("no token")),
                redirect_stderr(stderr),
            ):
                rc = mod.main(
                    [
                        "--repo",
                        "Ordinality-Labs/ordinality",
                        "--json-report",
                        str(report_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertFalse(report_path.exists())


class WifVarsDriftWorkflowContractTest(unittest.TestCase):
    def test_workflow_triggers_permissions_and_concurrency_are_read_only_and_safe(self) -> None:
        text = WIF_VARS_DRIFT_WORKFLOW.read_text(encoding="utf-8")

        push_block = extract_trigger_block(text, "push")
        self.assertEqual(extract_trigger_branches(push_block), ["main"])
        self.assertEqual(
            extract_trigger_paths(push_block),
            [
                "infra/pulumi/**",
                "scripts/automation/verify_wif_github_vars.py",
                ".github/workflows/wif-vars-drift.yml",
                ".github/workflows/spannercg-scip-index.yml",
                ".github/workflows/stitch-loop-sync.yml",
            ],
        )
        self.assertIn("schedule:", text)
        self.assertIn("cron:", text)
        self.assertIn("workflow_dispatch:", text)

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("wif-vars-drift.yml", text),
            [],
        )
        self.assertEqual(
            wf_permissions.check_workflow_no_secrets_in_if("wif-vars-drift.yml", text),
            [],
        )
        self.assertIn("contents: read", text)
        self.assertIsNone(
            re.search(r":\s*write\b", text),
            "wif-vars-drift.yml must remain strictly read-only",
        )
        self.assertNotIn("secrets.", text, "wif-vars-drift.yml must never reference repository secrets")

        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("wif-vars-drift.yml", text),
            [],
        )
        configs = [c for c in wf_concurrency.extract_concurrency_configs(text) if c.scope == "workflow"]
        self.assertEqual(len(configs), 1)
        for event_name in ("push", "schedule", "workflow_dispatch"):
            ctx = {
                "github.event_name": event_name,
                "github.ref": "refs/heads/main",
                "github.run_id": "7001",
            }
            self.assertFalse(wf_concurrency.eval_cancel_in_progress(configs[0].cancel_in_progress, ctx))
            self.assertEqual(
                wf_concurrency.eval_group(configs[0].group, ctx),
                "wif-vars-drift-refs/heads/main",
            )

    def test_workflow_invokes_verifier_uploads_report_and_writes_failure_summary(self) -> None:
        text = WIF_VARS_DRIFT_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(extract_workflow_job_ids(text), ["wif-vars-drift"])
        job_text = "\n".join(extract_workflow_job_block(text, "wif-vars-drift"))

        self.assertIn("if: github.repository == 'Ordinality-Labs/ordinality'", job_text)
        self.assertRegex(job_text, r"uses:\s*actions/checkout@[0-9a-f]{40}")
        self.assertRegex(job_text, r"uses:\s*actions/upload-artifact@[0-9a-f]{40}")
        for var_name in mod.ALL_VARIABLES:
            self.assertIn(f"{var_name}: ${{{{ vars.{var_name} }}}}", job_text)
        verify_step = job_text.split("id: verify-wif-vars", 1)[1].split(
            "- name: Upload read-only WIF variable drift JSON report", 1
        )[0]
        self.assertIn("python3 scripts/automation/verify_wif_github_vars.py", verify_step)
        self.assertNotIn("--require-stitch-url", verify_step)
        self.assertIn("--from-env", verify_step)
        self.assertIn("--json-report wif-vars-audit-result/audit-result.json", verify_step)
        self.assertIn("if: failure() && steps.verify-wif-vars.outcome == 'failure'", job_text)
        self.assertIn("GITHUB_STEP_SUMMARY", job_text)
        self.assertIn("infra/pulumi/README.md", job_text)
        self.assertIn("GCP_WIF_SERVICE_ACCOUNT", job_text)
        self.assertIn("GCP_WIF_INDEX_SERVICE_ACCOUNT", job_text)


class PulumiDeliveryWorkflowContractTest(unittest.TestCase):
    def test_pulumi_delivery_workflow_preview_apply_policy_and_guardrails(self) -> None:
        text = PULUMI_DELIVERY_WORKFLOW.read_text(encoding="utf-8")

        pr_block = extract_trigger_block(text, "pull_request")
        self.assertEqual(extract_trigger_branches(pr_block), ["main"])
        self.assertIn("infra/pulumi/**", extract_trigger_paths(pr_block))

        push_block = extract_trigger_block(text, "push")
        self.assertEqual(extract_trigger_branches(push_block), ["main"])
        self.assertIn("infra/pulumi/**", extract_trigger_paths(push_block))
        self.assertIn("workflow_dispatch:", text)

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("pulumi-delivery.yml", text),
            [],
        )
        self.assertEqual(
            wf_permissions.check_workflow_no_secrets_in_if("pulumi-delivery.yml", text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("pulumi-delivery.yml", text),
            [],
        )

        self.assertEqual(extract_workflow_job_ids(text), ["preview", "apply"])

        preview_text = "\n".join(extract_workflow_job_block(text, "preview"))
        self.assertIn("pulumi preview --policy-pack policy", preview_text)
        self.assertRegex(preview_text, r"uses:\s*google-github-actions/auth@[0-9a-f]{40}")

        apply_text = "\n".join(extract_workflow_job_block(text, "apply"))
        self.assertIn("environment: pulumi-dev", apply_text)
        self.assertIn("pulumi up --yes --policy-pack policy", apply_text)
        self.assertIn("python3 scripts/automation/verify_wif_github_vars.py", apply_text)
        self.assertRegex(apply_text, r"uses:\s*google-github-actions/auth@[0-9a-f]{40}")
        self.assertRegex(apply_text, r"uses:\s*actions/upload-artifact@[0-9a-f]{40}")


if __name__ == "__main__":
    unittest.main()
