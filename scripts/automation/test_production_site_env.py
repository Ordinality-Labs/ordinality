"""Unit tests for scripts/automation/production_site_env.py."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import production_site_env as mod
    from scripts.automation import storefront_audit
except ModuleNotFoundError:
    import production_site_env as mod  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]


def _healthy_env_payload() -> dict:
    return {
        "id": 32723622574,
        "name": "production-site",
        "protection_rules": [],
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }


def _main_branch_policies() -> list[dict]:
    return [{"id": 101, "name": "main", "type": "branch"}]


def _http_error(code: int, url: str = "https://api.github.com/test") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url,
        code,
        "Error",
        {},
        io.BytesIO(json.dumps({"message": f"HTTP {code}"}).encode("utf-8")),
    )


class ProductionSiteEnvLogicTests(unittest.TestCase):
    def test_healthy_environment_has_zero_drift(self) -> None:
        self.assertEqual(
            mod.find_branch_policy_drift(_healthy_env_payload(), _main_branch_policies()),
            [],
        )
        self.assertEqual(
            mod.find_secret_names_drift({"CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"}),
            [],
        )

    def test_null_branch_policy_flags_drift(self) -> None:
        unprotected = {
            "id": 32723622574,
            "name": "production-site",
            "protection_rules": [],
            "deployment_branch_policy": None,
        }
        drift = mod.find_branch_policy_drift(unprotected)
        self.assertEqual(len(drift), 1)
        self.assertIn("deployment_branch_policy is null", drift[0])

    def test_protected_branches_and_extraneous_policies_flag_drift(self) -> None:
        protected_only = {
            "deployment_branch_policy": {
                "protected_branches": True,
                "custom_branch_policies": False,
            }
        }
        drift = mod.find_branch_policy_drift(protected_only)
        self.assertEqual(len(drift), 2)
        self.assertIn("protected_branches expected False", drift[0])
        self.assertIn("custom_branch_policies expected True", drift[1])

        extra_policies = [
            {"id": 101, "name": "main", "type": "branch"},
            {"id": 102, "name": "develop", "type": "branch"},
            {"id": 103, "name": "v*", "type": "tag"},
        ]
        extra_drift = mod.find_branch_policy_drift(_healthy_env_payload(), extra_policies)
        self.assertEqual(len(extra_drift), 2)
        self.assertTrue(any("develop" in item for item in extra_drift))
        self.assertTrue(any("v*" in item for item in extra_drift))

        missing_main = mod.find_branch_policy_drift(_healthy_env_payload(), [])
        self.assertEqual(len(missing_main), 1)
        self.assertIn("missing custom deployment branch policy for branch 'main'", missing_main[0])

    def test_missing_secret_names_flag_drift(self) -> None:
        both_missing = mod.find_secret_names_drift(set())
        self.assertEqual(len(both_missing), 2)
        self.assertIn("CLOUDFLARE_API_TOKEN", both_missing[0])
        self.assertIn("CLOUDFLARE_ACCOUNT_ID", both_missing[1])

        one_missing = mod.find_secret_names_drift({"CLOUDFLARE_API_TOKEN"})
        self.assertEqual(len(one_missing), 1)
        self.assertIn("CLOUDFLARE_ACCOUNT_ID", one_missing[0])


class ProductionSiteEnvApiAndPermissionTests(unittest.TestCase):
    def test_audit_environment_healthy_uses_get_only_and_paginates(self) -> None:
        methods: list[str] = []

        def fake_request(method: str, url: str, **kwargs):
            methods.append(method)
            if url.endswith("/environments/production-site"):
                return _healthy_env_payload()
            raise AssertionError(f"unexpected request: {method} {url}")

        def fake_request_with_headers(method: str, url: str, **kwargs):
            methods.append(method)
            if "/deployment-branch-policies" in url:
                return {"total_count": 1, "branch_policies": _main_branch_policies()}, {}
            if "/secrets?per_page=100" in url:
                return (
                    {"total_count": 2, "secrets": [{"name": "CLOUDFLARE_API_TOKEN"}]},
                    {"link": '<https://api.github.com/repos/Ordinality-Labs/ordinality/environments/production-site/secrets?page=2>; rel="next"'},
                )
            if "/secrets?page=2" in url:
                return (
                    {"total_count": 2, "secrets": [{"name": "CLOUDFLARE_ACCOUNT_ID"}]},
                    {},
                )
            raise AssertionError(f"unexpected request: {method} {url}")

        with (
            mock.patch.object(mod, "github_api_request", side_effect=fake_request),
            mock.patch.object(mod, "github_api_request_with_headers", side_effect=fake_request_with_headers),
        ):
            result = mod.audit_environment(token="read-token")

        self.assertTrue(result.exists)
        self.assertTrue(result.checked_branch_policy)
        self.assertTrue(result.checked_secrets)
        self.assertEqual(result.drift, ())
        self.assertEqual(result.permission_warnings, ())
        self.assertEqual(set(methods), {"GET"})

    def test_audit_environment_handles_missing_environment_404(self) -> None:
        with mock.patch.object(
            mod,
            "fetch_environment",
            side_effect=mod.ProductionSiteEnvNotFoundError("404 Not Found"),
        ):
            result = mod.audit_environment(token="read-token")

        self.assertFalse(result.exists)
        self.assertEqual(len(result.drift), 1)
        self.assertIn("does not exist", result.drift[0])
        self.assertEqual(result.permission_warnings, ())

    def test_graceful_permission_handling_for_env_and_secrets(self) -> None:
        # Anonymous run degrades cleanly without drift.
        anon_result = mod.audit_environment(token=None)
        self.assertIsNone(anon_result.exists)
        self.assertEqual(anon_result.drift, ())
        self.assertEqual(len(anon_result.permission_warnings), 1)
        self.assertEqual(mod.find_production_site_env_drift(token=None), [])

        # HTTP 403 on environment endpoint degrades cleanly without drift.
        with mock.patch.object(
            mod,
            "fetch_environment",
            side_effect=mod.ProductionSiteEnvPermissionError("HTTP 403"),
        ):
            denied_result = mod.audit_environment(token="limited-token")
            self.assertIsNone(denied_result.exists)
            self.assertEqual(denied_result.drift, ())
            self.assertEqual(len(denied_result.permission_warnings), 1)
            self.assertEqual(mod.find_production_site_env_drift(token="limited-token"), [])

        # Environment readable with null policy, but secrets endpoint returns 403:
        # branch policy drift is STILL reported while secrets check degrades cleanly.
        unprotected_env = {**_healthy_env_payload(), "deployment_branch_policy": None}
        with (
            mock.patch.object(mod, "fetch_environment", return_value=unprotected_env),
            mock.patch.object(
                mod,
                "fetch_environment_secret_names",
                side_effect=mod.ProductionSiteEnvPermissionError("HTTP 403 secrets"),
            ),
        ):
            partial_result = mod.audit_environment(token="env-read-token")
        self.assertTrue(partial_result.exists)
        self.assertFalse(partial_result.checked_secrets)
        self.assertEqual(len(partial_result.drift), 1)
        self.assertIn("deployment_branch_policy is null", partial_result.drift[0])
        self.assertEqual(len(partial_result.permission_warnings), 1)

    def test_http_error_factory_maps_401_403_404(self) -> None:
        factory = mod._build_http_error_factory(
            repo="Ordinality-Labs/ordinality",
            required_perm="environments: read",
            treat_404_as_not_found=True,
        )
        self.assertIsInstance(factory(_http_error(401), "unauth"), mod.ProductionSiteEnvPermissionError)
        self.assertIsInstance(factory(_http_error(403), "forbidden"), mod.ProductionSiteEnvPermissionError)
        self.assertIsInstance(factory(_http_error(404), "missing"), mod.ProductionSiteEnvNotFoundError)
        self.assertIsInstance(factory(_http_error(500), "server"), mod.ProductionSiteEnvError)


class ProductionSiteEnvCliAndSyncTests(unittest.TestCase):
    def test_cli_verify_exit_codes_and_json_report_never_leak_secrets(self) -> None:
        healthy = mod.EnvironmentAuditResult(
            repo=mod.DEFAULT_REPO,
            environment=mod.DEFAULT_ENVIRONMENT,
            exists=True,
            drift=(),
            permission_warnings=(),
            checked_branch_policy=True,
            checked_secrets=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "env-audit.json"
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "ghp_fake_token_123",
                        "CLOUDFLARE_API_TOKEN": "cf-secret-value-never-log",
                        "CLOUDFLARE_ACCOUNT_ID": "cf-acct-value-never-log",
                    },
                    clear=True,
                ),
                mock.patch.object(mod, "audit_environment", return_value=healthy),
                redirect_stdout(stdout),
                redirect_stderr(stderr),
            ):
                rc = mod.main(["--verify", "--json", "--json-report", str(report_path)])

            self.assertEqual(rc, 0, stderr.getvalue())
            raw_out = stdout.getvalue()
            raw_report = report_path.read_text(encoding="utf-8")
            for text in (raw_out, raw_report, stderr.getvalue()):
                self.assertNotIn("cf-secret-value-never-log", text)
                self.assertNotIn("cf-acct-value-never-log", text)
                self.assertNotIn("ghp_fake_token_123", text)
            parsed = json.loads(raw_out)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["drift"], [])

    def test_cli_verify_fails_on_drift_and_respects_allow_missing_scopes(self) -> None:
        drifted = mod.EnvironmentAuditResult(
            repo=mod.DEFAULT_REPO,
            environment=mod.DEFAULT_ENVIRONMENT,
            exists=True,
            drift=("production-site: deployment_branch_policy is null",),
            permission_warnings=(),
            checked_branch_policy=True,
            checked_secrets=True,
        )
        with (
            mock.patch.object(mod, "resolve_token", return_value="tok"),
            mock.patch.object(mod, "audit_environment", return_value=drifted),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as err,
        ):
            self.assertEqual(mod.main(["--verify"]), 1)
            self.assertIn("deployment_branch_policy is null", err.getvalue())

        denied = mod.EnvironmentAuditResult(
            repo=mod.DEFAULT_REPO,
            environment=mod.DEFAULT_ENVIRONMENT,
            exists=None,
            drift=(),
            permission_warnings=("HTTP 403",),
            checked_branch_policy=False,
            checked_secrets=False,
        )
        with (
            mock.patch.object(mod, "resolve_token", return_value="tok"),
            mock.patch.object(mod, "audit_environment", return_value=denied),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(mod.main(["--verify"]), 1)
            self.assertEqual(mod.main(["--verify", "--allow-missing-scopes"]), 0)

    def test_sync_policy_idempotent_dry_run_and_apply(self) -> None:
        # 1) Already healthy -> zero mutating calls (idempotent).
        with (
            mock.patch.object(mod, "fetch_environment", return_value=_healthy_env_payload()),
            mock.patch.object(mod, "fetch_deployment_branch_policies", return_value=_main_branch_policies()),
            mock.patch.object(mod, "github_api_request", side_effect=AssertionError("must not mutate")),
        ):
            no_op = mod.sync_branch_policy(token="admin-tok")
        self.assertFalse(no_op["changed"])

        # 2) Dry-run on null policy -> zero mutating calls, reports planned actions.
        null_env = {
            **_healthy_env_payload(),
            "deployment_branch_policy": None,
            "protection_rules": [{"type": "wait_timer", "wait_timer": 5}],
        }
        with (
            mock.patch.object(mod, "fetch_environment", return_value=null_env),
            mock.patch.object(mod, "github_api_request", side_effect=AssertionError("must not mutate")),
        ):
            planned = mod.sync_branch_policy(token="admin-tok", dry_run=True)
        self.assertTrue(planned["changed"])
        self.assertTrue(planned["update_environment"])
        self.assertEqual(planned["environment_put_payload"]["wait_timer"], 5)
        self.assertEqual(planned["create_branch_policy"], {"name": "main", "type": "branch"})

        # 3) Apply on null policy + extraneous policy -> PUT, POST main, DELETE extra.
        calls: list[tuple[str, str, dict | None]] = []

        def fake_mutate(method: str, url: str, *, payload=None, **kwargs):
            calls.append((method, url, payload))
            return {}

        with (
            mock.patch.object(mod, "fetch_environment", return_value=_healthy_env_payload()),
            mock.patch.object(
                mod,
                "fetch_deployment_branch_policies",
                return_value=[{"id": 202, "name": "release/*", "type": "branch"}],
            ),
            mock.patch.object(mod, "github_api_request", side_effect=fake_mutate),
        ):
            applied = mod.sync_branch_policy(token="admin-tok", dry_run=False)
        self.assertTrue(applied["changed"])
        self.assertFalse(applied["update_environment"])
        self.assertEqual(calls[0][0], "POST")
        self.assertEqual(calls[0][2], {"name": "main", "type": "branch"})
        self.assertEqual(calls[1][0], "DELETE")
        self.assertTrue(calls[1][1].endswith("/deployment-branch-policies/202"))

    def test_storefront_audit_integration_surfaces_production_site_drift(self) -> None:
        clean_repo = {
            "default_branch": "main",
            "description": (
                "Local-first version control beside Git for parallel coding agents "
                "with signed operation history, offline proof receipts, and "
                "one-command rollback (early preview)."
            ),
            "homepage": storefront_audit.DEFAULT_HOMEPAGE_URL,
            "has_pages": True,
            "has_discussions": True,
            "delete_branch_on_merge": True,
            "topics": list(storefront_audit.EXPECTED_CURATED_TOPICS) + ["coding-agents"],
        }
        clean_profile = {
            "health_percentage": 100,
            "files": {"code_of_conduct": {"key": "contributor_covenant"}},
        }

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            if url.endswith("/repos/Ordinality-Labs/ordinality"):
                return clean_repo, {}
            if url.endswith("/community/profile"):
                return clean_profile, {}
            if "/actions/workflows/" in url:
                return {"workflow_runs": [{"id": 7, "conclusion": "success"}]}, {}
            raise AssertionError(f"unexpected URL: {url}")

        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=True),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(storefront_audit, "github_api_get_paginated", return_value=[]),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_walkthrough_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_domain_mx_records", return_value=(True, "3 MX record(s)")),
            mock.patch.object(storefront_audit.site_audit, "find_site_drift", return_value=[]),
            mock.patch.object(
                storefront_audit.production_site_env,
                "find_production_site_env_drift",
                return_value=["production-site: deployment_branch_policy is null (unrestricted)"],
            ),
            redirect_stdout(io.StringIO()),
            redirect_stderr(stderr),
        ):
            rc = storefront_audit.main([])

        self.assertEqual(rc, 1)
        self.assertIn("production-site: deployment_branch_policy is null", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
