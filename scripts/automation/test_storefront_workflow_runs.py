"""Unit tests for scripts/automation/storefront_workflow_runs.py."""

from __future__ import annotations

import unittest

try:
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_workflow_runs
except ModuleNotFoundError:
    import storefront_audit
    import storefront_workflow_runs


def make_run(
    run_id: int,
    conclusion: str | None,
    *,
    minute: int,
    status: str = "completed",
) -> dict:
    return {
        "id": run_id,
        "status": status,
        "conclusion": conclusion,
        "created_at": f"2026-12-29T03:{minute:02d}:00Z",
    }


def green() -> dict:
    return make_run(900, "success", minute=0)


def runs_for(check_entries: list[dict]) -> dict[str, list[dict]]:
    return {
        "check.yml": check_entries,
        "codeql.yml": [green()],
        "repro.yml": [green()],
    }


class StorefrontWorkflowRunAuditTests(unittest.TestCase):
    def test_superseded_cancelled_run_is_not_reported_as_drift(self) -> None:
        # check.yml shares one concurrency group per ref with cancel-in-progress,
        # so a newer push to main cancels the older run. Run 52435032633 is that
        # superseded run: the newest push concluded successfully.
        superseded = make_run(52435032633, "cancelled", minute=10)
        success = make_run(52435100000, "success", minute=20)

        self.assertEqual(
            storefront_workflow_runs.find_workflow_badge_drift(
                runs_for([superseded, success])
            ),
            [],
        )
        # Recency comes from the runs themselves, not from list position.
        self.assertEqual(
            storefront_workflow_runs.find_workflow_badge_drift(
                runs_for([success, superseded])
            ),
            [],
        )

    def test_superseded_cancelled_run_ignored_while_newer_run_is_in_flight(self) -> None:
        # The production false positive: the superseding run is still in flight,
        # so it never appears in a `status=completed` listing.
        superseded = make_run(52435032633, "cancelled", minute=10)
        in_flight = make_run(52435200000, None, minute=30, status="in_progress")
        queued = make_run(52435200001, None, minute=40, status="queued")

        self.assertEqual(
            storefront_workflow_runs.find_workflow_badge_drift(
                runs_for([superseded, in_flight, queued])
            ),
            [],
        )

    def test_genuinely_red_main_still_reports_drift(self) -> None:
        superseded = make_run(52435032633, "cancelled", minute=10)

        # Latest run failed, after a superseded cancelled run.
        failed = storefront_workflow_runs.find_workflow_badge_drift(
            runs_for([superseded, make_run(5000, "failure", minute=20)])
        )
        self.assertEqual(len(failed), 1, failed)
        self.assertEqual(
            failed[0],
            "workflow(check.yml): latest completed main run 5000 concluded as "
            "'failure', expected 'success'",
        )

        # Latest run timed out.
        timed_out = storefront_workflow_runs.find_workflow_badge_drift(
            runs_for(
                [
                    make_run(5001, "success", minute=10),
                    make_run(5002, "timed_out", minute=20),
                ]
            )
        )
        self.assertEqual(len(timed_out), 1, timed_out)
        self.assertIn("latest completed main run 5002", timed_out[0])
        self.assertIn("'timed_out'", timed_out[0])

        # Cancelled with nothing newer on main: not superseded, so still drift.
        bare_cancel = storefront_workflow_runs.find_workflow_badge_drift(
            runs_for(
                [
                    make_run(5003, "success", minute=10),
                    make_run(5004, "cancelled", minute=20),
                ]
            )
        )
        self.assertEqual(len(bare_cancel), 1, bare_cancel)
        self.assertIn("latest completed main run 5004", bare_cancel[0])
        self.assertIn("'cancelled'", bare_cancel[0])

        # Only the newest cancelled run is reported when earlier ones are stale.
        stale_then_cancel = storefront_workflow_runs.find_workflow_badge_drift(
            runs_for(
                [
                    make_run(5005, "cancelled", minute=10),
                    make_run(5006, "success", minute=20),
                    make_run(5007, "cancelled", minute=30),
                ]
            )
        )
        self.assertEqual(len(stale_then_cancel), 1, stale_then_cancel)
        self.assertIn("latest completed main run 5007", stale_then_cancel[0])

    def test_workflows_without_completed_runs_are_reported(self) -> None:
        no_runs = storefront_workflow_runs.find_workflow_badge_drift(
            {"check.yml": [], "codeql.yml": [], "repro.yml": []}
        )
        self.assertEqual(len(no_runs), 3)
        self.assertEqual(
            no_runs[0],
            "workflow(check.yml): no completed runs found on branch 'main'",
        )

        in_flight = make_run(7000, None, minute=30, status="in_progress")
        only_in_flight = storefront_workflow_runs.find_workflow_badge_drift(
            {
                workflow: [in_flight]
                for workflow in storefront_workflow_runs.REQUIRED_MAIN_WORKFLOWS
            }
        )
        self.assertEqual(len(only_in_flight), 3)
        self.assertTrue(
            all("no completed runs found" in item for item in only_in_flight),
            only_in_flight,
        )

        # A workflow missing from the fetched mapping is reported too.
        self.assertEqual(
            storefront_workflow_runs.find_workflow_badge_drift(
                {}, required_workflows=("check.yml",)
            ),
            ["workflow(check.yml): no completed runs found on branch 'main'"],
        )

    def test_every_superseded_run_waits_for_the_newer_run(self) -> None:
        newest_in_flight = make_run(8003, None, minute=30, status="in_progress")
        self.assertEqual(
            storefront_workflow_runs.find_workflow_badge_drift(
                runs_for(
                    [
                        make_run(8001, "cancelled", minute=10),
                        make_run(8002, "cancelled", minute=20),
                        newest_in_flight,
                    ]
                )
            ),
            [],
        )

    def test_main_workflow_runs_path_requests_unfinished_history(self) -> None:
        path = storefront_workflow_runs.main_workflow_runs_path("check.yml")
        self.assertIn("actions/workflows/check.yml/runs?", path)
        self.assertIn("branch=main", path)
        self.assertIn("sort=created", path)
        self.assertIn("direction=desc", path)
        self.assertIn(
            f"per_page={storefront_workflow_runs.WORKFLOW_RUN_HISTORY}", path
        )
        self.assertGreater(storefront_workflow_runs.WORKFLOW_RUN_HISTORY, 1)
        # In-flight runs must be visible so a superseded cancel is recognizable.
        self.assertNotIn("status=completed", path)
        self.assertEqual(
            storefront_workflow_runs.main_workflow_runs_path("check.yml", per_page=2),
            "actions/workflows/check.yml/runs"
            "?branch=main&sort=created&direction=desc&per_page=2",
        )

    def test_storefront_audit_reexports_the_badge_audit(self) -> None:
        self.assertIs(
            storefront_audit.find_workflow_badge_drift,
            storefront_workflow_runs.find_workflow_badge_drift,
        )
        self.assertEqual(
            storefront_audit.REQUIRED_MAIN_WORKFLOWS,
            ("check.yml", "codeql.yml", "repro.yml"),
        )


if __name__ == "__main__":
    unittest.main()
