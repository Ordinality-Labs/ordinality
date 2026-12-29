"""Main-branch workflow run badge audit for the storefront drift audit.

Split out of ``storefront_audit.py`` to keep that module under the repository
file-size ratchet. Everything here is pure and network-free: the caller fetches
the runs and hands them over.
"""

from __future__ import annotations

from typing import Any

REQUIRED_MAIN_WORKFLOWS: tuple[str, ...] = (
    "check.yml",
    "codeql.yml",
    "repro.yml",
)

# How many main-branch runs per workflow to inspect. More than one is required:
# a run that a newer push superseded is only recognizable by looking past it at
# the newer run that cancelled it, and those newer runs may still be in flight.
WORKFLOW_RUN_HISTORY: int = 10
# Conclusion GitHub reports for a run interrupted by its concurrency group.
CANCELLED_CONCLUSION: str = "cancelled"
GRACEFUL_CONCLUSIONS: frozenset[str] = frozenset({"success"})


def main_workflow_runs_path(
    workflow: str,
    *,
    per_page: int = WORKFLOW_RUN_HISTORY,
) -> str:
    """REST path for a workflow's main-branch run history, newest first.

    Deliberately not filtered by ``status``: a ``cancelled`` run that a newer
    push superseded is only recognizable while that newer run is still queued or
    in flight, so those runs must be in the listing too.
    """
    return (
        f"actions/workflows/{workflow}/runs"
        f"?branch=main&sort=created&direction=desc&per_page={per_page}"
    )


def _run_sort_id(run: dict[str, Any]) -> int:
    """Numeric run id used only to break recency ties."""
    run_id = run.get("id")
    return run_id if isinstance(run_id, int) else 0


def _run_recency_key(run: dict[str, Any]) -> tuple[str, int]:
    """Sort key for a workflow run, oldest first.

    Uses ``created_at`` (the field the REST API orders ``sort=created`` by, and
    present for queued runs too), then ``run_started_at``, and falls back to the
    numerically increasing run id, so the caller may hand runs over in any order
    instead of trusting list position.
    """
    for field in ("created_at", "run_started_at"):
        stamp = run.get(field)
        if isinstance(stamp, str) and stamp.strip():
            return stamp.strip(), _run_sort_id(run)
    return "", _run_sort_id(run)


def find_workflow_badge_drift(
    workflow_runs: dict[str, list[dict[str, Any]]],
    *,
    required_workflows: tuple[str, ...] = REQUIRED_MAIN_WORKFLOWS,
) -> list[str]:
    """Audit the most recent deciding main-branch run per required workflow.

    ``check.yml`` shares one concurrency group per ref with
    ``cancel-in-progress: true``, so a newer push to ``main`` cancels the older
    in-flight run. A run cancelled that way was superseded: it says nothing
    about whether ``main`` is red, so it is skipped in favour of the most recent
    run that actually decided something.

    A ``cancelled`` run is only excused when a newer run for the same workflow
    on ``main`` exists (it may still be queued or in flight). Without one, the
    cancel was not a supersede, so it is reported like ``failure`` or
    ``timed_out``. Runs with no conclusion yet are never judged, and a workflow
    whose fetched history holds no concluded run at all is still reported.
    """
    drift: list[str] = []
    for workflow in required_workflows:
        runs = [
            run for run in workflow_runs.get(workflow, []) if isinstance(run, dict)
        ]
        concluded = [
            run
            for run in runs
            if isinstance(run.get("conclusion"), str) and run["conclusion"].strip()
        ]
        if not concluded:
            drift.append(
                f"workflow({workflow}): no completed runs found on branch 'main'"
            )
            continue

        newest_run_key = max(_run_recency_key(run) for run in runs)
        decided: dict[str, Any] | None = None
        for run in sorted(concluded, key=_run_recency_key, reverse=True):
            conclusion = run.get("conclusion")
            if (
                conclusion == CANCELLED_CONCLUSION
                and _run_recency_key(run) < newest_run_key
            ):
                # Cancelled by a newer run on main, so it is superseded rather
                # than evidence that main is red.
                continue
            decided = run
            break

        if decided is None:
            # Every completed run was superseded by a newer one that has not
            # concluded yet; wait for it instead of reporting a stale state.
            continue

        conclusion = decided.get("conclusion")
        if conclusion not in GRACEFUL_CONCLUSIONS:
            drift.append(
                f"workflow({workflow}): latest completed main run {decided.get('id')} "
                f"concluded as {conclusion!r}, expected 'success'"
            )
    return drift
