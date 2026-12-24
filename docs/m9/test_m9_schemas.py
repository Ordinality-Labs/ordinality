#!/usr/bin/env python3
"""Schema cases for the M9 JSON outputs (`SCHEMAS` in docs/m9/tasks.md).

Runs offline with the stdlib validator in `scripts/validate_artifact_schemas.py`.
Run: python docs/m9/test_m9_schemas.py
"""

from __future__ import annotations

import copy
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_artifact_schemas import (  # noqa: E402
    load_json_strict,
    validate_instance,
    validate_metaschema,
)

INVENTORY_SCHEMA = HERE / "schemas" / "rehearsal-inventory-v1.schema.json"
TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "rehearse" / "types.rs"
REHEARSAL_SCHEMA = HERE / "schemas" / "rehearsal-v1.schema.json"
ORPHAN_REPORT_SCHEMA = HERE / "schemas" / "orphan-report-v1.schema.json"
REPAIR_PACKAGE_SCHEMA = HERE / "schemas" / "repair-package-v1.schema.json"
PAIRS_TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "rehearse" / "pairs_types.rs"
PLAN_TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "rehearse" / "plan_types.rs"
PATHS_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "rehearse" / "paths.rs"


def inventory(candidates: list[dict], total: int | None = None) -> dict:
    total = len(candidates) if total is None else total
    return {
        "schema": "ordinality.cli.v1",
        "command": "rehearse inventory",
        "ok": True,
        "data": {
            "schema": "pqvcs/rehearsal-inventory/v1",
            "limit": 256,
            "total": total,
            "truncated": total > len(candidates),
            "omitted": max(0, total - len(candidates)),
            "candidates": candidates,
        },
    }


def available() -> dict:
    return {
        "source": "git-ref",
        "name": "refs/heads/feature",
        "head": "a" * 40,
        "base": "b" * 40,
        "state": "available",
        "reason": None,
        "next_step": None,
    }


def missing() -> dict:
    return {
        "source": "github-pr",
        "name": "#8 lost",
        "head": "c" * 40,
        "base": None,
        "state": "missing-objects",
        "reason": "commit cccccccccccc is not in the local object store",
        "next_step": "git fetch origin pull/8/head",
    }


class InventorySchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(INVENTORY_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="inventory"), [])

    def test_valid_inventories_pass(self) -> None:
        self.assertEqual(self.errors(inventory([])), [])
        self.assertEqual(self.errors(inventory([available(), missing()])), [])
        self.assertEqual(self.errors(inventory([available()], total=5)), [])

    def test_every_state_is_accepted_with_a_reason(self) -> None:
        for state in (
            "missing-objects",
            "shallow",
            "format-mismatch",
            "unsupported",
            "unreadable",
            "unknown",
        ):
            with self.subTest(state=state):
                row = {**missing(), "state": state}
                self.assertEqual(self.errors(inventory([row])), [])

    def test_unavailable_candidate_needs_a_reason(self) -> None:
        row = {**missing(), "reason": None}
        self.assertTrue(self.errors(inventory([row])))

    def test_available_candidate_has_a_head_and_no_reason(self) -> None:
        self.assertTrue(self.errors(inventory([{**available(), "head": None}])))
        self.assertTrue(self.errors(inventory([{**available(), "reason": "x"}])))

    def test_unknown_state_source_and_fields_are_refused(self) -> None:
        self.assertTrue(self.errors(inventory([{**available(), "state": "clean"}])))
        self.assertTrue(self.errors(inventory([{**available(), "source": "svn"}])))
        self.assertTrue(self.errors(inventory([{**available(), "extra": 1}])))
        row = available()
        del row["next_step"]
        self.assertTrue(self.errors(inventory([row])))

    def test_version_and_envelope_are_pinned(self) -> None:
        for path, value in (
            (("data", "schema"), "pqvcs/rehearsal-inventory/v2"),
            (("schema",), "ordinality.cli.v2"),
            (("command",), "rehearse"),
            (("ok",), False),
        ):
            with self.subTest(path=path):
                instance = copy.deepcopy(inventory([available()]))
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))

    def test_bound_cannot_exceed_1024(self) -> None:
        instance = inventory([available()])
        instance["data"]["limit"] = 1025
        self.assertTrue(self.errors(instance))

    def test_schema_states_match_the_rust_labels(self) -> None:
        source = TYPES_RS.read_text(encoding="utf-8")
        labels = re.findall(r'Self::\w+ => "([a-z-]+)"', source)
        states = self.schema["$defs"]["candidate"]["properties"]["state"]["enum"]
        sources = self.schema["$defs"]["candidate"]["properties"]["source"]["enum"]
        self.assertEqual(sorted(labels), sorted(states + sources))


def rehearsal(candidates: list[dict], pairs: list[dict], complete: bool = True) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "rehearse pairs",
        "ok": True,
        "data": {
            "schema": "pqvcs/rehearsal/v1",
            "stage": "pairs",
            "base": {"head": "a" * 40, "tree": "sha384:" + "b" * 96},
            "complete": complete,
            "incomplete_reason": None if complete else "the overlay reached its cap",
            "overlay_cap_bytes": 1 << 30,
            "candidates": candidates,
            "pairs": pairs,
            "totals": {"candidates": len(candidates), "pairs": len(pairs), "clean_disjoint": 0,
                       "clean_overlap": 0, "conflict": 0, "error": 0},
        },
    }


def candidate(index: int = 0) -> dict:
    return {"index": index, "source": "git-ref", "name": f"refs/heads/f{index}", "head": "c" * 40,
            "availability": "available", "state": "rehearsed", "reason": None, "conflicts": []}


def pair(cls: str = "clean-overlap") -> dict:
    conflicts = [{"path": "a.txt", "kind": "content"}] if cls == "conflict" else []
    return {"a": 0, "b": 1, "class": cls, "shared_paths": ["a.txt"], "conflicts": conflicts,
            "error": None}


class RehearsalSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(REHEARSAL_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="rehearsal"), [])

    def test_valid_results_pass(self) -> None:
        for cls in ("clean-disjoint", "clean-overlap", "conflict", "error"):
            with self.subTest(cls=cls):
                self.assertEqual(self.errors(rehearsal([candidate(0), candidate(1)], [pair(cls)])), [])
        self.assertEqual(self.errors(rehearsal([candidate()], [], complete=False)), [])

    def test_incomplete_needs_a_reason_and_complete_has_none(self) -> None:
        bad = rehearsal([candidate()], [])
        bad["data"]["incomplete_reason"] = "x"
        self.assertTrue(self.errors(bad))
        bad = rehearsal([candidate()], [], complete=False)
        bad["data"]["incomplete_reason"] = None
        self.assertTrue(self.errors(bad))

    def test_unknown_class_state_and_fields_are_refused(self) -> None:
        self.assertTrue(self.errors(rehearsal([candidate()], [{**pair(), "class": "clean"}])))
        self.assertTrue(self.errors(rehearsal([{**candidate(), "state": "available"}], [])))
        self.assertTrue(self.errors(rehearsal([candidate()], [{**pair(), "extra": 1}])))

    def test_version_and_envelope_are_pinned(self) -> None:
        for path, value in ((("data", "schema"), "pqvcs/rehearsal/v2"),
                            (("data", "stage"), "groups"),
                            (("command",), "rehearse"), (("ok",), False)):
            with self.subTest(path=path):
                instance = copy.deepcopy(rehearsal([candidate()], []))
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))

    def test_schema_enums_match_the_rust_labels(self) -> None:
        defs = self.schema["$defs"]
        types = PAIRS_TYPES_RS.read_text(encoding="utf-8")
        labels = re.findall(r'Self::\w+ => "([a-z-]+)"', types)
        enums = defs["candidate"]["properties"]["state"]["enum"] + defs["pair"]["properties"]["class"]["enum"]
        self.assertEqual(sorted(labels), sorted(enums))
        kinds = re.findall(r'=> "([a-z-]+)"', PATHS_RS.read_text(encoding="utf-8"))
        kinds += ["other"]
        self.assertEqual(sorted(set(kinds)), sorted(defs["conflict"]["properties"]["kind"]["enum"]))

    def test_plan_stage_and_enum_sync(self) -> None:
        plan = {
            "schema": "ordinality.cli.v1",
            "command": "rehearse plan",
            "ok": True,
            "data": {
                "schema": "pqvcs/rehearsal/v1",
                "stage": "plan",
                "base": {"head": "a" * 40, "tree": "sha384:" + "b" * 96},
                "complete": True,
                "incomplete_reason": None,
                "overlay_cap_bytes": 1 << 30,
                "candidates": [candidate(0), candidate(1), candidate(2)],
                "pairs": [pair("clean-overlap")],
                "totals": {
                    "candidates": 3,
                    "pairs": 1,
                    "clean_disjoint": 0,
                    "clean_overlap": 1,
                    "conflict": 0,
                    "error": 0,
                },
                "groups": {
                    "budget": {"group_size": 3, "orders": None, "max_groups": 512},
                    "simulated": [
                        {
                            "key": "git-ref:refs/heads/f0+git-ref:refs/heads/f1+git-ref:refs/heads/f2",
                            "members": [0, 1, 2],
                            "class": "order-dependent-conflict",
                            "orders": [
                                {
                                    "order": [0, 1, 2],
                                    "order_keys": [
                                        "git-ref:refs/heads/f0",
                                        "git-ref:refs/heads/f1",
                                        "git-ref:refs/heads/f2",
                                    ],
                                    "outcome": "clean",
                                    "tree": "sha384:" + "d" * 96,
                                    "conflicts": [],
                                    "error": None,
                                },
                                {
                                    "order": [1, 2, 0],
                                    "order_keys": [
                                        "git-ref:refs/heads/f1",
                                        "git-ref:refs/heads/f2",
                                        "git-ref:refs/heads/f0",
                                    ],
                                    "outcome": "conflict",
                                    "tree": None,
                                    "conflicts": [{"path": "a.txt", "kind": "content"}],
                                    "error": None,
                                },
                            ],
                            "distinct_trees": ["sha384:" + "d" * 96],
                            "conflicts": [{"path": "a.txt", "kind": "content"}],
                        }
                    ],
                    "skipped_groups": [],
                    "totals": {
                        "simulated": 1,
                        "clean": 0,
                        "conflict": 0,
                        "order_dependent_conflict": 1,
                        "divergent_trees": 0,
                        "error": 0,
                        "skipped": 0,
                    },
                },
                "graph": {
                    "nodes": [
                        {"index": 0, "state": "rehearsed"},
                        {"index": 1, "state": "rehearsed"},
                        {"index": 2, "state": "rehearsed"},
                    ],
                    "edges": [
                        {
                            "a": 0,
                            "b": 1,
                            "evidence": [
                                {
                                    "kind": "order-dependent-conflict",
                                    "paths": ["a.txt"],
                                    "group": "git-ref:refs/heads/f0+git-ref:refs/heads/f1+git-ref:refs/heads/f2",
                                    "orders": ["git-ref:refs/heads/f1 -> git-ref:refs/heads/f2 -> git-ref:refs/heads/f0"],
                                }
                            ],
                        }
                    ],
                },
                "waves": {
                    "rule": "deterministic greedy smallest-wave coloring",
                    "note": "Greedy wave assignment is deterministic and bounded; it is not claimed to be minimum-wave optimal.",
                    "real_conflict_waves": 2,
                    "file_overlap_waves": 3,
                    "waves": [
                        {
                            "wave": 1,
                            "members": [{"index": 0, "explanation": "wave 1: no conflicts with wave 1"}],
                            "verified": True,
                            "tree": "sha384:" + "e" * 96,
                        },
                        {
                            "wave": 2,
                            "members": [
                                {"index": 1, "explanation": "wave 2: conflicts with wave 1"},
                                {"index": 2, "explanation": "wave 2: no conflicts with wave 2"},
                            ],
                            "verified": True,
                            "tree": "sha384:" + "f" * 96,
                        },
                    ],
                    "splits": [],
                    "excluded": [],
                },
            },
        }
        self.assertEqual(self.errors(plan), [])

        # Mismatched command / stage must fail.
        bad = copy.deepcopy(plan)
        bad["command"] = "rehearse pairs"
        self.assertTrue(self.errors(bad))

        # Missing waves in stage plan must fail.
        bad2 = copy.deepcopy(plan)
        del bad2["data"]["waves"]
        self.assertTrue(self.errors(bad2))

        # Plan enums stay in sync with plan_types.rs.
        defs = self.schema["$defs"]
        plan_types = PLAN_TYPES_RS.read_text(encoding="utf-8")
        labels = re.findall(r'Self::\w+ => "([a-z-]+)"', plan_types)
        enums = (
            defs["group_row"]["properties"]["class"]["enum"]
            + defs["edge_evidence"]["properties"]["kind"]["enum"]
        )
        self.assertEqual(sorted(labels), sorted(enums))


def repair_package(rehearsal_sha384: str | None = None, checks: list[str] | None = None) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "rehearse package",
        "ok": True,
        "data": {
            "schema": "pqvcs/repair-package/v1",
            "advisory": True,
            "base": {
                "head": "a" * 40,
                "tree": "sha384:" + "b" * 96,
                "hash_algorithm": "sha384",
            },
            "candidate": {
                "source": "git-ref",
                "name": "refs/heads/f1",
                "head": "c" * 40,
                "state": "rehearsed",
            },
            "conflicting_candidates": [
                {
                    "source": "git-ref",
                    "name": "refs/heads/f0",
                    "head": "d" * 40,
                    "wave": 1,
                    "paths": ["a.txt"],
                    "reason": "pair-conflict",
                }
            ],
            "conflicts": [{"path": "a.txt", "kind": "content"}],
            "wave": 2,
            "wave_explanation": "wave 2: conflicts with wave 1 (git-ref:refs/heads/f0)",
            "suggested_order": [
                "wave 1: git-ref:refs/heads/f0",
                "wave 2: git-ref:refs/heads/f1",
            ],
            "checks": [] if checks is None else checks,
            "digests": {
                "hash_algorithm": "sha384",
                "base_head": "a" * 40,
                "base_tree": "sha384:" + "b" * 96,
                "candidate_head": "c" * 40,
                "conflicting_heads": [
                    {
                        "name": "git-ref:refs/heads/f0",
                        "head": "d" * 40,
                        "digest": "d" * 40,
                    }
                ],
                "rehearsal_sha384": rehearsal_sha384,
            },
        },
    }


class RepairPackageSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(REPAIR_PACKAGE_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="repair-package"), [])

    def test_valid_packages_pass(self) -> None:
        self.assertEqual(self.errors(repair_package()), [])
        self.assertEqual(
            self.errors(
                repair_package(
                    rehearsal_sha384="sha384:" + "9" * 96,
                    checks=["cargo test --locked"],
                )
            ),
            [],
        )

    def test_advisory_must_be_true_and_envelope_pinned(self) -> None:
        for path, value in (
            (("data", "advisory"), False),
            (("data", "schema"), "pqvcs/repair-package/v2"),
            (("command",), "rehearse plan"),
            (("ok",), False),
            (("data", "candidate", "state"), "unavailable"),
        ):
            with self.subTest(path=path):
                instance = copy.deepcopy(repair_package())
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))

    def test_extra_and_missing_fields_refused(self) -> None:
        extra = copy.deepcopy(repair_package())
        extra["data"]["extra"] = 1
        self.assertTrue(self.errors(extra))
        missing_digests = copy.deepcopy(repair_package())
        del missing_digests["data"]["digests"]
        self.assertTrue(self.errors(missing_digests))


class OrphanReportSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(ORPHAN_REPORT_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def sample(self, findings: list[dict] | None = None, ok: bool = True) -> dict:
        return {
            "schema": "ordinality.cli.v1",
            "command": "workspace doctor",
            "ok": True,
            "data": {
                "schema": "pqvcs/orphan-report/v1",
                "primary_root": "/tmp/repo",
                "ok": ok,
                "workspaces": [
                    {
                        "id": "primary",
                        "name": "primary",
                        "role": "primary",
                        "root": "/tmp/repo",
                        "owner": None,
                        "integration_target": None,
                        "revision": "a" * 64,
                        "status": "ok",
                    }
                ],
                "findings": findings or [],
            },
        }

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="orphan-report"), [])

    def test_valid_empty_and_populated_reports_pass(self) -> None:
        self.assertEqual(self.errors(self.sample()), [])
        finding = {
            "kind": "unsaved_files",
            "severity": "warning",
            "workspace_name": "ws1",
            "workspace_id": "0" * 32,
            "summary": "workspace 'ws1' has unsaved working-copy changes",
            "preserved": "working-copy files were left untouched",
            "recovery_command": "ord -C /tmp/ws1 save -m \"save ws1\"",
            "path": "/tmp/ws1",
        }
        self.assertEqual(self.errors(self.sample([finding], ok=True)), [])

    def test_unknown_kind_severity_and_schema_version_are_refused(self) -> None:
        bad = self.sample(
            [
                {
                    "kind": "unknown_kind",
                    "severity": "warning",
                    "workspace_name": "primary",
                    "workspace_id": "primary",
                    "summary": "x",
                    "preserved": "y",
                    "recovery_command": "z",
                    "path": None,
                }
            ]
        )
        self.assertTrue(self.errors(bad))
        bad_ver = self.sample()
        bad_ver["data"]["schema"] = "pqvcs/orphan-report/v2"
        self.assertTrue(self.errors(bad_ver))


if __name__ == "__main__":
    unittest.main()
