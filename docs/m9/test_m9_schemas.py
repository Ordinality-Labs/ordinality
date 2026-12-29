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

from scripts.validate_artifact_schemas import (
    load_json_strict,
    validate_instance,
    validate_metaschema,
)

INVENTORY_SCHEMA = HERE / "schemas" / "rehearsal-inventory-v1.schema.json"
TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "types.rs"
REHEARSAL_SCHEMA = HERE / "schemas" / "rehearsal-v1.schema.json"
LOG_SCHEMA = HERE / "schemas" / "log-v1.schema.json"
RESOLVE_SCHEMA = HERE / "schemas" / "resolve-v1.schema.json"
REPAIR_PACKAGE_SCHEMA = HERE / "schemas" / "repair-package-v1.schema.json"
SHELF_SCHEMA = HERE / "schemas" / "shelf-v1.schema.json"
PAIRS_TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "pairs_types.rs"
PLAN_TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "plan_types.rs"
PATHS_RS = REPO_ROOT / "crates" / "pqvcs-cli-rehearse" / "src" / "rehearse" / "paths.rs"
CONFLICT_RS = REPO_ROOT / "crates" / "pqvcs-cli-core" / "src" / "wc" / "conflict.rs"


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
        ws = {
            **available(),
            "source": "ord-workspace",
            "name": "agent-1",
            "head": "sha384:" + "a" * 96,
            "base": "sha384:" + "b" * 96,
        }
        self.assertEqual(self.errors(inventory([ws])), [])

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
        ws_cand = {
            **candidate(0),
            "source": "ord-workspace",
            "name": "agent-1",
            "head": "sha384:" + "c" * 96,
        }
        self.assertEqual(self.errors(rehearsal([ws_cand], [])), [])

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
        ws_pkg = copy.deepcopy(repair_package())
        ws_pkg["data"]["candidate"]["source"] = "ord-workspace"
        ws_pkg["data"]["conflicting_candidates"][0]["source"] = "ord-workspace"
        self.assertEqual(self.errors(ws_pkg), [])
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


def log_revision(with_stat: bool = False) -> dict:
    row = {
        "change_id": "a" * 32,
        "revision": "sha384:" + "b" * 96,
        "parents": [],
        "effective_parents": [],
        "time": 1700000000,
        "timestamp": "2023-11-14T22:13:20Z",
        "signer": "alice",
        "signer_key_id": "sha384:" + "c" * 96,
        "agent_run": None,
        "tag": None,
        "description": "initial",
        "working_copy": True,
        "has_conflict": False,
        "branches": ["main"],
        "remotes": [],
        "tags": [],
        "files": None,
        "stat": None,
    }
    if with_stat:
        row["files"] = [
            {
                "path": "hello.txt",
                "status": "added",
                "code": "A",
                "binary": False,
                "insertions": 2,
                "deletions": 0,
            }
        ]
        row["stat"] = {"files_changed": 1, "insertions": 2, "deletions": 0}
    return row


def log_revisions(rows: list[dict]) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "log",
        "ok": True,
        "data": {
            "schema": "pqvcs/log/v1",
            "mode": "revisions",
            "revisions": rows,
        },
    }


def log_operation(git_sync: dict | None = None) -> dict:
    return {
        "op_id": "sha384:" + "d" * 96,
        "position": 1,
        "time": 1700000000,
        "timestamp": "2023-11-14T22:13:20Z",
        "op_type": "commit",
        "signer": "alice",
        "signer_key_id": "sha384:" + "c" * 96,
        "agent_run": None,
        "workload": None,
        "input_view": "sha384:" + "e" * 96,
        "output_view": "sha384:" + "f" * 96,
        "second_input": None,
        "created": ["sha384:" + "b" * 96],
        "undone": False,
        "git_sync": git_sync,
    }


def log_operations(rows: list[dict]) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "log",
        "ok": True,
        "data": {
            "schema": "pqvcs/log/v1",
            "mode": "operations",
            "operations": rows,
        },
    }


class LogSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(LOG_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="log"), [])

    def test_valid_revision_and_operation_logs_pass(self) -> None:
        self.assertEqual(self.errors(log_revisions([])), [])
        self.assertEqual(self.errors(log_revisions([log_revision()])), [])
        self.assertEqual(self.errors(log_revisions([log_revision(with_stat=True)])), [])
        renamed = {
            **log_revision(),
            "files": [
                {
                    "path": "d.rs",
                    "old_path": "c.rs",
                    "status": "renamed",
                    "code": "R",
                    "binary": None,
                    "insertions": None,
                    "deletions": None,
                }
            ],
        }
        self.assertEqual(self.errors(log_revisions([renamed])), [])
        self.assertEqual(self.errors(log_operations([])), [])
        self.assertEqual(self.errors(log_operations([log_operation()])), [])
        self.assertEqual(
            self.errors(
                log_operations(
                    [
                        log_operation(
                            git_sync={
                                "commits": 2,
                                "refs_since_previous_sync": ["refs/heads/main"],
                            }
                        )
                    ]
                )
            ),
            [],
        )

    def test_unknown_mode_status_and_extra_fields_are_refused(self) -> None:
        bad = log_revisions([log_revision()])
        bad["data"]["mode"] = "graph"
        self.assertTrue(self.errors(bad))

        for field, value in (
            ("status", "copied"),
            ("code", "X"),
            ("old_path", None),
            ("old_path", 123),
            ("extra", True),
        ):
            with self.subTest(field=field, value=value):
                bad_file = log_revisions([log_revision(with_stat=True)])
                bad_file["data"]["revisions"][0]["files"][0][field] = value
                self.assertTrue(self.errors(bad_file))

        extra = log_revisions([log_revision()])
        extra["data"]["revisions"][0]["extra"] = 1
        self.assertTrue(self.errors(extra))

    def test_version_and_envelope_are_pinned(self) -> None:
        for path, value in (
            (("data", "schema"), "pqvcs/log/v2"),
            (("schema",), "ordinality.cli.v2"),
            (("command",), "show"),
            (("ok",), False),
        ):
            with self.subTest(path=path):
                instance = copy.deepcopy(log_revisions([log_revision()]))
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))


def resolve_side(role: str = "add", label: str = "ours", kind: str = "file") -> dict:
    return {
        "role": role,
        "label": label,
        "kind": kind,
        "detail": "12 bytes",
    }


def resolve_conflict(
    with_preview: bool = False,
    *,
    kind: str = "text",
    hunk_count: int | None = 1,
    sides: list[dict] | None = None,
) -> dict:
    entry = {
        "path": "notes.txt",
        "kind": kind,
        "origin": "merge",
        "multi_sided": False,
        "modified_on_disk": False,
        "hunk_count": hunk_count,
        "sides": sides
        if sides is not None
        else [
            resolve_side("base", "base", "file"),
            resolve_side("add", "ours", "file"),
            resolve_side("add", "theirs", "file"),
        ],
    }
    if with_preview:
        entry["preview"] = "<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n"
    return entry


def resolve_envelope(data: dict) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "resolve",
        "ok": True,
        "data": data,
    }


class ResolveSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(RESOLVE_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="resolve"), [])

    def test_valid_modes_pass(self) -> None:
        rev = "sha384:" + "a" * 96
        list_doc = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "list",
                "revision": rev,
                "is_working_copy": True,
                "conflicts": [resolve_conflict()],
            }
        )
        show_doc = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "show",
                "revision": rev,
                "is_working_copy": True,
                "conflicts": [resolve_conflict(with_preview=True)],
            }
        )
        extract_doc = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "extract",
                "revision": rev,
                "is_working_copy": True,
                "path": "notes.txt",
                "side": "ours",
                "destination": "/tmp/ours.txt",
                "kind": "file",
            }
        )
        for mode in ("take", "mark_resolved"):
            mutate_doc = resolve_envelope(
                {
                    "schema": "pqvcs/resolve/v1",
                    "mode": mode,
                    "revision": rev,
                    "is_working_copy": True,
                    "op_id": "sha384:" + "b" * 96,
                    "resolved_revision": "sha384:" + "c" * 96,
                    "created_revisions": ["sha384:" + "c" * 96],
                    "resolved": [{"path": "notes.txt", "action": "took ours"}],
                    "checkout": {
                        "written": 1,
                        "removed": 0,
                        "rescued": 0,
                        "unmaterialized": 0,
                        "pending": 0,
                    },
                }
            )
            with self.subTest(mode=mode):
                self.assertEqual(self.errors(mutate_doc), [])
            dry_run_doc = resolve_envelope(
                {
                    "schema": "pqvcs/resolve/v1",
                    "mode": mode,
                    "dry_run": True,
                    "revision": rev,
                    "is_working_copy": True,
                    "op_id": None,
                    "resolved_revision": "sha384:" + "c" * 96,
                    "created_revisions": ["sha384:" + "c" * 96],
                    "replayed_descendants": 0,
                    "replay_conflicts": [],
                    "resolved": [{"path": "notes.txt", "action": "took ours"}],
                    "working_copy_changes": [{"action": "revert", "path": "notes.txt"}],
                    "working_copy_summary": {
                        "total": 1,
                        "revert": 1,
                        "remove": 0,
                        "restore": 0,
                    },
                }
            )
            with self.subTest(mode=f"{mode}-dry-run"):
                self.assertEqual(self.errors(dry_run_doc), [])
        cache_list_doc = resolve_envelope({
            "schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 2,
            "entries": [
                {"key": "d" * 96, "created_at": 1700000000, "kind": "file", "target": "sha384:" + "e" * 96, "path": "conflict.txt"},
                {"key": "f" * 96, "created_at": 0, "kind": "absent", "target": None, "path": None},
            ],
        })
        cache_list_empty_doc = resolve_envelope({"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 0, "entries": []})
        cache_clear_doc = resolve_envelope({"schema": "pqvcs/resolve/v1", "mode": "cache_clear", "removed": 1})
        cache_clear_empty_doc = resolve_envelope({"schema": "pqvcs/resolve/v1", "mode": "cache_clear", "removed": 0})
        for name, doc in (("list", list_doc), ("show", show_doc), ("extract", extract_doc), ("cache_list", cache_list_doc), ("cache_list_empty", cache_list_empty_doc), ("cache_clear", cache_clear_doc), ("cache_clear_empty", cache_clear_empty_doc)):
            with self.subTest(mode=name):
                self.assertEqual(self.errors(doc), [])

    def test_all_conflict_kinds_pass_in_list_and_show(self) -> None:
        rev = "sha384:" + "a" * 96
        kind_cases = (
            ("text", 1, None),
            ("binary", None, None),
            (
                "symlink",
                None,
                [
                    resolve_side("add", "ours", "symlink"),
                    resolve_side("base", "base", "file"),
                    resolve_side("add", "theirs", "file"),
                ],
            ),
            ("directory", None, None),
            ("absent", None, None),
        )
        for kind, hunk_count, sides in kind_cases:
            for mode, with_preview in (("list", False), ("show", True)):
                with self.subTest(kind=kind, mode=mode):
                    doc = resolve_envelope(
                        {
                            "schema": "pqvcs/resolve/v1",
                            "mode": mode,
                            "revision": rev,
                            "is_working_copy": True,
                            "conflicts": [
                                resolve_conflict(
                                    with_preview=with_preview,
                                    kind=kind,
                                    hunk_count=hunk_count,
                                    sides=sides,
                                )
                            ],
                        }
                    )
                    self.assertEqual(self.errors(doc), [])

    def test_schema_conflict_kinds_match_rust_labels(self) -> None:
        source = CONFLICT_RS.read_text(encoding="utf-8")
        block = re.search(r"impl ConflictKind \{.*?\n\}", source, re.DOTALL)
        self.assertIsNotNone(block, "impl ConflictKind block not found in conflict.rs")
        labels = re.findall(r'Self::\w+ => "([a-z-]+)"', block.group(0))
        self.assertTrue(labels, "no ConflictKind::as_str labels found")
        defs = self.schema["$defs"]
        list_kinds = defs["conflict_entry"]["properties"]["kind"]["enum"]
        show_kinds = defs["conflict_show_entry"]["properties"]["kind"]["enum"]
        self.assertEqual(sorted(labels), sorted(list_kinds))
        self.assertEqual(sorted(labels), sorted(show_kinds))

    def test_invalid_enums_and_extra_fields_are_refused(self) -> None:
        rev = "sha384:" + "a" * 96
        for mode, with_preview in (("list", False), ("show", True)):
            with self.subTest(bad_kind_mode=mode):
                bad_kind = resolve_envelope(
                    {
                        "schema": "pqvcs/resolve/v1",
                        "mode": mode,
                        "revision": rev,
                        "is_working_copy": True,
                        "conflicts": [
                            resolve_conflict(with_preview=with_preview, kind="fifo")
                        ],
                    }
                )
                self.assertTrue(self.errors(bad_kind))

        bad_origin = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "list",
                "revision": rev,
                "is_working_copy": True,
                "conflicts": [{**resolve_conflict(), "origin": "cherry_pick"}],
            }
        )
        self.assertTrue(self.errors(bad_origin))

        bad_mode = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "interactive",
                "revision": rev,
                "is_working_copy": True,
                "conflicts": [],
            }
        )
        self.assertTrue(self.errors(bad_mode))

        bad_schema = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v2",
                "mode": "list",
                "revision": rev,
                "is_working_copy": True,
                "conflicts": [],
            }
        )
        self.assertTrue(self.errors(bad_schema))

        entry = {"key": "0" * 96, "created_at": 1700000000, "kind": "file", "target": "sha384:" + "1" * 96, "path": "notes.txt"}
        for label, payload in (
            ("conflict-kind", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "kind": "conflict"}]}),
            ("short-key", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "key": "a" * 64}]}),
            ("upper-key", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "key": "A" * 96}]}),
            ("nonhex-key", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "key": "g" * 96}]}),
            ("neg-ts", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "created_at": -1}]}),
            ("extra-entry", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 1, "entries": [{**entry, "extra": True}]}),
            ("neg-count", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": -1, "entries": []}),
            ("extra-list", {"schema": "pqvcs/resolve/v1", "mode": "cache_list", "count": 0, "entries": [], "extra": 1}),
            ("neg-removed", {"schema": "pqvcs/resolve/v1", "mode": "cache_clear", "removed": -1}),
            ("extra-clear", {"schema": "pqvcs/resolve/v1", "mode": "cache_clear", "removed": 0, "extra": 1}),
        ):
            with self.subTest(invalid_cache=label):
                self.assertTrue(self.errors(resolve_envelope(payload)))


def shelf(
    name: str = "wip-refactor",
    message: str | None = None,
    paths: list[str] | None = None,
    base_tree: str | None = None,
    shelf_tree: str | None = None,
) -> dict:
    doc: dict = {
        "schema": "pqvcs/shelf/v1",
        "name": name,
        "created_at": 1700000000,
        "base_tree": base_tree or ("sha384:" + "a" * 96),
        "shelf_tree": shelf_tree or ("sha384:" + "b" * 96),
    }
    if message is not None:
        doc["message"] = message
    if paths is not None:
        doc["paths"] = paths
    return doc


class ShelfSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(SHELF_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="shelf"), [])
        self.assertEqual(
            self.schema.get("$id"),
            "https://ordinality.local/docs/m9/schemas/shelf-v1.schema.json",
        )

    def test_valid_manifests_pass(self) -> None:
        self.assertEqual(self.errors(shelf()), [])
        self.assertEqual(
            self.errors(
                shelf(
                    name="_backup.2026-01",
                    message="checkpoint before rebase",
                    paths=["src/lib.rs", "docs/m9/design.md"],
                )
            ),
            [],
        )
        self.assertEqual(
            self.errors(
                {
                    **shelf(
                        base_tree="sha512:" + "c" * 128,
                        shelf_tree="sha512:" + "d" * 128,
                    ),
                    "message": None,
                    "paths": None,
                }
            ),
            [],
        )

    def test_invalid_fields_are_refused(self) -> None:
        invalid_cases = [
            ("wrong schema version", {**shelf(), "schema": "pqvcs/shelf/v2"}),
            ("empty name", shelf(name="")),
            ("name starting with dot", shelf(name=".hidden")),
            ("name starting with dash", shelf(name="-leading-dash")),
            ("name with whitespace", shelf(name="bad name")),
            ("name exceeding 128 chars", shelf(name="a" * 129)),
            ("negative created_at", {**shelf(), "created_at": -1}),
            ("boolean created_at", {**shelf(), "created_at": True}),
            ("bad base_tree digest", shelf(base_tree="sha256:" + "a" * 64)),
            ("uppercase shelf_tree hex", shelf(shelf_tree="sha384:" + "A" * 96)),
            ("short shelf_tree hex", shelf(shelf_tree="sha384:" + "b" * 95)),
            ("empty path entry", shelf(paths=[""])),
            ("non-string path entry", {**shelf(), "paths": [123]}),
            ("unexpected extra field", {**shelf(), "extra": True}),
        ]
        for label, instance in invalid_cases:
            with self.subTest(case=label):
                self.assertTrue(
                    self.errors(instance),
                    f"expected shelf schema to reject {label}",
                )

    def test_missing_required_fields_are_refused(self) -> None:
        for required_key in ("schema", "name", "created_at", "base_tree", "shelf_tree"):
            with self.subTest(missing=required_key):
                instance = shelf()
                del instance[required_key]
                errors = self.errors(instance)
                self.assertTrue(
                    any(f"missing required property {required_key!r}" in e for e in errors),
                    f"expected missing required property {required_key!r}, got: {errors}",
                )


if __name__ == "__main__":
    unittest.main()
