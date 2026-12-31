import assert from "node:assert/strict";
import test from "node:test";
import {
  computeGraphLayout,
  filterRevisionsForLayout,
} from "../src/graphLayout";
import type { LogRevision } from "../src/types";

function makeRev(overrides: Partial<LogRevision> = {}): LogRevision {
  return {
    change_id: "chg:1111222233334444",
    revision: "rev1",
    parents: [],
    effective_parents: [],
    time: 1735600000000,
    timestamp: "2026-12-30T12:00:00Z",
    signer: "alice@ordinality.dev",
    agent_run: null,
    description: "Commit message",
    working_copy: false,
    has_conflict: false,
    branches: [],
    remotes: [],
    tags: [],
    ...overrides,
  };
}

test("filterRevisionsForLayout and computeGraphLayout traverse tip-only ref ancestry and produce continuous lanes", () => {
  // Realistic tip-only ref DAG (ord log attaches each ref only to its tip commit):
  //   rev4 (branches: ["main"], wc) -> rev3 -> rev2 -> rev1 (root)
  //   revSide (branches: ["feature"], conflict) -> rev1
  const allRevs: LogRevision[] = [
    makeRev({
      revision: "rev4",
      change_id: "chg:4444",
      parents: ["rev3"],
      branches: ["main"],
      working_copy: true,
      description: "Top release commit",
    }),
    makeRev({
      revision: "rev3",
      change_id: "chg:3333",
      parents: ["rev2"],
      description: "Intermediate commit",
    }),
    makeRev({
      revision: "revSide",
      change_id: "chg:5555",
      parents: ["rev1"],
      branches: ["feature"],
      has_conflict: true,
      description: "Conflicted side branch",
    }),
    makeRev({
      revision: "rev2",
      change_id: "chg:2222",
      parents: ["rev1"],
      description: "Earlier release commit",
    }),
    makeRev({
      revision: "rev1",
      change_id: "chg:1111",
      parents: [],
      description: "Initial root",
    }),
  ];

  // Filter by ref "main": includes tip rev4 and all loaded ancestors (rev3, rev2, rev1),
  // excluding unrelated side branch revSide.
  const mainFiltered = filterRevisionsForLayout(allRevs, { selectedRef: "main" });
  assert.deepEqual(
    mainFiltered.map((r) => r.revision),
    ["rev4", "rev3", "rev2", "rev1"]
  );
  const mainLayout = computeGraphLayout(mainFiltered, {
    pruneMissingParents: true,
  });
  assert.equal(mainLayout.maxLanes, 1);
  assert.equal(mainLayout.rows[0].lane, 0);
  assert.equal(mainLayout.rows[0].edges[0].isEffective, false);
  assert.equal(mainLayout.rows[3].edges.length, 0);

  // Filter by ref "feature": includes revSide and its ancestor rev1, excluding main-only commits.
  const featureFiltered = filterRevisionsForLayout(allRevs, {
    selectedRef: "feature",
  });
  assert.deepEqual(
    featureFiltered.map((r) => r.revision),
    ["revSide", "rev1"]
  );

  // Combine ref "main" with searchText "release": keeps rev4 and rev2 (skipping rev3 and rev1)
  // and bridges them with a dashed effective edge and no dangling lanes.
  const combinedFiltered = filterRevisionsForLayout(allRevs, {
    selectedRef: "main",
    searchText: "release",
  });
  assert.deepEqual(
    combinedFiltered.map((r) => r.revision),
    ["rev4", "rev2"]
  );
  assert.deepEqual(combinedFiltered[0].effective_parents, ["rev2"]);
  assert.deepEqual(combinedFiltered[1].effective_parents, []);
  // Cached LogRevision objects must not be mutated.
  assert.deepEqual(allRevs[0].effective_parents, []);

  const combinedLayout = computeGraphLayout(combinedFiltered, {
    pruneMissingParents: true,
  });
  assert.equal(combinedLayout.maxLanes, 1);
  assert.equal(combinedLayout.rows[0].lane, 0);
  assert.equal(combinedLayout.rows[0].edges.length, 1);
  assert.equal(combinedLayout.rows[0].edges[0].fromLane, 0);
  assert.equal(combinedLayout.rows[0].edges[0].toLane, 0);
  assert.equal(combinedLayout.rows[0].edges[0].isEffective, true);
  // rev2 receives lane 0 from rev4 and terminates cleanly with no dangling downward edges.
  assert.equal(combinedLayout.rows[1].lane, 0);
  assert.deepEqual(combinedLayout.rows[1].incomingLanes, [{ lane: 0, colorIndex: 0 }]);
  assert.equal(combinedLayout.rows[1].edges.length, 0);

  // Filter by conflictsOnly: keeps only revSide with no dangling lanes.
  const conflictFiltered = filterRevisionsForLayout(allRevs, {
    conflictsOnly: true,
  });
  assert.deepEqual(
    conflictFiltered.map((r) => r.revision),
    ["revSide"]
  );
  const conflictLayout = computeGraphLayout(conflictFiltered, {
    pruneMissingParents: true,
  });
  assert.equal(conflictLayout.maxLanes, 1);
  assert.equal(conflictLayout.rows[0].edges.length, 0);

  // Combine ref "main" with conflictsOnly: revSide is unreachable from main -> empty result.
  assert.deepEqual(
    filterRevisionsForLayout(allRevs, {
      selectedRef: "main",
      conflictsOnly: true,
    }),
    []
  );
});

test("filterRevisionsForLayout handles merge ancestry, remotes, tags, shared ref names, effective_parents fallback, unknown refs, and cycles", () => {
  // Merge DAG:
  //   revMerge (branches: ["main"]) -> [revLeft, revRight]
  //   revUnrelated (branches: ["unrelated"], remotes: ["origin/unrelated"]) -> [revBase]
  //   revLeft (remotes: ["origin/main"], has_conflict: true) -> [revBase]
  //   revRight (tags: ["v1.0"]) -> [revBase]
  //   revBase (parents: [], effective_parents: ["revOlder"])
  //   revOlder (parents: [])
  const mergeRevs: LogRevision[] = [
    makeRev({
      revision: "revMerge",
      parents: ["revLeft", "revRight"],
      branches: ["main"],
      description: "Merge branch into main",
    }),
    makeRev({
      revision: "revUnrelated",
      parents: ["revBase"],
      branches: ["unrelated"],
      remotes: ["origin/unrelated"],
      description: "Unrelated side branch",
    }),
    makeRev({
      revision: "revLeft",
      parents: ["revBase"],
      remotes: ["origin/main"],
      has_conflict: true,
      description: "Left parent with conflict",
    }),
    makeRev({
      revision: "revRight",
      parents: ["revBase"],
      tags: ["v1.0"],
      description: "Right parent tagged v1.0",
    }),
    makeRev({
      revision: "revBase",
      parents: [],
      effective_parents: ["revOlder"],
      description: "Base with effective_parents fallback",
    }),
    makeRev({
      revision: "revOlder",
      parents: [],
      description: "Older ancestor reached via effective_parents",
    }),
  ];

  // Branch ref traverses both merge parents and falls back to effective_parents when parents is empty.
  const mainAncestry = filterRevisionsForLayout(mergeRevs, { selectedRef: "main" });
  assert.deepEqual(
    mainAncestry.map((r) => r.revision),
    ["revMerge", "revLeft", "revRight", "revBase", "revOlder"]
  );

  // Remote ref traverses only its tip and ancestors.
  const remoteAncestry = filterRevisionsForLayout(mergeRevs, {
    selectedRef: "origin/main",
  });
  assert.deepEqual(
    remoteAncestry.map((r) => r.revision),
    ["revLeft", "revBase", "revOlder"]
  );

  // Tag ref traverses only its tip and ancestors.
  const tagAncestry = filterRevisionsForLayout(mergeRevs, { selectedRef: "v1.0" });
  assert.deepEqual(
    tagAncestry.map((r) => r.revision),
    ["revRight", "revBase", "revOlder"]
  );

  // Combine merge branch ref with conflictsOnly.
  const mainConflicts = filterRevisionsForLayout(mergeRevs, {
    selectedRef: "main",
    conflictsOnly: true,
  });
  assert.deepEqual(
    mainConflicts.map((r) => r.revision),
    ["revLeft"]
  );

  // Non-existent ref returns empty array cleanly.
  assert.deepEqual(
    filterRevisionsForLayout(mergeRevs, { selectedRef: "does-not-exist" }),
    []
  );

  // Shared branch & tag name on two different tips seeds from both without duplicating output rows.
  const sharedNameRevs: LogRevision[] = [
    makeRev({
      revision: "revBranchTip",
      parents: ["revSharedBase"],
      branches: ["release"],
    }),
    makeRev({
      revision: "revTagTip",
      parents: ["revSharedBase"],
      tags: ["release"],
    }),
    makeRev({
      revision: "revOther",
      parents: ["revSharedBase"],
      branches: ["other"],
    }),
    makeRev({
      revision: "revSharedBase",
      parents: [],
    }),
  ];
  const sharedFiltered = filterRevisionsForLayout(sharedNameRevs, {
    selectedRef: "release",
  });
  assert.deepEqual(
    sharedFiltered.map((r) => r.revision),
    ["revBranchTip", "revTagTip", "revSharedBase"]
  );

  // Malformed cyclic graph terminates cleanly without infinite loops.
  const cyclicRevs: LogRevision[] = [
    makeRev({
      revision: "revCycleA",
      parents: ["revCycleB"],
      branches: ["cycle"],
    }),
    makeRev({
      revision: "revCycleB",
      parents: ["revCycleA"],
    }),
  ];
  const cyclicFiltered = filterRevisionsForLayout(cyclicRevs, {
    selectedRef: "cycle",
  });
  assert.deepEqual(
    cyclicFiltered.map((r) => r.revision),
    ["revCycleA", "revCycleB"]
  );
});
