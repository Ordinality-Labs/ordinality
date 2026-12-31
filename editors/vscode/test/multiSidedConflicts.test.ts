import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

test("multi-sided conflicts list side-1..N and base-1..N in resolveConflict, support pairwise diff, and guard openConflictMerge", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-multi-conflict-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const conflictPath = path.join(repoDir, "multi.txt");
  const conflictText = [
    "<<<<<<< conflict (3 sides)",
    "+++++++ side 1",
    "one",
    "------- base 1",
    "base",
    "+++++++ side 2",
    "two",
    "+++++++ side 3",
    "three",
    ">>>>>>> conflict ends",
  ].join("\n");
  fs.writeFileSync(conflictPath, conflictText);
  const logFile = path.join(base, "ord.log");

  const multiConflictMeta = {
    path: "multi.txt",
    kind: "text",
    origin: "merge",
    multi_sided: true,
    hunk_count: 1,
    sides: [
      { role: "add", label: "side 1", kind: "file" },
      { role: "add", label: "side 2", kind: "file" },
      { role: "add", label: "side 3", kind: "file" },
      { role: "base", label: "base 1", kind: "file" },
    ],
    hunks: [
      {
        index: 1,
        kind: "multi",
        start_line: 1,
        end_line: 10,
        available_sides: ["side-1", "base-1", "side-2", "side-3"],
      },
    ],
  };

  const mockScript = createMockOrdScript(base, logFile, {
    "status --no-snapshot": {
      command: "status",
      data: {
        working_copy: "chg1234567890",
        working_copy_prefix: "chg12345",
        changes: [],
        conflicts: [{ path: "multi.txt", kind: "text" }],
        warnings: [],
      },
    },
    "resolve --list": {
      command: "resolve",
      data: {
        schema: "ordinality.resolve.v1",
        mode: "list",
        revision: "@",
        is_working_copy: true,
        conflicts: [multiConflictMeta],
      },
    },
    "resolve --take side-2 --hunk 1 --dry-run -- multi.txt": {
      command: "resolve",
      data: {
        schema: "ordinality.resolve.v1",
        mode: "take",
        revision: "@",
        is_working_copy: true,
        dry_run: true,
        remaining_hunks: 0,
        resolved: [{ path: "multi.txt", action: "take side-2 (hunk 1)" }],
      },
    },
    "resolve --take side-2 --hunk 1 -- multi.txt": {
      command: "resolve",
      data: {
        schema: "ordinality.resolve.v1",
        mode: "take",
        revision: "@",
        is_working_copy: true,
        dry_run: false,
        op_id: "op-multi-1",
        remaining_hunks: 0,
        resolved: [{ path: "multi.txt", action: "take side-2 (hunk 1)" }],
      },
    },
  });

  const harness = createVscodeHarness({
    folders: [repoDir],
    executablePath: mockScript,
    isTrusted: true,
  });

  try {
    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");
      const openMergeCmd = harness.registeredCommands.get("ordinality.openConflictMerge");
      assert.ok(resolveCmd);
      assert.ok(openMergeCmd);

      // 1. Invoking resolveConflict on a multi-sided conflict with block sides lists side-1..3 and base-1 (no 3-way merge / current / before / after)
      harness.queueQuickPicks((items) => {
        const labels = items.map((i) => String(i.label));
        assert.ok(
          !labels.some((l) => l.includes("3-Way Merge")),
          `unexpected 3-Way Merge option in multi-sided picker: ${labels.join(", ")}`
        );
        assert.ok(
          !labels.some((l) => /\b(current|before|after)\b/i.test(l)),
          `unexpected 2-sided option in multi-sided picker: ${labels.join(", ")}`
        );
        assert.ok(labels.some((l) => l.includes("Take side-1")));
        assert.ok(labels.some((l) => l.includes("Take side-2")));
        assert.ok(labels.some((l) => l.includes("Take side-3")));
        assert.ok(labels.some((l) => l.includes("Take base-1")));
        return items.find((i) => i.side === "side-2");
      });
      harness.queueWarnings("Apply Resolution");

      await resolveCmd(
        conflictPath,
        "multi.txt",
        repoDir,
        undefined,
        1,
        ["side-1", "base-1", "side-2", "side-3"]
      );

      const calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"resolve","--take","side-2","--hunk","1","--dry-run","--","multi\.txt"/);
      assert.match(calls, /"resolve","--take","side-2","--hunk","1","--","multi\.txt"/);

      // 1b. Invoking resolveConflict without block sides inspects client.conflicts() metadata and still lists side-1..3 and base-1
      harness.queueQuickPicks((items) => {
        const labels = items.map((i) => String(i.label));
        assert.ok(labels.some((l) => l.includes("Take side-1")));
        assert.ok(labels.some((l) => l.includes("Take side-2")));
        assert.ok(labels.some((l) => l.includes("Take side-3")));
        assert.ok(labels.some((l) => l.includes("Take base-1")));
        return undefined; // cancel
      });
      await resolveCmd(conflictPath, "multi.txt", repoDir);

      // 2. Compare Sides (preselected "diff") runs pairwise two-side QuickPick and opens vscode.diff
      harness.queueQuickPicks(
        (items) => items.find((i) => i.side === "side-1"),
        (items) => {
          assert.ok(
            !items.some((i) => i.side === "side-1"),
            "second side picker should exclude already-selected left side"
          );
          return items.find((i) => i.side === "side-3");
        }
      );

      await resolveCmd(
        conflictPath,
        "multi.txt",
        repoDir,
        "diff",
        1,
        ["side-1", "base-1", "side-2", "side-3"]
      );

      const diffCalls = harness.executedCommands.filter(
        (c) => c.command === "vscode.diff"
      );
      assert.equal(diffCalls.length, 1);
      const [leftUri, rightUri, title] = diffCalls[0].args as [
        { scheme: string; query: string },
        { scheme: string; query: string },
        string,
      ];
      assert.equal(leftUri.scheme, "ordinality-conflict");
      assert.match(leftUri.query, /side=side-1/);
      assert.equal(rightUri.scheme, "ordinality-conflict");
      assert.match(rightUri.query, /side=side-3/);
      assert.match(title, /side-1 ↔ side-3/);

      // 3. openConflictMerge (openThreeWayMergeOrDiff) redirects multi-sided conflicts to pairwise diff instead of _openMergeEditor
      harness.queueQuickPicks(
        (items) => items.find((i) => i.side === "side-2"),
        (items) => items.find((i) => i.side === "base-1")
      );

      await openMergeCmd(conflictPath, "multi.txt", repoDir);

      assert.equal(
        harness.executedCommands.filter((c) => c.command === "_openMergeEditor").length,
        0,
        "multi-sided conflict must never open 3-way merge editor with hardcoded sides"
      );
      const diffCallsAfter = harness.executedCommands.filter(
        (c) => c.command === "vscode.diff"
      );
      assert.equal(diffCallsAfter.length, 2);
      const [mergeLeft, mergeRight, mergeTitle] = diffCallsAfter[1].args as [
        { scheme: string; query: string },
        { scheme: string; query: string },
        string,
      ];
      assert.match(mergeLeft.query, /side=side-2/);
      assert.match(mergeRight.query, /side=base-1/);
      assert.match(mergeTitle, /side-2 ↔ base-1/);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
