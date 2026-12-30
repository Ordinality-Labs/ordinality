import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import {
  createMockOrdScript,
  createVscodeHarness,
} from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

test("mutating commands emit repo-scoped Undo, Redo, and Show Conflicts toast actions and handle rejections", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-toast-actions-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "save -m checkpoint --non-interactive": {
      command: "save",
      data: {
        schema: "pqvcs/save/v1",
        dry_run: false,
        op_id: "op_save_1",
        change_id: "chg_save1234",
        revision: "rev_save1234",
        working_copy: "chg_save1234",
        description: "checkpoint",
        summary: { added: 1, modified: 0, deleted: 0 },
        added: ["a.txt"],
        modified: [],
        deleted: [],
      },
    },
    "undo --dry-run": {
      command: "undo",
      data: {
        schema: "pqvcs/undo/v1",
        mode: "op",
        dry_run: true,
        target_op_id: "op_save_1",
        target_op_type: "save",
        working_copy_summary: { total: 1, revert: 1, remove: 0, restore: 0 },
      },
    },
    undo: {
      command: "undo",
      data: {
        schema: "pqvcs/undo/v1",
        mode: "op",
        dry_run: false,
        op_id: "op_undo_2",
        target_op_id: "op_save_1",
        target_op_type: "save",
      },
    },
    "merge --dry-run -- feat": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: true,
        up_to_date: false,
        summary: "Merge feat",
        conflicts: [{ revision: "rev_m", paths: ["conflict.txt"] }],
      },
    },
    "merge -- feat": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: false,
        up_to_date: false,
        op_id: "op_merge_3",
        summary: "Merged feat with conflict",
        conflicts: [{ revision: "rev_m", paths: ["conflict.txt"] }],
      },
    },
    "stash list": {
      command: "stash list",
      data: {
        stashes: [
          { index: 0, name: "stash@{0}", message: "wip", time: 1, legacy: false },
        ],
      },
    },
    "stash pop -- stash@{0}": {
      command: "stash pop",
      data: {
        label: "stash@{0}",
        dry_run: false,
        dropped: true,
        conflicts: ["conflict.txt"],
      },
    },
  });

  try {
    let failNextUndo = false;
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
      onExecuteCommand: async (command) => {
        if (command === "ordinality.undo" && failNextUndo) {
          failNextUndo = false;
          throw new Error("undo dispatch failed");
        }
      },
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const flushMicrotasks = () => new Promise((r) => setTimeout(r, 10));

      // 1. Save -> clicking Undo dispatches ordinality.undo(repoDir)
      const saveCmd = harness.registeredCommands.get("ordinality.save");
      assert.ok(saveCmd);
      harness.queueInputs("checkpoint");
      harness.queueInfoResponses("Undo");
      await saveCmd(repoDir);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[0].actions, ["Undo"]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.undo",
        args: [repoDir],
      });

      // 2. Undo -> clicking Redo dispatches ordinality.redo(repoDir)
      const undoCmd = harness.registeredCommands.get("ordinality.undo");
      assert.ok(undoCmd);
      harness.queueWarnings("Execute Undo");
      harness.queueInfoResponses("Redo");
      await undoCmd(repoDir);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[1].actions, ["Redo"]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.redo",
        args: [repoDir],
      });

      // 3. Merge with conflicts -> offers Undo and Show Conflicts; clicking Show Conflicts dispatches resolveConflict with repoRoot
      const mergeCmd = harness.registeredCommands.get("ordinality.merge");
      assert.ok(mergeCmd);
      harness.queueInputs("feat", "");
      harness.queueWarnings("Execute Merge");
      harness.queueInfoResponses("Show Conflicts");
      await mergeCmd(repoDir);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[2].actions, [
        "Undo",
        "Show Conflicts",
      ]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.resolveConflict",
        args: [undefined, undefined, repoDir],
      });

      // 4. Stash pop with conflicts -> offers Undo and Show Conflicts; dismissal (undefined) is a no-op
      const stashCmd = harness.registeredCommands.get("ordinality.stash");
      assert.ok(stashCmd);
      const countBeforeDismiss = harness.executedCommands.length;
      harness.queueQuickPicks(
        (items) => items.find((i) => i.action === "pop"),
        (items) => items[0]
      );
      harness.queueInfoResponses(undefined);
      await stashCmd(repoDir);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[3].actions, [
        "Undo",
        "Show Conflicts",
      ]);
      assert.equal(harness.executedCommands.length, countBeforeDismiss);

      // 5. Rejected toast command promise is caught and surfaced via showErrorMessage
      failNextUndo = true;
      harness.queueInputs("checkpoint");
      harness.queueInfoResponses("Undo");
      await saveCmd(repoDir);
      await flushMicrotasks();
      assert.ok(
        harness.errorMessages.some((m) => m.includes("undo dispatch failed")),
        "expected rejected toast command to surface via showErrorMessage"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
