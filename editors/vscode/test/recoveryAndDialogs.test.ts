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

test("Command Palette discardFile and resolveConflict use active editor fallback or cancel-safe QuickPick", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-palette-recovery-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "status --no-snapshot": {
      command: "status",
      data: {
        working_copy: "chg12345678",
        working_copy_prefix: "chg12345",
        changes: [
          { path: "src/dirty.ts", kind: "modified" },
          { path: "src/other.ts", kind: "added" },
        ],
        conflicts: [],
        warnings: [],
      },
    },
    "restore --dry-run -- src/dirty.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: true,
        from: "@-",
        paths: ["src/dirty.ts"],
        working_copy_summary: { total: 1, revert: 1, remove: 0, restore: 0 },
      },
    },
    "restore -- src/dirty.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: false,
        op_id: "op_disc_1",
        from: "@-",
        paths: ["src/dirty.ts"],
      },
    },
    "restore --dry-run -- src/other.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: true,
        from: "@-",
        paths: ["src/other.ts"],
        working_copy_summary: { total: 1, revert: 0, remove: 1, restore: 0 },
      },
    },
    "restore -- src/other.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: false,
        op_id: "op_disc_2",
        from: "@-",
        paths: ["src/other.ts"],
      },
    },
    "resolve --list": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "list",
        revision: "rev1",
        is_working_copy: true,
        conflicts: [
          { path: "c1.txt", kind: "text", modified: false },
          { path: "c2.txt", kind: "text", modified: true },
        ],
      },
    },
    "resolve --take current --dry-run -- c1.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: true,
        revision: "rev1",
        is_working_copy: true,
        resolved_revision: "rev2",
        created_revisions: ["rev2"],
        resolved: [{ path: "c1.txt", action: "took current" }],
      },
    },
    "resolve --take current -- c1.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: "op_res_c1",
        resolved_revision: "rev2",
        created_revisions: ["rev2"],
        resolved: [{ path: "c1.txt", action: "took current" }],
      },
    },
    "resolve --take before --dry-run -- c2.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: true,
        revision: "rev1",
        is_working_copy: true,
        resolved_revision: "rev3",
        created_revisions: ["rev3"],
        resolved: [{ path: "c2.txt", action: "took before" }],
      },
    },
    "resolve --take before -- c2.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: "op_res_c2",
        resolved_revision: "rev3",
        created_revisions: ["rev3"],
        resolved: [{ path: "c2.txt", action: "took before" }],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const discardCmd = harness.registeredCommands.get("ordinality.discardFile");
      assert.ok(discardCmd);
      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");
      assert.ok(resolveCmd);

      // 1. discardFile with active eligible editor file targets it directly
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: harness.vscodeMock.Uri.file(path.join(repoDir, "src", "dirty.ts")),
        },
      };
      harness.queueWarnings("Discard Changes");
      await discardCmd();
      let calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"restore","--","src\/dirty\.ts"/);

      // 2. discardFile with no active editor opens QuickPick; cancelling performs no restore
      harness.vscodeMock.window.activeTextEditor = undefined;
      harness.queueQuickPicks(() => undefined);
      await discardCmd();
      calls = fs.readFileSync(logFile, "utf8");
      assert.doesNotMatch(calls, /"restore","--","src\/other\.ts"/);

      // 3. discardFile selecting from QuickPick runs guarded preview + restore
      harness.queueQuickPicks((items) =>
        items.find((i) => i.relPath === "src/other.ts")
      );
      harness.queueWarnings("Discard Changes");
      await discardCmd();
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"restore","--","src\/other\.ts"/);

      // 4. resolveConflict with active eligible editor file skips file QuickPick
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: harness.vscodeMock.Uri.file(path.join(repoDir, "c1.txt")),
        },
      };
      harness.queueQuickPicks((items) =>
        items.find((i) => i.mode === "take" && i.side === "current")
      );
      harness.queueWarnings("Apply Resolution");
      await resolveCmd();
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"resolve","--take","current","--","c1\.txt"/);

      // 5. resolveConflict with non-conflicted active editor opens file QuickPick; cancelling does nothing
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: harness.vscodeMock.Uri.file(path.join(repoDir, "clean.txt")),
        },
      };
      harness.queueQuickPicks(() => undefined);
      await resolveCmd();
      calls = fs.readFileSync(logFile, "utf8");
      assert.doesNotMatch(calls, /"resolve","--take","before","--","c2\.txt"/);

      // 6. resolveConflict picking c2.txt from QuickPick then taking before
      harness.queueQuickPicks(
        (items) => items.find((i) => i.relPath === "c2.txt"),
        (items) => items.find((i) => i.mode === "take" && i.side === "before")
      );
      harness.queueWarnings("Apply Resolution");
      await resolveCmd();
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"resolve","--take","before","--","c2\.txt"/);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("switch, squash, and rebase dialogs display conflict counts and affected paths without [object Object]", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-conflict-dialogs-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "branch list": {
      command: "branch",
      data: {
        head: { state: "attached", branch: "main" },
        branches: [
          { name: "main", revision: "rev_main", change_id: "chg_main", active: true },
          { name: "feat", revision: "rev_feat", change_id: "chg_feat", active: false },
        ],
      },
    },
    "switch --non-interactive --dry-run -- feat": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "attached", branch: "feat" },
        created_branch: false,
        revision: "rev_feat_1234",
        change_id: "chg_feat_1234",
        carried_edits: true,
        conflicts: ["src/conflict.ts"],
        paths: [
          { path: "src/conflict.ts", action: "revert" },
          { path: "src/added.ts", action: "restore" },
        ],
      },
    },
    "switch --non-interactive --carry -- feat": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "attached", branch: "feat" },
        created_branch: false,
        revision: "rev_feat_1234",
        change_id: "chg_feat_1234",
        op_id: "op_sw_1",
        updated: 2,
        removed: 0,
        carried_edits: true,
        conflicts: ["src/conflict.ts"],
      },
    },
    "squash -r @ --dry-run": {
      command: "squash",
      data: {
        schema: "pqvcs/squash/v1",
        dry_run: true,
        op_id: null,
        source_change_prefix: "src11111",
        dest_change_prefix: "dst22222",
        dest_revision_prefix: "rev33333",
        conflicts: [{ revision: null, paths: ["a.txt", "b.txt"] }],
      },
    },
    "squash -r @": {
      command: "squash",
      data: {
        schema: "pqvcs/squash/v1",
        dry_run: false,
        op_id: "op_sq_1",
        source_change_prefix: "src11111",
        dest_change_prefix: "dst22222",
        dest_revision_prefix: "rev33333",
        conflicts: [{ revision: "rev33333", paths: ["a.txt", "b.txt"] }],
      },
    },
    "rebase -s @ -d main --dry-run": {
      command: "rebase",
      data: {
        schema: "pqvcs/rebase/v1",
        dry_run: true,
        noop: false,
        rebased_count: 2,
        conflicts: [{ revision: "rev44444", paths: ["c1.txt", "c2.txt"] }],
      },
    },
    "rebase -s @ -d main": {
      command: "rebase",
      data: {
        schema: "pqvcs/rebase/v1",
        dry_run: false,
        noop: false,
        op_id: "op_rb_1",
        rebased_count: 2,
        conflicts: [
          { revision: "rev44444", is_working_copy: true, paths: ["c1.txt", "c2.txt"] },
        ],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      // Switch with conflicts + paths
      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      assert.ok(switchCmd);
      harness.queueQuickPicks((items) => items.find((i) => i.label === "feat"));
      harness.queueWarnings("Switch (Carry Edits)");
      await switchCmd(repoDir);

      // Squash with conflicts (select custom revset entry -> "@")
      const squashCmd = harness.registeredCommands.get("ordinality.squash");
      assert.ok(squashCmd);
      harness.queueQuickPicks((items) => items.find((i) => i.custom === true));
      harness.queueInputs("@", "");
      harness.queueWarnings("Execute Squash");
      await squashCmd(repoDir);

      // Rebase with conflicts (select custom revset entries -> "@" and "main")
      const rebaseCmd = harness.registeredCommands.get("ordinality.rebase");
      assert.ok(rebaseCmd);
      harness.queueQuickPicks(
        (items) => items.find((i) => i.custom === true),
        (items) => items.find((i) => i.custom === true)
      );
      harness.queueInputs("@", "main");
      harness.queueWarnings("Execute Rebase");
      await rebaseCmd(repoDir);

      assert.equal(harness.warningPrompts.length, 3);
      // Switch modal
      assert.match(harness.warningPrompts[0].msg, /2 file change\(s\)/);
      assert.match(harness.warningPrompts[0].msg, /Conflicts: 1 \(src\/conflict\.ts\)\./);
      // Squash modal
      assert.match(harness.warningPrompts[1].msg, /Conflicts: 2 \(a\.txt, b\.txt\)/);
      // Rebase modal
      assert.match(harness.warningPrompts[2].msg, /Conflicts: 2 \(c1\.txt, c2\.txt\)/);

      for (const prompt of harness.warningPrompts) {
        assert.doesNotMatch(prompt.msg, /\[object Object\]/);
      }
      for (const info of harness.infoMessages) {
        assert.doesNotMatch(info, /\[object Object\]/);
      }
      assert.ok(
        harness.infoMessages.some((m) =>
          /Switched to feat .*1 conflict\(s\): src\/conflict\.ts/.test(m)
        )
      );
      assert.ok(
        harness.infoMessages.some((m) =>
          /Squashed src11111 into dst22222 .*2 conflict\(s\): a\.txt, b\.txt/.test(m)
        )
      );
      assert.ok(
        harness.infoMessages.some((m) =>
          /Rebased 2 revision\(s\) onto main \(2 conflict\(s\): c1\.txt, c2\.txt\)\./.test(m)
        )
      );
      assert.deepEqual(
        harness.infoPrompts.map((p) => p.actions),
        [
          ["Undo", "Show Conflicts"],
          ["Undo", "Show Conflicts"],
          ["Undo", "Show Conflicts"],
        ]
      );

      // Clicking Show Conflicts dispatches resolveConflict scoped to repoDir
      harness.queueQuickPicks((items) => items.find((i) => i.label === "feat"));
      harness.queueWarnings("Switch (Carry Edits)");
      harness.queueInfoResponses("Show Conflicts");
      await switchCmd(repoDir);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(harness.executedCommands[harness.executedCommands.length - 1], {
        command: "ordinality.resolveConflict",
        args: [undefined, undefined, repoDir],
      });

      // Rejected command promise from toast callback is surfaced via showError
      const origExec = harness.vscodeMock.commands.executeCommand;
      harness.vscodeMock.commands.executeCommand = async () => {
        throw new Error("simulated undo failure");
      };
      try {
        harness.queueQuickPicks((items) => items.find((i) => i.custom === true));
        harness.queueInputs("@", "");
        harness.queueWarnings("Execute Squash");
        harness.queueInfoResponses("Undo");
        await squashCmd(repoDir);
        await new Promise((r) => setImmediate(r));
        assert.ok(
          harness.errorMessages.some((m) => m.includes("simulated undo failure")),
          `expected error message from rejected toast command, got ${JSON.stringify(harness.errorMessages)}`
        );
      } finally {
        harness.vscodeMock.commands.executeCommand = origExec;
      }

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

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
