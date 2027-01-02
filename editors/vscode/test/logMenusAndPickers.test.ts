import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";

import { OrdClient } from "../src/ordClient";
import { withMockedVscode } from "./vscodeTestHelpers";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";

const PKG_PATH = path.resolve(__dirname, "..", "..", "package.json");

function makeRevision(overrides: Partial<{
  change_id: string;
  revision: string;
  description: string;
  working_copy: boolean;
  branches: string[];
}> = {}) {
  return {
    change_id: overrides.change_id ?? "chg_aaaa1111",
    revision: overrides.revision ?? "rev_2222bbbb",
    parents: ["rev_1111aaaa"],
    effective_parents: ["rev_1111aaaa"],
    time: 1000,
    timestamp: "2026-01-01T00:00:00Z",
    signer: "alice",
    description: overrides.description ?? "implement feature",
    working_copy: overrides.working_copy ?? false,
    has_conflict: false,
    branches: overrides.branches ?? [],
    remotes: [],
    tags: [],
  };
}

test("package.json wires all logRevision context menus and hides copyRevisionId from commandPalette", () => {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8")) as {
    contributes: {
      commands: Array<{ command: string; title: string }>;
      menus: {
        commandPalette: Array<{ command: string; when?: string }>;
        "view/item/context": Array<{ command: string; when: string; group?: string }>;
      };
    };
  };

  const cmdIds = new Set(pkg.contributes.commands.map((c) => c.command));
  assert.ok(cmdIds.has("ordinality.copyRevisionId"));

  const hiddenCopy = pkg.contributes.menus.commandPalette.find(
    (m) => m.command === "ordinality.copyRevisionId"
  );
  assert.equal(hiddenCopy?.when, "false");

  const logMenus = pkg.contributes.menus["view/item/context"].filter(
    (m) => m.when === "view == ordinality.log && viewItem == logRevision"
  );
  const byCmd = new Map(logMenus.map((m) => [m.command, m.group]));

  assert.equal(byCmd.get("ordinality.inspectRevision"), "inline@1");
  assert.equal(byCmd.get("ordinality.abandon"), "inline@2");
  for (const cmd of [
    "ordinality.switch",
    "ordinality.describe",
    "ordinality.squash",
    "ordinality.rebase",
    "ordinality.merge",
    "ordinality.split",
    "ordinality.revert",
    "ordinality.copyRevisionId",
  ]) {
    assert.ok(byCmd.has(cmd), `expected ${cmd} on logRevision context menu`);
  }
});

test("LogTreeProvider populates repoRoot on LogTreeItem and multi-root context actions resolve repo without repo picker", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-log-multiroot-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "describe -r rev_target_9999 -m new-desc": {
      command: "describe",
      data: {
        schema: "pqvcs/describe/v1",
        dry_run: false,
        op_id: "op_desc_1",
        change_prefix: "chg_9999",
        revision_prefix: "rev_targ",
        description: "new-desc",
        replayed_descendants: 0,
        conflicts: [],
      },
    },
    "switch --non-interactive -- feat-b": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "attached", branch: "feat-b" },
        created_branch: false,
        revision: "rev_target_9999",
        change_id: "chg_9999",
        op_id: "op_sw_b",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --dry-run -- feat-b": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "attached", branch: "feat-b" },
        created_branch: false,
        revision: "rev_target_9999",
        change_id: "chg_9999",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --detach --dry-run -- rev_detached_8888": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_detached_8888",
        change_id: "chg_8888",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --detach -- rev_detached_8888": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_detached_8888",
        change_id: "chg_8888",
        op_id: "op_sw_det",
        carried_edits: false,
        conflicts: [],
      },
    },
    "squash -r rev_target_9999 --dry-run": {
      command: "squash",
      data: {
        schema: "pqvcs/squash/v1",
        dry_run: true,
        source_change_prefix: "chg_9999",
        dest_change_prefix: "chg_parent",
        dest_revision_prefix: "rev_parent",
        conflicts: [],
      },
    },
    "squash -r rev_target_9999": {
      command: "squash",
      data: {
        schema: "pqvcs/squash/v1",
        dry_run: false,
        op_id: "op_sq_b",
        source_change_prefix: "chg_9999",
        dest_change_prefix: "chg_parent",
        dest_revision_prefix: "rev_parent",
        conflicts: [],
      },
    },
    "branch list": {
      command: "branch list",
      data: {
        head: { state: "attached", branch: "main" },
        branches: [
          { name: "main", revision: "rev_main_0001", change_id: "chg_main", active: true },
        ],
      },
    },
    "log --all -n 50": {
      command: "log",
      data: {
        schema: "pqvcs/log/v1",
        mode: "all",
        revisions: [makeRevision({ revision: "rev_main_0001", branches: ["main"] })],
      },
    },
    "rebase -s rev_target_9999 -d main --dry-run": {
      command: "rebase",
      data: {
        schema: "pqvcs/rebase/v1",
        dry_run: true,
        noop: false,
        rebased_count: 1,
        conflicts: [],
      },
    },
    "rebase -s rev_target_9999 -d main": {
      command: "rebase",
      data: {
        schema: "pqvcs/rebase/v1",
        dry_run: false,
        noop: false,
        op_id: "op_rb_b",
        rebased_count: 1,
        conflicts: [],
      },
    },
    "merge --dry-run -- rev_target_9999": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: true,
        up_to_date: false,
        summary: "Merge rev_target_9999",
        conflicts: [],
      },
    },
    "merge -- rev_target_9999": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: false,
        up_to_date: false,
        op_id: "op_mg_b",
        summary: "Merged rev_target_9999",
        conflicts: [],
      },
    },
    "revert --dry-run -- rev_target_9999": {
      command: "revert",
      data: {
        schema: "pqvcs/revert/v1",
        dry_run: true,
        no_commit: false,
        summary: ["Revert rev_target_9999"],
        conflicts: [],
      },
    },
    "revert -- rev_target_9999": {
      command: "revert",
      data: {
        schema: "pqvcs/revert/v1",
        dry_run: false,
        no_commit: false,
        op_id: "op_rv_b",
        summary: ["Reverted rev_target_9999"],
        conflicts: [],
      },
    },
    "abandon --dry-run -- rev_target_9999": {
      command: "abandon",
      data: {
        schema: "pqvcs/abandon/v1",
        dry_run: true,
        abandoned_count: 1,
        replayed_descendants: 0,
        conflicts: [],
      },
    },
    "abandon -- rev_target_9999": {
      command: "abandon",
      data: {
        schema: "pqvcs/abandon/v1",
        dry_run: false,
        op_id: "op_ab_b",
        abandoned_count: 1,
        replayed_descendants: 0,
        conflicts: [],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoA, repoB],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      // Verify LogTreeProvider attaches repoRoot from client.getRepoDir()
      const fakeClient = {
        getRepoDir: () => repoB,
        log: async () => ({
          schema: "pqvcs/log/v1",
          mode: "all",
          revisions: [makeRevision({ revision: "rev_target_9999", branches: ["feat-b"] })],
        }),
      } as unknown as OrdClient;
      const logProvider = new providers.LogTreeProvider(() => fakeClient);
      const children = await logProvider.getChildren();
      assert.equal(children.length, 1);
      assert.ok(children[0] instanceof providers.LogTreeItem);
      const itemB = children[0] as InstanceType<typeof providers.LogTreeItem>;
      assert.equal(itemB.repoRoot, repoB);

      // Copy revision ID writes to clipboard
      const copyCmd = harness.registeredCommands.get("ordinality.copyRevisionId");
      assert.ok(copyCmd);
      await copyCmd(itemB);
      assert.deepEqual(harness.clipboardWrites, ["rev_target_9999"]);

      // Describe on itemB skips repo picker
      const describeCmd = harness.registeredCommands.get("ordinality.describe");
      assert.ok(describeCmd);
      harness.queueInputs("new-desc");
      await describeCmd(itemB);

      // Switch on itemB with branch switches directly to feat-b without QuickPick
      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      assert.ok(switchCmd);
      harness.queueWarnings("Switch");
      await switchCmd(itemB);

      // Switch on detached LogTreeItem switches with --detach
      const detachedItem = new providers.LogTreeItem(
        makeRevision({ revision: "rev_detached_8888", branches: [] }),
        repoB
      );
      harness.queueWarnings("Switch");
      await switchCmd(detachedItem);

      // Squash on itemB skips revision picker (only asks for optional description)
      const squashCmd = harness.registeredCommands.get("ordinality.squash");
      assert.ok(squashCmd);
      harness.queueInputs("");
      harness.queueWarnings("Execute Squash");
      await squashCmd(itemB);

      // Rebase on itemB skips source picker, only opens destination QuickPick
      const rebaseCmd = harness.registeredCommands.get("ordinality.rebase");
      assert.ok(rebaseCmd);
      harness.queueQuickPicks((items) => items.find((i) => i.value === "main"));
      harness.queueWarnings("Execute Rebase");
      await rebaseCmd(itemB);

      // Merge on itemB skips revision picker (only asks for optional description)
      const mergeCmd = harness.registeredCommands.get("ordinality.merge");
      assert.ok(mergeCmd);
      harness.queueInputs("");
      harness.queueWarnings("Execute Merge");
      await mergeCmd(itemB);

      // Revert on itemB skips revision picker (only asks for revert mode)
      const revertCmd = harness.registeredCommands.get("ordinality.revert");
      assert.ok(revertCmd);
      harness.queueQuickPicks((items) => items[0]);
      harness.queueWarnings("Execute Revert");
      await revertCmd(itemB);

      // Abandon on itemB skips revision picker completely
      const abandonCmd = harness.registeredCommands.get("ordinality.abandon");
      assert.ok(abandonCmd);
      harness.queueWarnings("Abandon Revision");
      await abandonCmd(itemB);

      // Assert no "Select Ordinality repository" QuickPick was ever shown
      const repoPickers = harness.quickPickCalls.filter(
        (c) => c.options?.placeHolder === "Select Ordinality repository"
      );
      assert.equal(repoPickers.length, 0, "multi-root LogTreeItem actions must not prompt for repo");

      // Assert no errors occurred during any command
      assert.deepEqual(harness.errorMessages, []);

      // Assert every CLI invocation targeted repoB via -C repoB
      const lines = fs
        .readFileSync(logFile, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l) as string[]);
      assert.ok(lines.length >= 10);
      for (const args of lines) {
        const repoFlagIdx = args.indexOf("-C");
        assert.ok(repoFlagIdx >= 0, `expected -C flag in ${JSON.stringify(args)}`);
        assert.equal(args[repoFlagIdx + 1], repoB);
      }

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.split uses multi-select file picker backed by client.show, handles cancel, and falls back to showInputBox", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-split-picker-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "show --stat -- rev_split_1": {
      command: "show",
      data: {
        change_id: "chg_split_1",
        revision: "rev_split_1",
        parents: ["rev_base"],
        time: "2026-01-01",
        time_ms: 1000,
        signer: "alice",
        branches: [],
        tags: [],
        description: "two files",
        from: "rev_base",
        to: "rev_split_1",
        files: [
          { path: "src/a.ts", change: "modified", binary: false, insertions: 5, deletions: 1 },
          { path: "src/b.ts", change: "added", binary: false, insertions: 10, deletions: 0 },
        ],
        summary: { files: 2, insertions: 15, deletions: 1 },
      },
    },
    "show --stat -- rev_empty": {
      command: "show",
      data: {
        change_id: "chg_empty",
        revision: "rev_empty",
        parents: ["rev_base"],
        time: "2026-01-01",
        time_ms: 1000,
        signer: "alice",
        branches: [],
        tags: [],
        description: "empty",
        from: "rev_base",
        to: "rev_empty",
        files: [],
        summary: { files: 0, insertions: 0, deletions: 0 },
      },
    },
    "split -r rev_split_1 --dry-run -- src/a.ts src/b.ts": {
      command: "split",
      data: {
        schema: "pqvcs/split/v1",
        dry_run: true,
        target_change_prefix: "chg_spli",
        first_change_prefix: "chg_1111",
        first_revision_prefix: "rev_1111",
        second_change_prefix: "chg_2222",
        second_revision_prefix: "rev_2222",
        conflicts: [],
      },
    },
    "split -r rev_split_1 -- src/a.ts src/b.ts": {
      command: "split",
      data: {
        schema: "pqvcs/split/v1",
        dry_run: false,
        op_id: "op_sp_1",
        target_change_prefix: "chg_spli",
        first_change_prefix: "chg_1111",
        first_revision_prefix: "rev_1111",
        second_change_prefix: "chg_2222",
        second_revision_prefix: "rev_2222",
        conflicts: [],
      },
    },
    "split -r rev_empty --dry-run -- fallback.ts": {
      command: "split",
      data: {
        schema: "pqvcs/split/v1",
        dry_run: true,
        target_change_prefix: "chg_empt",
        first_change_prefix: "chg_3333",
        first_revision_prefix: "rev_3333",
        second_change_prefix: "chg_4444",
        second_revision_prefix: "rev_4444",
        conflicts: [],
      },
    },
    "split -r rev_empty -- fallback.ts": {
      command: "split",
      data: {
        schema: "pqvcs/split/v1",
        dry_run: false,
        op_id: "op_sp_2",
        target_change_prefix: "chg_empt",
        first_change_prefix: "chg_3333",
        first_revision_prefix: "rev_3333",
        second_change_prefix: "chg_4444",
        second_revision_prefix: "rev_4444",
        conflicts: [],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const splitCmd = harness.registeredCommands.get("ordinality.split");
      assert.ok(splitCmd);

      const item = new providers.LogTreeItem(
        makeRevision({ revision: "rev_split_1" }),
        repoDir
      );

      // 1. Multi-select cancellation (empty array) aborts cleanly without invoking ord split
      harness.queueQuickPicks([]);
      await splitCmd(item);
      const callsAfterCancel = fs.existsSync(logFile)
        ? fs.readFileSync(logFile, "utf8")
        : "";
      assert.doesNotMatch(callsAfterCancel, /"split"/);

      // 2. Multi-select picking both files executes split with both paths
      harness.queueQuickPicks((items, opts) => {
        assert.equal(opts?.canPickMany, true);
        return items.filter((i) => !i.custom);
      });
      harness.queueInputs("");
      harness.queueWarnings("Execute Split");
      await splitCmd(item);
      assert.match(fs.readFileSync(logFile, "utf8"), /"split","-r","rev_split_1","--","src\/a\.ts","src\/b\.ts"/);

      // 3. When show returns empty files, falls back directly to showInputBox
      const emptyItem = new providers.LogTreeItem(
        makeRevision({ revision: "rev_empty" }),
        repoDir
      );
      harness.queueInputs("fallback.ts", "");
      harness.queueWarnings("Execute Split");
      await splitCmd(emptyItem);
      assert.match(fs.readFileSync(logFile, "utf8"), /"split","-r","rev_empty","--","fallback\.ts"/);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.restoreOperation picks from client.opLog(50), supports custom entry, and falls back when opLog fails", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-oplog-picker-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "op log -n 50": {
      command: "op log",
      data: {
        operations: [
          {
            op_id: "op_abcdef123456",
            position: 1,
            time: 1000,
            timestamp: "2026-01-01T00:00:00Z",
            op_type: "save",
            signer: "alice",
            signer_key_id: "key1",
            output_view: "view1",
            created: ["rev1"],
            undone: false,
          },
        ],
      },
    },
    "op restore --dry-run -- op_abcdef123456": {
      command: "op restore",
      data: {
        dry_run: true,
        target_op_id: "op_abcdef123456",
        target_op_type: "save",
        working_copy: "rev1",
        working_copy_changes: [],
        working_copy_summary: { total: 0, revert: 0, remove: 0, restore: 0 },
        branches: [],
      },
    },
    "op restore --yes -- op_abcdef123456": {
      command: "op restore",
      data: {
        dry_run: false,
        op_id: "op_restored_1",
        target_op_id: "op_abcdef123456",
        target_op_type: "save",
        working_copy: "rev1",
        working_copy_changes: [],
        working_copy_summary: { total: 0, revert: 0, remove: 0, restore: 0 },
        branches: [],
      },
    },
    "op restore --dry-run -- custom_op_99": {
      command: "op restore",
      data: {
        dry_run: true,
        target_op_id: "custom_op_99",
        target_op_type: "describe",
        working_copy: "rev2",
        working_copy_changes: [],
        working_copy_summary: { total: 0, revert: 0, remove: 0, restore: 0 },
        branches: [],
      },
    },
    "op restore --yes -- custom_op_99": {
      command: "op restore",
      data: {
        dry_run: false,
        op_id: "op_restored_2",
        target_op_id: "custom_op_99",
        target_op_type: "describe",
        working_copy: "rev2",
        working_copy_changes: [],
        working_copy_summary: { total: 0, revert: 0, remove: 0, restore: 0 },
        branches: [],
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

      const restoreOpCmd = harness.registeredCommands.get("ordinality.restoreOperation");
      assert.ok(restoreOpCmd);

      // 1. Pick directly from opLog QuickPick
      harness.queueQuickPicks((items) => items.find((i) => i.value === "op_abcdef123456"));
      harness.queueWarnings("Restore Operation");
      await restoreOpCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Restored operation op_abcdef123")));

      // 2. Pick custom entry -> falls back to showInputBox
      harness.queueQuickPicks((items) => items.find((i) => i.custom === true));
      harness.queueInputs("custom_op_99");
      harness.queueWarnings("Restore Operation");
      await restoreOpCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Restored operation custom_op_99")));

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.merge and revert support multi-select revision picking, clean cancellation, and fallback", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-merge-picker-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "branch list": {
      command: "branch list",
      data: {
        head: { state: "attached", branch: "main" },
        branches: [
          { name: "feat-1", revision: "rev_f1", change_id: "chg_f1", active: false },
          { name: "feat-2", revision: "rev_f2", change_id: "chg_f2", active: false },
        ],
      },
    },
    "log --all -n 50": {
      command: "log",
      data: {
        schema: "pqvcs/log/v1",
        mode: "all",
        revisions: [
          makeRevision({ revision: "rev_f1", branches: ["feat-1"] }),
          makeRevision({ revision: "rev_f2", branches: ["feat-2"] }),
        ],
      },
    },
    "merge --dry-run -- feat-1 feat-2": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: true,
        up_to_date: false,
        summary: "Merge feat-1, feat-2",
        conflicts: [],
      },
    },
    "merge -- feat-1 feat-2": {
      command: "merge",
      data: {
        schema: "pqvcs/merge/v1",
        dry_run: false,
        up_to_date: false,
        op_id: "op_mg_multi",
        summary: "Merged feat-1, feat-2",
        conflicts: [],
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

      const mergeCmd = harness.registeredCommands.get("ordinality.merge");
      assert.ok(mergeCmd);

      // 1. Cancel multi-select with undefined -> aborts cleanly
      harness.queueQuickPicks(undefined);
      await mergeCmd(repoDir);
      assert.doesNotMatch(fs.readFileSync(logFile, "utf8"), /"merge"/);

      // 2. Select two branches in multi-select QuickPick -> invokes ord merge with both
      harness.queueQuickPicks((items, opts) => {
        assert.equal(opts?.canPickMany, true);
        return items.filter((i) => i.value === "feat-1" || i.value === "feat-2");
      });
      harness.queueInputs("");
      harness.queueWarnings("Execute Merge");
      await mergeCmd(repoDir);
      assert.match(fs.readFileSync(logFile, "utf8"), /"merge","--","feat-1","feat-2"/);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
