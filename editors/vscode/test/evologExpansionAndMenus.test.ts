import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";

import type * as OrdClientModule from "../src/ordClient";
import type { EvologEntry } from "../src/types";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

const PKG_PATH = path.resolve(__dirname, "..", "..", "package.json");

function makeEvologEntry(overrides: Partial<EvologEntry> = {}): EvologEntry {
  return {
    change_id: overrides.change_id ?? "chg_evolog_11112222",
    revision: overrides.revision ?? "rev_snap_aaaa3333",
    time: overrides.time ?? 1700000000000,
    timestamp: overrides.timestamp ?? "2026-01-15T12:30:00Z",
    signer: overrides.signer ?? "alice@example.com",
    op_id: overrides.op_id ?? "op_save_0001",
    op_type: overrides.op_type ?? "save",
    tags: overrides.tags ?? [],
    description: overrides.description ?? "refine evolog snapshot",
    predecessors: overrides.predecessors ?? ["rev_pred_99998888"],
    is_working_copy: overrides.is_working_copy ?? false,
  };
}

function readOrdCalls(logFile: string): string[][] {
  if (!fs.existsSync(logFile)) {
    return [];
  }
  const content = fs.readFileSync(logFile, "utf8").trim();
  if (!content) {
    return [];
  }
  return content
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as string[]);
}

test("package.json contributes Evolution Log view/title and evologEntry view/item/context menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PKG_PATH, "utf8")) as {
    contributes: {
      commands: Array<{ command: string; title: string; icon?: string }>;
      menus: {
        "view/title": Array<{ command: string; when: string; group?: string }>;
        "view/item/context": Array<{ command: string; when: string; group?: string }>;
      };
    };
  };

  const resetCmd = pkg.contributes.commands.find(
    (c) => c.command === "ordinality.evologResetTarget"
  );
  assert.ok(resetCmd, "expected ordinality.evologResetTarget command contribution");
  assert.ok(resetCmd.icon, "expected icon on ordinality.evologResetTarget");

  const titleMenus = pkg.contributes.menus["view/title"].filter(
    (m) => m.when === "view == ordinality.evolog"
  );
  const titleCmds = new Set(titleMenus.map((m) => m.command));
  assert.ok(titleCmds.has("ordinality.evologResetTarget"));
  assert.ok(titleCmds.has("ordinality.refresh"));

  const itemMenus = pkg.contributes.menus["view/item/context"].filter(
    (m) => m.when === "view == ordinality.evolog && viewItem == evologEntry"
  );
  const itemCmds = new Set(itemMenus.map((m) => m.command));
  assert.ok(itemCmds.has("ordinality.switch"));
  assert.ok(itemCmds.has("ordinality.copyRevisionId"));
  assert.ok(itemCmds.has("ordinality.copyChangeId"));
});

test("EvologTreeItem formats relative timestamp in description and structured metadata in tooltip", async () => {
  const harness = createVscodeHarness();
  await withMockedVscode(harness.vscodeMock, async ({ providers }) => {
    const entry = makeEvologEntry({
      change_id: "sha384:chg1234567890abcdef",
      revision: "sha384:rev9876543210fedcba",
      time: 1700000000000,
      timestamp: "2026-01-15T12:30:00Z",
      signer: "dev@example.com",
      op_type: "describe",
      predecessors: ["sha384:pred00001111"],
      description: "updated commit message",
      is_working_copy: true,
    });

    const item = new providers.EvologTreeItem(entry, "/tmp/repo-a");
    assert.equal(
      item.collapsibleState,
      harness.vscodeMock.TreeItemCollapsibleState.Collapsed
    );
    assert.equal(item.contextValue, "evologEntry");
    assert.equal(item.entry, entry);
    assert.equal(item.repoRoot, "/tmp/repo-a");
    assert.equal(item.label, "@ chg12345 [describe]");
    assert.equal(item.description, "rev98765 · 2023-11-14 · dev@example.com");

    const tooltip = String(item.tooltip);
    assert.match(tooltip, /Change ID:\s+sha384:chg1234567890abcdef/);
    assert.match(tooltip, /Revision:\s+sha384:rev9876543210fedcba/);
    assert.match(tooltip, /Op Type:\s+describe/);
    assert.match(tooltip, /Time:\s+2026-01-15T12:30:00Z/);
    assert.match(tooltip, /Signer:\s+dev@example\.com/);
    assert.match(tooltip, /Predecessors:\s+sha384:pred00001111/);
    assert.match(tooltip, /updated commit message/);

    // Handles empty/missing predecessors and empty description safely
    const minimalEntry = makeEvologEntry({
      predecessors: [],
      description: "",
      is_working_copy: false,
    });
    const minimalItem = new providers.EvologTreeItem(minimalEntry);
    assert.match(String(minimalItem.tooltip), /Predecessors:\s+\(none\)/);
    assert.match(String(minimalItem.tooltip), /\(no description\)/);
  });
});

test("EvologTreeProvider expands snapshots to LogFileTreeItem diffs, falls back to predecessors[0], and handles empty file lists", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-evolog-expand");
  const harness = createVscodeHarness({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
    const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
    ext.activate(context as unknown as vscode.ExtensionContext);

    const showCalls: Array<{ rev: string; stat?: boolean }> = [];
    const requestedRoots: Array<string | undefined> = [];

    const snapWithFrom = makeEvologEntry({
      revision: "rev_snap_with_from",
      predecessors: ["rev_pred_unused"],
    });
    const snapFallbackPred = makeEvologEntry({
      revision: "rev_snap_fallback_pred",
      predecessors: ["rev_pred_fallback"],
    });
    const snapEmpty = makeEvologEntry({
      revision: "rev_snap_empty",
      predecessors: [],
    });

    const fakeClient = {
      getRepoDir: () => repoRoot,
      evolog: async () => ({
        revision: "@",
        entries: [snapWithFrom, snapFallbackPred, snapEmpty],
      }),
      show: async (rev: string, options?: { stat?: boolean }) => {
        showCalls.push({ rev, stat: options?.stat });
        if (rev === "rev_snap_with_from") {
          return {
            change_id: snapWithFrom.change_id,
            revision: rev,
            parents: ["rev_parent_1"],
            time: "2026-01-15T12:30:00Z",
            time_ms: 1700000000000,
            signer: "alice@example.com",
            branches: [],
            tags: [],
            description: "with from",
            from: "rev_explicit_from",
            to: rev,
            files: [
              { path: "src/app.ts", change: "modified", binary: false, insertions: 4, deletions: 2 },
            ],
            summary: { files: 1, insertions: 4, deletions: 2 },
          };
        }
        if (rev === "rev_snap_fallback_pred") {
          return {
            change_id: snapFallbackPred.change_id,
            revision: rev,
            parents: [],
            time: "2026-01-15T12:30:00Z",
            time_ms: 1700000000000,
            signer: "alice@example.com",
            branches: [],
            tags: [],
            description: "fallback pred",
            from: null,
            to: rev,
            files: [
              { path: "src/fallback.ts", change: "modified", binary: false, insertions: 1, deletions: 0 },
            ],
            summary: { files: 1, insertions: 1, deletions: 0 },
          };
        }
        return {
          change_id: snapEmpty.change_id,
          revision: rev,
          parents: [],
          time: "2026-01-15T12:30:00Z",
          time_ms: 1700000000000,
          signer: "alice@example.com",
          branches: [],
          tags: [],
          description: "empty",
          from: null,
          to: rev,
          files: [],
          summary: { files: 0, insertions: 0, deletions: 0 },
        };
      },
    } as unknown as OrdClientModule.OrdClient;

    const provider = new providers.EvologTreeProvider((requestedRoot) => {
      requestedRoots.push(requestedRoot);
      return fakeClient;
    });

    const roots = await provider.getChildren();
    assert.equal(roots.length, 3);
    for (const item of roots) {
      assert.ok(item instanceof providers.EvologTreeItem);
      assert.equal(item.repoRoot, repoRoot);
      assert.equal(
        item.collapsibleState,
        harness.vscodeMock.TreeItemCollapsibleState.Collapsed
      );
    }

    // 1. Expand snapshot with explicit shown.from
    const children1 = await provider.getChildren(roots[0]);
    assert.equal(children1.length, 1);
    assert.ok(children1[0] instanceof providers.LogFileTreeItem);
    assert.equal(children1[0].label, "src/app.ts");
    assert.equal(children1[0].command?.command, "ordinality.openRevisionFileDiff");

    const openRevDiff = harness.registeredCommands.get("ordinality.openRevisionFileDiff");
    assert.ok(openRevDiff);
    await openRevDiff(...(children1[0].command?.arguments ?? []));

    // 2. Expand snapshot where shown.from is null -> falls back to predecessors[0]
    const children2 = await provider.getChildren(roots[1]);
    assert.equal(children2.length, 1);
    assert.ok(children2[0] instanceof providers.LogFileTreeItem);
    const fileItem2 = children2[0] as InstanceType<typeof providers.LogFileTreeItem>;
    assert.equal(fileItem2.fromRev, "rev_pred_fallback");
    assert.equal(fileItem2.toRev, "rev_snap_fallback_pred");
    await openRevDiff(...(fileItem2.command?.arguments ?? []));

    const diffCalls = harness.executedCommands.filter((c) => c.command === "vscode.diff");
    assert.equal(diffCalls.length, 2);
    const [left1, right1] = diffCalls[0].args as [{ query: string }, { query: string }];
    assert.match(left1.query, /rev=rev_explicit_from/);
    assert.match(right1.query, /rev=rev_snap_with_from/);
    const [left2, right2] = diffCalls[1].args as [{ query: string }, { query: string }];
    assert.match(left2.query, /rev=rev_pred_fallback/);
    assert.match(right2.query, /rev=rev_snap_fallback_pred/);

    // 3. Expand snapshot with empty files -> non-clickable placeholder
    const children3 = await provider.getChildren(roots[2]);
    assert.equal(children3.length, 1);
    assert.equal(children3[0].label, "(no file changes)");
    assert.equal(children3[0].command, undefined);
    assert.equal(
      children3[0].collapsibleState,
      harness.vscodeMock.TreeItemCollapsibleState.None
    );

    // 4. Leaf item returns []
    assert.deepEqual(await provider.getChildren(children1[0]), []);

    // Verify show was invoked with { stat: true } and repoRoot was passed to getClient
    assert.deepEqual(showCalls, [
      { rev: "rev_snap_with_from", stat: true },
      { rev: "rev_snap_fallback_pred", stat: true },
      { rev: "rev_snap_empty", stat: true },
    ]);
    assert.deepEqual(requestedRoots.slice(1, 4), [repoRoot, repoRoot, repoRoot]);

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});

test("ordinality.evologResetTarget resets target to @ and refreshes view", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-evolog-reset-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "evolog -r rev_custom_1234": {
      command: "evolog",
      data: { entries: [makeEvologEntry({ revision: "rev_custom_1234" })] },
    },
    "evolog -r @": {
      command: "evolog",
      data: { entries: [makeEvologEntry({ revision: "rev_at_current", is_working_copy: true })] },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
    });
    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const inspectCmd = harness.registeredCommands.get("ordinality.inspectRevision");
      const resetCmd = harness.registeredCommands.get("ordinality.evologResetTarget");
      const evologProvider = harness.treeProviders.get("ordinality.evolog") as {
        getChildren: () => Promise<vscode.TreeItem[]>;
        onDidChangeTreeData: vscode.Event<void>;
      };
      assert.ok(inspectCmd && resetCmd && evologProvider);

      let refreshCount = 0;
      context.subscriptions.push(evologProvider.onDidChangeTreeData(() => refreshCount++));

      inspectCmd("rev_custom_1234");
      assert.equal(refreshCount, 1);
      await evologProvider.getChildren();
      let evologCalls = readOrdCalls(logFile).filter((a) => a.includes("evolog"));
      assert.equal(evologCalls.at(-1)?.[evologCalls.at(-1)!.indexOf("-r") + 1], "rev_custom_1234");

      resetCmd();
      assert.equal(refreshCount, 2);
      await evologProvider.getChildren();
      evologCalls = readOrdCalls(logFile).filter((a) => a.includes("evolog"));
      assert.equal(evologCalls.at(-1)?.[evologCalls.at(-1)!.indexOf("-r") + 1], "@");

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("copyRevisionId, copyChangeId, and switch accept EvologTreeItem with repo ownership, confirmation guards, and trust checks", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-evolog-cmds-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "switch --non-interactive --detach --dry-run -- rev_snap_b_7777": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_snap_b_7777",
        change_id: "chg_snap_b_5555",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --detach -- rev_snap_b_7777": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_snap_b_7777",
        change_id: "chg_snap_b_5555",
        op_id: "op_sw_evolog",
        carried_edits: false,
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
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const copyRevCmd = harness.registeredCommands.get("ordinality.copyRevisionId");
      const copyChangeCmd = harness.registeredCommands.get("ordinality.copyChangeId");
      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      assert.ok(copyRevCmd && copyChangeCmd && switchCmd);

      const evologItemB = new providers.EvologTreeItem(
        makeEvologEntry({
          change_id: "chg_snap_b_5555",
          revision: "rev_snap_b_7777",
        }),
        repoB
      );

      // 1. Copy Revision ID & Copy Change ID from EvologTreeItem
      await copyRevCmd(evologItemB);
      await copyChangeCmd(evologItemB);
      assert.deepEqual(harness.clipboardWrites, [
        "rev_snap_b_7777",
        "chg_snap_b_5555",
      ]);

      // 2. Switch cancelled at confirmation dialog does not execute real switch
      harness.queueWarnings(undefined);
      await switchCmd(evologItemB);
      const callsAfterCancel = readOrdCalls(logFile);
      assert.equal(callsAfterCancel.length, 1);
      assert.ok(callsAfterCancel[0].includes("--dry-run"));

      // 3. Switch confirmed targets repoB without repo picker and uses --detach
      harness.queueWarnings("Switch");
      await switchCmd(evologItemB);
      const callsAfterConfirm = readOrdCalls(logFile);
      assert.equal(callsAfterConfirm.length, 3);
      for (const args of callsAfterConfirm) {
        const cIdx = args.indexOf("-C");
        assert.ok(cIdx >= 0);
        assert.equal(args[cIdx + 1], repoB);
      }
      assert.ok(
        callsAfterConfirm.some(
          (args) =>
            args.includes("switch") &&
            args.includes("--detach") &&
            args.includes("rev_snap_b_7777") &&
            !args.includes("--dry-run")
        )
      );

      const repoPickers = harness.quickPickCalls.filter(
        (c) => c.options?.placeHolder === "Select Ordinality repository"
      );
      assert.equal(repoPickers.length, 0);

      // 4. Untrusted workspace blocks switch before invoking ord
      harness.vscodeMock.workspace.isTrusted = false;
      const callCountBeforeUntrusted = readOrdCalls(logFile).length;
      await switchCmd(evologItemB);
      assert.equal(readOrdCalls(logFile).length, callCountBeforeUntrusted);
      assert.ok(
        harness.warningPrompts.some((w) => /trusted workspace/i.test(w.msg))
      );
      harness.vscodeMock.workspace.isTrusted = true;

      assert.deepEqual(harness.errorMessages, []);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
