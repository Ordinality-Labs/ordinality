import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as OrdClientModule from "../src/ordClient";
import {
  createMockOrdScript,
  createMockTextEditor,
  createVscodeHarness,
  type MockDecorationEntry,
  type MockUri,
} from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");

test("package.json declares discard, undo, redo, stash, abandon, conflict, revision diff, and inline blame menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes: {
      commands: Array<{ command: string }>;
      menus: Record<string, Array<{ command: string; when: string }>>;
      configuration: { properties: Record<string, unknown> };
    };
  };
  const commands = new Set(pkg.contributes.commands.map((c) => c.command));
  for (const expected of [
    "ordinality.discardFile",
    "ordinality.undo",
    "ordinality.redo",
    "ordinality.restoreOperation",
    "ordinality.stash",
    "ordinality.abandon",
    "ordinality.openConflictMerge",
    "ordinality.resolveConflict",
    "ordinality.markConflictResolved",
    "ordinality.openRevisionFileDiff",
    "ordinality.toggleInlineBlame",
  ]) {
    assert.ok(commands.has(expected), `missing command ${expected}`);
  }

  const scmCtx = pkg.contributes.menus["scm/resourceState/context"];
  assert.ok(
    scmCtx.some(
      (m) =>
        m.command === "ordinality.discardFile" &&
        m.when.includes("scmResourceGroup == changes")
    )
  );
  assert.ok(
    scmCtx.some(
      (m) =>
        m.command === "ordinality.resolveConflict" &&
        m.when.includes("scmResourceGroup == conflicts")
    )
  );
  assert.ok(
    scmCtx.some(
      (m) =>
        m.command === "ordinality.markConflictResolved" &&
        m.when.includes("scmResourceGroup == conflicts")
    )
  );

  const viewCtx = pkg.contributes.menus["view/item/context"];
  assert.ok(
    viewCtx.some(
      (m) =>
        m.command === "ordinality.discardFile" &&
        m.when.includes("viewItem == statusChange")
    )
  );
  assert.ok(
    viewCtx.some(
      (m) =>
        m.command === "ordinality.resolveConflict" &&
        m.when.includes("viewItem == conflictFile")
    )
  );
  assert.ok(
    pkg.contributes.configuration.properties["ordinality.inlineBlame.enabled"]
  );
});

test("OrdClient new JSON methods invoke expected ord CLI arguments and surface OrdClientError", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-mock-client-"));
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "restore --dry-run -- src/a.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: true,
        from: "@-",
        paths: ["src/a.ts"],
        working_copy_summary: { total: 1, revert: 1, remove: 0, restore: 0 },
      },
    },
    "undo --dry-run": {
      command: "undo",
      data: {
        schema: "pqvcs/undo/v1",
        mode: "op",
        dry_run: true,
        target_op_id: "op1234567890",
        target_op_type: "save",
        working_copy_summary: { total: 1, revert: 1, remove: 0, restore: 0 },
      },
    },
    "redo --dry-run": {
      command: "redo",
      data: {
        schema: "pqvcs/redo/v1",
        dry_run: true,
        target_op_id: "op1234567890",
        target_op_type: "save",
        working_copy_summary: { total: 1, revert: 0, remove: 0, restore: 1 },
      },
    },
    "stash list": {
      command: "stash list",
      data: {
        stashes: [
          {
            index: 0,
            name: "stash@{0}",
            message: "wip",
            time: 12345,
            legacy: false,
          },
        ],
      },
    },
    "abandon --dry-run -- rev123": {
      command: "abandon",
      data: {
        schema: "pqvcs/abandon/v1",
        dry_run: true,
        op_id: null,
        abandoned_count: 1,
        replayed_descendants: 2,
        conflicts: [],
      },
    },
    "show --stat -- rev123": {
      command: "show",
      data: {
        change_id: "chg123",
        revision: "rev123",
        parents: ["rev000"],
        time: "2026-01-01",
        time_ms: 1,
        signer: "dev",
        branches: [],
        tags: [],
        description: "feat",
        from: "rev000",
        to: "rev123",
        files: [{ path: "src/a.ts", change: "modified", binary: false, insertions: 3, deletions: 1 }],
        summary: { files: 1, insertions: 3, deletions: 1 },
      },
    },
    "resolve --mark-resolved -- conflict.txt": {
      command: "resolve",
      error: {
        kind: "conflict_markers_present",
        message: "conflict markers still present",
        hint: "remove conflict markers before marking resolved",
      },
    },
  });

  try {
    const { OrdClient, OrdClientError } =
      require("../src/ordClient") as typeof OrdClientModule;
    const client = new OrdClient({
      executablePath: mockOrd,
      repoDir: base,
      lockTimeout: "3s",
    });

    const restored = await client.restore(["src/a.ts"], { dryRun: true });
    assert.equal(restored.dry_run, true);
    assert.equal(restored.from, "@-");

    const undoDry = await client.undoOp({ dryRun: true });
    assert.equal(undoDry.target_op_type, "save");

    const redoDry = await client.redo({ dryRun: true });
    assert.equal(redoDry.target_op_id, "op1234567890");

    const stashes = await client.stashList();
    assert.equal(stashes.stashes.length, 1);

    const abandonDry = await client.abandon(["rev123"], { dryRun: true });
    assert.equal(abandonDry.abandoned_count, 1);
    assert.equal(abandonDry.replayed_descendants, 2);

    const shown = await client.show("rev123", { stat: true });
    assert.equal(shown.files.length, 1);
    assert.equal(shown.files[0].path, "src/a.ts");

    await assert.rejects(
      () => client.resolveMarkResolved(["conflict.txt"]),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "conflict_markers_present");
        assert.match(err.formatForUser(), /remove conflict markers/);
        return true;
      }
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("SCM commands guard destructive discard, undo, redo, stash drop, abandon, and conflict resolution", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-scm-cmds-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "restore --dry-run -- app.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: true,
        from: "@-",
        paths: ["app.ts"],
        working_copy_summary: { total: 1, revert: 1, remove: 0, restore: 0 },
      },
    },
    "restore -- app.ts": {
      command: "restore",
      data: {
        schema: "pqvcs/restore/v1",
        dry_run: false,
        op_id: "op_restore_1",
        from: "@-",
        paths: ["app.ts"],
      },
    },
    "undo --dry-run": {
      command: "undo",
      data: {
        schema: "pqvcs/undo/v1",
        mode: "op",
        dry_run: true,
        target_op_id: "op_save_123456",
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
        op_id: "op_undo_1",
        target_op_id: "op_save_123456",
        target_op_type: "save",
      },
    },
    "redo --dry-run": {
      command: "redo",
      data: {
        schema: "pqvcs/redo/v1",
        dry_run: true,
        target_op_id: "op_save_123456",
        target_op_type: "save",
        working_copy_summary: { total: 1, revert: 0, remove: 0, restore: 1 },
      },
    },
    redo: {
      command: "redo",
      data: {
        schema: "pqvcs/redo/v1",
        dry_run: false,
        op_id: "op_redo_1",
        target_op_id: "op_save_123456",
        target_op_type: "save",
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
    "stash drop --dry-run -- stash@{0}": {
      command: "stash drop",
      data: { label: "stash@{0}", dry_run: true, dropped: false },
    },
    "stash drop -- stash@{0}": {
      command: "stash drop",
      data: { label: "stash@{0}", dry_run: false, dropped: true },
    },
    "abandon --dry-run -- @": {
      command: "abandon",
      data: {
        schema: "pqvcs/abandon/v1",
        dry_run: true,
        op_id: null,
        abandoned_count: 1,
        replayed_descendants: 0,
        conflicts: [],
      },
    },
    "abandon -- @": {
      command: "abandon",
      data: {
        schema: "pqvcs/abandon/v1",
        dry_run: false,
        op_id: "op_ab_1",
        abandoned_count: 1,
        replayed_descendants: 0,
        conflicts: [],
      },
    },
    "resolve --take current --dry-run -- conflict.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: true,
        revision: "rev1",
        is_working_copy: true,
        resolved_revision: "rev2",
        created_revisions: ["rev2"],
        resolved: [{ path: "conflict.txt", action: "took current" }],
        working_copy_summary: { total: 1, revert: 0, remove: 0, restore: 1 },
      },
    },
    "resolve --take current -- conflict.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: "op_res_1",
        resolved_revision: "rev2",
        created_revisions: ["rev2"],
        resolved: [{ path: "conflict.txt", action: "took current" }],
      },
    },
    "resolve --mark-resolved -- conflict.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "mark_resolved",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: "op_res_2",
        resolved_revision: "rev3",
        created_revisions: ["rev3"],
        resolved: [{ path: "conflict.txt", action: "marked resolved" }],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
      failMergeEditor: true,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      // 1. Discard cancelled -> does not execute restore
      const discardCmd = harness.registeredCommands.get("ordinality.discardFile");
      assert.ok(discardCmd);
      const statusItem = new providers.StatusChangeTreeItem(repoDir, {
        path: "app.ts",
        kind: "modified",
      });
      harness.queueWarnings(undefined);
      await discardCmd(statusItem);
      assert.equal(harness.warningPrompts[0].opts?.modal, true);
      let calls = fs.readFileSync(logFile, "utf8");
      assert.doesNotMatch(calls, /"restore","--","app\.ts"/);

      // Discard confirmed -> executes restore
      harness.queueWarnings("Discard Changes");
      await discardCmd(statusItem);
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"restore","--","app\.ts"/);

      // 2. Undo & Redo
      const undoCmd = harness.registeredCommands.get("ordinality.undo");
      assert.ok(undoCmd);
      harness.queueWarnings("Execute Undo");
      await undoCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Undid save")));

      const redoCmd = harness.registeredCommands.get("ordinality.redo");
      assert.ok(redoCmd);
      harness.queueWarnings("Execute Redo");
      await redoCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Redid save")));

      // 3. Stash drop with modal confirmation
      const stashCmd = harness.registeredCommands.get("ordinality.stash");
      assert.ok(stashCmd);
      harness.queueQuickPicks(
        (items) => items.find((i) => i.action === "drop"),
        (items) => items[0]
      );
      harness.queueWarnings("Drop Stash");
      await stashCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Dropped stash@{0}")));

      // 4. Abandon with dry-run + modal confirmation
      const abandonCmd = harness.registeredCommands.get("ordinality.abandon");
      assert.ok(abandonCmd);
      harness.queueInputs("@");
      harness.queueWarnings("Abandon Revision");
      await abandonCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Abandoned 1 revision")));

      // 5. Conflict merge falls back to vscode.diff when _openMergeEditor rejects
      const conflictItem = new providers.ConflictTreeItem(repoDir, {
        path: "conflict.txt",
        kind: "content",
      });
      const openMergeCmd = harness.registeredCommands.get("ordinality.openConflictMerge");
      assert.ok(openMergeCmd);
      await openMergeCmd(conflictItem);
      const diffCall = harness.executedCommands.find((c) => c.command === "vscode.diff");
      assert.ok(diffCall, "expected fallback to vscode.diff");
      const [diffLeft, diffRight] = diffCall.args as [MockUri, MockUri];
      assert.equal(diffLeft.scheme, providers.CONFLICT_SCHEME);
      assert.match(diffLeft.query, /side=current/);
      assert.match(diffRight.query, /side=before/);

      // 6. Conflict take side & mark resolved
      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");
      assert.ok(resolveCmd);
      harness.queueQuickPicks((items) =>
        items.find((i) => i.mode === "take" && i.side === "current")
      );
      harness.queueWarnings("Apply Resolution");
      await resolveCmd(conflictItem);
      assert.ok(harness.infoMessages.some((m) => m.includes("Resolved 'conflict.txt'")));

      const markCmd = harness.registeredCommands.get("ordinality.markConflictResolved");
      assert.ok(markCmd);
      await markCmd(conflictItem);
      assert.ok(
        harness.infoMessages.some((m) => m.includes("Marked 'conflict.txt' as resolved"))
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("LogTreeProvider expands revisions to changed files and opens historical diffs", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-log-expand");
  const harness = createVscodeHarness({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
    const context = {
      subscriptions: [] as Array<{ dispose?: () => void }>,
    };
    ext.activate(context as unknown as vscode.ExtensionContext);

    const fakeClient = {
      getRepoDir: () => repoRoot,
      log: async () => ({
        schema: "pqvcs/log/v1",
        mode: "all",
        revisions: [
          {
            change_id: "chg_aaaa1111",
            revision: "rev_2222bbbb",
            parents: ["rev_1111aaaa"],
            effective_parents: ["rev_1111aaaa"],
            time: 1000,
            timestamp: "2026-01-01",
            signer: "alice",
            description: "add and modify files",
            working_copy: false,
            has_conflict: false,
            branches: ["main"],
            remotes: [],
            tags: [],
          },
        ],
      }),
      show: async () => ({
        change_id: "chg_aaaa1111",
        revision: "rev_2222bbbb",
        parents: ["rev_1111aaaa"],
        time: "2026-01-01",
        time_ms: 1000,
        signer: "alice",
        branches: ["main"],
        tags: [],
        description: "add and modify files",
        from: "rev_1111aaaa",
        to: "rev_2222bbbb",
        files: [
          { path: "added.ts", change: "added", binary: false, insertions: 10, deletions: 0 },
          { path: "mod.ts", change: "modified", binary: false, insertions: 2, deletions: 1 },
          { path: "del.ts", change: "deleted", binary: false, insertions: 0, deletions: 5 },
        ],
        summary: { files: 3, insertions: 12, deletions: 6 },
      }),
    } as unknown as OrdClientModule.OrdClient;

    const logProvider = new providers.LogTreeProvider(() => fakeClient);
    const roots = await logProvider.getChildren();
    assert.equal(roots.length, 1);
    assert.equal(
      roots[0].collapsibleState,
      harness.vscodeMock.TreeItemCollapsibleState.Collapsed
    );

    const children = await logProvider.getChildren(roots[0]);
    assert.equal(children.length, 3);
    assert.equal(children[0].label, "added.ts");
    assert.equal(children[1].label, "mod.ts");
    assert.equal(children[2].label, "del.ts");

    const openRevDiff = harness.registeredCommands.get(
      "ordinality.openRevisionFileDiff"
    );
    assert.ok(openRevDiff);

    assert.ok(children[0].command?.arguments);
    assert.ok(children[1].command?.arguments);
    assert.ok(children[2].command?.arguments);
    await openRevDiff(...children[0].command.arguments); // added
    await openRevDiff(...children[1].command.arguments); // modified
    await openRevDiff(...children[2].command.arguments); // deleted

    assert.equal(harness.executedCommands.length, 3);
    const [addedLeft, addedRight] = harness.executedCommands[0].args as [MockUri, MockUri];
    const [modLeft, modRight] = harness.executedCommands[1].args as [MockUri, MockUri];
    const [delLeft, delRight] = harness.executedCommands[2].args as [MockUri, MockUri];
    // added: empty left -> toRev right
    assert.match(addedLeft.query, /empty=1/);
    assert.match(addedRight.query, /rev=rev_2222bbbb/);
    // modified: fromRev left -> toRev right
    assert.match(modLeft.query, /rev=rev_1111aaaa/);
    assert.match(modRight.query, /rev=rev_2222bbbb/);
    // deleted: fromRev left -> empty right
    assert.match(delLeft.query, /rev=rev_1111aaaa/);
    assert.match(delRight.query, /empty=1/);

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});

test("InlineBlameController caches blame per document version, provides hover, toggles, and respects workspace trust", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame");
  const filePath = path.join(repoRoot, "src", "main.ts");
  const harness = createVscodeHarness({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ inlineBlame }) => {
    let blameCalls = 0;
    const fakeClient = {
      blame: async () => {
        blameCalls += 1;
        return {
          revision: "rev_abcd1234",
          path: "src/main.ts",
          lines: [
            {
              line_number: 1,
              change_id: "chg_11112222",
              revision: "rev_abcd1234",
              time: 1000,
              timestamp: "2026-05-01T00:00:00Z",
              signer: "alice",
              content: "const a = 1;",
            },
            {
              line_number: 2,
              change_id: "chg_33334444",
              revision: "rev_efgh5678",
              time: 2000,
              timestamp: "2026-05-02T00:00:00Z",
              signer: "bob",
              content: "const b = 2;",
            },
          ],
        };
      },
    } as unknown as OrdClientModule.OrdClient;

    const appliedDecorations: Array<
      Array<{ renderOptions?: { after?: { contentText?: string } } }>
    > = [];
    const doc = {
      uri: harness.vscodeMock.Uri.file(filePath),
      version: 1,
      lineAt: () => ({ range: { end: { character: 12 } } }),
    };
    const editor = {
      document: doc,
      selection: { active: { line: 0, character: 0 } },
      setDecorations: (
        _type: unknown,
        decos: Array<{ renderOptions?: { after?: { contentText?: string } } }>
      ) => {
        appliedDecorations.push(decos);
      },
    };
    harness.vscodeMock.window.activeTextEditor = editor;

    const controller = new inlineBlame.InlineBlameController(
      harness.vscodeMock as unknown as typeof vscode,
      () => repoRoot,
      () => fakeClient
    );

    await controller.updateEditor(editor as unknown as vscode.TextEditor);
    assert.equal(blameCalls, 1, "initial blame should invoke ord blame once");
    assert.match(
      appliedDecorations.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "",
      /chg_1111 · alice/
    );

    // Move cursor to line 2 without changing document version -> zero new ord blame calls
    editor.selection = { active: { line: 1, character: 0 } };
    await controller.updateEditor(editor as unknown as vscode.TextEditor);
    assert.equal(blameCalls, 1, "cursor movement must use cached blame");
    assert.match(
      appliedDecorations.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "",
      /chg_3333 · bob/
    );

    // Hover on active line returns metadata without extra CLI calls
    const hover = await controller.provideHover(
      doc as unknown as vscode.TextDocument,
      { line: 1, character: 2 } as unknown as vscode.Position
    );
    assert.ok(hover);
    const hoverContent = hover.contents[0] as { value: string };
    assert.match(hoverContent.value, /chg_33334444/);
    assert.match(hoverContent.value, /bob/);
    assert.equal(blameCalls, 1);

    // Toggle off clears inline decorations; hover suppresses once gutter is also disabled
    assert.equal(controller.toggle(), false);
    assert.deepEqual(appliedDecorations.at(-1), []);
    const pos = { line: 1, character: 2 } as unknown as vscode.Position;
    assert.ok(
      await controller.provideHover(doc as unknown as vscode.TextDocument, pos)
    );
    controller.setGutterEnabled(false);
    assert.equal(await controller.provideHover(doc as unknown as vscode.TextDocument, pos), undefined);
    controller.setGutterEnabled(true);

    // Toggle back on reuses cache
    assert.equal(controller.toggle(), true);
    await controller.updateEditor(editor as unknown as vscode.TextEditor);
    assert.equal(blameCalls, 1);

    // Save invalidates cache and triggers a fresh blame call
    harness.emitSave(doc);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(blameCalls, 2);

    // Untrusted workspace never calls ord blame
    harness.vscodeMock.workspace.isTrusted = false;
    controller.invalidateAll();
    await controller.updateEditor(editor as unknown as vscode.TextEditor);
    assert.equal(blameCalls, 2);

    controller.dispose();
  });
});

test("InlineBlameController reacts to onDidChangeConfiguration across visible editors and disposes listener", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-inline-blame-cfg");
  const harness = createVscodeHarness({ folders: [repoRoot], inlineBlameEnabled: true });

  await withMockedVscode(harness.vscodeMock, async ({ inlineBlame }) => {
    let blameCalls = 0;
    const fakeClient = {
      blame: async (relPath: string) => {
        blameCalls += 1;
        return {
          revision: "rev_abcd1234",
          path: relPath,
          lines: [{
            line_number: 1, change_id: "chg_11112222", revision: "rev_abcd1234",
            time: 1000, timestamp: "2026-05-01T00:00:00Z", signer: "alice", content: "const x = 1;",
          }],
        };
      },
    } as unknown as OrdClientModule.OrdClient;

    const decosA: Array<MockDecorationEntry[]> = [];
    const decosB: Array<MockDecorationEntry[]> = [];
    const editorA = createMockTextEditor(harness.vscodeMock.Uri.file(path.join(repoRoot, "src", "a.ts")), decosA);
    const editorB = createMockTextEditor(harness.vscodeMock.Uri.file(path.join(repoRoot, "src", "b.ts")), decosB);
    harness.vscodeMock.window.activeTextEditor = editorA;
    harness.vscodeMock.window.visibleTextEditors = [editorA, editorB];

    const controller = new inlineBlame.InlineBlameController(
      harness.vscodeMock as unknown as typeof vscode, () => repoRoot, () => fakeClient
    );
    await new Promise((r) => setTimeout(r, 15));
    await controller.updateEditor(editorB as unknown as vscode.TextEditor);
    assert.equal(blameCalls, 2);
    assert.match(decosA.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "", /alice/);
    assert.match(decosB.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "", /alice/);

    // Unrelated configuration changes are ignored
    harness.emitConfigurationChange("ordinality.lockTimeout");
    assert.equal(controller.isEnabled(), true);

    // Disabling via Settings clears inline decorations; hover suppresses once gutter is also off
    harness.setInlineBlameEnabled(false);
    harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    assert.equal(controller.isEnabled(), false);
    assert.deepEqual(decosA.at(-1), []);
    assert.deepEqual(decosB.at(-1), []);
    const pos0 = { line: 0, character: 0 } as unknown as vscode.Position;
    assert.ok(
      await controller.provideHover(editorA.document as unknown as vscode.TextDocument, pos0)
    );
    controller.setGutterEnabled(false);
    assert.equal(await controller.provideHover(editorA.document as unknown as vscode.TextDocument, pos0), undefined);
    controller.setGutterEnabled(true);

    // Re-enabling via Settings restores decorations across visible editors
    harness.setInlineBlameEnabled(true);
    harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(controller.isEnabled(), true);
    assert.match(decosA.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "", /alice/);
    assert.match(decosB.at(-1)?.[0]?.renderOptions?.after?.contentText ?? "", /alice/);

    // Untrusted workspace still suppresses ord blame on config toggle
    harness.vscodeMock.workspace.isTrusted = false;
    controller.invalidateAll();
    const callsBeforeUntrusted = blameCalls;
    harness.setInlineBlameEnabled(false);
    harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    harness.setInlineBlameEnabled(true);
    harness.emitConfigurationChange("ordinality.inlineBlame.enabled");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(blameCalls, callsBeforeUntrusted);

    // Disposing controller removes the onDidChangeConfiguration listener
    assert.equal(harness.getConfigChangeListenerCount(), 1);
    controller.dispose();
    assert.equal(harness.getConfigChangeListenerCount(), 0);
  });
});

test("ordinality.toggleInlineBlame persists to Workspace or Global settings and falls back when update is unavailable", async () => {
  const runToggleCase = async (
    opts: Parameters<typeof createVscodeHarness>[0],
    filePath: string
  ) => {
    const harness = createVscodeHarness(opts);
    const decos: Array<MockDecorationEntry[]> = [];
    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);
      const editor = createMockTextEditor(harness.vscodeMock.Uri.file(filePath), decos);
      harness.vscodeMock.window.activeTextEditor = editor;
      harness.vscodeMock.window.visibleTextEditors = [editor];
      const toggleCmd = harness.registeredCommands.get("ordinality.toggleInlineBlame");
      assert.ok(toggleCmd);
      await toggleCmd();
      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
    return { harness, decos };
  };

  // 1. Workspace open -> ConfigurationTarget.Workspace
  const repoRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ord-toggle-ws-"));
  fs.mkdirSync(path.join(repoRoot, ".ord"), { recursive: true });
  try {
    const { harness, decos } = await runToggleCase(
      { folders: [repoRoot], inlineBlameEnabled: true }, path.join(repoRoot, "a.ts")
    );
    assert.deepEqual(harness.configUpdates, [{
      section: "ordinality", key: "inlineBlame.enabled", value: false,
      target: harness.vscodeMock.ConfigurationTarget.Workspace,
    }]);
    assert.deepEqual(decos.at(-1), []);
    assert.match(harness.infoMessages.at(-1) ?? "", /disabled/);
  } finally {
    fs.rmSync(repoRoot, { recursive: true, force: true });
  }

  // 2. No workspace folder open -> ConfigurationTarget.Global
  const globalCase = await runToggleCase({ folders: [], inlineBlameEnabled: true }, "/tmp/global.ts");
  assert.deepEqual(globalCase.harness.configUpdates, [{
    section: "ordinality", key: "inlineBlame.enabled", value: false,
    target: globalCase.harness.vscodeMock.ConfigurationTarget.Global,
  }]);

  // 3. Fallback when configuration persistence is unavailable
  const fallbackCase = await runToggleCase(
    { folders: [], inlineBlameEnabled: true, disableConfigUpdate: true }, "/tmp/fallback.ts"
  );
  assert.equal(fallbackCase.harness.configUpdates.length, 0);
  assert.deepEqual(fallbackCase.decos.at(-1), []);
  assert.match(fallbackCase.harness.infoMessages.at(-1) ?? "", /disabled/);
});

test("OrdClient new SCM workflows (restore, undoOp, redo, stash, abandon, show) integrate with live ord binary", async () => {
  const REPO_ROOT = path.resolve(EXTENSION_DIR, "..", "..");
  const ORD_BIN = path.join(
    REPO_ROOT,
    "target",
    "debug",
    process.platform === "win32" ? "ord.exe" : "ord"
  );
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-scm-live-"));
  const repoDir = path.join(base, "repo");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });
  if (process.platform !== "win32") {
    fs.chmodSync(keyDir, 0o700);
  }
  const env = { ...process.env, PQVCS_KEY_DIR: keyDir };
  const runOrd = (args: string[]): string =>
    execFileSync(ORD_BIN, args, { cwd: repoDir, env, encoding: "utf8" });

  try {
    runOrd(["init", "--no-git", "--non-interactive"]);
    const { OrdClient } = require("../src/ordClient") as typeof OrdClientModule;
    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    // Save initial file
    fs.writeFileSync(path.join(repoDir, "hello.txt"), "v1\n");
    const saved = await client.save("initial commit");
    assert.ok(saved.revision);

    // Show revision changed files via --stat --json
    const shown = await client.show(saved.revision, { stat: true });
    assert.ok(shown.files.some((f) => f.path === "hello.txt" && f.change === "added"));

    // Modify file, dry-run restore, then restore
    fs.writeFileSync(path.join(repoDir, "hello.txt"), "v2-dirty\n");
    const restoreDry = await client.restore(["hello.txt"], { dryRun: true });
    assert.equal(restoreDry.dry_run, true);
    assert.equal(fs.readFileSync(path.join(repoDir, "hello.txt"), "utf8"), "v2-dirty\n");

    const restored = await client.restore(["hello.txt"]);
    assert.equal(restored.dry_run, false);
    assert.equal(fs.readFileSync(path.join(repoDir, "hello.txt"), "utf8"), "v1\n");

    // Stash push, list, apply, drop
    fs.writeFileSync(path.join(repoDir, "hello.txt"), "v3-stashed\n");
    const pushed = await client.stashPush({ message: "wip stash" });
    assert.equal(pushed.dry_run, false);
    assert.equal(fs.readFileSync(path.join(repoDir, "hello.txt"), "utf8"), "v1\n");

    const listed = await client.stashList();
    assert.equal(listed.stashes.length, 1);

    const appliedStash = await client.stashApply("stash@{0}");
    assert.equal(appliedStash.dropped, false);
    assert.equal(fs.readFileSync(path.join(repoDir, "hello.txt"), "utf8"), "v3-stashed\n");

    const dropDry = await client.stashDrop("stash@{0}", { dryRun: true });
    assert.equal(dropDry.dry_run, true);
    const dropped = await client.stashDrop("stash@{0}");
    assert.equal(dropped.dropped, true);

    // Undo and Redo
    const undoDry = await client.undoOp({ dryRun: true });
    assert.equal(undoDry.dry_run, true);
    const undone = await client.undoOp();
    assert.equal(undone.dry_run, false);

    const redoDry = await client.redo({ dryRun: true });
    assert.equal(redoDry.dry_run, true);
    const redone = await client.redo();
    assert.equal(redone.dry_run, false);

    // Abandon (dry-run then apply)
    fs.writeFileSync(path.join(repoDir, "temp.txt"), "temp\n");
    const tempSaved = await client.save("temp commit to abandon");
    assert.ok(tempSaved.revision);
    const abandonDry = await client.abandon([tempSaved.revision], { dryRun: true });
    assert.equal(abandonDry.dry_run, true);
    assert.equal(abandonDry.abandoned_count, 1);
    const abandoned = await client.abandon([tempSaved.revision]);
    assert.equal(abandoned.dry_run, false);
    assert.equal(abandoned.abandoned_count, 1);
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
