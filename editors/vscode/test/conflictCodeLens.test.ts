import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import {
  ConflictCodeLensProvider,
  findConflictBlocks,
  findConflictBlocksFromLines,
  parseConflictBlocksFromLines,
} from "../src/conflictCodeLens";
import type * as ExtensionModule from "../src/extension";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";

type ModuleLoader = (
  request: string,
  parent: NodeJS.Module | undefined,
  isMain: boolean
) => unknown;

const moduleApi = Module as unknown as { _load: ModuleLoader };

function clearCaches(): void {
  for (const p of [
    require.resolve("../src/extension"),
    require.resolve("../src/conflictCodeLens"),
    require.resolve("../src/providers"),
    require.resolve("../src/recoveryCommands"),
    require.resolve("../src/scmCommands"),
    require.resolve("../src/inlineBlame"),
    require.resolve("../src/ordClient"),
    require.resolve("../src/workspaceManager"),
  ]) {
    delete require.cache[p];
  }
}

function withMockedVscode<T>(
  vscodeMock: unknown,
  fn: (modules: { ext: typeof ExtensionModule }) => T | Promise<T>
): Promise<T> {
  const originalLoad = moduleApi._load;
  clearCaches();
  moduleApi._load = function patchedLoad(
    this: unknown,
    request: string,
    parent: NodeJS.Module | undefined,
    isMain: boolean
  ) {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  return Promise.resolve()
    .then(() => {
      const ext = require("../src/extension") as typeof ExtensionModule;
      return fn({ ext });
    })
    .finally(() => {
      moduleApi._load = originalLoad;
      clearCaches();
    });
}

function createMockDocument(
  uri: { scheme: string; fsPath: string; path?: string; query?: string },
  text: string
): vscode.TextDocument {
  const lines = text.split(/\r?\n/);
  return {
    uri: {
      scheme: uri.scheme,
      fsPath: uri.fsPath,
      path: uri.path ?? uri.fsPath,
      query: uri.query ?? "",
    },
    lineCount: lines.length,
    lineAt: (line: number) => ({ text: lines[line] ?? "" }),
    getText: () => text,
  } as unknown as vscode.TextDocument;
}

function createMinimalVscodeApi(isTrusted = true) {
  class EventEmitter<T = unknown> {
    private _listeners: Array<(data: T) => void> = [];
    readonly event = (listener: (data: T) => void) => {
      this._listeners.push(listener);
      return {
        dispose: () => {
          const idx = this._listeners.indexOf(listener);
          if (idx >= 0) {
            this._listeners.splice(idx, 1);
          }
        },
      };
    };
    fire(data?: T) {
      for (const listener of [...this._listeners]) {
        listener(data as T);
      }
    }
    dispose() {
      this._listeners.length = 0;
    }
  }

  class Range {
    start: { line: number; character: number };
    end: { line: number; character: number };
    constructor(
      startLine: number,
      startChar: number,
      endLine: number,
      endChar: number
    ) {
      this.start = { line: startLine, character: startChar };
      this.end = { line: endLine, character: endChar };
    }
  }

  class CodeLens {
    range: Range;
    command?: vscode.Command;
    isResolved: boolean;
    constructor(range: Range, command?: vscode.Command) {
      this.range = range;
      this.command = command;
      this.isResolved = Boolean(command);
    }
  }

  return {
    EventEmitter,
    Range,
    CodeLens,
    workspace: {
      isTrusted,
    },
  } as unknown as typeof vscode;
}

test("ConflictCodeLensProvider emits origin-specific lenses for undo-run, merge, rebase, and stacked multi-sided blocks", () => {
  const repoRoot = path.resolve("/tmp/ord-codelens-repo");
  const filePath = path.join(repoRoot, "src", "conflict.ts");
  const api = createMinimalVscodeApi(true);
  const provider = new ConflictCodeLensProvider(api, (uri) =>
    uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined
  );

  // 1. UNDO_RUN_MARKERS
  const undoDoc = createMockDocument(
    { scheme: "file", fsPath: filePath },
    [
      "const header = 1;",
      "<<<<<<< current",
      "const x = 'current';",
      "||||||| after agent run",
      "const x = 'after';",
      "=======",
      "const x = 'before';",
      ">>>>>>> before agent run",
      "export default x;",
    ].join("\n")
  );
  const undoLenses = provider.provideCodeLenses(undoDoc);
  assert.equal(undoLenses.length, 5);
  assert.deepEqual(
    undoLenses.map((l) => l.range.start.line),
    [1, 1, 1, 1, 1]
  );
  assert.deepEqual(
    undoLenses.map((l) => l.command?.title),
    [
      "Open 3-Way Merge",
      "Take Current",
      "Take Before",
      "Take After",
      "Mark Resolved",
    ]
  );
  assert.deepEqual(
    undoLenses.map((l) => l.command?.command),
    [
      "ordinality.openConflictMerge",
      "ordinality.resolveConflict",
      "ordinality.resolveConflict",
      "ordinality.resolveConflict",
      "ordinality.markConflictResolved",
    ]
  );
  assert.deepEqual(undoLenses[1].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "current",
    1,
  ]);
  assert.deepEqual(undoLenses[2].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "before",
    1,
  ]);
  assert.deepEqual(undoLenses[3].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "after",
    1,
  ]);

  // 2. MERGE_MARKERS (with CRLF)
  const mergeDoc = createMockDocument(
    { scheme: "file", fsPath: filePath },
    [
      "<<<<<<< ours",
      "ours line",
      "||||||| base",
      "base line",
      "=======",
      "theirs line",
      ">>>>>>> theirs",
    ].join("\r\n")
  );
  const mergeLenses = provider.provideCodeLenses(mergeDoc);
  assert.equal(mergeLenses.length, 5);
  assert.deepEqual(
    mergeLenses.map((l) => l.range.start.line),
    [0, 0, 0, 0, 0]
  );
  assert.deepEqual(
    mergeLenses.map((l) => l.command?.title),
    ["Open 3-Way Merge", "Take Ours", "Take Theirs", "Take Base", "Mark Resolved"]
  );
  assert.deepEqual(mergeLenses[1].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "ours",
    1,
  ]);
  assert.deepEqual(mergeLenses[2].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "theirs",
    1,
  ]);
  assert.deepEqual(mergeLenses[3].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "base",
    1,
  ]);

  // 3. REBASE_MARKERS
  const rebaseDoc = createMockDocument(
    { scheme: "file", fsPath: filePath },
    [
      "line 0",
      "line 1",
      "<<<<<<< ours (destination)",
      "dest",
      "||||||| base",
      "base",
      "=======",
      "rebased",
      ">>>>>>> theirs (rebased)",
    ].join("\n")
  );
  const rebaseLenses = provider.provideCodeLenses(rebaseDoc);
  assert.equal(rebaseLenses.length, 5);
  assert.deepEqual(
    rebaseLenses.map((l) => l.range.start.line),
    [2, 2, 2, 2, 2]
  );
  assert.deepEqual(
    rebaseLenses.map((l) => l.command?.title),
    ["Open 3-Way Merge", "Take Ours", "Take Theirs", "Take Base", "Mark Resolved"]
  );

  // 4. Stacked multi-sided conflict markers
  const multiDoc = createMockDocument(
    { scheme: "file", fsPath: filePath },
    [
      "intro",
      "<<<<<<< conflict (3 sides)",
      "+++++++ side 1",
      "a",
      "------- base 1",
      "base",
      "+++++++ side 2",
      "b",
      "+++++++ side 3",
      "c",
      ">>>>>>> conflict ends",
    ].join("\n")
  );
  const multiLenses = provider.provideCodeLenses(multiDoc);
  assert.equal(multiLenses.length, 3);
  assert.deepEqual(
    multiLenses.map((l) => l.range.start.line),
    [1, 1, 1]
  );
  assert.deepEqual(
    multiLenses.map((l) => l.command?.title),
    ["Pick Side to Take", "Compare Sides", "Mark Resolved"]
  );
  assert.deepEqual(
    multiLenses.map((l) => l.command?.command),
    [
      "ordinality.resolveConflict",
      "ordinality.resolveConflict",
      "ordinality.markConflictResolved",
    ]
  );
  assert.deepEqual(multiLenses[0].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    undefined,
    1,
    ["side-1", "base-1", "side-2", "side-3"],
  ]);
  assert.deepEqual(multiLenses[1].command?.arguments, [
    filePath,
    "src/conflict.ts",
    repoRoot,
    "diff",
    1,
    ["side-1", "base-1", "side-2", "side-3"],
  ]);

  provider.dispose();
});

test("findConflictBlocks fails closed on partial, unclosed, or mismatched markers without throwing", () => {
  // Unclosed diff3 block
  assert.deepEqual(
    findConflictBlocks(
      ["<<<<<<< ours", "a", "||||||| base", "b", "=======", "c"].join("\n")
    ),
    []
  );

  // Missing ======= separator
  assert.deepEqual(
    findConflictBlocks(["<<<<<<< ours", "a", ">>>>>>> theirs"].join("\n")),
    []
  );

  // Mismatched origin closing marker
  assert.deepEqual(
    findConflictBlocks(
      ["<<<<<<< ours", "a", "=======", "b", ">>>>>>> before agent run"].join("\n")
    ),
    []
  );

  // Unclosed stacked multi-sided block
  assert.deepEqual(
    findConflictBlocks(
      ["<<<<<<< conflict (3 sides)", "+++++++ side 1", "a"].join("\n")
    ),
    []
  );

  // Nested / unclosed first block followed by another block fails closed
  // so hunk indices never shift silently.
  const blocks = findConflictBlocks(
    [
      "<<<<<<< ours",
      "partial edit",
      "<<<<<<< ours (destination)",
      "dest",
      "||||||| base",
      "base",
      "=======",
      "rebased",
      ">>>>>>> theirs (rebased)",
    ].join("\n")
  );
  assert.deepEqual(blocks, []);

  const unclosed = parseConflictBlocksFromLines(["<<<<<<< ours", "a", "=======", "b"]);
  assert.deepEqual(unclosed.blocks, []);
  assert.match(unclosed.error ?? "", /Unclosed conflict block/);

  const strayMulti = parseConflictBlocksFromLines(["+++++++ side 1", "orphan"]);
  assert.deepEqual(strayMulti.blocks, []);
  assert.match(strayMulti.error ?? "", /Stray conflict marker/);
});

test("findConflictBlocksFromLines records marker lines and per-section ranges for all four conflict formats", () => {
  const undoBlocks = findConflictBlocksFromLines([
    "const header = 1;", "<<<<<<< current", "const x = 'c1';", "const x2 = 'c2';",
    "||||||| after agent run", "const x = 'after';", "=======", "const x = 'before';", ">>>>>>> before agent run",
  ]);
  assert.deepEqual(undoBlocks[0].markerLines, [1, 4, 6, 8]);
  assert.deepEqual(undoBlocks[0].sections, [
    { selector: "current", role: "current", startLine: 2, endLine: 3 },
    { selector: "after", role: "base", startLine: 5, endLine: 5 },
    { selector: "before", role: "incoming", startLine: 7, endLine: 7 },
  ]);

  const mergeBlocks = findConflictBlocksFromLines([
    "<<<<<<< ours\r", "||||||| base\r", "base line\r", "=======\r", "t1\r", "t2\r", ">>>>>>> theirs\r",
  ]);
  assert.deepEqual(mergeBlocks[0].availableSides, ["ours", "base", "theirs"]);
  assert.deepEqual(mergeBlocks[0].markerLines, [0, 1, 3, 6]);
  assert.deepEqual(mergeBlocks[0].sections, [
    { selector: "base", role: "base", startLine: 2, endLine: 2 },
    { selector: "theirs", role: "incoming", startLine: 4, endLine: 5 },
  ]);

  const rebaseBlocks = findConflictBlocksFromLines([
    "<<<<<<< ours (destination)", "dest", "=======", "rebased", ">>>>>>> theirs (rebased)",
  ]);
  assert.deepEqual(rebaseBlocks[0].markerLines, [0, 2, 4]);
  assert.deepEqual(rebaseBlocks[0].sections, [
    { selector: "ours", role: "current", startLine: 1, endLine: 1 },
    { selector: "theirs", role: "incoming", startLine: 3, endLine: 3 },
  ]);

  const multiBlocks = findConflictBlocksFromLines([
    "intro", "<<<<<<< conflict (3 sides)", "+++++++ side 1", "a1", "a2",
    "------- base 1", "base", "+++++++ side 2", "b1", "+++++++ side 3", "c1", ">>>>>>> conflict ends",
  ]);
  assert.deepEqual(multiBlocks[0].markerLines, [1, 2, 5, 7, 9, 11]);
  assert.deepEqual(multiBlocks[0].sections, [
    { selector: "side-1", role: "multi", startLine: 3, endLine: 4 },
    { selector: "base-1", role: "base", startLine: 6, endLine: 6 },
    { selector: "side-2", role: "multi", startLine: 8, endLine: 8 },
    { selector: "side-3", role: "multi", startLine: 10, endLine: 10 },
  ]);
});

test("ConflictCodeLensProvider numbers multi-hunk blocks 1-based and omits Take Base when absent", () => {
  const repoRoot = path.resolve("/tmp/ord-codelens-multi");
  const filePath = path.join(repoRoot, "multi.txt");
  const api = createMinimalVscodeApi(true);
  const provider = new ConflictCodeLensProvider(api, (uri) =>
    uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined
  );

  const doc = createMockDocument(
    { scheme: "file", fsPath: filePath },
    [
      "header",
      "<<<<<<< ours",
      "ours 1",
      "||||||| base",
      "base 1",
      "=======",
      "theirs 1",
      ">>>>>>> theirs",
      "manual edit between hunks",
      "<<<<<<< ours",
      "ours 2",
      "=======",
      "theirs 2",
      ">>>>>>> theirs",
    ].join("\n")
  );

  const lenses = provider.provideCodeLenses(doc);
  const hunk1Lenses = lenses.filter((l) => l.range.start.line === 1);
  const hunk2Lenses = lenses.filter((l) => l.range.start.line === 9);

  assert.deepEqual(
    hunk1Lenses.map((l) => l.command?.title),
    ["Open 3-Way Merge", "Take Ours", "Take Theirs", "Take Base", "Mark Resolved"]
  );
  assert.deepEqual(hunk1Lenses[1].command?.arguments, [
    filePath,
    "multi.txt",
    repoRoot,
    "ours",
    1,
  ]);

  assert.deepEqual(
    hunk2Lenses.map((l) => l.command?.title),
    ["Open 3-Way Merge", "Take Ours", "Take Theirs", "Mark Resolved"]
  );
  assert.deepEqual(hunk2Lenses[2].command?.arguments, [
    filePath,
    "multi.txt",
    repoRoot,
    "theirs",
    2,
  ]);

  provider.dispose();
});

test("ConflictCodeLensProvider gates on workspace trust, file scheme, and .ord repo scoping", () => {
  const repoRoot = path.resolve("/tmp/ord-codelens-scope");
  const insideFile = path.join(repoRoot, "conflict.txt");
  const outsideFile = path.resolve("/tmp/plain-git-repo/conflict.txt");
  const conflictText = [
    "<<<<<<< ours",
    "a",
    "||||||| base",
    "b",
    "=======",
    "c",
    ">>>>>>> theirs",
  ].join("\n");

  // Untrusted workspace returns []
  const untrustedApi = createMinimalVscodeApi(false);
  const untrustedProvider = new ConflictCodeLensProvider(untrustedApi, () => repoRoot);
  assert.deepEqual(
    untrustedProvider.provideCodeLenses(
      createMockDocument({ scheme: "file", fsPath: insideFile }, conflictText)
    ),
    []
  );
  untrustedProvider.dispose();

  // Trusted workspace: non-file virtual schemes and files outside .ord repos return []
  const trustedApi = createMinimalVscodeApi(true);
  const provider = new ConflictCodeLensProvider(trustedApi, (uri) =>
    uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined
  );

  for (const scheme of [
    "ordinality-rev",
    "ordinality-blame",
    "ordinality-conflict",
    "untitled",
  ]) {
    assert.deepEqual(
      provider.provideCodeLenses(
        createMockDocument({ scheme, fsPath: insideFile }, conflictText)
      ),
      [],
      `expected zero lenses for virtual scheme ${scheme}`
    );
  }

  assert.deepEqual(
    provider.provideCodeLenses(
      createMockDocument({ scheme: "file", fsPath: outsideFile }, conflictText)
    ),
    [],
    "expected zero lenses outside managed .ord repo"
  );

  assert.equal(
    provider.provideCodeLenses(
      createMockDocument({ scheme: "file", fsPath: insideFile }, conflictText)
    ).length,
    5
  );

  provider.dispose();
});

test("activate registers ConflictCodeLensProvider, refreshes on trust grant and resolution, and resolveConflict skips QuickPick for preselected sides", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-codelens-ext-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const conflictAbsPath = path.join(repoDir, "c1.txt");
  const conflictText = [
    "<<<<<<< ours",
    "ours",
    "||||||| base",
    "base",
    "=======",
    "theirs",
    ">>>>>>> theirs",
  ].join("\n");
  fs.writeFileSync(conflictAbsPath, conflictText);

  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "resolve --take ours --hunk 1 --dry-run -- c1.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: true,
        revision: "rev1",
        is_working_copy: true,
        resolved_revision: "rev1",
        created_revisions: [],
        hunk: 1,
        remaining_hunks: 0,
        conflict_open: true,
        ready_to_mark_resolved: true,
        resolved: [{ path: "c1.txt", action: "take ours (hunk 1)", hunk: 1 }],
      },
    },
    "resolve --take ours --hunk 1 -- c1.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "take",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: null,
        resolved_revision: "rev1",
        created_revisions: [],
        hunk: 1,
        remaining_hunks: 0,
        conflict_open: true,
        ready_to_mark_resolved: true,
        resolved: [{ path: "c1.txt", action: "take ours (hunk 1)", hunk: 1 }],
      },
    },
    "resolve --mark-resolved -- c1.txt": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "mark_resolved",
        dry_run: false,
        revision: "rev1",
        is_working_copy: true,
        op_id: "op_res_mark",
        resolved_revision: "rev3",
        created_revisions: ["rev3"],
        resolved: [{ path: "c1.txt", action: "marked resolved" }],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
      isTrusted: false,
    });

    const codeLensProviders: Array<{
      selector: unknown;
      provider: vscode.CodeLensProvider;
    }> = [];
    const trustListeners: Array<() => void> = [];
    let quickPickCalls = 0;

    const origShowQuickPick = harness.vscodeMock.window.showQuickPick;
    harness.vscodeMock.window.showQuickPick = (
      items: Array<Record<string, unknown>>
    ) => {
      quickPickCalls += 1;
      return origShowQuickPick(items);
    };

    (harness.vscodeMock.languages as Record<string, unknown>).registerCodeLensProvider = (
      selector: unknown,
      provider: vscode.CodeLensProvider
    ) => {
      codeLensProviders.push({ selector, provider });
      return { dispose() {} };
    };
    (harness.vscodeMock as Record<string, unknown>).CodeLens = class CodeLens {
      range: unknown;
      command?: vscode.Command;
      isResolved: boolean;
      constructor(range: unknown, command?: vscode.Command) {
        this.range = range;
        this.command = command;
        this.isResolved = Boolean(command);
      }
    };
    (harness.vscodeMock.workspace as Record<string, unknown>).onDidGrantWorkspaceTrust = (
      listener: () => void
    ) => {
      trustListeners.push(listener);
      return { dispose() {} };
    };

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      assert.equal(codeLensProviders.length, 1);
      assert.deepEqual(codeLensProviders[0].selector, { scheme: "file" });

      const provider = codeLensProviders[0].provider;
      let lensRefreshCount = 0;
      provider.onDidChangeCodeLenses?.(() => {
        lensRefreshCount += 1;
      });

      const doc = createMockDocument(
        { scheme: "file", fsPath: conflictAbsPath },
        conflictText
      );

      // Untrusted initially -> zero lenses
      assert.deepEqual(await provider.provideCodeLenses(doc, {} as vscode.CancellationToken), []);

      // Grant workspace trust -> onDidChangeCodeLenses fires and lenses appear
      harness.vscodeMock.workspace.isTrusted = true;
      for (const listener of trustListeners) {
        listener();
      }
      assert.ok(lensRefreshCount >= 1, "expected onDidChangeCodeLenses on trust grant");

      const lenses = await provider.provideCodeLenses(doc, {} as vscode.CancellationToken);
      assert.ok(Array.isArray(lenses));
      assert.equal(lenses.length, 5);

      const takeOursLens = lenses.find((l) => l.command?.title === "Take Ours");
      assert.ok(takeOursLens?.command);
      assert.equal(takeOursLens.command.command, "ordinality.resolveConflict");

      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");
      assert.ok(resolveCmd);

      // 1. Cancelling modal confirmation runs dry-run preview only and skips QuickPick
      harness.queueWarnings(undefined);
      await resolveCmd(...(takeOursLens.command.arguments ?? []));
      assert.equal(quickPickCalls, 0, "preselected side must skip QuickPick");
      assert.equal(harness.warningPrompts.length, 1);
      assert.equal(harness.warningPrompts[0].opts?.modal, true);
      assert.match(
        harness.warningPrompts[0].msg,
        /ord resolve --take ours --hunk 1 -- c1\.txt/
      );
      let calls = fs.readFileSync(logFile, "utf8");
      assert.match(
        calls,
        /"resolve","--take","ours","--hunk","1","--dry-run","--","c1\.txt"/
      );
      assert.doesNotMatch(
        calls,
        /"resolve","--take","ours","--hunk","1","--","c1\.txt"/
      );

      // 2. Confirming modal applies per-hunk resolution and triggers CodeLens refresh
      const beforeApplyRefreshes = lensRefreshCount;
      harness.queueWarnings("Apply Resolution");
      await resolveCmd(...(takeOursLens.command.arguments ?? []));
      assert.equal(quickPickCalls, 0, "preselected side must skip QuickPick");
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(
        calls,
        /"resolve","--take","ours","--hunk","1","--","c1\.txt"/
      );
      assert.ok(
        lensRefreshCount > beforeApplyRefreshes,
        "expected onDidChangeCodeLenses after conflict resolution"
      );

      // 3. Mark Resolved lens invokes ordinality.markConflictResolved and refreshes lenses
      const markResolvedLens = lenses.find(
        (l) => l.command?.title === "Mark Resolved"
      );
      assert.ok(markResolvedLens?.command);
      const markCmd = harness.registeredCommands.get(
        "ordinality.markConflictResolved"
      );
      assert.ok(markCmd);
      const beforeMarkRefreshes = lensRefreshCount;
      await markCmd(...(markResolvedLens.command.arguments ?? []));
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"resolve","--mark-resolved","--","c1\.txt"/);
      assert.ok(
        lensRefreshCount > beforeMarkRefreshes,
        "expected onDidChangeCodeLenses after markConflictResolved"
      );

      // 4. Open 3-Way Merge lens invokes ordinality.openConflictMerge
      const mergeLens = lenses.find(
        (l) => l.command?.title === "Open 3-Way Merge"
      );
      assert.ok(mergeLens?.command);
      const mergeCmd = harness.registeredCommands.get(
        "ordinality.openConflictMerge"
      );
      assert.ok(mergeCmd);
      await mergeCmd(...(mergeLens.command.arguments ?? []));
      assert.ok(
        harness.executedCommands.some((c) => c.command === "_openMergeEditor"),
        "expected Open 3-Way Merge lens to open merge editor"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
