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
