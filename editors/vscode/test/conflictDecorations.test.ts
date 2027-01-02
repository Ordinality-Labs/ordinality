import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import {
  CONFLICT_DECORATIONS_CONFIG_KEY,
  CONFLICT_DECORATION_SPECS,
  ConflictDecorationController,
  HAS_CONFLICT_HUNKS_CONTEXT,
  navigateConflictHunk,
  registerConflictNavigationCommands,
  type ConflictDecorationSlot,
} from "../src/conflictDecorations";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";
import {
  MockThemeColor,
  waitFor,
  withMockedVscode,
} from "./vscodeTestHelpers";

interface MockDocState {
  uri: { scheme: string; fsPath: string; path: string; query: string };
  text: string;
  readonly lineCount: number;
  lineAt: (line: number) => { text: string };
  getText: () => string;
}

function createMutableDocument(
  fsPath: string,
  initialText: string,
  scheme = "file"
): MockDocState {
  const doc: MockDocState = {
    uri: { scheme, fsPath, path: fsPath, query: "" },
    text: initialText,
    get lineCount(): number {
      return this.text ? this.text.split(/\r?\n/).length : 0;
    },
    lineAt(line: number) {
      const lines = this.text ? this.text.split(/\r?\n/) : [];
      return { text: lines[line] ?? "" };
    },
    getText() {
      return this.text;
    },
  };
  return doc;
}

interface MockEditor {
  document: MockDocState;
  selection: {
    anchor: { line: number; character: number };
    active: { line: number; character: number };
    start: { line: number; character: number };
    end: { line: number; character: number };
  };
  appliedDecorations: Map<unknown, vscode.Range[]>;
  revealedRanges: Array<{ range: vscode.Range; revealType?: number }>;
  setDecorations: (type: unknown, ranges: vscode.Range[]) => void;
  revealRange: (range: vscode.Range, revealType?: number) => void;
}

function createMockEditor(doc: MockDocState, cursorLine = 0): MockEditor {
  const appliedDecorations = new Map<unknown, vscode.Range[]>();
  const revealedRanges: Array<{ range: vscode.Range; revealType?: number }> = [];
  return {
    document: doc,
    selection: {
      anchor: { line: cursorLine, character: 0 },
      active: { line: cursorLine, character: 0 },
      start: { line: cursorLine, character: 0 },
      end: { line: cursorLine, character: 0 },
    },
    appliedDecorations,
    revealedRanges,
    setDecorations(type: unknown, ranges: vscode.Range[]) {
      appliedDecorations.set(type, ranges);
    },
    revealRange(range: vscode.Range, revealType?: number) {
      revealedRanges.push({ range, revealType });
    },
  };
}

function createConflictVscodeMock({
  isTrusted = true,
  conflictDecorationsEnabled = true,
}: {
  isTrusted?: boolean;
  conflictDecorationsEnabled?: boolean;
} = {}) {
  let decorationsSetting = conflictDecorationsEnabled;
  const createdDecorationTypes: Array<{
    options: vscode.DecorationRenderOptions;
    disposed: boolean;
    dispose: () => void;
  }> = [];
  const contextUpdates: Array<{ key: string; value: unknown }> = [];
  const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
  const statusBarMessages: Array<{ msg: string; timeout?: number }> = [];
  const warningMessages: string[] = [];
  const infoMessages: string[] = [];

  const activeEditorListeners: Array<(editor?: MockEditor) => void> = [];
  const visibleEditorsListeners: Array<(editors: MockEditor[]) => void> = [];
  const textDocChangeListeners: Array<(event: { document: MockDocState }) => void> = [];
  const saveListeners: Array<(doc: MockDocState) => void> = [];
  const closeListeners: Array<(doc: MockDocState) => void> = [];
  const configListeners: Array<
    (event: { affectsConfiguration: (section: string) => boolean }) => void
  > = [];
  const trustListeners: Array<() => void> = [];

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

  class Position {
    line: number;
    character: number;
    constructor(line: number, character: number) {
      this.line = line;
      this.character = character;
    }
  }

  class Selection {
    anchor: Position;
    active: Position;
    start: Position;
    end: Position;
    constructor(anchor: Position, active: Position) {
      this.anchor = anchor;
      this.active = active;
      this.start = anchor;
      this.end = active;
    }
  }

  const windowObj = {
    activeTextEditor: undefined as MockEditor | undefined,
    visibleTextEditors: [] as MockEditor[],
    createTextEditorDecorationType: (options: vscode.DecorationRenderOptions) => {
      const entry = {
        options,
        disposed: false,
        dispose() {
          entry.disposed = true;
        },
      };
      createdDecorationTypes.push(entry);
      return entry;
    },
    onDidChangeActiveTextEditor: (listener: (editor?: MockEditor) => void) => {
      activeEditorListeners.push(listener);
      return {
        dispose() {
          const idx = activeEditorListeners.indexOf(listener);
          if (idx >= 0) {
            activeEditorListeners.splice(idx, 1);
          }
        },
      };
    },
    onDidChangeVisibleTextEditors: (listener: (editors: MockEditor[]) => void) => {
      visibleEditorsListeners.push(listener);
      return {
        dispose() {
          const idx = visibleEditorsListeners.indexOf(listener);
          if (idx >= 0) {
            visibleEditorsListeners.splice(idx, 1);
          }
        },
      };
    },
    setStatusBarMessage: (msg: string, timeout?: number) => {
      statusBarMessages.push({ msg, timeout });
      return { dispose() {} };
    },
    showWarningMessage: (msg: string) => {
      warningMessages.push(msg);
      return Promise.resolve(undefined);
    },
    showInformationMessage: (msg: string) => {
      infoMessages.push(msg);
      return Promise.resolve(undefined);
    },
  };

  const workspaceObj = {
    isTrusted,
    getConfiguration: () => ({
      get: (key: string, defaultValue?: unknown) => {
        if (key === "conflictDecorations.enabled") {
          return decorationsSetting;
        }
        return defaultValue;
      },
    }),
    onDidChangeTextDocument: (
      listener: (event: { document: MockDocState }) => void
    ) => {
      textDocChangeListeners.push(listener);
      return {
        dispose() {
          const idx = textDocChangeListeners.indexOf(listener);
          if (idx >= 0) {
            textDocChangeListeners.splice(idx, 1);
          }
        },
      };
    },
    onDidSaveTextDocument: (listener: (doc: MockDocState) => void) => {
      saveListeners.push(listener);
      return {
        dispose() {
          const idx = saveListeners.indexOf(listener);
          if (idx >= 0) {
            saveListeners.splice(idx, 1);
          }
        },
      };
    },
    onDidCloseTextDocument: (listener: (doc: MockDocState) => void) => {
      closeListeners.push(listener);
      return {
        dispose() {
          const idx = closeListeners.indexOf(listener);
          if (idx >= 0) {
            closeListeners.splice(idx, 1);
          }
        },
      };
    },
    onDidChangeConfiguration: (
      listener: (event: { affectsConfiguration: (section: string) => boolean }) => void
    ) => {
      configListeners.push(listener);
      return {
        dispose() {
          const idx = configListeners.indexOf(listener);
          if (idx >= 0) {
            configListeners.splice(idx, 1);
          }
        },
      };
    },
    onDidGrantWorkspaceTrust: (listener: () => void) => {
      trustListeners.push(listener);
      return {
        dispose() {
          const idx = trustListeners.indexOf(listener);
          if (idx >= 0) {
            trustListeners.splice(idx, 1);
          }
        },
      };
    },
  };

  const api = {
    ThemeColor: MockThemeColor,
    Range,
    Position,
    Selection,
    OverviewRulerLane: { Left: 1, Center: 2, Right: 4, Full: 7 },
    TextEditorRevealType: {
      Default: 0,
      InCenter: 1,
      InCenterIfOutsideViewport: 2,
      AtTop: 3,
    },
    window: windowObj,
    workspace: workspaceObj,
    commands: {
      registerCommand: (
        command: string,
        handler: (...args: unknown[]) => unknown
      ) => {
        registeredCommands.set(command, handler);
        return {
          dispose() {
            registeredCommands.delete(command);
          },
        };
      },
      executeCommand: (command: string, ...args: unknown[]) => {
        if (command === "setContext") {
          contextUpdates.push({ key: String(args[0]), value: args[1] });
        }
        return Promise.resolve(undefined);
      },
    },
  } as unknown as typeof vscode;

  const findDecorationType = (slot: ConflictDecorationSlot) => {
    const spec = CONFLICT_DECORATION_SPECS[slot];
    return createdDecorationTypes.find(
      (t) =>
        (t.options.backgroundColor as MockThemeColor)?.id ===
        spec.backgroundColorId
    );
  };

  return {
    api,
    windowObj,
    workspaceObj,
    createdDecorationTypes,
    findDecorationType,
    contextUpdates,
    registeredCommands,
    statusBarMessages,
    warningMessages,
    infoMessages,
    setDecorationsSetting(value: boolean) {
      decorationsSetting = value;
      for (const listener of [...configListeners]) {
        listener({
          affectsConfiguration: (section: string) =>
            section === CONFLICT_DECORATIONS_CONFIG_KEY,
        });
      }
    },
    emitActiveEditor(editor?: MockEditor) {
      windowObj.activeTextEditor = editor;
      for (const listener of [...activeEditorListeners]) {
        listener(editor);
      }
    },
    emitVisibleEditors(editors: MockEditor[]) {
      windowObj.visibleTextEditors = editors;
      for (const listener of [...visibleEditorsListeners]) {
        listener(editors);
      }
    },
    emitDocChange(doc: MockDocState) {
      for (const listener of [...textDocChangeListeners]) {
        listener({ document: doc });
      }
    },
    emitDocSave(doc: MockDocState) {
      for (const listener of [...saveListeners]) {
        listener(doc);
      }
    },
    emitTrustGrant() {
      workspaceObj.isTrusted = true;
      for (const listener of [...trustListeners]) {
        listener();
      }
    },
    listenerCounts() {
      return {
        active: activeEditorListeners.length,
        visible: visibleEditorsListeners.length,
        change: textDocChangeListeners.length,
        save: saveListeners.length,
        close: closeListeners.length,
        config: configListeners.length,
        trust: trustListeners.length,
      };
    },
  };
}

test("ConflictDecorationController creates built-in ThemeColor decorations and highlights all four conflict formats across visible editors", () => {
  const repoRoot = path.resolve("/tmp/ord-deco-repo");
  const mock = createConflictVscodeMock({ isTrusted: true });

  const mergeDoc = createMutableDocument(
    path.join(repoRoot, "src", "merge.ts"),
    [
      "const top = 1;",
      "<<<<<<< ours",
      "const a = 1;",
      "||||||| base",
      "const a = 0;",
      "=======",
      "const a = 2;",
      ">>>>>>> theirs",
    ].join("\n")
  );
  const multiDoc = createMutableDocument(
    path.join(repoRoot, "src", "multi.ts"),
    [
      "<<<<<<< conflict (3 sides)",
      "+++++++ side 1",
      "s1",
      "------- base 1",
      "b1",
      "+++++++ side 2",
      "s2",
      "+++++++ side 3",
      "s3",
      ">>>>>>> conflict ends",
    ].join("\n")
  );

  const mergeEditor = createMockEditor(mergeDoc);
  const multiEditor = createMockEditor(multiDoc);
  mock.windowObj.visibleTextEditors = [mergeEditor, multiEditor];
  mock.windowObj.activeTextEditor = mergeEditor;

  const controller = new ConflictDecorationController(
    mock.api,
    (uri) => (uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined),
    { debounceMs: 15 }
  );

  // Verify all 6 ThemeColor decoration types and overview ruler colors
  assert.equal(mock.createdDecorationTypes.length, 6);
  for (const slot of Object.keys(
    CONFLICT_DECORATION_SPECS
  ) as ConflictDecorationSlot[]) {
    const spec = CONFLICT_DECORATION_SPECS[slot];
    const deco = mock.findDecorationType(slot);
    assert.ok(deco, `expected decoration type for ${slot}`);
    assert.equal(deco.options.isWholeLine, true);
    assert.equal(
      (deco.options.backgroundColor as MockThemeColor).id,
      spec.backgroundColorId
    );
    assert.equal(
      (deco.options.overviewRulerColor as MockThemeColor).id,
      spec.overviewRulerColorId
    );
    assert.equal(deco.options.overviewRulerLane, 7);
  }

  const getLines = (editor: MockEditor, slot: ConflictDecorationSlot) => {
    const deco = mock.findDecorationType(slot);
    return (editor.appliedDecorations.get(deco) ?? []).map((r) => [
      r.start.line,
      r.end.line,
    ]);
  };

  // Merge editor ranges
  assert.deepEqual(getLines(mergeEditor, "currentHeader"), [[1, 1]]);
  assert.deepEqual(getLines(mergeEditor, "currentContent"), [[2, 2]]);
  assert.deepEqual(getLines(mergeEditor, "commonHeader"), [
    [3, 3],
    [5, 5],
  ]);
  assert.deepEqual(getLines(mergeEditor, "commonContent"), [[4, 4]]);
  assert.deepEqual(getLines(mergeEditor, "incomingHeader"), [[7, 7]]);
  assert.deepEqual(getLines(mergeEditor, "incomingContent"), [[6, 6]]);

  // Stacked multi-sided editor ranges
  assert.deepEqual(getLines(multiEditor, "currentHeader"), [
    [0, 0],
    [1, 1],
    [7, 7],
  ]);
  assert.deepEqual(getLines(multiEditor, "currentContent"), [
    [2, 2],
    [8, 8],
  ]);
  assert.deepEqual(getLines(multiEditor, "commonHeader"), [[3, 3]]);
  assert.deepEqual(getLines(multiEditor, "commonContent"), [[4, 4]]);
  assert.deepEqual(getLines(multiEditor, "incomingHeader"), [
    [5, 5],
    [9, 9],
  ]);
  assert.deepEqual(getLines(multiEditor, "incomingContent"), [[6, 6]]);

  // Context key set to true for active conflicted editor
  assert.deepEqual(mock.contextUpdates.at(-1), {
    key: HAS_CONFLICT_HUNKS_CONTEXT,
    value: true,
  });

  controller.dispose();
  assert.ok(mock.createdDecorationTypes.every((t) => t.disposed));
  assert.deepEqual(mock.listenerCounts(), {
    active: 0,
    visible: 0,
    change: 0,
    save: 0,
    close: 0,
    config: 0,
    trust: 0,
  });
  assert.deepEqual(mock.contextUpdates.at(-1), {
    key: HAS_CONFLICT_HUNKS_CONTEXT,
    value: false,
  });
});

test("ConflictDecorationController debounces edits, clears on malformed/resolved/untrusted/disabled, and preserves hasConflictHunks when decorations are disabled", async () => {
  const repoRoot = path.resolve("/tmp/ord-deco-lifecycle");
  const mock = createConflictVscodeMock({ isTrusted: false });

  const conflictText = [
    "<<<<<<< current",
    "cur",
    "||||||| after agent run",
    "after",
    "=======",
    "before",
    ">>>>>>> before agent run",
  ].join("\n");

  const doc = createMutableDocument(
    path.join(repoRoot, "app.ts"),
    conflictText
  );
  const outsideDoc = createMutableDocument(
    path.resolve("/tmp/other-repo/app.ts"),
    conflictText
  );
  const editor = createMockEditor(doc);
  const outsideEditor = createMockEditor(outsideDoc);
  mock.windowObj.visibleTextEditors = [editor, outsideEditor];
  mock.windowObj.activeTextEditor = editor;

  const controller = new ConflictDecorationController(
    mock.api,
    (uri) => (uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined),
    { debounceMs: 20 }
  );

  const totalDecoratedRanges = (ed: MockEditor) =>
    [...ed.appliedDecorations.values()].reduce((sum, arr) => sum + arr.length, 0);

  // 1. Untrusted workspace -> zero decorations, context false
  assert.equal(totalDecoratedRanges(editor), 0);
  assert.equal(mock.contextUpdates.at(-1)?.value, false);

  // 2. Grant workspace trust -> tracked file gets decorations, outside file stays empty
  mock.emitTrustGrant();
  assert.ok(totalDecoratedRanges(editor) > 0);
  assert.equal(totalDecoratedRanges(outsideEditor), 0);
  assert.equal(mock.contextUpdates.at(-1)?.value, true);

  // 3. Disable ordinality.conflictDecorations.enabled -> decorations clear immediately,
  //    but hasConflictHunks stays true so hunk navigation keybindings remain active.
  mock.setDecorationsSetting(false);
  assert.equal(totalDecoratedRanges(editor), 0);
  assert.equal(controller.isEnabled(), false);
  assert.equal(mock.contextUpdates.at(-1)?.value, true);

  // 4. Re-enable -> decorations return
  mock.setDecorationsSetting(true);
  assert.ok(totalDecoratedRanges(editor) > 0);

  // 5. Debounced edit to malformed conflict -> clears immediately after debounce
  doc.text = ["<<<<<<< current", "cur", "=======", "unclosed"].join("\n");
  mock.emitDocChange(doc);
  await waitFor(
    () => totalDecoratedRanges(editor) === 0,
    1000,
    10,
    "malformed conflict edit to clear decorations"
  );
  assert.equal(mock.contextUpdates.at(-1)?.value, false);

  // 6. Save valid conflict -> immediate refresh without waiting for debounce
  doc.text = conflictText;
  mock.emitDocSave(doc);
  assert.ok(totalDecoratedRanges(editor) > 0);
  assert.equal(mock.contextUpdates.at(-1)?.value, true);

  // 7. Resolve all conflicts -> clears decorations and sets hasConflictHunks false
  doc.text = "const resolved = true;\n";
  mock.emitDocSave(doc);
  assert.equal(totalDecoratedRanges(editor), 0);
  assert.equal(mock.contextUpdates.at(-1)?.value, false);

  controller.dispose();
});

test("navigateConflictHunk wraps cleanly, reveals target line, reports status, and warns on malformed markers", () => {
  const repoRoot = path.resolve("/tmp/ord-nav-repo");
  const mock = createConflictVscodeMock({ isTrusted: true });

  const twoHunks = [
    "line 0",
    "<<<<<<< ours",
    "a1",
    "=======",
    "b1",
    ">>>>>>> theirs",
    "middle",
    "<<<<<<< ours (destination)",
    "a2",
    "||||||| base",
    "base2",
    "=======",
    "b2",
    ">>>>>>> theirs (rebased)",
    "footer",
  ].join("\n");

  const doc = createMutableDocument(path.join(repoRoot, "nav.ts"), twoHunks);
  const editor = createMockEditor(doc, 0);
  mock.windowObj.activeTextEditor = editor;

  const getRepoRoot = (uri?: vscode.Uri) =>
    uri?.fsPath.startsWith(repoRoot) ? repoRoot : undefined;

  const disposables = registerConflictNavigationCommands(mock.api, getRepoRoot);
  const nextCmd = mock.registeredCommands.get("ordinality.nextConflictHunk");
  const prevCmd = mock.registeredCommands.get("ordinality.previousConflictHunk");
  assert.ok(nextCmd && prevCmd);

  // Jump from line 0 -> hunk 1 (line 1)
  nextCmd();
  assert.equal(editor.selection.active.line, 1);
  assert.equal(editor.revealedRanges.at(-1)?.range.start.line, 1);
  assert.match(mock.statusBarMessages.at(-1)?.msg ?? "", /Conflict hunk 1\/2 \(merge\)$/);

  // Jump from line 1 -> hunk 2 (line 7)
  nextCmd();
  assert.equal(editor.selection.active.line, 7);
  assert.match(mock.statusBarMessages.at(-1)?.msg ?? "", /Conflict hunk 2\/2 \(rebase\)$/);

  // Jump from line 7 -> wraps to hunk 1 (line 1)
  nextCmd();
  assert.equal(editor.selection.active.line, 1);
  assert.match(
    mock.statusBarMessages.at(-1)?.msg ?? "",
    /Conflict hunk 1\/2 \(merge\) \(wrapped to first\)/
  );

  // Previous from line 1 -> wraps to hunk 2 (line 7)
  prevCmd();
  assert.equal(editor.selection.active.line, 7);
  assert.match(
    mock.statusBarMessages.at(-1)?.msg ?? "",
    /Conflict hunk 2\/2 \(rebase\) \(wrapped to last\)/
  );

  // Previous from line 7 -> hunk 1 (line 1)
  prevCmd();
  assert.equal(editor.selection.active.line, 1);
  assert.match(mock.statusBarMessages.at(-1)?.msg ?? "", /Conflict hunk 1\/2 \(merge\)$/);

  // Malformed file -> warning message, cursor unchanged
  doc.text = ["<<<<<<< ours", "unclosed"].join("\n");
  const malformedResult = navigateConflictHunk(mock.api, getRepoRoot, 1);
  assert.equal(malformedResult, undefined);
  assert.match(mock.warningMessages.at(-1) ?? "", /Malformed conflict markers/);

  // Clean file -> info message
  doc.text = "no conflicts here\n";
  const emptyResult = navigateConflictHunk(mock.api, getRepoRoot, 1);
  assert.equal(emptyResult, undefined);
  assert.match(mock.infoMessages.at(-1) ?? "", /No conflict hunks/);

  // Untrusted workspace -> warning message
  mock.workspaceObj.isTrusted = false;
  doc.text = twoHunks;
  assert.equal(navigateConflictHunk(mock.api, getRepoRoot, 1), undefined);
  assert.match(mock.warningMessages.at(-1) ?? "", /trusted workspace/);

  for (const d of disposables) {
    d.dispose();
  }
});

test("activate wires ConflictDecorationController and hunk navigation commands with zero CLI calls on editor events", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-conflict-deco-ext-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const filePath = path.join(repoDir, "conflict.txt");
  const conflictText = [
    "<<<<<<< ours",
    "a",
    "=======",
    "b",
    ">>>>>>> theirs",
  ].join("\n");
  fs.writeFileSync(filePath, conflictText);

  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {});

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
      isTrusted: true,
      inlineBlameEnabled: false,
    });
    const doc = createMutableDocument(filePath, conflictText);
    const editor = createMockEditor(doc, 0);
    (harness.vscodeMock.window as Record<string, unknown>).activeTextEditor = editor;
    (harness.vscodeMock.window as Record<string, unknown>).visibleTextEditors = [editor];
    const statusMsgs: string[] = [];
    (harness.vscodeMock.window as Record<string, unknown>).setStatusBarMessage = (
      msg: string
    ) => {
      statusMsgs.push(msg);
      return { dispose() {} };
    };

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const nextCmd = harness.registeredCommands.get("ordinality.nextConflictHunk");
      const prevCmd = harness.registeredCommands.get("ordinality.previousConflictHunk");
      assert.ok(nextCmd, "expected ordinality.nextConflictHunk registered");
      assert.ok(prevCmd, "expected ordinality.previousConflictHunk registered");

      // Context key set during activate
      assert.ok(
        harness.executedCommands.some(
          (c) =>
            c.command === "setContext" &&
            c.args[0] === HAS_CONFLICT_HUNKS_CONTEXT &&
            c.args[1] === true
        ),
        "expected ordinality.hasConflictHunks context key set to true"
      );

      nextCmd();
      assert.equal(editor.selection.active.line, 0);
      assert.match(statusMsgs.at(-1) ?? "", /Conflict hunk 1\/1 \(merge\)/);

      // Zero CLI invocations occurred for parsing, decorating, or navigating
      assert.equal(
        fs.existsSync(logFile),
        false,
        "expected zero ord CLI calls on conflict decoration and hunk navigation"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("package.json declares conflict hunk navigation commands, activation events, when-scoped keybindings, and conflictDecorations.enabled", () => {
  const pkgPath = path.resolve(__dirname, "..", "..", "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    activationEvents: string[];
    contributes: {
      commands: Array<{ command: string; title: string }>;
      keybindings: Array<{ command: string; key: string; when?: string }>;
      configuration: {
        properties: Record<string, { type: string; default: unknown }>;
      };
    };
  };

  assert.ok(
    pkg.activationEvents.includes("onCommand:ordinality.nextConflictHunk")
  );
  assert.ok(
    pkg.activationEvents.includes("onCommand:ordinality.previousConflictHunk")
  );

  const cmdIds = new Set(pkg.contributes.commands.map((c) => c.command));
  assert.ok(cmdIds.has("ordinality.nextConflictHunk"));
  assert.ok(cmdIds.has("ordinality.previousConflictHunk"));

  const nextKb = pkg.contributes.keybindings.find(
    (k) => k.command === "ordinality.nextConflictHunk"
  );
  const prevKb = pkg.contributes.keybindings.find(
    (k) => k.command === "ordinality.previousConflictHunk"
  );
  assert.ok(nextKb, "expected keybinding for ordinality.nextConflictHunk");
  assert.ok(prevKb, "expected keybinding for ordinality.previousConflictHunk");
  assert.match(nextKb.when ?? "", /ordinality\.hasConflictHunks/);
  assert.match(prevKb.when ?? "", /ordinality\.hasConflictHunks/);

  const decoProp =
    pkg.contributes.configuration.properties[CONFLICT_DECORATIONS_CONFIG_KEY];
  assert.ok(decoProp, "expected ordinality.conflictDecorations.enabled setting");
  assert.equal(decoProp.type, "boolean");
  assert.equal(decoProp.default, true);
});
