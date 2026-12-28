import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module, { createRequire } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = path.resolve(__dirname, "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");
const EXTENSION_JS_PATH = path.join(EXTENSION_DIR, "out", "extension.js");
const PROVIDERS_JS_PATH = path.join(EXTENSION_DIR, "out", "providers.js");
const RECOVERY_COMMANDS_JS_PATH = path.join(
  EXTENSION_DIR,
  "out",
  "recoveryCommands.js"
);
const SCM_COMMANDS_JS_PATH = path.join(EXTENSION_DIR, "out", "scmCommands.js");
const INLINE_BLAME_JS_PATH = path.join(EXTENSION_DIR, "out", "inlineBlame.js");
const ORD_CLIENT_JS_PATH = path.join(EXTENSION_DIR, "out", "ordClient.js");
const require = createRequire(import.meta.url);

function createMockOrdScript(dir, logFile, responses) {
  const scriptPath = path.join(dir, "mock-ord.mjs");
  const respFile = path.join(dir, "responses.json");
  fs.writeFileSync(respFile, JSON.stringify(responses, null, 2));
  const code = `#!/usr/bin/env node
import * as fs from "node:fs";
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logFile)}, JSON.stringify(args) + "\\n");
const responses = JSON.parse(fs.readFileSync(${JSON.stringify(respFile)}, "utf8"));
const jsonIdx = args.indexOf("--json");
const cmdArgs = jsonIdx >= 0 ? args.slice(jsonIdx + 1) : args;
const key = cmdArgs.join(" ");
const entry = responses[key] ?? responses[cmdArgs[0]];
if (!entry) {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: cmdArgs[0] ?? "ord",
    ok: false,
    error: { kind: "mock_unmatched", message: "no mock for: " + key, hint: "check test fixture" }
  }) + "\\n");
  process.exit(1);
}
if (entry.writeExtractTo) {
  const extractIdx = cmdArgs.indexOf("--extract");
  if (extractIdx >= 0 && cmdArgs[extractIdx + 1]) {
    fs.writeFileSync(cmdArgs[extractIdx + 1], entry.writeExtractTo);
  }
}
if (entry.error) {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: entry.command ?? cmdArgs[0],
    ok: false,
    error: entry.error
  }) + "\\n");
  process.exit(1);
}
process.stdout.write(JSON.stringify({
  schema: "ordinality.cli.v1",
  command: entry.command ?? cmdArgs[0],
  ok: true,
  data: entry.data
}) + "\\n");
`;
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  fs.chmodSync(scriptPath, 0o755);
  return scriptPath;
}

function createVscodeHarness({
  folders = [],
  executablePath = "ord",
  isTrusted = true,
  inlineBlameEnabled = true,
  failMergeEditor = false,
} = {}) {
  const registeredCommands = new Map();
  const executedCommands = [];
  const contentProviders = new Map();
  const treeProviders = new Map();
  const hoverProviders = [];
  const warningPrompts = [];
  const infoMessages = [];
  const errorMessages = [];
  const nextWarningResponses = [];
  const nextInputResponses = [];
  const nextQuickPickResponses = [];
  let activeEditorListeners = [];
  let selectionListeners = [];
  let saveListeners = [];
  let closeListeners = [];

  class EventEmitter {
    constructor() {
      this._listeners = [];
      this.event = (listener) => {
        this._listeners.push(listener);
        return { dispose() {} };
      };
    }
    fire(data) {
      for (const listener of [...this._listeners]) {
        listener(data);
      }
    }
    dispose() {
      this._listeners.length = 0;
    }
  }

  class TreeItem {
    constructor(label, collapsibleState = 0) {
      this.label = label;
      this.collapsibleState = collapsibleState;
    }
  }

  class ThemeIcon {
    constructor(id) {
      this.id = id;
    }
  }

  class ThemeColor {
    constructor(id) {
      this.id = id;
    }
  }

  class RelativePattern {
    constructor(base, pattern) {
      this.base = base;
      this.pattern = pattern;
    }
  }

  class Range {
    constructor(startLine, startChar, endLine, endChar) {
      this.start = { line: startLine, character: startChar };
      this.end = { line: endLine, character: endChar };
    }
  }

  class MarkdownString {
    constructor(value) {
      this.value = value;
    }
  }

  class Hover {
    constructor(contents) {
      this.contents = Array.isArray(contents) ? contents : [contents];
    }
  }

  const workspaceFolders = folders.map((f) => ({
    name: path.basename(f),
    uri: { scheme: "file", fsPath: f, path: f, query: "" },
  }));

  const vscodeMock = {
    EventEmitter,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    ThemeIcon,
    ThemeColor,
    RelativePattern,
    Range,
    MarkdownString,
    Hover,
    Uri: {
      file: (fsPath) => ({ scheme: "file", path: fsPath, fsPath, query: "" }),
      from: (parts) => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        query: parts.query ?? "",
        fsPath: parts.path ?? "",
      }),
    },
    languages: {
      registerHoverProvider: (selector, provider) => {
        hoverProviders.push({ selector, provider });
        return { dispose() {} };
      },
    },
    workspace: {
      isTrusted,
      workspaceFolders,
      textDocuments: [],
      getConfiguration: () => ({
        get: (key, defaultValue) => {
          if (key === "lockTimeout") {
            return "5s";
          }
          if (key === "inlineBlame.enabled") {
            return inlineBlameEnabled;
          }
          return defaultValue;
        },
        inspect: (key) =>
          key === "executablePath"
            ? {
                key: "ordinality.executablePath",
                defaultValue: "ord",
                globalValue: executablePath,
              }
            : undefined,
      }),
      registerTextDocumentContentProvider: (scheme, provider) => {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher: () => ({
        onDidChange: () => ({ dispose() {} }),
        onDidCreate: () => ({ dispose() {} }),
        onDidDelete: () => ({ dispose() {} }),
        dispose() {},
      }),
      onDidSaveTextDocument: (listener) => {
        saveListeners.push(listener);
        return { dispose() {} };
      },
      onDidCloseTextDocument: (listener) => {
        closeListeners.push(listener);
        return { dispose() {} };
      },
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      createTextEditorDecorationType: (opts) => ({
        opts,
        disposed: false,
        dispose() {
          this.disposed = true;
        },
      }),
      onDidChangeActiveTextEditor: (listener) => {
        activeEditorListeners.push(listener);
        return { dispose() {} };
      },
      onDidChangeTextEditorSelection: (listener) => {
        selectionListeners.push(listener);
        return { dispose() {} };
      },
      registerTreeDataProvider: (id, provider) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showWarningMessage: (msg, opts, ...actions) => {
        warningPrompts.push({ msg, opts, actions });
        return Promise.resolve(nextWarningResponses.shift());
      },
      showErrorMessage: (msg) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInformationMessage: (msg) => {
        infoMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInputBox: () => Promise.resolve(nextInputResponses.shift()),
      showQuickPick: (items) => {
        const selector = nextQuickPickResponses.shift();
        if (typeof selector === "function") {
          return Promise.resolve(selector(items));
        }
        return Promise.resolve(selector ?? items[0]);
      },
    },
    commands: {
      registerCommand: (id, handler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
      executeCommand: async (command, ...args) => {
        if (command === "_openMergeEditor" && failMergeEditor) {
          throw new Error("merge editor unavailable");
        }
        executedCommands.push({ command, args });
        return undefined;
      },
    },
  };

  return {
    vscodeMock,
    registeredCommands,
    executedCommands,
    contentProviders,
    treeProviders,
    hoverProviders,
    warningPrompts,
    infoMessages,
    errorMessages,
    queueWarnings(...vals) {
      nextWarningResponses.push(...vals);
    },
    queueInputs(...vals) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals) {
      nextQuickPickResponses.push(...vals);
    },
    emitSelectionChange(editor) {
      for (const l of selectionListeners) {
        l({ textEditor: editor });
      }
    },
    emitSave(doc) {
      for (const l of saveListeners) {
        l(doc);
      }
    },
  };
}

function clearCaches() {
  for (const p of [
    EXTENSION_JS_PATH,
    PROVIDERS_JS_PATH,
    RECOVERY_COMMANDS_JS_PATH,
    SCM_COMMANDS_JS_PATH,
    INLINE_BLAME_JS_PATH,
    ORD_CLIENT_JS_PATH,
  ]) {
    delete require.cache[p];
  }
}

function withMockedVscode(vscodeMock, fn) {
  const originalLoad = Module._load;
  clearCaches();
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  return Promise.resolve()
    .then(() => {
      const ext = require(EXTENSION_JS_PATH);
      const providers = require(PROVIDERS_JS_PATH);
      const inlineBlame = require(INLINE_BLAME_JS_PATH);
      const ordClient = require(ORD_CLIENT_JS_PATH);
      return fn({ ext, providers, inlineBlame, ordClient });
    })
    .finally(() => {
      Module._load = originalLoad;
      clearCaches();
    });
}

test("package.json declares discard, undo, redo, stash, abandon, conflict, revision diff, and inline blame menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8"));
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
    const { OrdClient, OrdClientError } = require(ORD_CLIENT_JS_PATH);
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
      (err) => {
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
      const context = { subscriptions: [] };
      ext.activate(context);

      // 1. Discard cancelled -> does not execute restore
      const discardCmd = harness.registeredCommands.get("ordinality.discardFile");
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
      harness.queueWarnings("Execute Undo");
      await undoCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Undid save")));

      const redoCmd = harness.registeredCommands.get("ordinality.redo");
      harness.queueWarnings("Execute Redo");
      await redoCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Redid save")));

      // 3. Stash drop with modal confirmation
      const stashCmd = harness.registeredCommands.get("ordinality.stash");
      harness.queueQuickPicks(
        (items) => items.find((i) => i.action === "drop"),
        (items) => items[0]
      );
      harness.queueWarnings("Drop Stash");
      await stashCmd(repoDir);
      assert.ok(harness.infoMessages.some((m) => m.includes("Dropped stash@{0}")));

      // 4. Abandon with dry-run + modal confirmation
      const abandonCmd = harness.registeredCommands.get("ordinality.abandon");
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
      await openMergeCmd(conflictItem);
      const diffCall = harness.executedCommands.find((c) => c.command === "vscode.diff");
      assert.ok(diffCall, "expected fallback to vscode.diff");
      assert.equal(diffCall.args[0].scheme, providers.CONFLICT_SCHEME);
      assert.match(diffCall.args[0].query, /side=current/);
      assert.match(diffCall.args[1].query, /side=before/);

      // 6. Conflict take side & mark resolved
      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");
      harness.queueQuickPicks((items) =>
        items.find((i) => i.mode === "take" && i.side === "current")
      );
      harness.queueWarnings("Apply Resolution");
      await resolveCmd(conflictItem);
      assert.ok(harness.infoMessages.some((m) => m.includes("Resolved 'conflict.txt'")));

      const markCmd = harness.registeredCommands.get("ordinality.markConflictResolved");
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
    const context = { subscriptions: [] };
    ext.activate(context);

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
    };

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

    await openRevDiff(...children[0].command.arguments); // added
    await openRevDiff(...children[1].command.arguments); // modified
    await openRevDiff(...children[2].command.arguments); // deleted

    assert.equal(harness.executedCommands.length, 3);
    // added: empty left -> toRev right
    assert.match(harness.executedCommands[0].args[0].query, /empty=1/);
    assert.match(harness.executedCommands[0].args[1].query, /rev=rev_2222bbbb/);
    // modified: fromRev left -> toRev right
    assert.match(harness.executedCommands[1].args[0].query, /rev=rev_1111aaaa/);
    assert.match(harness.executedCommands[1].args[1].query, /rev=rev_2222bbbb/);
    // deleted: fromRev left -> empty right
    assert.match(harness.executedCommands[2].args[0].query, /rev=rev_1111aaaa/);
    assert.match(harness.executedCommands[2].args[1].query, /empty=1/);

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
    };

    const appliedDecorations = [];
    const doc = {
      uri: harness.vscodeMock.Uri.file(filePath),
      version: 1,
      lineAt: () => ({ range: { end: { character: 12 } } }),
    };
    const editor = {
      document: doc,
      selection: { active: { line: 0, character: 0 } },
      setDecorations: (_type, decos) => {
        appliedDecorations.push(decos);
      },
    };
    harness.vscodeMock.window.activeTextEditor = editor;

    const controller = new inlineBlame.InlineBlameController(
      harness.vscodeMock,
      () => repoRoot,
      () => fakeClient
    );

    await controller.updateEditor(editor);
    assert.equal(blameCalls, 1, "initial blame should invoke ord blame once");
    assert.match(
      appliedDecorations.at(-1)[0].renderOptions.after.contentText,
      /chg_1111 · alice/
    );

    // Move cursor to line 2 without changing document version -> zero new ord blame calls
    editor.selection = { active: { line: 1, character: 0 } };
    await controller.updateEditor(editor);
    assert.equal(blameCalls, 1, "cursor movement must use cached blame");
    assert.match(
      appliedDecorations.at(-1)[0].renderOptions.after.contentText,
      /chg_3333 · bob/
    );

    // Hover on active line returns metadata without extra CLI calls
    const hover = await controller.provideHover(doc, { line: 1, character: 2 });
    assert.ok(hover);
    assert.match(hover.contents[0].value, /chg_33334444/);
    assert.match(hover.contents[0].value, /bob/);
    assert.equal(blameCalls, 1);

    // Toggle off clears decorations and suppresses hover
    assert.equal(controller.toggle(), false);
    assert.deepEqual(appliedDecorations.at(-1), []);
    assert.equal(
      await controller.provideHover(doc, { line: 1, character: 2 }),
      undefined
    );

    // Toggle back on reuses cache
    assert.equal(controller.toggle(), true);
    await controller.updateEditor(editor);
    assert.equal(blameCalls, 1);

    // Save invalidates cache and triggers a fresh blame call
    harness.emitSave(doc);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(blameCalls, 2);

    // Untrusted workspace never calls ord blame
    harness.vscodeMock.workspace.isTrusted = false;
    controller.invalidateAll();
    await controller.updateEditor(editor);
    assert.equal(blameCalls, 2);

    controller.dispose();
  });
});

test("OrdClient new SCM workflows (restore, undoOp, redo, stash, abandon, show) integrate with live ord binary", async () => {
  const { execFileSync } = await import("node:child_process");
  const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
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
  const runOrd = (args) =>
    execFileSync(ORD_BIN, args, { cwd: repoDir, env, encoding: "utf8" });

  try {
    runOrd(["init", "--no-git", "--non-interactive"]);
    const { OrdClient } = require(ORD_CLIENT_JS_PATH);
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
      const context = { subscriptions: [] };
      ext.activate(context);

      const discardCmd = harness.registeredCommands.get("ordinality.discardFile");
      const resolveCmd = harness.registeredCommands.get("ordinality.resolveConflict");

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
      const context = { subscriptions: [] };
      ext.activate(context);

      // Switch with conflicts + paths
      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      harness.queueQuickPicks((items) => items.find((i) => i.label === "feat"));
      harness.queueWarnings("Switch (Carry Edits)");
      await switchCmd(repoDir);

      // Squash with conflicts
      const squashCmd = harness.registeredCommands.get("ordinality.squash");
      harness.queueInputs("@", "");
      harness.queueWarnings("Execute Squash");
      await squashCmd(repoDir);

      // Rebase with conflicts
      const rebaseCmd = harness.registeredCommands.get("ordinality.rebase");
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

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
