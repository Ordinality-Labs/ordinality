import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as ExtensionModule from "../src/extension";
import type { OrdClient } from "../src/ordClient";
import type * as ProvidersModule from "../src/providers";
import type * as WatcherFilterModule from "../src/watcherFilter";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");

type ModuleLoader = (
  request: string,
  parent: NodeJS.Module | undefined,
  isMain: boolean
) => unknown;

const moduleApi = Module as unknown as { _load: ModuleLoader };

interface MockUri {
  scheme: string;
  path: string;
  fsPath: string;
  query: string;
}

interface MockWorkspaceFolder {
  name: string;
  uri: { scheme: string; fsPath: string; path?: string; query?: string };
}

interface MockWatcher {
  pattern: unknown;
  disposed: boolean;
  onDidChange: (listener: (uri: MockUri) => void) => { dispose: () => void };
  onDidCreate: (listener: (uri: MockUri) => void) => { dispose: () => void };
  onDidDelete: (listener: (uri: MockUri) => void) => { dispose: () => void };
  emitChange: (uri: MockUri) => void;
  emitCreate: (uri: MockUri) => void;
  emitDelete: (uri: MockUri) => void;
  dispose: () => void;
}

type CommandHandler = (...args: unknown[]) => unknown;

function createRuntimeVscodeMock({
  folders = [],
  watcherExclude = {},
  textDocuments = [],
  getWorkspaceFolder,
}: {
  folders?: string[];
  watcherExclude?: Record<string, boolean>;
  textDocuments?: Array<{ uri: Partial<MockUri> }>;
  getWorkspaceFolder?: (uri: MockUri) => MockWorkspaceFolder | undefined;
} = {}) {
  const registeredCommands = new Map<string, CommandHandler>();
  const executedCommands: Array<{ command: string; args: unknown[] }> = [];
  const contentProviders = new Map<
    string,
    { onDidChange: (listener: (uri: unknown) => void) => { dispose: () => void } }
  >();
  const treeProviders = new Map<
    string,
    { onDidChangeTreeData: (listener: () => void) => { dispose: () => void } }
  >();
  const infoMessages: string[] = [];
  const warningMessages: string[] = [];
  const errorMessages: string[] = [];
  const openedDocuments: Array<{ uri: MockUri }> = [];
  const shownDocuments: Array<{ doc: unknown; opts: unknown }> = [];
  const watchers: MockWatcher[] = [];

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
    fire(data: T) {
      for (const listener of [...this._listeners]) {
        listener(data);
      }
    }
    dispose() {
      this._listeners.length = 0;
    }
  }

  class TreeItem {
    label: string;
    collapsibleState: number;
    constructor(label: string, collapsibleState = 0) {
      this.label = label;
      this.collapsibleState = collapsibleState;
    }
  }

  class ThemeIcon {
    id: string;
    constructor(id: string) {
      this.id = id;
    }
  }

  class RelativePattern {
    base: unknown;
    pattern: string;
    constructor(base: unknown, pattern: string) {
      this.base = base;
      this.pattern = pattern;
    }
  }

  const workspaceFolders: MockWorkspaceFolder[] = folders.map((f) => ({
    name: path.basename(f),
    uri: { scheme: "file", fsPath: f, path: f, query: "" },
  }));

  const vscodeMock = {
    EventEmitter,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    ThemeIcon,
    RelativePattern,
    Uri: {
      file: (fsPath: string): MockUri => ({
        scheme: "file",
        path: fsPath,
        fsPath,
        query: "",
      }),
      from: (parts: { scheme: string; path?: string; query?: string }): MockUri => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        query: parts.query ?? "",
        fsPath: parts.path ?? "",
      }),
    },
    workspace: {
      isTrusted: true,
      workspaceFolders,
      textDocuments,
      getWorkspaceFolder:
        getWorkspaceFolder ??
        ((uri: MockUri) =>
          workspaceFolders.find((folder) => {
            const rel = path.relative(folder.uri.fsPath, uri.fsPath);
            return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
          })),
      getConfiguration: (section?: string) => {
        if (section === "files") {
          return {
            get: (key: string, defaultValue?: unknown) =>
              key === "watcherExclude" ? watcherExclude : defaultValue,
          };
        }
        return {
          get: (key: string, defaultValue?: unknown) =>
            key === "lockTimeout" ? "5s" : defaultValue,
          inspect: (key: string) =>
            key === "executablePath"
              ? {
                  key: "ordinality.executablePath",
                  defaultValue: "ord",
                  globalValue: "ord",
                }
              : undefined,
        };
      },
      registerTextDocumentContentProvider: (
        scheme: string,
        provider: { onDidChange: (listener: (uri: unknown) => void) => { dispose: () => void } }
      ) => {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher: (pattern: unknown) => {
        const onChange = new EventEmitter<MockUri>();
        const onCreate = new EventEmitter<MockUri>();
        const onDelete = new EventEmitter<MockUri>();
        const watcher: MockWatcher = {
          pattern,
          disposed: false,
          onDidChange: onChange.event,
          onDidCreate: onCreate.event,
          onDidDelete: onDelete.event,
          emitChange(uri: MockUri) {
            onChange.fire(uri);
          },
          emitCreate(uri: MockUri) {
            onCreate.fire(uri);
          },
          emitDelete(uri: MockUri) {
            onDelete.fire(uri);
          },
          dispose() {
            this.disposed = true;
            onChange.dispose();
            onCreate.dispose();
            onDelete.dispose();
          },
        };
        watchers.push(watcher);
        return watcher;
      },
      openTextDocument: async (uri: MockUri) => {
        const doc = { uri };
        openedDocuments.push(doc);
        return doc;
      },
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined as
        | { document: { uri: Partial<MockUri> } }
        | undefined,
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      registerTreeDataProvider: (
        id: string,
        provider: { onDidChangeTreeData: (listener: () => void) => { dispose: () => void } }
      ) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showTextDocument: async (doc: unknown, opts?: unknown) => {
        shownDocuments.push({ doc, opts });
        return { document: doc };
      },
      showWarningMessage: (msg: string) => {
        warningMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showErrorMessage: (msg: string) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInformationMessage: (msg: string) => {
        infoMessages.push(msg);
        return Promise.resolve(undefined);
      },
    },
    commands: {
      registerCommand: (id: string, handler: CommandHandler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
      executeCommand: async (command: string, ...args: unknown[]) => {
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
    infoMessages,
    warningMessages,
    errorMessages,
    openedDocuments,
    shownDocuments,
    watchers,
  };
}

function clearModuleCache(): void {
  for (const modPath of [
    require.resolve("../src/extension"),
    require.resolve("../src/recoveryCommands"),
    require.resolve("../src/providers"),
    require.resolve("../src/scmProvider"),
    require.resolve("../src/workspaceManager"),
    require.resolve("../src/watcherFilter"),
  ]) {
    delete require.cache[modPath];
  }
}

interface MockedModules {
  ext: typeof ExtensionModule;
  providers: typeof ProvidersModule;
  watcherFilter: typeof WatcherFilterModule;
}

function withMockedVscode<T>(
  vscodeMock: unknown,
  fn: (modules: MockedModules) => T | Promise<T>
): Promise<T> {
  const originalLoad = moduleApi._load;
  clearModuleCache();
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
      const providers = require("../src/providers") as typeof ProvidersModule;
      const watcherFilter =
        require("../src/watcherFilter") as typeof WatcherFilterModule;
      return fn({ ext, providers, watcherFilter });
    })
    .finally(() => {
      moduleApi._load = originalLoad;
      clearModuleCache();
    });
}

test("package.json hides context-only commands from Command Palette", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes?: {
      menus?: {
        commandPalette?: Array<{ command: string; when: string }>;
      };
    };
  };
  const palette = pkg.contributes?.menus?.commandPalette;
  assert.ok(Array.isArray(palette), "menus.commandPalette must be declared");

  const openDiffEntry = palette.find(
    (entry) => entry.command === "ordinality.openDiff"
  );
  const inspectRevisionEntry = palette.find(
    (entry) => entry.command === "ordinality.inspectRevision"
  );

  assert.deepEqual(openDiffEntry, {
    command: "ordinality.openDiff",
    when: "false",
  });
  assert.deepEqual(inspectRevisionEntry, {
    command: "ordinality.inspectRevision",
    when: "false",
  });
});

test("ordinality.openDiff and ordinality.inspectRevision guard missing arguments without throwing", async () => {
  const harness = createRuntimeVscodeMock();

  await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
    const context = {
      subscriptions: [] as Array<{ dispose?: () => void }>,
    };
    ext.activate(context as unknown as vscode.ExtensionContext);

    const openDiff = harness.registeredCommands.get("ordinality.openDiff");
    const inspectRevision = harness.registeredCommands.get(
      "ordinality.inspectRevision"
    );
    assert.ok(openDiff);
    assert.ok(inspectRevision);

    await assert.doesNotReject(() => Promise.resolve(openDiff()));
    await assert.doesNotReject(() => Promise.resolve(openDiff("")));
    await assert.doesNotReject(() => Promise.resolve(openDiff({})));
    assert.equal(harness.executedCommands.length, 0);

    assert.doesNotThrow(() => inspectRevision());
    assert.doesNotThrow(() => inspectRevision({}));

    assert.ok(
      harness.infoMessages.length >= 2,
      "expected informational notices for missing command arguments"
    );

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});

test("StatusTreeProvider and ordinality.openDiff diff deleted files against an empty virtual document", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-deleted-diff-repo");
  const harness = createRuntimeVscodeMock({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
    const context = {
      subscriptions: [] as Array<{ dispose?: () => void }>,
    };
    ext.activate(context as unknown as vscode.ExtensionContext);

    const fileShowCalls: Array<{ relPath: string; rev: string }> = [];
    const fakeClient = {
      status: async () => ({
        working_copy: "chg1234567890",
        working_copy_prefix: "chg12345",
        parent_prefix: "par12345",
        changes: [
          { path: "removed.txt", kind: "deleted" },
          { path: "edited.txt", kind: "modified" },
        ],
        conflicts: [],
        warnings: [],
      }),
      fileShow: async (relPath: string, rev: string) => {
        fileShowCalls.push({ relPath, rev });
        return "base revision content\n";
      },
    } as unknown as OrdClient;

    const statusProvider = new providers.StatusTreeProvider(
      () => fakeClient,
      () => repoRoot
    );
    const items = await statusProvider.getChildren();

    const deletedItem = items.find((i) => i.label === "removed.txt");
    const modifiedItem = items.find((i) => i.label === "edited.txt");
    assert.ok(deletedItem?.command, "deleted item should have openDiff command");
    assert.ok(modifiedItem?.command, "modified item should have openDiff command");
    assert.ok(deletedItem.command.arguments);
    assert.ok(modifiedItem.command.arguments);
    assert.equal(deletedItem.command.arguments[3], "deleted");
    assert.equal(modifiedItem.command.arguments[3], "modified");

    const openDiff = harness.registeredCommands.get("ordinality.openDiff");
    assert.ok(openDiff);
    await openDiff(...deletedItem.command.arguments);

    assert.equal(harness.executedCommands.length, 1);
    const [deletedCall] = harness.executedCommands;
    assert.equal(deletedCall.command, "vscode.diff");
    const [baseUri, rightUri, title] = deletedCall.args as [
      MockUri,
      MockUri,
      string,
    ];
    assert.equal(baseUri.scheme, providers.REV_SCHEME);
    assert.equal(baseUri.path, "/removed.txt");
    assert.match(baseUri.query, /rev=@-/);
    assert.equal(rightUri.scheme, providers.REV_SCHEME);
    assert.equal(rightUri.path, "/removed.txt");
    assert.match(rightUri.query, /empty=1/);
    assert.match(title, /Deleted/);

    // Verify OrdinalityContentProvider serves "" for empty virtual doc without spawning ord
    const contentProvider = new providers.OrdinalityContentProvider(
      () => fakeClient
    );
    const rightContent = await contentProvider.provideTextDocumentContent(
      rightUri as unknown as vscode.Uri
    );
    assert.equal(rightContent, "");
    assert.equal(
      fileShowCalls.length,
      0,
      "empty virtual document must not call client.fileShow"
    );

    const baseContent = await contentProvider.provideTextDocumentContent(
      baseUri as unknown as vscode.Uri
    );
    assert.equal(baseContent, "base revision content\n");
    assert.deepEqual(fileShowCalls, [{ relPath: "removed.txt", rev: "@-" }]);

    // Modified file still diffs against on-disk file URI
    await openDiff(...modifiedItem.command.arguments);
    assert.equal(harness.executedCommands.length, 2);
    const [, modRightUri] = harness.executedCommands[1].args as [
      MockUri,
      MockUri,
    ];
    assert.equal(modRightUri.scheme, "file");
    assert.equal(modRightUri.fsPath, path.join(repoRoot, "edited.txt"));

    // SCM resource state with strikeThrough decoration also diffs as deleted
    await openDiff({
      resourceUri: harness.vscodeMock.Uri.file(
        path.join(repoRoot, "gone-via-scm.txt")
      ),
      decorations: { strikeThrough: true },
    });
    assert.equal(harness.executedCommands.length, 3);
    const [, scmRightUri] = harness.executedCommands[2].args as [
      MockUri,
      MockUri,
    ];
    assert.equal(scmRightUri.scheme, providers.REV_SCHEME);
    assert.match(scmRightUri.query, /empty=1/);

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});

test("ordinality.refresh fires onDidChange for open ordinality-rev and ordinality-blame documents", async () => {
  const revUri = {
    scheme: "ordinality-rev",
    path: "/src/lib.rs",
    query: "rev=@-",
  };
  const blameUri = {
    scheme: "ordinality-blame",
    path: "/src/lib.rs",
    query: "repo=/repo",
  };
  const fileUri = {
    scheme: "file",
    path: "/repo/src/lib.rs",
    fsPath: "/repo/src/lib.rs",
    query: "",
  };

  const harness = createRuntimeVscodeMock({
    textDocuments: [{ uri: revUri }, { uri: blameUri }, { uri: fileUri }],
  });

  await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
    const context = {
      subscriptions: [] as Array<{ dispose?: () => void }>,
    };
    ext.activate(context as unknown as vscode.ExtensionContext);

    const revProvider = harness.contentProviders.get("ordinality-rev");
    assert.ok(revProvider);

    const changedUris: unknown[] = [];
    revProvider.onDidChange((uri) => changedUris.push(uri));

    const refreshCmd = harness.registeredCommands.get("ordinality.refresh");
    assert.ok(refreshCmd);
    refreshCmd();

    assert.deepEqual(changedUris, [revUri, blameUri]);

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});

test("watcher ignores .ord, .git, target, node_modules, and files.watcherExclude and cancels timer on dispose", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-watcher-repo");
  const harness = createRuntimeVscodeMock({
    folders: [repoRoot],
    watcherExclude: {
      "**/dist/**": true,
      "**/*.tmp": true,
      "**/keep/**": false,
    },
  });

  await withMockedVscode(
    harness.vscodeMock,
    async ({ ext, watcherFilter }) => {
      // Direct unit checks including Windows separators and workspace root containing 'target'
      const rootWithTarget = path.join(os.tmpdir(), "target", "my-repo");
      assert.equal(
        watcherFilter.shouldIgnoreWatcherPath(
          path.join(rootWithTarget, "src", "app.ts"),
          [rootWithTarget]
        ),
        false
      );
      assert.equal(
        watcherFilter.shouldIgnoreWatcherPath(
          "C:\\workspace\\repo\\.ord\\op.log",
          ["C:\\workspace\\repo"]
        ),
        true
      );
      assert.equal(
        watcherFilter.shouldIgnoreWatcherPath(
          "C:\\workspace\\repo\\target\\debug\\ord.exe",
          ["C:\\workspace\\repo"]
        ),
        true
      );

      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const statusProvider = harness.treeProviders.get("ordinality.status");
      const conflictsProvider = harness.treeProviders.get("ordinality.conflicts");
      const opLogProvider = harness.treeProviders.get("ordinality.oplog");
      const logProvider = harness.treeProviders.get("ordinality.log");
      const agentsProvider = harness.treeProviders.get("ordinality.agents");
      assert.ok(statusProvider);
      assert.ok(conflictsProvider);
      assert.ok(opLogProvider);
      assert.ok(logProvider);
      assert.ok(agentsProvider);

      let statusRefreshes = 0;
      let conflictRefreshes = 0;
      let opLogRefreshes = 0;
      let logRefreshes = 0;
      let agentsRefreshes = 0;
      statusProvider.onDidChangeTreeData(() => {
        statusRefreshes += 1;
      });
      conflictsProvider.onDidChangeTreeData(() => {
        conflictRefreshes += 1;
      });
      opLogProvider.onDidChangeTreeData(() => {
        opLogRefreshes += 1;
      });
      logProvider.onDidChangeTreeData(() => {
        logRefreshes += 1;
      });
      agentsProvider.onDidChangeTreeData(() => {
        agentsRefreshes += 1;
      });

      assert.equal(harness.watchers.length, 1);
      const [watcher] = harness.watchers;

      const ignoredPaths = [
        path.join(repoRoot, ".ord", "store", "ops.log"),
        path.join(repoRoot, ".ord", "lock"),
        path.join(repoRoot, ".ord", "oplog.lock"),
        path.join(repoRoot, ".ord", "oplog.lock.info"),
        path.join(repoRoot, ".ord", "wc-state"),
        path.join(repoRoot, ".ord", "wc-state.journal"),
        path.join(repoRoot, ".ord", "objects", "ab", "cd1234"),
        path.join(repoRoot, ".ord", "runs", "run1", "active.lock"),
        path.join(repoRoot, "target", "tmp", ".ord", "oplog"),
        path.join(repoRoot, ".git", "index"),
        path.join(repoRoot, "target", "debug", "ord"),
        path.join(repoRoot, "node_modules", "pkg", "index.js"),
        path.join(repoRoot, "web", "dist", "bundle.js"),
        path.join(repoRoot, "scratch.tmp"),
      ];

      for (const p of ignoredPaths) {
        const uri = harness.vscodeMock.Uri.file(p);
        watcher.emitChange(uri);
        watcher.emitCreate(uri);
        watcher.emitDelete(uri);
      }

      // Wait longer than the 500ms debounce window to confirm no refresh was scheduled
      await new Promise((resolve) => setTimeout(resolve, 600));
      assert.equal(statusRefreshes, 0, "ignored paths must not refresh status");
      assert.equal(
        conflictRefreshes,
        0,
        "ignored paths must not refresh conflicts"
      );
      assert.equal(opLogRefreshes, 0, "ignored paths must not refresh oplog");
      assert.equal(logRefreshes, 0, "ignored paths must not refresh log");
      assert.equal(agentsRefreshes, 0, "ignored paths must not refresh agents");

      // A normal file (or pattern with watcherExclude=false) schedules refresh of all views
      watcher.emitChange(
        harness.vscodeMock.Uri.file(path.join(repoRoot, "keep", "main.ts"))
      );
      await new Promise((resolve) => setTimeout(resolve, 600));
      assert.equal(statusRefreshes, 1);
      assert.equal(conflictRefreshes, 1);
      assert.equal(opLogRefreshes, 1);
      assert.equal(logRefreshes, 1);
      assert.equal(agentsRefreshes, 1);

      // Targeted .ord/oplog mutation refreshes history & agent views without feedback loops
      watcher.emitChange(
        harness.vscodeMock.Uri.file(path.join(repoRoot, ".ord", "oplog"))
      );
      await new Promise((resolve) => setTimeout(resolve, 600));
      assert.equal(statusRefreshes, 2);
      assert.equal(conflictRefreshes, 2);
      assert.equal(opLogRefreshes, 2);
      assert.equal(logRefreshes, 2);
      assert.equal(agentsRefreshes, 2);

      // Targeted .ord/runs/<run_id>/active change refreshes agent & history views
      watcher.emitCreate(
        harness.vscodeMock.Uri.file(
          path.join(repoRoot, ".ord", "runs", "run123", "active")
        )
      );
      await new Promise((resolve) => setTimeout(resolve, 600));
      assert.equal(statusRefreshes, 3);
      assert.equal(opLogRefreshes, 3);
      assert.equal(logRefreshes, 3);
      assert.equal(agentsRefreshes, 3);

      // Pending timer is cancelled on disposal
      watcher.emitChange(
        harness.vscodeMock.Uri.file(path.join(repoRoot, "src", "other.ts"))
      );
      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
      await new Promise((resolve) => setTimeout(resolve, 600));
      assert.equal(
        statusRefreshes,
        3,
        "disposing subscriptions must cancel pending debounce timer"
      );
      assert.equal(conflictRefreshes, 3);
      assert.equal(opLogRefreshes, 3);
      assert.equal(logRefreshes, 3);
      assert.equal(agentsRefreshes, 3);
    }
  );
});

test("multi-root blameActiveFile uses getWorkspaceFolder and rejects out-of-workspace files", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-blame-bounds-"));
  const plainDir = path.join(base, "plain");
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  const outsideFile = path.join(base, "outside.txt");

  fs.mkdirSync(plainDir, { recursive: true });
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  fs.writeFileSync(path.join(repoB, "nested.ts"), "export const v = 1;\n");
  fs.writeFileSync(outsideFile, "outside\n");

  try {
    let getWorkspaceFolderCalls = 0;
    const harness = createRuntimeVscodeMock({
      folders: [plainDir, repoA, repoB],
      getWorkspaceFolder: (uri) => {
        getWorkspaceFolderCalls += 1;
        for (const f of [plainDir, repoA, repoB]) {
          const rel = path.relative(f, uri.fsPath);
          if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
            return { name: path.basename(f), uri: { scheme: "file", fsPath: f } };
          }
        }
        return undefined;
      },
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const blameCmd = harness.registeredCommands.get(
        "ordinality.blameActiveFile"
      );
      assert.ok(blameCmd);

      // 1. Active file outside any .ord workspace -> informational message, no openTextDocument
      harness.vscodeMock.window.activeTextEditor = {
        document: { uri: harness.vscodeMock.Uri.file(outsideFile) },
      };
      await blameCmd();
      assert.equal(harness.openedDocuments.length, 0);
      assert.equal(harness.infoMessages.length, 1);
      assert.ok(
        getWorkspaceFolderCalls >= 1,
        "expected getWorkspaceFolder to be queried when checking workspace bounds"
      );

      // 2. Active file in plainDir (workspace folder without .ord) -> informational message
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: harness.vscodeMock.Uri.file(path.join(plainDir, "readme.md")),
        },
      };
      await blameCmd();
      assert.equal(harness.openedDocuments.length, 0);
      assert.equal(harness.infoMessages.length, 2);

      // 3. Non-file scheme (e.g. untitled) -> informational message
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: { scheme: "untitled", path: "Untitled-1", fsPath: "Untitled-1" },
        },
      };
      await blameCmd();
      assert.equal(harness.openedDocuments.length, 0);
      assert.equal(harness.infoMessages.length, 3);

      // 4. Active file inside repoB -> opens ordinality-blame URI scoped to repoB
      harness.vscodeMock.window.activeTextEditor = {
        document: {
          uri: harness.vscodeMock.Uri.file(path.join(repoB, "nested.ts")),
        },
      };
      await blameCmd();
      assert.equal(harness.openedDocuments.length, 1);
      const blameUri = harness.openedDocuments[0].uri;
      assert.equal(blameUri.scheme, "ordinality-blame");
      assert.equal(blameUri.path, "/nested.ts");
      assert.equal(blameUri.query, `repo=${encodeURIComponent(repoB)}`);
      assert.equal(harness.shownDocuments.length, 1);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("package.json contributes ordinality.oplog view, recovery commands, and inline menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes?: {
      views?: { ordinality?: Array<{ id: string; name: string }> };
      commands?: Array<{ command: string }>;
      menus?: Record<string, Array<{ command: string; when: string }>>;
    };
  };
  const views = pkg.contributes?.views?.ordinality ?? [];
  assert.ok(
    views.some((v) => v.id === "ordinality.oplog" && v.name === "Operation Log"),
    "expected ordinality.oplog view contribution"
  );

  const commands = pkg.contributes?.commands ?? [];
  for (const id of [
    "ordinality.undo",
    "ordinality.redo",
    "ordinality.discardFile",
    "ordinality.restoreOperation",
    "ordinality.resolveConflict",
  ]) {
    assert.ok(
      commands.some((c) => c.command === id),
      `expected command contribution ${id}`
    );
  }

  const menus = pkg.contributes?.menus ?? {};
  const scmTitle = menus["scm/title"] ?? [];
  assert.ok(scmTitle.some((m) => m.command === "ordinality.undo"));
  assert.ok(scmTitle.some((m) => m.command === "ordinality.redo"));

  const scmResource = menus["scm/resourceState/context"] ?? [];
  assert.ok(
    scmResource.some(
      (m) =>
        m.command === "ordinality.discardFile" &&
        m.when.includes("scmResourceGroup == changes")
    )
  );
  assert.ok(
    scmResource.some(
      (m) =>
        m.command === "ordinality.resolveConflict" &&
        m.when.includes("scmResourceGroup == conflicts")
    )
  );

  const viewItem = menus["view/item/context"] ?? [];
  assert.ok(
    viewItem.some(
      (m) =>
        m.command === "ordinality.discardFile" &&
        m.when === "view == ordinality.status && viewItem == statusChange"
    )
  );
  assert.ok(
    viewItem.some(
      (m) =>
        m.command === "ordinality.restoreOperation" &&
        m.when === "view == ordinality.oplog && viewItem == opLogEntry"
    )
  );
  assert.ok(
    viewItem.some(
      (m) =>
        m.command === "ordinality.resolveConflict" &&
        m.when === "view == ordinality.conflicts && viewItem == conflictFile"
    )
  );
});

test("OpLogTreeProvider and ConflictsTreeProvider emit typed items with contextValues and metadata", async () => {
  const repoRoot = path.join(os.tmpdir(), "ord-providers-test-repo");
  const harness = createRuntimeVscodeMock({ folders: [repoRoot] });

  await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
    const context = {
      subscriptions: [] as Array<{ dispose?: () => void }>,
    };
    ext.activate(context as unknown as vscode.ExtensionContext);

    assert.ok(
      harness.treeProviders.has("ordinality.oplog"),
      "expected ordinality.oplog tree provider to be registered"
    );

    const fakeClient = {
      opLog: async () => ({
        operations: [
          {
            op_id: "sha384:abcdef1234567890",
            position: 2,
            time: 1700000000000,
            timestamp: "2026-01-01T00:00:00Z",
            op_type: "save",
            signer: "dev@example.com",
            signer_key_id: "key1",
            output_view: "sha384:view1",
            created: ["sha384:rev1"],
            undone: false,
          },
        ],
      }),
      conflicts: async () => ({
        schema: "pqvcs/resolve/v1",
        mode: "list",
        revision: "sha384:rev1",
        is_working_copy: true,
        conflicts: [
          {
            path: "src/app.ts",
            kind: "text",
            modified: true,
          },
        ],
      }),
    } as unknown as OrdClient;

    const opLogProvider = new providers.OpLogTreeProvider(
      () => fakeClient,
      () => repoRoot
    );
    const opItems = await opLogProvider.getChildren();
    assert.equal(opItems.length, 1);
    assert.ok(opItems[0] instanceof providers.OpLogTreeItem);
    assert.equal(opItems[0].contextValue, "opLogEntry");
    assert.equal(opItems[0].entry.op_id, "sha384:abcdef1234567890");
    assert.equal(opItems[0].repoRoot, repoRoot);

    const conflictsProvider = new providers.ConflictsTreeProvider(
      () => fakeClient,
      () => repoRoot
    );
    const conflictItems = await conflictsProvider.getChildren();
    assert.equal(conflictItems.length, 1);
    assert.ok(conflictItems[0] instanceof providers.ConflictTreeItem);
    assert.equal(conflictItems[0].contextValue, "conflictFile");
    assert.equal(conflictItems[0].path, "src/app.ts");
    assert.equal(conflictItems[0].kind, "text");
    assert.equal(conflictItems[0].modified, true);
    assert.equal(conflictItems[0].repoRoot, repoRoot);

    // Guard missing arguments on discardFile and resolveConflict
    const discardFile = harness.registeredCommands.get("ordinality.discardFile");
    const resolveConflict = harness.registeredCommands.get(
      "ordinality.resolveConflict"
    );
    assert.ok(discardFile);
    assert.ok(resolveConflict);
    await assert.doesNotReject(() => Promise.resolve(discardFile()));
    await assert.doesNotReject(() => Promise.resolve(resolveConflict()));
    assert.ok(harness.infoMessages.length >= 2);

    for (const sub of context.subscriptions) {
      sub.dispose?.();
    }
  });
});
