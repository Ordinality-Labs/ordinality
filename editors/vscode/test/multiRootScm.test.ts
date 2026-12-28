import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as ExtensionModule from "../src/extension";
import type * as ProvidersModule from "../src/providers";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const REPO_ROOT = path.resolve(EXTENSION_DIR, "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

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

interface MockSourceControl {
  id: string;
  label: string;
  rootUri: MockUri;
  inputBox: { value: string; placeholder: string };
  count: number;
  disposed: boolean;
  groups: Map<string, unknown>;
  quickDiffProvider?: {
    provideOriginalResource: (uri: MockUri) => MockUri | undefined;
  };
  createResourceGroup: (gid: string, glabel: string) => unknown;
  dispose: () => void;
}

type CommandHandler = (...args: unknown[]) => unknown;
type QuickPickSelector = (items: Array<Record<string, unknown>>) => unknown;

function createMultiRootVscodeMock({
  folders,
  executablePath,
}: {
  folders: string[];
  executablePath: string;
}) {
  const registeredCommands = new Map<string, CommandHandler>();
  const contentProviders = new Map<
    string,
    { provideTextDocumentContent: (uri: MockUri) => Promise<string> }
  >();
  const sourceControls: MockSourceControl[] = [];
  const warningPrompts: Array<{
    msg: string;
    opts?: { modal?: boolean };
    actions: unknown[];
  }> = [];
  const infoMessages: string[] = [];
  const errorMessages: string[] = [];
  const folderListeners: Array<(e: { added: unknown[]; removed: unknown[] }) => void> = [];
  let nextWarningResponse: string | undefined;
  const nextInputResponses: Array<string | undefined> = [];
  const nextQuickPickResponses: Array<QuickPickSelector | unknown> = [];

  class EventEmitter<T = unknown> {
    private _listeners: Array<(data: T) => void> = [];
    readonly event = (listener: (data: T) => void) => {
      this._listeners.push(listener);
      return { dispose() {} };
    };
    fire(data: T) {
      for (const listener of this._listeners) {
        listener(data);
      }
    }
    dispose() {}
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
    scm: {
      createSourceControl: (id: string, label: string, rootUri: MockUri) => {
        const groups = new Map<string, unknown>();
        const sc: MockSourceControl = {
          id,
          label,
          rootUri,
          inputBox: { value: "", placeholder: "" },
          count: 0,
          disposed: false,
          groups,
          createResourceGroup: (gid: string, glabel: string) => {
            const group = {
              id: gid,
              label: glabel,
              resourceStates: [],
              hideWhenEmpty: false,
              dispose() {},
            };
            groups.set(gid, group);
            return group;
          },
          dispose() {
            sc.disposed = true;
          },
        };
        sourceControls.push(sc);
        return sc;
      },
    },
    workspace: {
      isTrusted: true,
      workspaceFolders: folders.map((f) => ({
        name: path.basename(f),
        uri: { scheme: "file", fsPath: f, path: f },
      })),
      onDidChangeWorkspaceFolders: (
        listener: (e: { added: unknown[]; removed: unknown[] }) => void
      ) => {
        folderListeners.push(listener);
        return { dispose() {} };
      },
      getConfiguration: () => ({
        get: (key: string, defaultValue?: unknown) => {
          if (key === "lockTimeout") {
            return "5s";
          }
          return defaultValue;
        },
        inspect: (key: string) =>
          key === "executablePath"
            ? {
                key: "ordinality.executablePath",
                defaultValue: "ord",
                globalValue: executablePath,
              }
            : undefined,
      }),
      registerTextDocumentContentProvider: (
        scheme: string,
        provider: { provideTextDocumentContent: (uri: MockUri) => Promise<string> }
      ) => {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher: () => ({
        onDidChange: () => ({ dispose() {} }),
        onDidCreate: () => ({ dispose() {} }),
        onDidDelete: () => ({ dispose() {} }),
        dispose() {},
      }),
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      registerTreeDataProvider: () => ({ dispose() {} }),
      showWarningMessage: (
        msg: string,
        opts?: { modal?: boolean },
        ...actions: unknown[]
      ) => {
        warningPrompts.push({ msg, opts, actions });
        return Promise.resolve(nextWarningResponse);
      },
      showErrorMessage: (msg: string) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInformationMessage: (msg: string) => {
        infoMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInputBox: () => Promise.resolve(nextInputResponses.shift()),
      showQuickPick: (items: Array<Record<string, unknown>>) => {
        const selector = nextQuickPickResponses.shift();
        if (typeof selector === "function") {
          return Promise.resolve((selector as QuickPickSelector)(items));
        }
        return Promise.resolve(items[0]);
      },
    },
    commands: {
      registerCommand: (id: string, handler: CommandHandler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
      executeCommand: () => Promise.resolve(undefined),
    },
  };

  return {
    vscodeMock,
    registeredCommands,
    contentProviders,
    sourceControls,
    warningPrompts,
    infoMessages,
    errorMessages,
    setWorkspaceFolders(newFolders: string[]) {
      vscodeMock.workspace.workspaceFolders = newFolders.map((f) => ({
        name: path.basename(f),
        uri: { scheme: "file", fsPath: f, path: f },
      }));
      for (const listener of folderListeners) {
        listener({ added: [], removed: [] });
      }
    },
    setNextWarningResponse(val: string | undefined) {
      nextWarningResponse = val;
    },
    queueInputs(...vals: Array<string | undefined>) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals: QuickPickSelector[]) {
      nextQuickPickResponses.push(...vals);
    },
  };
}

function clearModuleCache(): void {
  delete require.cache[require.resolve("../src/extension")];
  delete require.cache[require.resolve("../src/recoveryCommands")];
  delete require.cache[require.resolve("../src/providers")];
}

function withMockedVscode<T>(
  vscodeMock: unknown,
  fn: (ext: typeof ExtensionModule) => T | Promise<T>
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
      return fn(ext);
    })
    .finally(() => {
      moduleApi._load = originalLoad;
      clearModuleCache();
    });
}

test("multi-root workspace discovers .ord repos, registers native SCM + QuickDiff, reacts to folder changes, and guards squash/save", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-multiroot-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  const plainDir = path.join(base, "not-an-ord-repo");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(repoA, { recursive: true });
  fs.mkdirSync(repoB, { recursive: true });
  fs.mkdirSync(plainDir, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });
  if (process.platform !== "win32") {
    fs.chmodSync(keyDir, 0o700);
  }

  const prevKeyDir = process.env.PQVCS_KEY_DIR;
  process.env.PQVCS_KEY_DIR = keyDir;

  const runOrd = (cwd: string, args: string[]): string =>
    execFileSync(ORD_BIN, args, { cwd, env: process.env, encoding: "utf8" });

  try {
    // Initialize repoA with one saved change and one modified working-copy file
    runOrd(repoA, ["init", "--no-git", "--non-interactive"]);
    fs.writeFileSync(path.join(repoA, "a.txt"), "alpha-v1\n");
    runOrd(repoA, ["save", "-m", "alpha initial", "--non-interactive"]);
    fs.writeFileSync(path.join(repoA, "a.txt"), "alpha-v2\n");

    // Initialize repoB with one saved change and one modified working-copy file
    runOrd(repoB, ["init", "--no-git", "--non-interactive"]);
    fs.writeFileSync(path.join(repoB, "b.txt"), "beta-v1\n");
    runOrd(repoB, ["save", "-m", "beta initial", "--non-interactive"]);
    fs.writeFileSync(path.join(repoB, "b.txt"), "beta-v2\n");

    const harness = createMultiRootVscodeMock({
      folders: [repoA, plainDir],
      executablePath: ORD_BIN,
    });

    await withMockedVscode(harness.vscodeMock, async ({ activate }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      activate(context as unknown as vscode.ExtensionContext);

      // Only repoA (which has .ord) gets a native SourceControl provider
      assert.equal(harness.sourceControls.length, 1);
      assert.equal(harness.sourceControls[0].rootUri.fsPath, repoA);

      // Adding repoB dynamically registers a second SourceControl provider
      harness.setWorkspaceFolders([repoA, plainDir, repoB]);
      assert.equal(harness.sourceControls.length, 2);
      assert.equal(harness.sourceControls[1].rootUri.fsPath, repoB);

      // QuickDiffProvider produces ordinality-rev URIs scoped to each repo
      const scA = harness.sourceControls[0];
      const scB = harness.sourceControls[1];
      assert.ok(scA.quickDiffProvider);
      assert.ok(scB.quickDiffProvider);
      const origA = scA.quickDiffProvider.provideOriginalResource(
        harness.vscodeMock.Uri.file(path.join(repoA, "a.txt"))
      );
      const origB = scB.quickDiffProvider.provideOriginalResource(
        harness.vscodeMock.Uri.file(path.join(repoB, "b.txt"))
      );
      assert.ok(origA && origA.scheme === "ordinality-rev");
      assert.ok(origB && origB.scheme === "ordinality-rev");

      const revContentProvider = harness.contentProviders.get("ordinality-rev");
      assert.ok(revContentProvider);
      assert.equal(
        await revContentProvider.provideTextDocumentContent(origA),
        "alpha-v1\n"
      );
      assert.equal(
        await revContentProvider.provideTextDocumentContent(origB),
        "beta-v1\n"
      );

      // Save via SCM inputBox on repoA
      scA.inputBox.value = "alpha second";
      const saveCmd = harness.registeredCommands.get("ordinality.save");
      assert.ok(saveCmd);
      await saveCmd(repoA);
      assert.equal(scA.inputBox.value, "");
      assert.ok(
        harness.infoMessages.some((m) => m.includes("alpha second")),
        "expected save confirmation notification"
      );

      // Guarded squash: cancelling modal warning does NOT execute squash
      const squashCmd = harness.registeredCommands.get("ordinality.squash");
      assert.ok(squashCmd);
      harness.queueInputs("@", "squashed alpha");
      harness.setNextWarningResponse(undefined); // cancel modal
      await squashCmd(repoA);
      assert.equal(harness.warningPrompts.length, 1);
      assert.equal(harness.warningPrompts[0].opts?.modal, true);
      assert.match(harness.warningPrompts[0].msg, /Dry-run preview for 'ord squash/);

      // Removing repoB disposes its SourceControl provider
      harness.setWorkspaceFolders([repoA]);
      assert.equal(scB.disposed, true);
      assert.equal(scA.disposed, false);

      // Cleanup subscriptions
      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    if (prevKeyDir === undefined) {
      delete process.env.PQVCS_KEY_DIR;
    } else {
      process.env.PQVCS_KEY_DIR = prevKeyDir;
    }
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("multi-root recovery commands (discardFile, undo, redo, restoreOperation, resolveConflict) preview, confirm, and target owning repo", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-multiroot-rec-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(repoA, { recursive: true });
  fs.mkdirSync(repoB, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });
  if (process.platform !== "win32") {
    fs.chmodSync(keyDir, 0o700);
  }

  const prevKeyDir = process.env.PQVCS_KEY_DIR;
  process.env.PQVCS_KEY_DIR = keyDir;

  const runOrd = (cwd: string, args: string[]): string =>
    execFileSync(ORD_BIN, args, { cwd, env: process.env, encoding: "utf8" });

  try {
    // Repo A: two saved revisions so we can test undo, redo, op restore, and conflict resolution
    runOrd(repoA, ["init", "--no-git", "--non-interactive"]);
    fs.writeFileSync(path.join(repoA, "a.txt"), "a-v1\n");
    runOrd(repoA, ["save", "-m", "a v1", "--non-interactive"]);
    fs.writeFileSync(path.join(repoA, "a.txt"), "a-v2\n");
    runOrd(repoA, ["save", "-m", "a v2", "--non-interactive"]);

    // Repo B: two modified files so we can verify discardFile targets only the clicked file in repoB
    runOrd(repoB, ["init", "--no-git", "--non-interactive"]);
    fs.writeFileSync(path.join(repoB, "b1.txt"), "b1-v1\n");
    fs.writeFileSync(path.join(repoB, "b2.txt"), "b2-v1\n");
    runOrd(repoB, ["save", "-m", "b v1", "--non-interactive"]);
    fs.writeFileSync(path.join(repoB, "b1.txt"), "b1-dirty\n");
    fs.writeFileSync(path.join(repoB, "b2.txt"), "b2-dirty\n");

    const harness = createMultiRootVscodeMock({
      folders: [repoA, repoB],
      executablePath: ORD_BIN,
    });

    await withMockedVscode(harness.vscodeMock, async ({ activate }) => {
      const providers = require("../src/providers") as typeof ProvidersModule;
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      activate(context as unknown as vscode.ExtensionContext);

      // 1. Discard single file in repoB via SCM ResourceState while repoA is active
      const discardCmd = harness.registeredCommands.get("ordinality.discardFile");
      assert.ok(discardCmd);
      const b1State = {
        resourceUri: harness.vscodeMock.Uri.file(path.join(repoB, "b1.txt")),
      };

      // Cancel first -> file must remain dirty
      harness.setNextWarningResponse(undefined);
      await discardCmd(b1State);
      assert.equal(fs.readFileSync(path.join(repoB, "b1.txt"), "utf8"), "b1-dirty\n");

      // Confirm -> only b1.txt in repoB is restored; b2.txt remains dirty
      harness.setNextWarningResponse("Discard Changes");
      await discardCmd(b1State);
      assert.equal(fs.readFileSync(path.join(repoB, "b1.txt"), "utf8"), "b1-v1\n");
      assert.equal(fs.readFileSync(path.join(repoB, "b2.txt"), "utf8"), "b2-dirty\n");

      // 2. General undo & redo on repoA (undoing an unsaved edit and redoing it)
      const undoCmd = harness.registeredCommands.get("ordinality.undo");
      const redoCmd = harness.registeredCommands.get("ordinality.redo");
      assert.ok(undoCmd && redoCmd);

      fs.writeFileSync(path.join(repoA, "a.txt"), "a-v3-unsaved\n");
      harness.setNextWarningResponse("Execute Undo");
      await undoCmd(repoA);
      assert.equal(fs.readFileSync(path.join(repoA, "a.txt"), "utf8"), "a-v2\n");

      harness.setNextWarningResponse("Execute Redo");
      await redoCmd(repoA);
      assert.equal(
        fs.readFileSync(path.join(repoA, "a.txt"), "utf8"),
        "a-v3-unsaved\n"
      );

      // 3. Operation Log restore on repoA via OpLogTreeItem
      const opLogJson = JSON.parse(
        runOrd(repoA, ["--json", "op", "log", "-n", "20"])
      ) as { data: { operations: Array<{ op_type: string } & Record<string, unknown>> } };
      const saveOps = opLogJson.data.operations.filter(
        (op) => op.op_type === "save"
      );
      const saveV1 = saveOps[saveOps.length - 1];
      assert.ok(saveV1);

      const restoreOpCmd = harness.registeredCommands.get(
        "ordinality.restoreOperation"
      );
      assert.ok(restoreOpCmd);
      const opItem = new providers.OpLogTreeItem(
        saveV1 as unknown as ConstructorParameters<typeof providers.OpLogTreeItem>[0],
        repoA
      );
      harness.setNextWarningResponse("Restore Operation");
      await restoreOpCmd(opItem);
      assert.equal(fs.readFileSync(path.join(repoA, "a.txt"), "utf8"), "a-v1\n");

      // 4. Conflict resolution on repoB via ConflictTreeItem
      runOrd(repoB, ["restore", "--", "b2.txt"]);
      runOrd(repoB, ["branch", "create", "left"]);
      runOrd(repoB, ["switch", "left", "--non-interactive"]);
      fs.writeFileSync(path.join(repoB, "b1.txt"), "left-change\n");
      runOrd(repoB, ["save", "-m", "left edit", "--non-interactive"]);

      const logB = JSON.parse(runOrd(repoB, ["--json", "log", "--all", "-n", "20"])) as {
        data: { revisions: Array<{ description: string; revision: string }> };
      };
      const baseB = logB.data.revisions.find((r) => r.description.includes("b v1"));
      assert.ok(baseB);
      runOrd(repoB, ["switch", "--detach", baseB.revision, "--non-interactive"]);
      runOrd(repoB, ["branch", "create", "right"]);
      runOrd(repoB, ["switch", "right", "--non-interactive"]);
      fs.writeFileSync(path.join(repoB, "b1.txt"), "right-change\n");
      runOrd(repoB, ["save", "-m", "right edit", "--non-interactive"]);
      runOrd(repoB, ["rebase", "-s", "right", "-d", "left"]);
      runOrd(repoB, ["switch", "right", "--non-interactive"]);

      const conflictsBefore = JSON.parse(
        runOrd(repoB, ["--json", "resolve", "--list"])
      ) as { data: { conflicts: Array<ConstructorParameters<typeof providers.ConflictTreeItem>[1]> } };
      assert.equal(conflictsBefore.data.conflicts.length, 1);

      const resolveCmd = harness.registeredCommands.get(
        "ordinality.resolveConflict"
      );
      assert.ok(resolveCmd);
      const conflictItem = new providers.ConflictTreeItem(
        repoB,
        conflictsBefore.data.conflicts[0]
      );
      harness.queueQuickPicks((items) =>
        items.find((i) => i.mode === "take" && i.side === "current")
      );
      harness.setNextWarningResponse("Apply Resolution");
      await resolveCmd(conflictItem);

      const conflictsAfter = JSON.parse(
        runOrd(repoB, ["--json", "resolve", "--list"])
      ) as { data: { conflicts: unknown[] } };
      assert.equal(conflictsAfter.data.conflicts.length, 0);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    if (prevKeyDir === undefined) {
      delete process.env.PQVCS_KEY_DIR;
    } else {
      process.env.PQVCS_KEY_DIR = prevKeyDir;
    }
    fs.rmSync(base, { recursive: true, force: true });
  }
});
