import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import Module, { createRequire } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(EXTENSION_DIR, "..", "..");
const EXTENSION_JS_PATH = path.join(EXTENSION_DIR, "out", "extension.js");
const PROVIDERS_JS_PATH = path.join(EXTENSION_DIR, "out", "providers.js");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);
const require = createRequire(import.meta.url);

function createMultiRootVscodeMock({ folders, executablePath }) {
  const registeredCommands = new Map();
  const contentProviders = new Map();
  const sourceControls = [];
  const warningPrompts = [];
  const infoMessages = [];
  const errorMessages = [];
  let folderListeners = [];
  let nextWarningResponse;
  let nextInputResponses = [];
  let nextQuickPickResponses = [];

  class EventEmitter {
    constructor() {
      this._listeners = [];
      this.event = (listener) => {
        this._listeners.push(listener);
        return { dispose() {} };
      };
    }
    fire(data) {
      for (const listener of this._listeners) {
        listener(data);
      }
    }
    dispose() {}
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

  class RelativePattern {
    constructor(base, pattern) {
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
      file: (fsPath) => ({ scheme: "file", path: fsPath, fsPath, query: "" }),
      from: (parts) => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        query: parts.query ?? "",
        fsPath: parts.path ?? "",
      }),
    },
    scm: {
      createSourceControl: (id, label, rootUri) => {
        const groups = new Map();
        const sc = {
          id,
          label,
          rootUri,
          inputBox: { value: "", placeholder: "" },
          count: 0,
          disposed: false,
          groups,
          createResourceGroup: (gid, glabel) => {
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
      onDidChangeWorkspaceFolders: (listener) => {
        folderListeners.push(listener);
        return { dispose() {} };
      },
      getConfiguration: () => ({
        get: (key, defaultValue) => {
          if (key === "lockTimeout") {
            return "5s";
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
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      registerTreeDataProvider: () => ({ dispose() {} }),
      showWarningMessage: (msg, opts, ...actions) => {
        warningPrompts.push({ msg, opts, actions });
        return Promise.resolve(nextWarningResponse);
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
        return Promise.resolve(items[0]);
      },
    },
    commands: {
      registerCommand: (id, handler) => {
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
    setWorkspaceFolders(newFolders) {
      vscodeMock.workspace.workspaceFolders = newFolders.map((f) => ({
        name: path.basename(f),
        uri: { scheme: "file", fsPath: f, path: f },
      }));
      for (const listener of folderListeners) {
        listener({ added: [], removed: [] });
      }
    },
    setNextWarningResponse(val) {
      nextWarningResponse = val;
    },
    queueInputs(...vals) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals) {
      nextQuickPickResponses.push(...vals);
    },
  };
}

function withMockedVscode(vscodeMock, fn) {
  const originalLoad = Module._load;
  delete require.cache[EXTENSION_JS_PATH];
  delete require.cache[PROVIDERS_JS_PATH];
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  return Promise.resolve()
    .then(() => {
      const ext = require(EXTENSION_JS_PATH);
      return fn(ext);
    })
    .finally(() => {
      Module._load = originalLoad;
      delete require.cache[EXTENSION_JS_PATH];
      delete require.cache[PROVIDERS_JS_PATH];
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

  const runOrd = (cwd, args) =>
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
      const context = { subscriptions: [] };
      activate(context);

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
      const origA = scA.quickDiffProvider.provideOriginalResource(
        harness.vscodeMock.Uri.file(path.join(repoA, "a.txt"))
      );
      const origB = scB.quickDiffProvider.provideOriginalResource(
        harness.vscodeMock.Uri.file(path.join(repoB, "b.txt"))
      );
      assert.ok(origA && origA.scheme === "ordinality-rev");
      assert.ok(origB && origB.scheme === "ordinality-rev");

      const revContentProvider = harness.contentProviders.get("ordinality-rev");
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
