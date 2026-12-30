import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as ExtensionModule from "../src/extension";
import { OrdinalityFileDecorationProvider } from "../src/fileDecorationProvider";
import type * as ScmProviderModule from "../src/scmProvider";
import { StatusData } from "../src/types";
import { createMockOrdScript } from "./scmWorkflowsHarness";

const REV_SCHEME = "ordinality-rev";
const BLAME_SCHEME = "ordinality-blame";
const CONFLICT_SCHEME = "ordinality-conflict";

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

class MockEventEmitter<T = unknown> {
  private readonly listeners: Array<(data: T) => void> = [];
  public readonly event = (listener: (data: T) => void) => {
    this.listeners.push(listener);
    return {
      dispose: () => {
        const idx = this.listeners.indexOf(listener);
        if (idx >= 0) {
          this.listeners.splice(idx, 1);
        }
      },
    };
  };
  public fire(data: T): void {
    for (const listener of [...this.listeners]) {
      listener(data);
    }
  }
  public dispose(): void {
    this.listeners.length = 0;
  }
}

class MockThemeColor {
  public readonly id: string;
  constructor(id: string) {
    this.id = id;
  }
}

function makeUri(fsPath: string, scheme = "file"): MockUri {
  return {
    scheme,
    path: fsPath,
    fsPath,
    query: "",
  };
}

function makeStatus(overrides: Partial<StatusData> = {}): StatusData {
  return {
    working_copy: "11111111222222223333333344444444",
    working_copy_prefix: "11111111",
    changes: [],
    conflicts: [],
    warnings: [],
    ...overrides,
  };
}

function createMinimalVscodeApi() {
  class TreeItem {
    label: string;
    collapsibleState: number;
    constructor(label: string, collapsibleState = 0) {
      this.label = label;
      this.collapsibleState = collapsibleState;
    }
  }
  return {
    EventEmitter: MockEventEmitter,
    ThemeColor: MockThemeColor,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    Uri: {
      file: (fsPath: string): MockUri => makeUri(fsPath, "file"),
      from: (parts: { scheme: string; path?: string; query?: string }): MockUri => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        fsPath: parts.path ?? "",
        query: parts.query ?? "",
      }),
    },
    scm: {
      createSourceControl: (id: string, label: string, rootUri: MockUri) => ({
        id,
        label,
        rootUri,
        inputBox: { value: "", placeholder: "" },
        count: 0,
        statusBarCommands: [] as unknown[],
        createResourceGroup: (gid: string, glabel: string) => ({
          id: gid,
          label: glabel,
          resourceStates: [] as unknown[],
          hideWhenEmpty: false,
          dispose() {},
        }),
        dispose() {},
      }),
    },
    workspace: {
      isTrusted: true,
    },
  } as unknown as typeof vscode;
}

function createActivationHarness({
  folders,
  executablePath,
  isTrusted = true,
  fileDecorationsEnabled = true,
}: {
  folders: string[];
  executablePath: string;
  isTrusted?: boolean;
  fileDecorationsEnabled?: boolean;
}) {
  let decorationsSetting = fileDecorationsEnabled;
  let workspaceFolders = folders.map((f) => ({
    name: path.basename(f),
    uri: makeUri(f, "file"),
  }));
  const registeredDecorationProviders: vscode.FileDecorationProvider[] = [];
  const configChangeListeners: Array<
    (event: { affectsConfiguration: (section: string) => boolean }) => void
  > = [];
  const folderChangeListeners: Array<
    (event: { added: unknown[]; removed: unknown[] }) => void
  > = [];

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
    EventEmitter: MockEventEmitter,
    ThemeColor: MockThemeColor,
    ThemeIcon,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    RelativePattern,
    Uri: {
      file: (fsPath: string): MockUri => makeUri(fsPath, "file"),
      from: (parts: { scheme: string; path?: string; query?: string }): MockUri => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        fsPath: parts.path ?? "",
        query: parts.query ?? "",
      }),
    },
    scm: {
      createSourceControl: (id: string, label: string, rootUri: MockUri) => ({
        id,
        label,
        rootUri,
        inputBox: { value: "", placeholder: "" },
        count: 0,
        statusBarCommands: [] as unknown[],
        createResourceGroup: (gid: string, glabel: string) => ({
          id: gid,
          label: glabel,
          resourceStates: [] as unknown[],
          hideWhenEmpty: false,
          dispose() {},
        }),
        dispose() {},
      }),
    },
    workspace: {
      get isTrusted() {
        return isTrusted;
      },
      get workspaceFolders() {
        return workspaceFolders;
      },
      textDocuments: [],
      getConfiguration: () => ({
        get: (key: string, defaultValue?: unknown) => {
          if (key === "lockTimeout") {
            return "5s";
          }
          if (key === "fileDecorations.enabled") {
            return decorationsSetting;
          }
          if (key === "inlineBlame.enabled") {
            return false;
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
      registerTextDocumentContentProvider: () => ({ dispose() {} }),
      createFileSystemWatcher: () => ({
        onDidChange: () => ({ dispose() {} }),
        onDidCreate: () => ({ dispose() {} }),
        onDidDelete: () => ({ dispose() {} }),
        dispose() {},
      }),
      onDidChangeWorkspaceFolders: (
        listener: (event: { added: unknown[]; removed: unknown[] }) => void
      ) => {
        folderChangeListeners.push(listener);
        return { dispose() {} };
      },
      onDidChangeConfiguration: (
        listener: (event: { affectsConfiguration: (section: string) => boolean }) => void
      ) => {
        configChangeListeners.push(listener);
        return { dispose() {} };
      },
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined,
      visibleTextEditors: [],
      registerFileDecorationProvider: (
        provider: vscode.FileDecorationProvider
      ) => {
        registeredDecorationProviders.push(provider);
        return { dispose() {} };
      },
      registerTreeDataProvider: () => ({ dispose() {} }),
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      showErrorMessage: () => Promise.resolve(undefined),
      showInformationMessage: () => Promise.resolve(undefined),
      showWarningMessage: () => Promise.resolve(undefined),
    },
    commands: {
      registerCommand: () => ({ dispose() {} }),
      executeCommand: () => Promise.resolve(undefined),
    },
  };

  return {
    vscodeMock,
    registeredDecorationProviders,
    setFileDecorationsEnabled(value: boolean) {
      decorationsSetting = value;
      const event = {
        affectsConfiguration: (section: string) =>
          section === "ordinality.fileDecorations.enabled" ||
          section === "ordinality",
      };
      for (const listener of [...configChangeListeners]) {
        listener(event);
      }
    },
    setWorkspaceFolders(nextFolders: string[]) {
      const prev = workspaceFolders;
      workspaceFolders = nextFolders.map((f) => ({
        name: path.basename(f),
        uri: makeUri(f, "file"),
      }));
      const removed = prev.filter((p) => !nextFolders.includes(p.uri.fsPath));
      const added = workspaceFolders.filter(
        (n) => !prev.some((p) => p.uri.fsPath === n.uri.fsPath)
      );
      for (const listener of [...folderChangeListeners]) {
        listener({ added, removed });
      }
    },
  };
}

async function withMockedExtension<T>(
  vscodeMock: unknown,
  fn: (ext: typeof ExtensionModule) => Promise<T>
): Promise<T> {
  const originalLoad = moduleApi._load;
  const srcDir = path.resolve(__dirname, "..", "src");
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(srcDir)) {
      delete require.cache[key];
    }
  }
  moduleApi._load = function (
    request: string,
    parent: NodeJS.Module | undefined,
    isMain: boolean
  ) {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const ext = require("../src/extension") as typeof ExtensionModule;
    return await fn(ext);
  } finally {
    moduleApi._load = originalLoad;
    for (const key of Object.keys(require.cache)) {
      if (key.startsWith(srcDir)) {
        delete require.cache[key];
      }
    }
  }
}

async function waitFor(
  predicate: () => boolean,
  timeoutMs = 2000
): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error("Timed out waiting for condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

test("maps change kinds and conflicts to expected badges, ThemeColors, tooltips, and propagate", () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoRoot = path.resolve(os.tmpdir(), "ord-deco-map-repo");

  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [
        { path: "src/added.ts", kind: "added" },
        { path: "src/modified.ts", kind: "modified" },
        { path: "src/deleted.ts", kind: "deleted" },
        { path: "src/typechange.ts", kind: "kind_changed" },
      ],
      conflicts: [{ path: "src/conflict.ts", kind: "content" }],
    })
  );

  const added = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/added.ts")) as unknown as vscode.Uri
  );
  assert.equal(added?.badge, "A");
  assert.equal(
    (added?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.addedResourceForeground"
  );
  assert.equal(added?.propagate, true);
  assert.match(String(added?.tooltip), /Added/);

  const modified = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/modified.ts")) as unknown as vscode.Uri
  );
  assert.equal(modified?.badge, "M");
  assert.equal(
    (modified?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.modifiedResourceForeground"
  );
  assert.equal(modified?.propagate, true);

  const deleted = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/deleted.ts")) as unknown as vscode.Uri
  );
  assert.equal(deleted?.badge, "D");
  assert.equal(
    (deleted?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.deletedResourceForeground"
  );
  assert.equal(deleted?.propagate, true);

  const kindChanged = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/typechange.ts")) as unknown as vscode.Uri
  );
  assert.equal(kindChanged?.badge, "T");
  assert.equal(
    (kindChanged?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.modifiedResourceForeground"
  );
  assert.equal(kindChanged?.propagate, true);

  const conflict = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/conflict.ts")) as unknown as vscode.Uri
  );
  assert.equal(conflict?.badge, "!");
  assert.equal(
    (conflict?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.conflictingResourceForeground"
  );
  assert.equal(conflict?.propagate, true);
  assert.match(String(conflict?.tooltip), /Conflict \(content\)/);

  const clean = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "src/clean.ts")) as unknown as vscode.Uri
  );
  assert.equal(clean, undefined);

  provider.dispose();
});

test("conflict decoration takes precedence over change decoration for the same path", () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoRoot = path.resolve(os.tmpdir(), "ord-deco-precedence-repo");

  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [{ path: "shared.txt", kind: "modified" }],
      conflicts: [{ path: "shared.txt", kind: "content" }],
    })
  );

  const deco = provider.provideFileDecoration(
    makeUri(path.join(repoRoot, "shared.txt")) as unknown as vscode.Uri
  );
  assert.equal(deco?.badge, "!");
  assert.equal(
    (deco?.color as unknown as MockThemeColor)?.id,
    "gitDecoration.conflictingResourceForeground"
  );

  provider.dispose();
});

test("returns undefined for non-file URI schemes", () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoRoot = path.resolve(os.tmpdir(), "ord-deco-schemes-repo");
  const absFile = path.join(repoRoot, "file.ts");

  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [{ path: "file.ts", kind: "modified" }],
    })
  );

  assert.equal(
    provider.provideFileDecoration(makeUri(absFile, REV_SCHEME) as unknown as vscode.Uri),
    undefined
  );
  assert.equal(
    provider.provideFileDecoration(makeUri(absFile, BLAME_SCHEME) as unknown as vscode.Uri),
    undefined
  );
  assert.equal(
    provider.provideFileDecoration(
      makeUri(absFile, CONFLICT_SCHEME) as unknown as vscode.Uri
    ),
    undefined
  );
  assert.equal(
    provider.provideFileDecoration(makeUri(absFile, "untitled") as unknown as vscode.Uri),
    undefined
  );
  assert.equal(
    provider.provideFileDecoration(makeUri(absFile, "file") as unknown as vscode.Uri)?.badge,
    "M"
  );

  provider.dispose();
});

test("updateRepoStatus diffs previous and current paths and fires only for changed URIs", () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoRoot = path.resolve(os.tmpdir(), "ord-deco-diff-repo");
  const firedBatches: string[][] = [];

  provider.onDidChangeFileDecorations((uris) => {
    if (Array.isArray(uris)) {
      firedBatches.push(uris.map((u) => u.fsPath).sort());
    } else if (uris) {
      firedBatches.push([uris.fsPath]);
    } else {
      firedBatches.push(["<all>"]);
    }
  });

  // Initial status: a.txt (added), b.txt (modified), c.txt (deleted)
  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [
        { path: "a.txt", kind: "added" },
        { path: "b.txt", kind: "modified" },
        { path: "c.txt", kind: "deleted" },
      ],
    })
  );
  assert.equal(firedBatches.length, 1);
  assert.deepEqual(firedBatches[0], [
    path.join(repoRoot, "a.txt"),
    path.join(repoRoot, "b.txt"),
    path.join(repoRoot, "c.txt"),
  ]);

  // Identical status: should fire no event
  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [
        { path: "a.txt", kind: "added" },
        { path: "b.txt", kind: "modified" },
        { path: "c.txt", kind: "deleted" },
      ],
    })
  );
  assert.equal(firedBatches.length, 1);

  // Next status: a.txt unchanged, b.txt escalated to conflict, c.txt removed, d.txt added
  provider.updateRepoStatus(
    repoRoot,
    makeStatus({
      changes: [
        { path: "a.txt", kind: "added" },
        { path: "d.txt", kind: "modified" },
      ],
      conflicts: [{ path: "b.txt", kind: "content" }],
    })
  );
  assert.equal(firedBatches.length, 2);
  assert.deepEqual(firedBatches[1], [
    path.join(repoRoot, "b.txt"),
    path.join(repoRoot, "c.txt"),
    path.join(repoRoot, "d.txt"),
  ]);

  provider.dispose();
});

test("multi-root isolation and removeRepo only clear the removed repository", () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoA = path.resolve(os.tmpdir(), "ord-deco-multi-a");
  const repoB = path.resolve(os.tmpdir(), "ord-deco-multi-b");

  provider.updateRepoStatus(
    repoA,
    makeStatus({ changes: [{ path: "index.ts", kind: "added" }] })
  );
  provider.updateRepoStatus(
    repoB,
    makeStatus({ changes: [{ path: "index.ts", kind: "modified" }] })
  );

  const events: string[][] = [];
  provider.onDidChangeFileDecorations((uris) => {
    if (Array.isArray(uris)) {
      events.push(uris.map((u) => u.fsPath));
    }
  });

  provider.removeRepo(repoA);

  assert.equal(events.length, 1);
  assert.deepEqual(events[0], [path.join(repoA, "index.ts")]);
  assert.equal(
    provider.provideFileDecoration(
      makeUri(path.join(repoA, "index.ts")) as unknown as vscode.Uri
    ),
    undefined
  );
  assert.equal(
    provider.provideFileDecoration(
      makeUri(path.join(repoB, "index.ts")) as unknown as vscode.Uri
    )?.badge,
    "M"
  );

  provider.dispose();
});

test("untrusted workspace clears cached decorations without spawning ord", async () => {
  const vscodeApi = createMinimalVscodeApi();
  const provider = new OrdinalityFileDecorationProvider(vscodeApi);
  const repoRoot = path.resolve(os.tmpdir(), "ord-deco-trust-repo");
  let statusCalls = 0;
  let trusted = true;

  const mockClient = {
    status: async () => {
      statusCalls += 1;
      return makeStatus({ changes: [{ path: "app.ts", kind: "modified" }] });
    },
  };

  await withMockedExtension(vscodeApi, async () => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { OrdinalityScmProvider } = require("../src/scmProvider") as typeof ScmProviderModule;
    const scm = new OrdinalityScmProvider(
      vscodeApi,
      repoRoot,
      "trust-repo",
      () => (trusted ? (mockClient as never) : undefined),
      undefined,
      (root, status) => provider.updateRepoStatus(root, status)
    );

    await scm.refresh();
    assert.equal(statusCalls, 1);
    assert.equal(
      provider.provideFileDecoration(
        makeUri(path.join(repoRoot, "app.ts")) as unknown as vscode.Uri
      )?.badge,
      "M"
    );

    // Workspace becomes untrusted: getClient returns undefined -> decorations cleared, 0 new ord calls.
    trusted = false;
    const firedOnClear: string[][] = [];
    provider.onDidChangeFileDecorations((uris) => {
      if (Array.isArray(uris)) {
        firedOnClear.push(uris.map((u) => u.fsPath));
      }
    });

    await scm.refresh();
    assert.equal(statusCalls, 1);
    assert.equal(firedOnClear.length, 1);
    assert.deepEqual(firedOnClear[0], [path.join(repoRoot, "app.ts")]);
    assert.equal(
      provider.provideFileDecoration(
        makeUri(path.join(repoRoot, "app.ts")) as unknown as vscode.Uri
      ),
      undefined
    );

    scm.dispose();
  });
  provider.dispose();
});

test("extension activation registers FileDecorationProvider, toggles via config, removes folders, and makes zero extra ord status calls", async () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes: {
      configuration: {
        properties: Record<string, { type: string; default: unknown }>;
      };
    };
  };
  assert.deepEqual(
    {
      type: pkg.contributes.configuration.properties["ordinality.fileDecorations.enabled"]?.type,
      default:
        pkg.contributes.configuration.properties["ordinality.fileDecorations.enabled"]
          ?.default,
    },
    { type: "boolean", default: true }
  );

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ord-deco-ext-"));
  const repoA = path.join(tmpRoot, "repo-a");
  const repoB = path.join(tmpRoot, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });

  const logFile = path.join(tmpRoot, "ord-invocations.log");
  const mockOrd = createMockOrdScript(tmpRoot, logFile, {
    "status --no-snapshot": {
      command: "status",
      data: makeStatus({
        changes: [{ path: "main.rs", kind: "modified" }],
        conflicts: [{ path: "Cargo.toml", kind: "content" }],
      }),
    },
  });

  const harness = createActivationHarness({
    folders: [repoA, repoB],
    executablePath: mockOrd,
    isTrusted: true,
    fileDecorationsEnabled: true,
  });

  const subscriptions: Array<{ dispose: () => void }> = [];
  try {
    await withMockedExtension(harness.vscodeMock, async (ext) => {
      ext.activate({ subscriptions } as unknown as vscode.ExtensionContext);

      assert.equal(harness.registeredDecorationProviders.length, 1);
      const decoProvider = harness.registeredDecorationProviders[0];

      const repoAMain = makeUri(path.join(repoA, "main.rs")) as unknown as vscode.Uri;
      const repoACargo = makeUri(path.join(repoA, "Cargo.toml")) as unknown as vscode.Uri;
      const repoBMain = makeUri(path.join(repoB, "main.rs")) as unknown as vscode.Uri;

      await waitFor(
        () =>
          Boolean(
            decoProvider.provideFileDecoration(repoAMain, {} as vscode.CancellationToken)
          ) &&
          Boolean(
            decoProvider.provideFileDecoration(repoBMain, {} as vscode.CancellationToken)
          )
      );

      assert.equal(
        (
          decoProvider.provideFileDecoration(
            repoAMain,
            {} as vscode.CancellationToken
          ) as vscode.FileDecoration | undefined
        )?.badge,
        "M"
      );
      assert.equal(
        (
          decoProvider.provideFileDecoration(
            repoACargo,
            {} as vscode.CancellationToken
          ) as vscode.FileDecoration | undefined
        )?.badge,
        "!"
      );

      // Exactly 1 `ord status --no-snapshot` call per repo (2 total) — zero extra calls from FileDecorationProvider.
      const readStatusCalls = () =>
        fs
          .readFileSync(logFile, "utf8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line) as string[])
          .filter((args) => args.includes("status"));
      assert.equal(readStatusCalls().length, 2);

      // Toggle ordinality.fileDecorations.enabled off and back on without invoking ord status again.
      harness.setFileDecorationsEnabled(false);
      assert.equal(
        decoProvider.provideFileDecoration(repoAMain, {} as vscode.CancellationToken),
        undefined
      );
      assert.equal(readStatusCalls().length, 2);

      harness.setFileDecorationsEnabled(true);
      assert.equal(
        (
          decoProvider.provideFileDecoration(
            repoAMain,
            {} as vscode.CancellationToken
          ) as vscode.FileDecoration | undefined
        )?.badge,
        "M"
      );
      assert.equal(readStatusCalls().length, 2);

      // Removing repoA from workspace folders clears repoA decorations while keeping repoB intact.
      harness.setWorkspaceFolders([repoB]);
      assert.equal(
        decoProvider.provideFileDecoration(repoAMain, {} as vscode.CancellationToken),
        undefined
      );
      assert.equal(
        (
          decoProvider.provideFileDecoration(
            repoBMain,
            {} as vscode.CancellationToken
          ) as vscode.FileDecoration | undefined
        )?.badge,
        "M"
      );
    });
  } finally {
    for (const s of subscriptions) {
      s.dispose();
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
