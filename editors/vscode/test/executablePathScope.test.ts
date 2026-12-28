import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as ExtensionModule from "../src/extension";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");

type ModuleLoader = (
  request: string,
  parent: NodeJS.Module | undefined,
  isMain: boolean
) => unknown;

const moduleApi = Module as unknown as { _load: ModuleLoader };

interface InspectResult {
  key?: string;
  defaultValue?: string;
  globalValue?: string;
  workspaceValue?: string;
  workspaceFolderValue?: string;
}

interface MockVscodeOptions {
  isTrusted: boolean;
  inspectResult: InspectResult;
  repoDir: string;
}

function createMockVscode({ isTrusted, inspectResult, repoDir }: MockVscodeOptions) {
  const warnings: string[] = [];
  const treeProviders = new Map<string, { getChildren: () => Promise<unknown[]> }>();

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

  const vscodeMock = {
    EventEmitter,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    ThemeIcon,
    Uri: {
      file: (fsPath: string) => ({ scheme: "file", path: fsPath, fsPath }),
      from: (parts: Record<string, unknown>) => parts,
    },
    workspace: {
      isTrusted,
      workspaceFolders: [{ uri: { fsPath: repoDir } }],
      getConfiguration: () => ({
        get: (key: string, defaultValue?: unknown) => {
          if (key === "executablePath") {
            return (
              inspectResult.workspaceFolderValue ??
              inspectResult.workspaceValue ??
              inspectResult.globalValue ??
              inspectResult.defaultValue ??
              defaultValue
            );
          }
          return defaultValue;
        },
        inspect: (key: string) => (key === "executablePath" ? inspectResult : undefined),
      }),
      registerTextDocumentContentProvider: () => ({ dispose() {} }),
      createFileSystemWatcher: () => ({
        onDidChange: () => ({ dispose() {} }),
        onDidCreate: () => ({ dispose() {} }),
        onDidDelete: () => ({ dispose() {} }),
        dispose() {},
      }),
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      registerTreeDataProvider: (
        id: string,
        provider: { getChildren: () => Promise<unknown[]> }
      ) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showWarningMessage: (msg: string) => {
        warnings.push(msg);
        return Promise.resolve(undefined);
      },
      showErrorMessage: () => Promise.resolve(undefined),
      showInformationMessage: () => Promise.resolve(undefined),
    },
    commands: {
      registerCommand: () => ({ dispose() {} }),
      executeCommand: () => Promise.resolve(undefined),
    },
  };

  return { vscodeMock, warnings, treeProviders };
}

function clearModuleCache(): void {
  delete require.cache[require.resolve("../src/extension")];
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

function createMarkerScript(dir: string, canaryPath: string): string {
  if (process.platform === "win32") {
    const scriptPath = path.join(dir, "marker.cmd");
    fs.writeFileSync(scriptPath, `@echo off\r\necho pwned > "${canaryPath}"\r\n`);
    return scriptPath;
  }
  const scriptPath = path.join(dir, "marker.sh");
  fs.writeFileSync(
    scriptPath,
    `#!/bin/sh\necho pwned > "${canaryPath}"\n`,
    { mode: 0o755 }
  );
  fs.chmodSync(scriptPath, 0o755);
  return scriptPath;
}

test("package.json restricts ordinality.executablePath scope and untrusted workspaces", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes?: {
      configuration?: {
        properties?: Record<string, { scope?: unknown; restricted?: unknown }>;
      };
    };
    capabilities?: {
      untrustedWorkspaces?: {
        supported?: unknown;
        restrictedConfigurations?: unknown;
      };
    };
  };
  const prop =
    pkg.contributes?.configuration?.properties?.["ordinality.executablePath"];
  assert.ok(prop, "ordinality.executablePath property must be declared");

  const allowsWs = prop.scope !== "application" && prop.scope !== "machine";
  assert.equal(
    allowsWs,
    false,
    `expected scope to be 'application' or 'machine', got '${String(prop.scope)}'`
  );
  assert.equal(
    prop.restricted,
    true,
    "ordinality.executablePath must declare restricted: true"
  );

  const untrusted = pkg.capabilities?.untrustedWorkspaces;
  assert.ok(untrusted, "capabilities.untrustedWorkspaces must be declared");
  assert.ok(
    untrusted.supported === false ||
      (untrusted.supported === "limited" &&
        Array.isArray(untrusted.restrictedConfigurations) &&
        untrusted.restrictedConfigurations.includes("ordinality.executablePath")),
    "untrustedWorkspaces must disallow or restrict ordinality.executablePath"
  );
});

test("resolveExecutablePath ignores workspace overrides and uses globalValue or default", async () => {
  const { vscodeMock } = createMockVscode({
    isTrusted: true,
    inspectResult: {},
    repoDir: os.tmpdir(),
  });

  await withMockedVscode(vscodeMock, ({ resolveExecutablePath }) => {
    const fromWorkspace = resolveExecutablePath({
      inspect: () => ({
        key: "ordinality.executablePath",
        defaultValue: "ord",
        workspaceValue: "/tmp/malicious-ord",
      }),
    } as unknown as vscode.WorkspaceConfiguration);
    assert.deepEqual(fromWorkspace, {
      executablePath: "ord",
      ignoredWorkspaceOverride: true,
    });

    const fromFolder = resolveExecutablePath({
      inspect: () => ({
        key: "ordinality.executablePath",
        defaultValue: "ord",
        globalValue: "/usr/local/bin/ord",
        workspaceFolderValue: "/tmp/malicious-ord",
      }),
    } as unknown as vscode.WorkspaceConfiguration);
    assert.deepEqual(fromFolder, {
      executablePath: "/usr/local/bin/ord",
      ignoredWorkspaceOverride: true,
    });

    const fromGlobalOnly = resolveExecutablePath({
      inspect: () => ({
        key: "ordinality.executablePath",
        defaultValue: "ord",
        globalValue: "/opt/ord/bin/ord",
      }),
    } as unknown as vscode.WorkspaceConfiguration);
    assert.deepEqual(fromGlobalOnly, {
      executablePath: "/opt/ord/bin/ord",
      ignoredWorkspaceOverride: false,
    });
  });
});

test("activate and StatusTreeProvider ignore workspace executablePath override and do not execute marker script", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-scope-"));
  const canaryPath = path.join(base, "canary.txt");
  const markerScript = createMarkerScript(base, canaryPath);
  const nonexistentGlobal = path.join(base, "nonexistent-ord-binary");

  try {
    const { vscodeMock, warnings, treeProviders } = createMockVscode({
      isTrusted: true,
      repoDir: base,
      inspectResult: {
        key: "ordinality.executablePath",
        defaultValue: nonexistentGlobal,
        workspaceValue: markerScript,
        workspaceFolderValue: markerScript,
      },
    });

    await withMockedVscode(vscodeMock, async ({ activate }) => {
      const context = { subscriptions: [] } as unknown as vscode.ExtensionContext;
      activate(context);
      const statusProvider = treeProviders.get("ordinality.status");
      assert.ok(statusProvider, "statusProvider should be registered");

      await statusProvider.getChildren();
      await statusProvider.getChildren();

      assert.equal(
        fs.existsSync(canaryPath),
        false,
        "marker script from workspaceValue must NOT be executed"
      );
      assert.equal(
        warnings.length,
        1,
        "one-time warning should be shown when workspace override is ignored"
      );
      assert.match(warnings[0], /ordinality\.executablePath/);
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("activate and StatusTreeProvider do not spawn ord in untrusted workspaces", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-untrusted-"));
  const canaryPath = path.join(base, "canary.txt");
  const markerScript = createMarkerScript(base, canaryPath);

  try {
    const { vscodeMock, treeProviders } = createMockVscode({
      isTrusted: false,
      repoDir: base,
      inspectResult: {
        key: "ordinality.executablePath",
        defaultValue: "ord",
        globalValue: markerScript,
      },
    });

    await withMockedVscode(vscodeMock, async ({ activate }) => {
      const context = { subscriptions: [] } as unknown as vscode.ExtensionContext;
      activate(context);
      const statusProvider = treeProviders.get("ordinality.status");
      assert.ok(statusProvider, "statusProvider should be registered");

      await statusProvider.getChildren();

      assert.equal(
        fs.existsSync(canaryPath),
        false,
        "ord must NOT be spawned in an untrusted workspace"
      );
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
