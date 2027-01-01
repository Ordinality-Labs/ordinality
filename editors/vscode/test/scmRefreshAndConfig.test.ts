import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type { OrdClient } from "../src/ordClient";
import type { StatusData } from "../src/types";
import { createMockOrdScript } from "./scmWorkflowsHarness";
import {
  createMockUriApi,
  MockEventEmitter,
  MockRelativePattern,
  MockThemeIcon,
  MockTreeItem,
  removeTempDir,
  TreeItemCollapsibleState,
  waitFor,
  withMockedVscode,
  type MockUri,
} from "./vscodeTestHelpers";

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeStatus(overrides: Partial<StatusData> = {}): StatusData {
  return {
    working_copy: "chg1111111111111111",
    working_copy_prefix: "chg11111",
    parent_prefix: "par00000",
    changes: [],
    conflicts: [],
    warnings: [],
    ...overrides,
  };
}

function createMinimalScmVscodeMock() {
  const errorMessages: string[] = [];
  const warningMessages: string[] = [];

  const vscodeMock = {
    EventEmitter: MockEventEmitter,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    ThemeIcon: MockThemeIcon,
    Uri: createMockUriApi(),
    scm: {
      createSourceControl: (id: string, label: string, rootUri: MockUri) => ({
        id,
        label,
        rootUri,
        inputBox: { value: "", placeholder: "" },
        count: 0,
        statusBarCommands: [] as vscode.Command[],
        createResourceGroup: (gid: string, glabel: string) => ({
          id: gid,
          label: glabel,
          resourceStates: [] as vscode.SourceControlResourceState[],
          hideWhenEmpty: false,
          dispose() {},
        }),
        dispose() {},
      }),
    },
    workspace: {
      getConfiguration: () => ({
        get: (_key: string, defaultValue?: unknown) => defaultValue,
      }),
    },
    window: {
      showErrorMessage: (msg: string) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showWarningMessage: (msg: string) => {
        warningMessages.push(msg);
        return Promise.resolve(undefined);
      },
    },
  };

  return { vscodeMock, errorMessages, warningMessages };
}

test("OrdinalityScmProvider.refresh() aborts prior in-flight request and ignores stale out-of-order resolution", async () => {
  const { vscodeMock } = createMinimalScmVscodeMock();
  const repoRoot = path.join(os.tmpdir(), "ord-scm-seq-resolve");

  await withMockedVscode(vscodeMock, async () => {
    const { OrdinalityScmProvider } =
      require("../src/scmProvider") as typeof import("../src/scmProvider");

    const calls: Array<{
      signal: AbortSignal | undefined;
      deferred: Deferred<StatusData>;
    }> = [];
    const statusUpdates: Array<{
      repoRoot: string;
      status: StatusData | undefined;
    }> = [];

    const mockClient = {
      status: (options?: { signal?: AbortSignal }) => {
        const deferred = createDeferred<StatusData>();
        calls.push({ signal: options?.signal, deferred });
        return deferred.promise;
      },
    } as unknown as OrdClient;

    const provider = new OrdinalityScmProvider(
      vscodeMock as unknown as typeof vscode,
      repoRoot,
      "repo",
      () => mockClient,
      undefined,
      (root, status) => {
        statusUpdates.push({ repoRoot: root, status });
      }
    );

    const firstRefresh = provider.refresh();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].signal?.aborted, false);

    const secondRefresh = provider.refresh();
    assert.equal(calls.length, 2);
    assert.equal(
      calls[0].signal?.aborted,
      true,
      "starting a second refresh() must abort the first call's AbortSignal"
    );
    assert.equal(calls[1].signal?.aborted, false);

    // Newer refresh resolves first with newer state.
    const newerStatus = makeStatus({
      working_copy: "chg2222222222222222",
      working_copy_prefix: "chg22222",
      changes: [{ path: "src/new.ts", kind: "modified" }],
    });
    calls[1].deferred.resolve(newerStatus);
    await secondRefresh;

    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(
      provider.changesGroup.resourceStates[0].resourceUri.fsPath,
      path.join(repoRoot, "src/new.ts")
    );
    assert.equal(provider.sourceControl.count, 1);
    assert.equal(statusUpdates.length, 1);
    assert.equal(statusUpdates[0].status?.working_copy_prefix, "chg22222");

    // Slower earlier refresh ignores AbortSignal and resolves late with stale state.
    const staleStatus = makeStatus({
      working_copy: "chg1111111111111111",
      working_copy_prefix: "chg11111",
      changes: [
        { path: "src/stale-a.ts", kind: "modified" },
        { path: "src/stale-b.ts", kind: "added" },
      ],
    });
    calls[0].deferred.resolve(staleStatus);
    await firstRefresh;

    assert.equal(
      provider.changesGroup.resourceStates.length,
      1,
      "stale earlier refresh must not overwrite changesGroup.resourceStates"
    );
    assert.equal(
      provider.changesGroup.resourceStates[0].resourceUri.fsPath,
      path.join(repoRoot, "src/new.ts")
    );
    assert.equal(
      provider.sourceControl.count,
      1,
      "stale earlier refresh must not overwrite sourceControl.count"
    );
    assert.equal(
      statusUpdates.length,
      1,
      "stale earlier refresh must not invoke onStatusUpdated"
    );

    provider.dispose();
  });
});

test("OrdinalityScmProvider.refresh() ignores stale/aborted rejections without clearing valid state", async () => {
  const { vscodeMock, errorMessages } = createMinimalScmVscodeMock();
  const repoRoot = path.join(os.tmpdir(), "ord-scm-seq-abort");

  await withMockedVscode(vscodeMock, async ({ ordClient }) => {
    const { OrdinalityScmProvider } =
      require("../src/scmProvider") as typeof import("../src/scmProvider");

    let nextImpl: (options?: { signal?: AbortSignal }) => Promise<StatusData>;
    const statusUpdates: Array<StatusData | undefined> = [];

    const mockClient = {
      status: (options?: { signal?: AbortSignal }) => nextImpl(options),
    } as unknown as OrdClient;

    const provider = new OrdinalityScmProvider(
      vscodeMock as unknown as typeof vscode,
      repoRoot,
      "repo",
      () => mockClient,
      undefined,
      (_root, status) => {
        statusUpdates.push(status);
      }
    );

    // Seed valid state.
    nextImpl = async () =>
      makeStatus({
        changes: [{ path: "src/keep.ts", kind: "modified" }],
      });
    await provider.refresh();
    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(provider.sourceControl.count, 1);
    const validStatusBar = [...(provider.sourceControl.statusBarCommands ?? [])];
    assert.ok(validStatusBar.length >= 2);

    // Direct cancelled OrdClientError should return silently without clearing state.
    nextImpl = async () => {
      throw new ordClient.OrdClientError(
        "status",
        "cancelled",
        "operation cancelled by user"
      );
    };
    await provider.refresh();
    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(provider.sourceControl.count, 1);
    assert.deepEqual(provider.sourceControl.statusBarCommands, validStatusBar);
    assert.equal(statusUpdates.length, 1);

    // Direct DOM/Node AbortError should also return silently.
    nextImpl = async () => {
      const abortErr = new Error("The operation was aborted");
      abortErr.name = "AbortError";
      throw abortErr;
    };
    await provider.refresh();
    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(provider.sourceControl.count, 1);
    assert.deepEqual(provider.sourceControl.statusBarCommands, validStatusBar);
    assert.equal(statusUpdates.length, 1);

    // Overlapping earlier refresh that rejects late with a non-abort error must not clear newer state.
    const firstDeferred = createDeferred<StatusData>();
    const secondDeferred = createDeferred<StatusData>();
    let callCount = 0;
    nextImpl = () => {
      callCount += 1;
      return callCount === 1 ? firstDeferred.promise : secondDeferred.promise;
    };

    const r1 = provider.refresh();
    const r2 = provider.refresh();
    secondDeferred.resolve(
      makeStatus({
        working_copy_prefix: "chg99999",
        changes: [{ path: "src/latest.ts", kind: "added" }],
      })
    );
    await r2;

    firstDeferred.reject(new Error("late failure from superseded request"));
    await r1;

    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(
      provider.changesGroup.resourceStates[0].resourceUri.fsPath,
      path.join(repoRoot, "src/latest.ts")
    );
    assert.equal(provider.sourceControl.count, 1);
    assert.equal(statusUpdates.length, 2);
    assert.equal(errorMessages.length, 0);

    provider.dispose();
  });
});

test("OrdinalityScmProvider.refresh() clears stale state and shows inline status bar error on non-abort failure", async () => {
  const { vscodeMock, errorMessages, warningMessages } =
    createMinimalScmVscodeMock();
  const repoRoot = path.join(os.tmpdir(), "ord-scm-error-state");

  await withMockedVscode(vscodeMock, async ({ ordClient }) => {
    const { OrdinalityScmProvider } =
      require("../src/scmProvider") as typeof import("../src/scmProvider");

    let nextImpl: () => Promise<StatusData>;
    const statusUpdates: Array<{
      repoRoot: string;
      status: StatusData | undefined;
    }> = [];

    const mockClient = {
      status: () => nextImpl(),
    } as unknown as OrdClient;

    const provider = new OrdinalityScmProvider(
      vscodeMock as unknown as typeof vscode,
      repoRoot,
      "repo",
      () => mockClient,
      undefined,
      (root, status) => {
        statusUpdates.push({ repoRoot: root, status });
      }
    );

    // Populate initial changes and conflicts.
    nextImpl = async () =>
      makeStatus({
        changes: [{ path: "src/a.ts", kind: "modified" }],
        conflicts: [{ path: "src/conflict.ts", kind: "content" }],
      });
    await provider.refresh();
    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(provider.conflictsGroup.resourceStates.length, 1);
    assert.equal(provider.sourceControl.count, 2);
    assert.equal(statusUpdates.length, 1);
    assert.ok(statusUpdates[0].status);

    // Non-abort status failure clears stale state and updates status bar command passively.
    nextImpl = async () => {
      throw new ordClient.OrdClientError(
        "status",
        "spawn_failed",
        "could not find 'ord' executable",
        "configure 'ordinality.executablePath' or add `ord` to PATH"
      );
    };
    await provider.refresh();

    assert.deepEqual(provider.changesGroup.resourceStates, []);
    assert.deepEqual(provider.conflictsGroup.resourceStates, []);
    assert.equal(provider.sourceControl.count, 0);
    assert.equal(statusUpdates.length, 2);
    assert.equal(statusUpdates[1].repoRoot, repoRoot);
    assert.equal(statusUpdates[1].status, undefined);

    const statusBarCommands = provider.sourceControl.statusBarCommands ?? [];
    assert.equal(statusBarCommands.length, 1);
    assert.equal(statusBarCommands[0].command, "ordinality.refresh");
    assert.match(statusBarCommands[0].title, /\$\(error\)/);
    assert.match(
      statusBarCommands[0].tooltip ?? "",
      /could not find 'ord' executable/
    );
    assert.equal(
      errorMessages.length,
      0,
      "background SCM refresh errors must not spam modal/toast error dialogs"
    );
    assert.equal(warningMessages.length, 0);

    // Subsequent successful refresh restores normal state and status bar commands.
    nextImpl = async () =>
      makeStatus({
        working_copy_prefix: "chg33333",
        changes: [{ path: "src/recovered.ts", kind: "added" }],
      });
    await provider.refresh();
    assert.equal(provider.changesGroup.resourceStates.length, 1);
    assert.equal(provider.sourceControl.count, 1);
    assert.equal(
      provider.sourceControl.statusBarCommands?.[0]?.command,
      "ordinality.switch"
    );
    assert.equal(statusUpdates.length, 3);
    assert.equal(statusUpdates[2].status?.working_copy_prefix, "chg33333");

    provider.dispose();
  });
});

test("onDidChangeConfiguration reacts to ordinality.executablePath and ordinality.lockTimeout and resets workspace executable warning", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-config-reload-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });

  const logA = path.join(base, "ord-a.log");
  const logB = path.join(base, "ord-b.log");
  const scriptA = createMockOrdScript(base, logA, {
    status: {
      data: makeStatus({
        working_copy_prefix: "chgaaaaa",
        changes: [{ path: "src/from-a.ts", kind: "modified" }],
      }),
    },
  });
  const subDirB = path.join(base, "bin-b");
  fs.mkdirSync(subDirB, { recursive: true });
  const scriptB = createMockOrdScript(subDirB, logB, {
    status: {
      data: makeStatus({
        working_copy_prefix: "chgbbbbb",
        changes: [{ path: "src/from-b.ts", kind: "added" }],
      }),
    },
  });

  const readLog = (file: string): string[][] => {
    if (!fs.existsSync(file)) {
      return [];
    }
    const content = fs.readFileSync(file, "utf8").trim();
    if (!content) {
      return [];
    }
    return content
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as string[]);
  };

  try {
    let globalExecutablePath = scriptA;
    let workspaceExecutablePath: string | undefined = "/tmp/ignored-ws-ord";
    let lockTimeout = "5s";

    const warnings: string[] = [];
    const configListeners: Array<
      (event: { affectsConfiguration: (section: string) => boolean }) => void
    > = [];
    const treeProviders = new Map<
      string,
      { onDidChangeTreeData: (listener: () => void) => { dispose: () => void } }
    >();
    const sourceControls: Array<{
      count: number;
      statusBarCommands?: vscode.Command[];
    }> = [];

    const vscodeMock = {
      EventEmitter: MockEventEmitter,
      TreeItem: MockTreeItem,
      TreeItemCollapsibleState,
      ThemeIcon: MockThemeIcon,
      RelativePattern: MockRelativePattern,
      Uri: createMockUriApi(),
      scm: {
        createSourceControl: (id: string, label: string, rootUri: MockUri) => {
          const sc = {
            id,
            label,
            rootUri,
            inputBox: { value: "", placeholder: "" },
            count: 0,
            statusBarCommands: [] as vscode.Command[],
            createResourceGroup: (gid: string, glabel: string) => ({
              id: gid,
              label: glabel,
              resourceStates: [] as vscode.SourceControlResourceState[],
              hideWhenEmpty: false,
              dispose() {},
            }),
            dispose() {},
          };
          sourceControls.push(sc);
          return sc;
        },
      },
      workspace: {
        isTrusted: true,
        workspaceFolders: [
          {
            name: "repo",
            uri: { scheme: "file", fsPath: repoDir, path: repoDir, query: "" },
          },
        ],
        textDocuments: [],
        getConfiguration: () => ({
          get: (key: string, defaultValue?: unknown) => {
            if (key === "lockTimeout") {
              return lockTimeout;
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
                  globalValue: globalExecutablePath,
                  workspaceValue: workspaceExecutablePath,
                }
              : undefined,
        }),
        onDidChangeConfiguration: (
          listener: (event: {
            affectsConfiguration: (section: string) => boolean;
          }) => void
        ) => {
          configListeners.push(listener);
          return { dispose() {} };
        },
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
        activeTextEditor: undefined,
        onDidChangeActiveTextEditor: () => ({ dispose() {} }),
        registerTreeDataProvider: (
          id: string,
          provider: {
            onDidChangeTreeData: (listener: () => void) => {
              dispose: () => void;
            };
          }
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

    await withMockedVscode(vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      await waitFor(
        () => readLog(logA).length >= 1,
        5000,
        20,
        "initial SCM status via scriptA"
      );
      assert.equal(
        warnings.length,
        1,
        "initial workspace executablePath override should warn once"
      );

      let statusViewRefreshes = 0;
      let logViewRefreshes = 0;
      treeProviders
        .get("ordinality.status")
        ?.onDidChangeTreeData(() => {
          statusViewRefreshes += 1;
        });
      treeProviders
        .get("ordinality.log")
        ?.onDidChangeTreeData(() => {
          logViewRefreshes += 1;
        });

      const fireConfigChange = (changedKeys: string[]) => {
        const event = {
          affectsConfiguration: (section: string) =>
            changedKeys.includes(section),
        };
        for (const listener of configListeners) {
          listener(event);
        }
      };

      // 1. Changing ordinality.lockTimeout triggers refreshManual() with new timeout,
      //    and does NOT reset warnedWorkspaceExecutablePath.
      lockTimeout = "15s";
      fireConfigChange(["ordinality.lockTimeout"]);

      await waitFor(
        () =>
          readLog(logA).some(
            (args) =>
              args.includes("--lock-timeout") && args.includes("15s")
          ),
        5000,
        20,
        "SCM status refreshed with updated lockTimeout 15s"
      );
      assert.equal(statusViewRefreshes, 1);
      assert.equal(logViewRefreshes, 1);
      assert.equal(
        warnings.length,
        1,
        "changing lockTimeout must not reset warnedWorkspaceExecutablePath"
      );

      // 2. Changing ordinality.executablePath resets warnedWorkspaceExecutablePath
      //    and triggers refreshManual() using the new global executablePath.
      globalExecutablePath = scriptB;
      fireConfigChange(["ordinality.executablePath"]);

      await waitFor(
        () =>
          readLog(logB).length >= 1 &&
          (sourceControls[0].statusBarCommands?.[0]?.title ?? "").includes(
            "chgbbbbb"
          ),
        5000,
        20,
        "SCM status refreshed via updated executablePath scriptB"
      );
      assert.equal(statusViewRefreshes, 2);
      assert.equal(logViewRefreshes, 2);
      assert.equal(
        warnings.length,
        2,
        "changing executablePath must reset warnedWorkspaceExecutablePath so workspace override warning re-evaluates"
      );
      assert.match(
        sourceControls[0].statusBarCommands?.[0]?.title ?? "",
        /chgbbbbb/
      );

      // 3. Removing workspace override and changing executablePath again does not warn.
      workspaceExecutablePath = undefined;
      fireConfigChange(["ordinality.executablePath"]);
      await waitFor(
        () => readLog(logB).length >= 2,
        5000,
        20,
        "second SCM status via scriptB after clearing workspace override"
      );
      assert.equal(warnings.length, 2);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    await removeTempDir(base);
  }
});
