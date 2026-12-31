import assert from "node:assert/strict";
import test from "node:test";
import type * as vscode from "vscode";
import type * as CommitGraphProviderModule from "../src/commitGraphProvider";
import { OrdClient, OrdClientError } from "../src/ordClient";
import type { LogData, LogRevision, ShowData } from "../src/types";
import {
  createMockUriApi,
  MockThemeIcon,
  MockTreeItem,
  TreeItemCollapsibleState,
  withMockedVscode,
} from "./vscodeTestHelpers";

function makeRev(overrides: Partial<LogRevision> = {}): LogRevision {
  return {
    change_id: "chg:1111222233334444",
    revision: "rev1",
    parents: [],
    effective_parents: [],
    time: 1735600000000,
    timestamp: "2026-12-30T12:00:00Z",
    signer: "alice@ordinality.dev",
    agent_run: null,
    description: "Commit message",
    working_copy: false,
    has_conflict: false,
    branches: [],
    remotes: [],
    tags: [],
    ...overrides,
  };
}

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createVscodeStub(isTrustedRef: { value: boolean }) {
  return {
    Uri: createMockUriApi(),
    ThemeIcon: MockThemeIcon,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    workspace: {
      get isTrusted() {
        return isTrustedRef.value;
      },
    },
    commands: {
      executeCommand: async () => {},
    },
    env: {
      clipboard: {
        writeText: async () => {},
      },
    },
  } as unknown as typeof vscode;
}

function createMockWebviewView(posted: unknown[]) {
  let disposeCb: (() => void) | undefined;
  let messageCb: ((msg: unknown) => void) | undefined;
  const view = {
    webview: {
      cspSource: "vscode-webview://unit",
      options: {},
      html: "",
      asWebviewUri: (uri: vscode.Uri) => uri.fsPath,
      postMessage: async (msg: unknown) => {
        posted.push(msg);
        return true;
      },
      onDidReceiveMessage: (cb: (msg: unknown) => void) => {
        messageCb = cb;
        return { dispose: () => {} };
      },
    },
    onDidDispose: (cb: () => void) => {
      disposeCb = cb;
      return { dispose: () => {} };
    },
  } as unknown as vscode.WebviewView;
  return {
    view,
    fireDispose: () => disposeCb?.(),
    fireMessage: (msg: unknown) => messageCb?.(msg),
  };
}

test("CommitGraphViewProvider echoes activeFilter and repoKey on ready, status messages, and resets on repo switch", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: false };
  const vscodeStub = createVscodeStub(trustedRef);
  let activeRoot: string | undefined = "/workspace/repoA";
  let failLog = false;
  const logLimits: number[] = [];
  const inspectSignals: AbortSignal[] = [];
  const inspectDeferred = createDeferred<ShowData>();

  const fakeClient = {
    log: async (opts: { limit?: number; signal?: AbortSignal }): Promise<LogData> => {
      logLimits.push(opts.limit ?? 0);
      if (failLog) {
        throw new OrdClientError("log", "io_error", "disk busy", "retry");
      }
      const isRepoA = activeRoot === "/workspace/repoA";
      return {
        schema: "pqvcs/log/v1",
        mode: "revisions",
        revisions: [
          makeRev({
            revision: isRepoA ? "revA1" : "revB1",
            change_id: isRepoA ? "chg:aaaa" : "chg:bbbb",
            branches: ["main"],
            has_conflict: isRepoA,
            description: isRepoA ? "Repo A feat" : "Repo B commit",
          }),
        ],
      };
    },
    show: async (
      _rev: string,
      _opts?: { stat?: boolean },
      callOpts?: { signal?: AbortSignal }
    ): Promise<ShowData> => {
      if (callOpts?.signal) {
        inspectSignals.push(callOpts.signal);
      }
      return inspectDeferred.promise;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => activeRoot
    );

    const view1 = createMockWebviewView(posted);
    provider.resolveWebviewView(view1.view);
    await new Promise((r) => setTimeout(r, 10));

    // Untrusted status includes repoKey and empty filter.
    assert.equal(posted[posted.length - 1].status, "untrusted");
    assert.equal(posted[posted.length - 1].repoKey, "");
    assert.deepEqual(posted[posted.length - 1].filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });

    // No-repo status includes repoKey and empty filter.
    trustedRef.value = true;
    activeRoot = undefined;
    await provider.refresh();
    assert.equal(posted[posted.length - 1].status, "no-repo");
    assert.equal(posted[posted.length - 1].repoKey, "");
    assert.deepEqual(posted[posted.length - 1].filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });

    // Load repoA and apply active filter + loadMore.
    activeRoot = "/workspace/repoA";
    await provider.refresh();
    const repoAKey = posted[posted.length - 1].repoKey as string;
    assert.ok(repoAKey.length > 0);
    await provider.handleMessage({
      type: "filter",
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });
    await provider.handleMessage({ type: "loadMore" });
    assert.equal(logLimits[logLimits.length - 1], 101);

    // Simulate hiding and restoring the webview (new view sends `ready`).
    view1.fireDispose();
    const view2 = createMockWebviewView(posted);
    provider.resolveWebviewView(view2.view);
    await provider.handleMessage({ type: "ready" });
    const restoredMsg = posted[posted.length - 1];
    assert.equal(restoredMsg.status, "ready");
    assert.equal(restoredMsg.repoKey, repoAKey);
    assert.deepEqual(restoredMsg.filter, {
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });

    // Error status also includes repoKey and current activeFilter.
    failLog = true;
    await provider.refresh();
    const errorMsg = posted[posted.length - 1];
    assert.equal(errorMsg.status, "error");
    assert.equal(errorMsg.repoKey, repoAKey);
    assert.deepEqual(errorMsg.filter, {
      searchText: "feat",
      selectedRef: "main",
      conflictsOnly: true,
    });
    failLog = false;

    // Start an in-flight inspectFiles on repoA, then switch to repoB.
    const pendingInspect = provider.handleMessage({
      type: "inspectFiles",
      revision: "revA1",
    });
    assert.equal(inspectSignals.length, 1);
    assert.equal(inspectSignals[0].aborted, false);

    activeRoot = "/workspace/repoB";
    await provider.refresh();
    assert.equal(inspectSignals[0].aborted, true, "repo switch must abort in-flight inspectFiles");
    const repoBMsg = posted[posted.length - 1];
    assert.equal(repoBMsg.status, "ready");
    assert.notEqual(repoBMsg.repoKey, repoAKey, "repo switch must emit a distinct repoKey");
    assert.deepEqual(repoBMsg.filter, {
      searchText: "",
      selectedRef: "",
      conflictsOnly: false,
    });
    assert.equal(logLimits[logLimits.length - 1], 51, "repo switch must reset pagination limit");

    inspectDeferred.resolve({
      from: "rev0",
      to: "revA1",
      files: [{ path: "stale.ts", change: "modified", binary: false }],
    } as unknown as ShowData);
    await pendingInspect;
    assert.equal(
      posted.some((m) => m.type === "revisionFiles"),
      false,
      "aborted inspectFiles must not post stale revisionFiles"
    );

    provider.dispose();
  });
});

test("CommitGraphViewProvider cancels overlapping refresh/loadMore and rapid inspectFiles, and aborts on dispose", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: true };
  const vscodeStub = createVscodeStub(trustedRef);

  const logDeferreds: Array<{
    deferred: ReturnType<typeof createDeferred<LogData>>;
    signal?: AbortSignal;
  }> = [];
  const showDeferreds: Array<{
    revision: string;
    deferred: ReturnType<typeof createDeferred<ShowData>>;
    signal?: AbortSignal;
  }> = [];

  const fakeClient = {
    log: (opts: { signal?: AbortSignal }): Promise<LogData> => {
      const deferred = createDeferred<LogData>();
      logDeferreds.push({ deferred, signal: opts.signal });
      return deferred.promise;
    },
    show: (
      revision: string,
      _opts?: { stat?: boolean },
      callOpts?: { signal?: AbortSignal }
    ): Promise<ShowData> => {
      const deferred = createDeferred<ShowData>();
      showDeferreds.push({ revision, deferred, signal: callOpts?.signal });
      return deferred.promise;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => "/workspace/repoA"
    );

    const mockView = createMockWebviewView(posted);
    provider.resolveWebviewView(mockView.view);
    assert.equal(logDeferreds.length, 1);

    // Trigger loadMore while initial refresh is still in-flight.
    const loadMorePromise = provider.handleMessage({ type: "loadMore" });
    assert.equal(logDeferreds.length, 2);
    assert.equal(logDeferreds[0].signal?.aborted, true, "prior refresh must be aborted");
    assert.equal(logDeferreds[1].signal?.aborted, false, "latest refresh must remain active");

    // Latest refresh resolves first.
    logDeferreds[1].deferred.resolve({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-newer", description: "Newer" })],
    });
    await loadMorePromise;
    assert.equal(posted.length, 1);
    assert.equal(
      ((posted[0].rows as Array<{ revision: LogRevision }>)[0]).revision.revision,
      "rev-newer"
    );

    // Stale refresh resolves later -> ignored.
    logDeferreds[0].deferred.resolve({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-stale", description: "Stale" })],
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(posted.length, 1, "stale refresh must not overwrite newer graphData");

    // Rapid inspectFiles calls: first must be aborted and ignored.
    const inspect1 = provider.handleMessage({ type: "inspectFiles", revision: "rev-1" });
    const inspect2 = provider.handleMessage({ type: "inspectFiles", revision: "rev-2" });
    assert.equal(showDeferreds.length, 2);
    assert.equal(showDeferreds[0].signal?.aborted, true, "prior inspectFiles must be aborted");
    assert.equal(showDeferreds[1].signal?.aborted, false);

    showDeferreds[1].deferred.resolve({
      from: "rev-1",
      to: "rev-2",
      files: [{ path: "newer.ts", change: "added", binary: false }],
    } as unknown as ShowData);
    await inspect2;

    showDeferreds[0].deferred.resolve({
      from: "rev-0",
      to: "rev-1",
      files: [{ path: "stale.ts", change: "modified", binary: false }],
    } as unknown as ShowData);
    await inspect1;

    const fileMsgs = posted.filter((m) => m.type === "revisionFiles");
    assert.equal(fileMsgs.length, 1);
    assert.equal(fileMsgs[0].status, "ready");
    assert.equal(fileMsgs[0].revision, "rev-2");

    // Start new refresh and inspectFiles, then dispose -> both signals must abort.
    const refresh3 = provider.refresh();
    const inspect3 = provider.handleMessage({ type: "inspectFiles", revision: "rev-3" });
    assert.equal(logDeferreds.length, 3);
    assert.equal(showDeferreds.length, 3);

    provider.dispose();
    assert.equal(logDeferreds[2].signal?.aborted, true, "dispose must abort active refresh");
    assert.equal(showDeferreds[2].signal?.aborted, true, "dispose must abort active inspectFiles");

    logDeferreds[2].deferred.reject(new Error("after dispose"));
    showDeferreds[2].deferred.reject(new Error("after dispose"));
    await Promise.all([refresh3, inspect3]);
    assert.equal(posted.length, 2, "disposed provider must not post messages");
  });
});

test("CommitGraphViewProvider propagates ord show failures via revisionFiles error payload", async () => {
  const posted: Array<Record<string, unknown>> = [];
  const trustedRef = { value: true };
  const vscodeStub = createVscodeStub(trustedRef);
  let showError: Error = new Error("placeholder");

  const fakeClient = {
    log: async (): Promise<LogData> => ({
      schema: "pqvcs/log/v1",
      mode: "revisions",
      revisions: [makeRev({ revision: "rev-err" })],
    }),
    show: async (): Promise<ShowData> => {
      throw showError;
    },
  } as unknown as OrdClient;

  await withMockedVscode(vscodeStub, async () => {
    const { CommitGraphViewProvider } =
      require("../src/commitGraphProvider") as typeof CommitGraphProviderModule;
    const { OrdClientError: MockedOrdClientError } =
      require("../src/ordClient") as typeof import("../src/ordClient");
    showError = new MockedOrdClientError(
      "show",
      "lock_timeout",
      "could not acquire repo lock",
      "wait for running ord process"
    );
    const provider = new CommitGraphViewProvider(
      vscodeStub,
      vscodeStub.Uri.file("/ext"),
      () => fakeClient,
      () => "/workspace/repoA"
    );

    const mockView = createMockWebviewView(posted);
    provider.resolveWebviewView(mockView.view);
    await new Promise((r) => setTimeout(r, 10));

    await provider.handleMessage({ type: "inspectFiles", revision: "rev-err" });
    const errPayload1 = posted[posted.length - 1];
    assert.equal(errPayload1.type, "revisionFiles");
    assert.equal(errPayload1.status, "error");
    assert.equal(errPayload1.revision, "rev-err");
    assert.equal(
      errPayload1.errorMessage,
      "ord show [lock_timeout]: could not acquire repo lock (Hint: wait for running ord process)"
    );
    assert.equal(errPayload1.files, undefined);

    showError = new Error("unexpected failure");
    await provider.handleMessage({ type: "inspectFiles", revision: "rev-err" });
    const errPayload2 = posted[posted.length - 1];
    assert.equal(errPayload2.type, "revisionFiles");
    assert.equal(errPayload2.status, "error");
    assert.equal(errPayload2.errorMessage, "unexpected failure");

    provider.dispose();
  });
});

test("OrdClient.show forwards CallJsonOptions signal and stays backward compatible", async () => {
  const client = new OrdClient({ executablePath: "ord", repoDir: "/tmp/repo" });
  const calls: Array<{ args: string[]; options?: { signal?: AbortSignal; timeoutMs?: number } }> = [];
  const originalCallJson = client.callJson.bind(client);

  // Backward-compatible calls without CallJsonOptions.
  client.callJson = (async <T>(
    args: string[],
    options?: { signal?: AbortSignal; timeoutMs?: number }
  ): Promise<T> => {
    calls.push({ args, options });
    return { from: "r0", to: "r1", files: [] } as unknown as T;
  }) as typeof client.callJson;

  await client.show("rev1");
  await client.show("rev1", { stat: true });
  const ac = new AbortController();
  await client.show("rev1", { stat: true }, { signal: ac.signal, timeoutMs: 2500 });
  await client.show("rev2", { stat: false, signal: ac.signal });

  assert.deepEqual(calls[0], { args: ["show", "--", "rev1"], options: undefined });
  assert.deepEqual(calls[1], { args: ["show", "--stat", "--", "rev1"], options: undefined });
  assert.deepEqual(calls[2], {
    args: ["show", "--stat", "--", "rev1"],
    options: { signal: ac.signal, timeoutMs: 2500 },
  });
  assert.deepEqual(calls[3], {
    args: ["show", "--", "rev2"],
    options: { signal: ac.signal, timeoutMs: undefined },
  });

  // Real callJson immediately rejects with cancelled OrdClientError when signal is already aborted.
  client.callJson = originalCallJson;
  ac.abort();
  await assert.rejects(
    () => client.show("rev1", { stat: true }, { signal: ac.signal }),
    (err: unknown) => err instanceof OrdClientError && err.kind === "cancelled"
  );
});
