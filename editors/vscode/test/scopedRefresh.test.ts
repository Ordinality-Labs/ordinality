import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { createMockOrdScript } from "./scmWorkflowsHarness";
import {
  createMockUriApi,
  MockEventEmitter,
  MockRelativePattern,
  MockThemeIcon,
  MockTreeItem,
  TreeItemCollapsibleState,
  waitFor,
  withMockedVscode,
  type MockUri,
} from "./vscodeTestHelpers";

interface MockWatcher {
  pattern: unknown;
  disposed: boolean;
  onDidChange: (listener: (uri: MockUri) => void) => { dispose: () => void };
  onDidCreate: (listener: (uri: MockUri) => void) => { dispose: () => void };
  onDidDelete: (listener: (uri: MockUri) => void) => { dispose: () => void };
  emitChange: (uri: MockUri) => void;
  emitCreate: (uri: MockUri) => void;
  dispose: () => void;
}

interface MockSourceControl {
  id: string;
  label: string;
  rootUri: MockUri;
  inputBox: { value: string; placeholder: string };
  count: number;
  disposed: boolean;
  createResourceGroup: (gid: string, glabel: string) => unknown;
  dispose: () => void;
}

type CommandHandler = (...args: unknown[]) => unknown;
type QuickPickSelector = (items: Array<Record<string, unknown>>) => unknown;

function createScopedRefreshHarness({
  folders,
  executablePath,
  textDocuments = [],
}: {
  folders: string[];
  executablePath: string;
  textDocuments?: Array<{ uri: Partial<MockUri> }>;
}) {
  const registeredCommands = new Map<string, CommandHandler>();
  const contentProviders = new Map<
    string,
    { onDidChange: (listener: (uri: unknown) => void) => { dispose: () => void } }
  >();
  const treeProviders = new Map<
    string,
    {
      onDidChangeTreeData: (listener: () => void) => { dispose: () => void };
      getChildren: (element?: unknown) => Promise<unknown[]>;
    }
  >();
  const watchers: MockWatcher[] = [];
  const sourceControls: MockSourceControl[] = [];
  const activeEditorListeners: Array<
    (editor: { document: { uri: Partial<MockUri> } } | undefined) => void
  > = [];
  const nextQuickPickResponses: Array<QuickPickSelector | unknown> = [];

  const workspaceFolders = folders.map((f) => ({
    name: path.basename(f),
    uri: { scheme: "file", fsPath: f, path: f, query: "" },
  }));

  const vscodeMock = {
    EventEmitter: MockEventEmitter,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    ThemeIcon: MockThemeIcon,
    RelativePattern: MockRelativePattern,
    Uri: createMockUriApi(),
    scm: {
      createSourceControl: (
        id: string,
        label: string,
        rootUri: MockUri
      ): MockSourceControl => {
        const sc: MockSourceControl = {
          id,
          label,
          rootUri,
          inputBox: { value: "", placeholder: "" },
          count: 0,
          disposed: false,
          createResourceGroup: (gid: string, glabel: string) => ({
            id: gid,
            label: glabel,
            resourceStates: [],
            hideWhenEmpty: false,
            dispose() {},
          }),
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
      workspaceFolders,
      textDocuments,
      getConfiguration: () => ({
        get: (key: string, defaultValue?: unknown) =>
          key === "lockTimeout" ? "5s" : defaultValue,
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
        provider: { onDidChange: (listener: (uri: unknown) => void) => { dispose: () => void } }
      ) => {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher: (pattern: unknown) => {
        const onChange = new MockEventEmitter<MockUri>();
        const onCreate = new MockEventEmitter<MockUri>();
        const onDelete = new MockEventEmitter<MockUri>();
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
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined as
        | { document: { uri: Partial<MockUri> } }
        | undefined,
      onDidChangeActiveTextEditor: (
        listener: (
          editor: { document: { uri: Partial<MockUri> } } | undefined
        ) => void
      ) => {
        activeEditorListeners.push(listener);
        return { dispose() {} };
      },
      registerTreeDataProvider: (
        id: string,
        provider: {
          onDidChangeTreeData: (listener: () => void) => { dispose: () => void };
          getChildren: (element?: unknown) => Promise<unknown[]>;
        }
      ) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showWarningMessage: () => Promise.resolve(undefined),
      showErrorMessage: () => Promise.resolve(undefined),
      showInformationMessage: () => Promise.resolve(undefined),
      showQuickPick: (items: Array<Record<string, unknown>>) => {
        const selector = nextQuickPickResponses.shift();
        if (typeof selector === "function") {
          return Promise.resolve((selector as QuickPickSelector)(items));
        }
        return Promise.resolve(selector ?? items[0]);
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
    treeProviders,
    watchers,
    sourceControls,
    setActiveTextEditor(uri?: Partial<MockUri>) {
      const editor = uri ? { document: { uri } } : undefined;
      vscodeMock.window.activeTextEditor = editor;
      for (const listener of [...activeEditorListeners]) {
        listener(editor);
      }
    },
    queueQuickPicks(...vals: Array<QuickPickSelector | unknown>) {
      nextQuickPickResponses.push(...vals);
    },
  };
}

function readLoggedCommands(logFile: string): string[][] {
  if (!fs.existsSync(logFile)) {
    return [];
  }
  const content = fs.readFileSync(logFile, "utf8").trim();
  if (!content) {
    return [];
  }
  return content
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as string[]);
}

test("scoped refresh routing registers one watcher per managed repo and scopes file saves to working-copy views", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-scoped-refresh-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  const plainDir = path.join(base, "plain");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  fs.mkdirSync(plainDir, { recursive: true });

  const logFile = path.join(base, "ord.log");
  const mockOrd = createMockOrdScript(base, logFile, {
    status: {
      data: {
        working_copy: "chg1111111111",
        working_copy_prefix: "chg11111",
        parent_prefix: "par11111",
        changes: [{ path: "src/app.ts", kind: "modified" }],
        conflicts: [],
        warnings: [],
      },
    },
    verify: {
      data: {
        ok: true,
        operations: 7,
        objects: 21,
        signers: [
          {
            key_id: "ed25519:aaaa1111bbbb2222",
            kind: "ed25519",
            trusted: true,
            label: "dev",
          },
        ],
        warnings: [],
      },
    },
    save: {
      data: {
        change_id: "chg2222222222",
        revision: "rev2222222222",
        description: "saved change",
        summary: { added: 0, modified: 1, deleted: 0 },
      },
    },
  });

  const revRepoAUri = {
    scheme: "ordinality-rev",
    path: "/src/app.ts",
    query: `rev=@-&repo=${encodeURIComponent(repoA)}`,
  };
  const revRepoBUri = {
    scheme: "ordinality-rev",
    path: "/src/other.ts",
    query: `rev=@-&repo=${encodeURIComponent(repoB)}`,
  };
  const blameRepoAUri = {
    scheme: "ordinality-blame",
    path: "/src/app.ts",
    query: `repo=${encodeURIComponent(repoA)}`,
  };
  const unscopedRevUri = {
    scheme: "ordinality-rev",
    path: "/unscoped.ts",
    query: "rev=@-",
  };

  try {
    const harness = createScopedRefreshHarness({
      folders: [repoA, plainDir, repoB],
      executablePath: mockOrd,
      textDocuments: [
        { uri: revRepoAUri },
        { uri: revRepoBUri },
        { uri: blameRepoAUri },
        { uri: unscopedRevUri },
      ],
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      // One **/* FileSystemWatcher per managed .ord repo, plus targeted .ord discovery watcher for plainDir
      const scmWatchers = harness.watchers.filter((w) => (w.pattern as { pattern?: string })?.pattern === "**/*");
      const discoveryWatchers = harness.watchers.filter((w) => (w.pattern as { pattern?: string })?.pattern === ".ord");
      assert.equal(scmWatchers.length, 2);
      assert.equal(discoveryWatchers.length, 1);
      assert.equal(harness.sourceControls.length, 2);
      for (const w of harness.watchers) {
        assert.notEqual(typeof w.pattern, "string", "must not register a global string '**/*' watcher");
      }
      assert.deepEqual(scmWatchers.map((w) => (w.pattern as { base: string }).base), [repoA, repoB]);
      assert.deepEqual(discoveryWatchers.map((w) => (w.pattern as { base: string }).base), [plainDir]);

      // Let initial SCM refresh settle and clear logged invocations
      await waitFor(
        () => harness.sourceControls.every((sc) => sc.count === 1),
        5000,
        20,
        "initial SCM refresh"
      );

      const statusProvider = harness.treeProviders.get("ordinality.status");
      const conflictsProvider = harness.treeProviders.get("ordinality.conflicts");
      const logProvider = harness.treeProviders.get("ordinality.log");
      const evologProvider = harness.treeProviders.get("ordinality.evolog");
      const opLogProvider = harness.treeProviders.get("ordinality.oplog");
      const agentsProvider = harness.treeProviders.get("ordinality.agents");
      const proofProvider = harness.treeProviders.get("ordinality.proof");
      const revContentProvider = harness.contentProviders.get("ordinality-rev");
      assert.ok(
        statusProvider &&
          conflictsProvider &&
          logProvider &&
          evologProvider &&
          opLogProvider &&
          agentsProvider &&
          proofProvider &&
          revContentProvider
      );

      // Prime ProofTreeProvider cache for repoA via getChildren()
      const initialProofItems = await proofProvider.getChildren();
      assert.ok(initialProofItems.length >= 1);

      const refreshCounts = {
        status: 0,
        conflicts: 0,
        log: 0,
        evolog: 0,
        oplog: 0,
        agents: 0,
        proof: 0,
      };
      statusProvider.onDidChangeTreeData(() => {
        refreshCounts.status += 1;
      });
      conflictsProvider.onDidChangeTreeData(() => {
        refreshCounts.conflicts += 1;
      });
      logProvider.onDidChangeTreeData(() => {
        refreshCounts.log += 1;
      });
      evologProvider.onDidChangeTreeData(() => {
        refreshCounts.evolog += 1;
      });
      opLogProvider.onDidChangeTreeData(() => {
        refreshCounts.oplog += 1;
      });
      agentsProvider.onDidChangeTreeData(() => {
        refreshCounts.agents += 1;
      });
      proofProvider.onDidChangeTreeData(() => {
        refreshCounts.proof += 1;
      });

      const changedContentUris: unknown[] = [];
      revContentProvider.onDidChange((uri) => changedContentUris.push(uri));

      // Clear log file before simulated file save in repoA
      fs.writeFileSync(logFile, "");

      // Simulate file save in repoA via its per-repository watcher
      harness.watchers[0].emitChange(
        harness.vscodeMock.Uri.file(path.join(repoA, "src", "app.ts"))
      );
      await waitFor(
        () => refreshCounts.status >= 1 && refreshCounts.conflicts >= 1,
        5000,
        20,
        "debounced working-copy refresh after file save"
      );

      // Working-copy views + matching repoA virtual documents updated once
      assert.equal(refreshCounts.status, 1);
      assert.equal(refreshCounts.conflicts, 1);
      assert.deepEqual(changedContentUris, [revRepoAUri, blameRepoAUri]);

      // History views and Proof view untouched
      assert.equal(refreshCounts.log, 0);
      assert.equal(refreshCounts.evolog, 0);
      assert.equal(refreshCounts.oplog, 0);
      assert.equal(refreshCounts.agents, 0);
      assert.equal(refreshCounts.proof, 0);

      // SCM provider for repoA updated its count from status
      assert.equal(harness.sourceControls[0].count, 1);

      // Only `ord status` was spawned on save; zero verify/log/evolog/op/agent subprocesses
      const saveCmds = readLoggedCommands(logFile);
      assert.equal(saveCmds.length, 1);
      assert.ok(saveCmds[0].includes("status"));
      for (const args of saveCmds) {
        assert.ok(!args.includes("verify"), "save must not spawn ord verify");
        assert.ok(!args.includes("log"), "save must not spawn ord log");
        assert.ok(!args.includes("evolog"), "save must not spawn ord evolog");
        assert.ok(!args.includes("op"), "save must not spawn ord op log");
        assert.ok(!args.includes("agent"), "save must not spawn ord agent list");
      }

      // Proof cache for repoA must still be intact (no verify subprocess on getChildren)
      fs.writeFileSync(logFile, "");
      await proofProvider.getChildren();
      assert.equal(
        readLoggedCommands(logFile).length,
        0,
        "file save must not clear ProofTreeProvider cache"
      );

      // Mutating command (ordinality.save) refreshes working-copy and history views
      // and marks repoA's cached proof stale without spawning ord verify
      fs.writeFileSync(logFile, "");
      changedContentUris.length = 0;
      harness.sourceControls[0].inputBox.value = "saved change";
      const saveCommand = harness.registeredCommands.get("ordinality.save");
      assert.ok(saveCommand);
      await saveCommand(repoA);

      assert.equal(refreshCounts.status, 2);
      assert.equal(refreshCounts.conflicts, 2);
      assert.equal(refreshCounts.log, 1);
      assert.equal(refreshCounts.evolog, 1);
      assert.equal(refreshCounts.oplog, 1);
      assert.equal(refreshCounts.agents, 1);
      assert.equal(refreshCounts.proof, 1);
      assert.deepEqual(changedContentUris, [revRepoAUri, blameRepoAUri]);
      for (const args of readLoggedCommands(logFile)) {
        assert.ok(!args.includes("verify"), "ordinality.save must not spawn ord verify");
      }

      // Rendering a stale proof entry must not call client.verify() and must expose re-verify action
      fs.writeFileSync(logFile, "");
      const staleAfterSave = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
        iconPath?: { id?: string };
        command?: { command: string };
      }>;
      assert.equal(
        readLoggedCommands(logFile).length,
        0,
        "getChildren on stale proof cache must not spawn ord verify"
      );
      assert.match(staleAfterSave[0].label, /STALE/i);
      assert.equal(staleAfterSave[0].iconPath?.id, "warning");
      assert.equal(staleAfterSave[0].command?.command, "ordinality.verifyRepo");
      assert.ok(
        staleAfterSave.some((item) => item.command?.command === "ordinality.verifyRepo"),
        "stale proof view must include a clickable ordinality.verifyRepo command"
      );

      // Re-running ordinality.verifyRepo clears stale state and restores PASS
      const verifyCommand = harness.registeredCommands.get("ordinality.verifyRepo");
      assert.ok(verifyCommand);
      harness.queueQuickPicks(
        (items: Array<Record<string, unknown>>) =>
          items.find((i) => i.root === repoA)
      );
      await verifyCommand();
      assert.equal(refreshCounts.proof, 2);
      const freshAfterVerify = (await proofProvider.getChildren()) as Array<{
        label: string;
      }>;
      assert.equal(freshAfterVerify[0].label, "Offline Verification: PASS");

      // Explicit manual refresh (ordinality.refresh) refreshes all virtual docs + working-copy + history
      // and marks cached proof stale without spawning ord verify
      fs.writeFileSync(logFile, "");
      changedContentUris.length = 0;
      const refreshCommand = harness.registeredCommands.get("ordinality.refresh");
      assert.ok(refreshCommand);
      refreshCommand();

      assert.equal(refreshCounts.status, 3);
      assert.equal(refreshCounts.conflicts, 3);
      assert.equal(refreshCounts.log, 2);
      assert.equal(refreshCounts.evolog, 2);
      assert.equal(refreshCounts.oplog, 2);
      assert.equal(refreshCounts.agents, 2);
      assert.equal(refreshCounts.proof, 3);
      assert.deepEqual(changedContentUris, [
        revRepoAUri,
        revRepoBUri,
        blameRepoAUri,
        unscopedRevUri,
      ]);
      for (const args of readLoggedCommands(logFile)) {
        assert.ok(!args.includes("verify"), "ordinality.refresh must not spawn ord verify");
      }

      // Calling ordinality.refresh again while already stale must not fire duplicate proof refresh events
      refreshCommand();
      assert.equal(refreshCounts.proof, 3);

      // Re-verify before testing .ord/oplog watcher invalidation
      harness.queueQuickPicks(
        (items: Array<Record<string, unknown>>) =>
          items.find((i) => i.root === repoA)
      );
      await verifyCommand();
      assert.equal(refreshCounts.proof, 4);

      // Targeted .ord/oplog mutation refreshes history & agent views and marks proof cache stale without spawning ord verify
      fs.writeFileSync(logFile, "");
      changedContentUris.length = 0;
      harness.watchers[0].emitChange(
        harness.vscodeMock.Uri.file(path.join(repoA, ".ord", "oplog"))
      );
      await waitFor(
        () => refreshCounts.status >= 5 && refreshCounts.proof >= 5,
        5000,
        20,
        "debounced refresh after .ord/oplog mutation"
      );
      assert.equal(refreshCounts.status, 5);
      assert.equal(refreshCounts.conflicts, 5);
      assert.equal(refreshCounts.log, 4);
      assert.equal(refreshCounts.evolog, 4);
      assert.equal(refreshCounts.oplog, 4);
      assert.equal(refreshCounts.agents, 4);
      assert.equal(refreshCounts.proof, 5);
      assert.deepEqual(changedContentUris, [revRepoAUri, blameRepoAUri]);
      for (const args of readLoggedCommands(logFile)) {
        assert.ok(!args.includes("verify"), ".ord/oplog change must not spawn ord verify");
      }

      // Re-verify before testing .ord/runs watcher invalidation
      harness.queueQuickPicks(
        (items: Array<Record<string, unknown>>) =>
          items.find((i) => i.root === repoA)
      );
      await verifyCommand();
      assert.equal(refreshCounts.proof, 6);

      // Targeted .ord/runs/<run_id>/active change refreshes history & agent views and marks proof cache stale without spawning ord verify
      fs.writeFileSync(logFile, "");
      harness.watchers[0].emitCreate(
        harness.vscodeMock.Uri.file(
          path.join(repoA, ".ord", "runs", "run123", "active")
        )
      );
      await waitFor(
        () => refreshCounts.status >= 6 && refreshCounts.proof >= 7,
        5000,
        20,
        "debounced refresh after .ord/runs mutation"
      );
      assert.equal(refreshCounts.status, 6);
      assert.equal(refreshCounts.conflicts, 6);
      assert.equal(refreshCounts.log, 5);
      assert.equal(refreshCounts.evolog, 5);
      assert.equal(refreshCounts.oplog, 5);
      assert.equal(refreshCounts.agents, 5);
      assert.equal(refreshCounts.proof, 7);
      for (const args of readLoggedCommands(logFile)) {
        assert.ok(!args.includes("verify"), ".ord/runs change must not spawn ord verify");
      }

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.verifyRepo runs verify once and switching active editors preserves per-repo ProofTreeProvider cache", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-proof-cache-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });

  const logFile = path.join(base, "ord.log");
  const scriptPath = path.join(base, "mock-ord-verify.mjs");
  const code = `#!/usr/bin/env node
import * as fs from "node:fs";
import * as path from "node:path";
const args = process.argv.slice(2);
const cIdx = args.indexOf("-C");
const repoDir = cIdx >= 0 ? args[cIdx + 1] : process.cwd();
fs.appendFileSync(${JSON.stringify(logFile)}, JSON.stringify({ repoDir, args }) + "\\n");
const jsonIdx = args.indexOf("--json");
const cmdArgs = jsonIdx >= 0 ? args.slice(jsonIdx + 1) : args;
const cmd = cmdArgs[0];
if (cmd === "status") {
  process.stdout.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "status",
    ok: true,
    data: {
      working_copy: "chg00000000",
      working_copy_prefix: "chg00000",
      parent_prefix: "par00000",
      changes: [],
      conflicts: [],
      warnings: []
    }
  }) + "\\n");
  process.exit(0);
}
if (cmd === "verify") {
  const isRepoA = path.basename(repoDir) === "repo-a";
  process.stdout.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "verify",
    ok: true,
    data: {
      ok: true,
      operations: isRepoA ? 11 : 22,
      objects: isRepoA ? 33 : 44,
      signers: [{
        key_id: isRepoA ? "ed25519:repoakey000001" : "ed25519:repobkey000002",
        kind: "ed25519",
        trusted: true,
        label: isRepoA ? "signer-a" : "signer-b"
      }],
      warnings: []
    }
  }) + "\\n");
  process.exit(0);
}
process.exit(1);
`;
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  if (process.platform !== "win32") { fs.chmodSync(scriptPath, 0o755); }

  const readVerifyCalls = (): Array<{ repoDir: string; args: string[] }> => {
    if (!fs.existsSync(logFile)) {
      return [];
    }
    return fs
      .readFileSync(logFile, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as { repoDir: string; args: string[] })
      .filter((entry) => entry.args.includes("verify"));
  };

  try {
    const harness = createScopedRefreshHarness({
      folders: [repoA, repoB],
      executablePath: scriptPath,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const proofProvider = harness.treeProviders.get("ordinality.proof");
      const verifyCmd = harness.registeredCommands.get("ordinality.verifyRepo");
      assert.ok(proofProvider);
      assert.ok(verifyCmd);

      let proofChangeEvents = 0;
      proofProvider.onDidChangeTreeData(() => {
        proofChangeEvents += 1;
      });

      // 1. Run ordinality.verifyRepo targeting repoA
      harness.setActiveTextEditor(
        harness.vscodeMock.Uri.file(path.join(repoA, "a.ts"))
      );
      harness.queueQuickPicks(
        (items: Array<Record<string, unknown>>) =>
          items.find((i) => i.root === repoA)
      );
      await verifyCmd();

      assert.equal(readVerifyCalls().length, 1, "verifyRepo must call verify once");
      assert.equal(proofChangeEvents, 1);

      // Rendering the Proof view must use the cached VerifyData without calling verify again
      const itemsA = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
      }>;
      assert.equal(
        readVerifyCalls().length,
        1,
        "ProofTreeProvider.getChildren must not call client.verify() a second time"
      );
      assert.equal(itemsA[0].description, "11 ops · 33 objects");

      // 2. Switch active editor to repoB -> populates repoB's cache on demand
      harness.setActiveTextEditor(
        harness.vscodeMock.Uri.file(path.join(repoB, "b.ts"))
      );
      const itemsB = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
      }>;
      assert.equal(
        readVerifyCalls().length,
        2,
        "switching to uncached repoB runs verify once for repoB"
      );
      assert.equal(itemsB[0].description, "22 ops · 44 objects");

      // 3. Switch back to repoA -> preserves cached VerifyData for repoA without re-running verify
      harness.setActiveTextEditor(
        harness.vscodeMock.Uri.file(path.join(repoA, "a.ts"))
      );
      const itemsAAgain = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
      }>;
      assert.equal(
        readVerifyCalls().length,
        2,
        "switching back to repoA must reuse cached VerifyData"
      );
      assert.equal(itemsAAgain[0].description, "11 ops · 33 objects");

      // 4. Switch back to repoB -> preserves cached VerifyData for repoB without re-running verify
      harness.setActiveTextEditor(
        harness.vscodeMock.Uri.file(path.join(repoB, "b.ts"))
      );
      const itemsBAgain = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
      }>;
      assert.equal(
        readVerifyCalls().length,
        2,
        "switching back to repoB must reuse cached VerifyData"
      );
      assert.equal(itemsBAgain[0].description, "22 ops · 44 objects");

      // 5. Mutating repoA (.ord/oplog) marks only repoA stale while repoB remains fresh
      const proofEventsBeforeOplogChange = proofChangeEvents;
      harness.watchers[0].emitChange(
        harness.vscodeMock.Uri.file(path.join(repoA, ".ord", "oplog"))
      );
      await waitFor(
        () => proofChangeEvents > proofEventsBeforeOplogChange,
        5000,
        20,
        "debounced proof staleness refresh after .ord/oplog mutation"
      );
      assert.equal(
        readVerifyCalls().length,
        2,
        "oplog mutation must not spawn ord verify"
      );

      // repoB is still active and must remain fresh PASS
      const itemsBStillFresh = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
      }>;
      assert.equal(itemsBStillFresh[0].label, "Offline Verification: PASS");
      assert.equal(itemsBStillFresh[0].description, "22 ops · 44 objects");

      // Switching back to repoA must show STALE with last known counts and zero extra verify calls
      harness.setActiveTextEditor(
        harness.vscodeMock.Uri.file(path.join(repoA, "a.ts"))
      );
      const itemsAStale = (await proofProvider.getChildren()) as Array<{
        label: string;
        description?: string;
        command?: { command: string };
      }>;
      assert.equal(readVerifyCalls().length, 2);
      assert.match(itemsAStale[0].label, /STALE/i);
      assert.equal(itemsAStale[0].description, "11 ops · 33 objects");
      assert.equal(itemsAStale[0].command?.command, "ordinality.verifyRepo");

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
