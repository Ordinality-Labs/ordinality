import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import {
  createMockUriApi,
  MockEventEmitter,
  MockRelativePattern,
  MockThemeIcon,
  MockTreeItem,
  TreeItemCollapsibleState,
  withMockedVscode,
  type MockUri,
} from "./vscodeTestHelpers";
import { createMockOrdScript } from "./scmWorkflowsHarness";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const REPO_ROOT = path.resolve(EXTENSION_DIR, "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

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
  const executedCommands: Array<{ command: string; args: unknown[] }> = [];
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
  const infoPrompts: Array<{ msg: string; actions: unknown[] }> = [];
  const errorMessages: string[] = [];
  const folderListeners: Array<(e: { added: unknown[]; removed: unknown[] }) => void> = [];
  let nextWarningResponse: string | undefined;
  const nextInfoResponses: Array<string | undefined> = [];
  const nextInputResponses: Array<string | undefined> = [];
  const nextQuickPickResponses: Array<QuickPickSelector | unknown> = [];

  const vscodeMock = {
    EventEmitter: MockEventEmitter,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    ThemeIcon: MockThemeIcon,
    RelativePattern: MockRelativePattern,
    Uri: createMockUriApi(),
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
      showInformationMessage: (msg: string, ...actions: unknown[]) => {
        infoMessages.push(msg);
        infoPrompts.push({ msg, actions });
        return Promise.resolve(nextInfoResponses.shift());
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
      executeCommand: (command: string, ...args: unknown[]) => {
        executedCommands.push({ command, args });
        return Promise.resolve(undefined);
      },
    },
  };

  return {
    vscodeMock,
    registeredCommands,
    executedCommands,
    contentProviders,
    sourceControls,
    warningPrompts,
    infoMessages,
    infoPrompts,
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
    queueInfoResponses(...vals: Array<string | undefined>) {
      nextInfoResponses.push(...vals);
    },
    queueInputs(...vals: Array<string | undefined>) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals: QuickPickSelector[]) {
      nextQuickPickResponses.push(...vals);
    },
  };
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

    await withMockedVscode(harness.vscodeMock, async ({ ext: { activate } }) => {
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
      harness.queueQuickPicks((items) => items.find((i) => i.custom === true));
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

    await withMockedVscode(harness.vscodeMock, async ({ ext: { activate }, providers }) => {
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

      // 5. Multi-root toast action scoping: Undo, Redo, and Show Conflicts dispatch with owning repoRoot
      harness.executedCommands.length = 0;
      harness.infoPrompts.length = 0;

      // Save in repoB while repoA is first folder -> clicking Undo dispatches ordinality.undo(repoB)
      fs.writeFileSync(path.join(repoB, "b1.txt"), "toast-save-edit\n");
      const saveCmd = harness.registeredCommands.get("ordinality.save");
      assert.ok(saveCmd);
      harness.queueInputs("toast save in repoB");
      harness.queueInfoResponses("Undo");
      await saveCmd(repoB);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(harness.infoPrompts[0]?.actions, ["Undo"]);
      assert.deepEqual(harness.executedCommands[0], {
        command: "ordinality.undo",
        args: [repoB],
      });

      // Undo in repoB -> toast offers Redo; clicking Redo dispatches ordinality.redo(repoB)
      harness.setNextWarningResponse("Execute Undo");
      harness.queueInfoResponses("Redo");
      await undoCmd(repoB);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(harness.infoPrompts[1]?.actions, ["Redo"]);
      assert.deepEqual(harness.executedCommands[1], {
        command: "ordinality.redo",
        args: [repoB],
      });

      // Redo in repoB -> toast offers Undo; dismissing (undefined) is a safe no-op
      harness.setNextWarningResponse("Execute Redo");
      harness.queueInfoResponses(undefined);
      await redoCmd(repoB);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(harness.infoPrompts[2]?.actions, ["Undo"]);
      assert.equal(harness.executedCommands.length, 2);

      // Trigger a rebase with conflicts in repoB -> toast offers Undo + Show Conflicts
      runOrd(repoB, ["branch", "create", "conflict-left"]);
      runOrd(repoB, ["switch", "conflict-left", "--non-interactive"]);
      fs.writeFileSync(path.join(repoB, "b1.txt"), "conflict-left-v2\n");
      runOrd(repoB, ["save", "-m", "conflict left v2", "--non-interactive"]);

      const logB2 = JSON.parse(runOrd(repoB, ["--json", "log", "--all", "-n", "20"])) as {
        data: { revisions: Array<{ description: string; revision: string }> };
      };
      const toastBase = logB2.data.revisions.find((r) =>
        r.description.includes("toast save in repoB")
      );
      assert.ok(toastBase);
      runOrd(repoB, ["switch", "--detach", toastBase.revision, "--non-interactive"]);
      runOrd(repoB, ["branch", "create", "conflict-right"]);
      runOrd(repoB, ["switch", "conflict-right", "--non-interactive"]);
      fs.writeFileSync(path.join(repoB, "b1.txt"), "conflict-right-v2\n");
      runOrd(repoB, ["save", "-m", "conflict right v2", "--non-interactive"]);

      const rebaseCmd = harness.registeredCommands.get("ordinality.rebase");
      assert.ok(rebaseCmd);
      harness.queueQuickPicks(
        (items) => items.find((i) => i.custom === true),
        (items) => items.find((i) => i.custom === true)
      );
      harness.queueInputs("conflict-right", "conflict-left");
      harness.setNextWarningResponse("Execute Rebase");
      harness.queueInfoResponses("Show Conflicts");
      await rebaseCmd(repoB);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(harness.infoPrompts[3]?.actions, ["Undo", "Show Conflicts"]);
      assert.deepEqual(harness.executedCommands[2], {
        command: "ordinality.resolveConflict",
        args: [undefined, undefined, repoB],
      });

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
    await fs.promises.rm(base, { recursive: true, force: true, maxRetries: 3 });
  }
});

test("multi-root toast actions scope Undo, Redo, and Show Conflicts to the originating repository", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-multiroot-toasts-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "save -m beta save --non-interactive": {
      command: "save",
      data: {
        schema: "pqvcs/save/v1",
        dry_run: false,
        op_id: "op_b_save",
        change_id: "chg_beta1234",
        revision: "rev_beta1234",
        working_copy: "chg_beta1234",
        description: "beta save",
        summary: { added: 0, modified: 1, deleted: 0 },
        added: [],
        modified: ["b.txt"],
        deleted: [],
      },
    },
    "undo --dry-run": {
      command: "undo",
      data: {
        schema: "pqvcs/undo/v1",
        mode: "op",
        dry_run: true,
        target_op_id: "op_b_save",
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
        op_id: "op_b_undo",
        target_op_id: "op_b_save",
        target_op_type: "save",
      },
    },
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
        carried_edits: false,
        conflicts: ["b.txt"],
      },
    },
    "switch --non-interactive -- feat": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "attached", branch: "feat" },
        created_branch: false,
        revision: "rev_feat_1234",
        change_id: "chg_feat_1234",
        op_id: "op_b_sw",
        carried_edits: false,
        conflicts: ["b.txt"],
      },
    },
    "resolve --list": {
      command: "resolve",
      data: {
        schema: "pqvcs/resolve/v1",
        mode: "list",
        revision: "rev_feat_1234",
        is_working_copy: true,
        conflicts: [{ path: "b.txt", kind: "text", modified: false }],
      },
    },
  });

  try {
    const harness = createMultiRootVscodeMock({
      folders: [repoA, repoB],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext: { activate } }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      activate(context as unknown as vscode.ExtensionContext);

      const flushMicrotasks = () => new Promise((r) => setTimeout(r, 10));

      // 1. Save in repoB while repoA is active -> clicking Undo passes repoB
      const saveCmd = harness.registeredCommands.get("ordinality.save");
      assert.ok(saveCmd);
      harness.queueInputs("beta save");
      harness.queueInfoResponses("Undo");
      await saveCmd(repoB);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[0].actions, ["Undo"]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.undo",
        args: [repoB],
      });

      // 2. Undo in repoB -> clicking Redo passes repoB
      const undoCmd = harness.registeredCommands.get("ordinality.undo");
      assert.ok(undoCmd);
      harness.setNextWarningResponse("Execute Undo");
      harness.queueInfoResponses("Redo");
      await undoCmd(repoB);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[1].actions, ["Redo"]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.redo",
        args: [repoB],
      });

      // 3. Switch in repoB with conflict -> clicking Show Conflicts passes [undefined, undefined, repoB]
      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      assert.ok(switchCmd);
      harness.queueQuickPicks((items) => items.find((i) => i.label === "feat"));
      harness.setNextWarningResponse("Switch");
      harness.queueInfoResponses("Show Conflicts");
      await switchCmd(repoB);
      await flushMicrotasks();
      assert.deepEqual(harness.infoPrompts[2].actions, [
        "Undo",
        "Show Conflicts",
      ]);
      assert.deepEqual(harness.executedCommands.at(-1), {
        command: "ordinality.resolveConflict",
        args: [undefined, undefined, repoB],
      });

      // 4. Invoking resolveConflict(undefined, undefined, repoB) directly opens conflict picker for repoB without a repo picker
      const resolveCmd = harness.registeredCommands.get(
        "ordinality.resolveConflict"
      );
      assert.ok(resolveCmd);
      let firstPickLabels: unknown[] = [];
      harness.queueQuickPicks((items) => {
        firstPickLabels = items.map((i) => i.label);
        return undefined; // cancel after inspecting file picker
      });
      await resolveCmd(undefined, undefined, repoB);
      assert.deepEqual(firstPickLabels, ["b.txt"]);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
