import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { formatSwitchDryRunMessage } from "../src/dialogFormatting";
import { OrdClient } from "../src/ordClient";
import type * as PrProviderModule from "../src/prProvider";
import type * as WorkspaceManagerModule from "../src/workspaceManager";
import { createMockOrdScript, createVscodeHarness } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

function readOrdCalls(logFile: string): string[][] {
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

test("WorkspaceManager.resolveTargetRepoRoot accepts RepoOwnedItem and preserves multi-root picker fallback", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-repo-owned-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });

  try {
    const harness = createVscodeHarness({ folders: [repoA, repoB] });
    await withMockedVscode(harness.vscodeMock, async () => {
      const { WorkspaceManager } = require("../src/workspaceManager") as typeof WorkspaceManagerModule;
      const manager = new WorkspaceManager(
        harness.vscodeMock as unknown as typeof vscode,
        () => undefined,
        () => {}
      );

      // RepoOwnedItem with unnormalized path resolves to normalized managed repo root without QuickPick
      const unnormalizedB = path.join(repoB, ".", "sub", "..");
      const resolvedB = await manager.resolveTargetRepoRoot({ repoRoot: unnormalizedB });
      assert.equal(resolvedB, path.resolve(repoB));
      assert.equal(harness.quickPickCalls.length, 0);

      // RepoOwnedItem with undefined repoRoot falls back to multi-root picker
      harness.queueQuickPicks((items) => items.find((i) => i.root === path.resolve(repoA)));
      const resolvedFallback = await manager.resolveTargetRepoRoot({ repoRoot: undefined });
      assert.equal(resolvedFallback, path.resolve(repoA));
      assert.equal(harness.quickPickCalls.length, 1);
      assert.equal(
        harness.quickPickCalls[0].options?.placeHolder,
        "Select Ordinality repository"
      );

      manager.dispose();
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("multi-root AgentRunTreeItem, PrTreeItem, and LogTreeItem commands target owning repo without repository picker", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-tree-ownership-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "undo --run run_b_123456 --dry-run": {
      command: "undo",
      data: { schema: "pqvcs/undo/v1", dry_run: true, noop: false, plans: [{ action: "restore", path: "src/b.ts" }] },
    },
    "undo --run run_b_123456 --yes": {
      command: "undo",
      data: { schema: "pqvcs/undo/v1", dry_run: false, op_id: "op_undo_run_b", plans: [{ action: "restore", path: "src/b.ts" }] },
    },
    "agent review --dry-run -- run_b_123456": {
      command: "agent review",
      data: { run_id: "run_b_123456", noop: true, file_count: 0, change_count: 0, files: [] },
    },
    "agent checkpoint list --run run_b_123456": {
      command: "agent checkpoint list",
      data: {
        run_id: "run_b_123456",
        checkpoints: [{ name: "cp1", op_id: "op_cp_11112222", created_at: "2026-01-01T00:00:00Z", message: "clean state" }],
      },
    },
    "agent rollback --to-start --run run_b_123456 --dry-run": {
      command: "agent rollback",
      data: { run_id: "run_b_123456", to_start: true, target_op_id: "op_start_1111", dry_run: true },
    },
    "agent rollback --to-start --run run_b_123456 --yes": {
      command: "agent rollback",
      data: { run_id: "run_b_123456", to_start: true, target_op_id: "op_start_1111", op_id: "op_rb_1111", dry_run: false },
    },
    "pr checkout 77 --dry-run": {
      command: "pr checkout",
      data: { forge: "github", repo: "org/repo-b", number: 77, dry_run: true, colocated_synced: false, warnings: [], command: ["gh", "pr", "checkout", "77"] },
    },
    "pr checkout 77": {
      command: "pr checkout",
      data: { forge: "github", repo: "org/repo-b", number: 77, dry_run: false, colocated_synced: true, warnings: [], command: ["gh", "pr", "checkout", "77"] },
    },
    "pr ready 77 --dry-run": {
      command: "pr ready",
      data: { forge: "github", repo: "org/repo-b", number: 77, draft: false, dry_run: true, command: ["gh", "pr", "ready", "77"] },
    },
    "pr ready 77": {
      command: "pr ready",
      data: { forge: "github", repo: "org/repo-b", number: 77, draft: false, dry_run: false, command: ["gh", "pr", "ready", "77"] },
    },
    "pr view 77 --no-diff --comments": {
      command: "pr view",
      data: { forge: "github", repo: "org/repo-b", number: 77, title: "Repo B PR", state: "OPEN", author: "alice", base_ref: "main", head_ref: "feat/b", head_oid: "oid77", url: "https://example/77", body: "body", draft: true, diff: null },
    },
    "show --stat -- rev_b_split": {
      command: "show",
      data: { change_id: "chg_b_split", revision: "rev_b_split", parents: ["rev_b_parent"], time: "2026-01-01", time_ms: 1000, signer: "alice", branches: [], tags: [], description: "split target", from: "rev_b_parent", to: "rev_b_split", files: [{ path: "src/b.ts", change: "modified", binary: false }], summary: { files: 1, insertions: 2, deletions: 1 } },
    },
    "split -r rev_b_split --dry-run -- src/b.ts": {
      command: "split",
      data: { schema: "pqvcs/split/v1", dry_run: true, target_change_prefix: "chg_b_sp", first_change_prefix: "chg_1111", first_revision_prefix: "rev_1111", second_change_prefix: "chg_2222", second_revision_prefix: "rev_2222", conflicts: [] },
    },
    "split -r rev_b_split -- src/b.ts": {
      command: "split",
      data: { schema: "pqvcs/split/v1", dry_run: false, op_id: "op_split_b", target_change_prefix: "chg_b_sp", first_change_prefix: "chg_1111", first_revision_prefix: "rev_1111", second_change_prefix: "chg_2222", second_revision_prefix: "rev_2222", conflicts: [] },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoA, repoB],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const { PrTreeItem, PrTreeProvider } = require("../src/prProvider") as typeof PrProviderModule;
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      // 1. Verify AgentsTreeProvider populates repoRoot on AgentRunTreeItem
      const fakeAgentsClient = {
        getRepoDir: () => repoB,
        agentList: async () => ({
          runs: [
            {
              run_id: "run_b_123456",
              workload: "coder",
              status: "finished",
              started_at: "2026-01-01T00:00:00Z",
              operations: 2,
              undone: false,
            },
          ],
        }),
      } as unknown as OrdClient;
      const agentsProvider = new providers.AgentsTreeProvider(() => fakeAgentsClient);
      const agentItems = await agentsProvider.getChildren();
      assert.equal(agentItems.length, 1);
      assert.ok(agentItems[0] instanceof providers.AgentRunTreeItem);
      const agentItemB = agentItems[0] as InstanceType<typeof providers.AgentRunTreeItem>;
      assert.equal(agentItemB.repoRoot, repoB);

      // Invoke all agent commands with agentItemB
      const undoAgentCmd = harness.registeredCommands.get("ordinality.undoAgentRun");
      const reviewCmd = harness.registeredCommands.get("ordinality.agentReview");
      const checkpointCmd = harness.registeredCommands.get("ordinality.agentCheckpoint");
      const rollbackCmd = harness.registeredCommands.get("ordinality.agentRollback");
      assert.ok(undoAgentCmd && reviewCmd && checkpointCmd && rollbackCmd);

      harness.queueWarnings("Execute Undo");
      await undoAgentCmd(agentItemB);

      await reviewCmd(agentItemB);

      harness.queueQuickPicks(
        (items) => items.find((i) => i.mode === "list"),
        (items) => items[0]
      );
      await checkpointCmd(agentItemB);

      harness.queueQuickPicks((items) => items.find((i) => i.toStart === true));
      harness.queueWarnings("Execute Rollback");
      await rollbackCmd(agentItemB);

      // 2. Verify PrTreeProvider populates repoRoot on PrTreeItem and child expansion nodes
      const requestedRepoRoots: Array<string | undefined> = [];
      const fakePrClientB = {
        getRepoDir: () => repoB,
        prStatus: async () => ({
          forge: "github",
          repo: "org/repo-b",
          branch: "feat/b",
          current_branch: {
            number: 77,
            title: "Repo B PR",
            state: "OPEN",
            draft: true,
            author: "alice",
            base_ref: "main",
            head_ref: "feat/b",
            head_oid: "oid77",
            url: "https://example/77",
          },
          created_by_you: [],
          review_requested: [],
          warnings: [],
        }),
        prStackStatus: async () => ({
          forge: "github",
          repo: "org/repo-b",
          trunk: "main",
          branch: "feat/b",
          stack: true,
          entries: [
            {
              position: 1,
              head_ref: "feat/b",
              base_ref: "main",
              is_current: true,
              pr: {
                number: 77,
                title: "Repo B PR",
                state: "OPEN",
                draft: true,
                base_ref: "main",
                head_ref: "feat/b",
                url: "https://example/77",
              },
              checks: { summary: "pass", total: 1, pass: 1, fail: 0, pending: 0, skipping: 0, cancel: 0 },
              review_decision: "APPROVED",
              unresolved_threads: 0,
              ready: true,
            },
          ],
        }),
        prList: async () => ({
          forge: "github",
          repo: "org/repo-b",
          state: "open",
          requests: [
            {
              number: 77,
              title: "Repo B PR",
              state: "OPEN",
              draft: true,
              author: "alice",
              base_ref: "main",
              head_ref: "feat/b",
              head_oid: "oid77",
              url: "https://example/77",
            },
          ],
        }),
        prChecks: async () => ({
          forge: "github",
          repo: "org/repo-b",
          number: 77,
          checks: [{ name: "ci/b", state: "SUCCESS", bucket: "pass", url: "" }],
        }),
        prComments: async () => ({
          forge: "github",
          repo: "org/repo-b",
          number: 77,
          unresolved_only: false,
          review_decision: "APPROVED",
          reviews: [],
          comments: [],
          threads: [],
        }),
      } as unknown as OrdClient;

      const prProvider = new PrTreeProvider((requestedRoot?: string) => {
        requestedRepoRoots.push(requestedRoot);
        return fakePrClientB;
      });
      prProvider.requestForgeRefresh();
      const prSections = await prProvider.getChildren();
      const openSection = prSections.find((s) => String(s.label).includes("Open Pull Requests"));
      const stackSection = prSections.find((s) => String(s.label).includes("PR Stack"));
      const openPrs = await prProvider.getChildren(openSection);
      const stackPrs = await prProvider.getChildren(stackSection);
      assert.ok(openPrs[0] instanceof PrTreeItem);
      assert.ok(stackPrs[0] instanceof PrTreeItem);
      const prItemB = openPrs[0] as InstanceType<typeof PrTreeItem>;
      assert.equal(prItemB.repoRoot, repoB);
      assert.equal((stackPrs[0] as InstanceType<typeof PrTreeItem>).repoRoot, repoB);

      // Expanding PR item and its child checks/comments nodes uses repoB
      const prChildren = await prProvider.getChildren(prItemB);
      const checksGroup = prChildren.find((c) => String(c.label) === "CI Checks");
      const commentsGroup = prChildren.find((c) => String(c.label).includes("Review Comments"));
      await prProvider.getChildren(checksGroup);
      await prProvider.getChildren(commentsGroup);
      assert.deepEqual(
        requestedRepoRoots.slice(-3),
        [repoB, repoB, repoB],
        "expanding PrTreeItem, PrChecksGroupItem, and PrCommentsGroupItem must pass repoB"
      );

      // Invoke all PR commands with prItemB
      const prCheckoutCmd = harness.registeredCommands.get("ordinality.prCheckout");
      const prReadyCmd = harness.registeredCommands.get("ordinality.prReady");
      const prViewDetailsCmd = harness.registeredCommands.get("ordinality.prViewDetails");
      assert.ok(prCheckoutCmd && prReadyCmd && prViewDetailsCmd);

      harness.queueWarnings("Checkout PR");
      await prCheckoutCmd(prItemB);

      harness.queueWarnings("Mark Ready for Review");
      await prReadyCmd(prItemB);

      await prViewDetailsCmd(prItemB);

      // 3. Verify ordinality.split on LogTreeItem in two-root workspace skips repo picker
      const splitCmd = harness.registeredCommands.get("ordinality.split");
      assert.ok(splitCmd);
      const logItemB = new providers.LogTreeItem(
        {
          change_id: "chg_b_split",
          revision: "rev_b_split",
          parents: ["rev_b_parent"],
          effective_parents: ["rev_b_parent"],
          time: 1000,
          timestamp: "2026-01-01T00:00:00Z",
          signer: "alice",
          description: "split target",
          working_copy: false,
          has_conflict: false,
          branches: [],
          remotes: [],
          tags: [],
        },
        repoB
      );
      harness.queueQuickPicks((items) => items.filter((i) => !i.custom));
      harness.queueInputs("");
      harness.queueWarnings("Execute Split");
      await splitCmd(logItemB);

      // Verify zero repository pickers were shown across all tree-item invocations
      const repoPickers = harness.quickPickCalls.filter(
        (c) => c.options?.placeHolder === "Select Ordinality repository"
      );
      assert.equal(
        repoPickers.length,
        0,
        "tree-item commands must not prompt with Select Ordinality repository"
      );
      assert.deepEqual(harness.errorMessages, []);

      // Verify every ord CLI call targeted repoB
      const calls = readOrdCalls(logFile);
      assert.ok(calls.length >= 12);
      for (const args of calls) {
        const cIdx = args.indexOf("-C");
        assert.ok(cIdx >= 0, `expected -C flag in ${JSON.stringify(args)}`);
        assert.equal(args[cIdx + 1], repoB);
      }

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("EvologTreeProvider scopes inspected target per repository and clears entry on workspace folder removal", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-evolog-per-repo-"));
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "evolog -r rev_a_only": {
      command: "evolog",
      data: {
        entries: [
          {
            change_id: "chg_a_1111",
            revision: "rev_a_only",
            time: 1000,
            timestamp: "2026-01-01T00:00:00Z",
            signer: "alice",
            description: "repo A revision",
            op_type: "save",
            is_working_copy: false,
          },
        ],
      },
    },
    "evolog -r @": {
      command: "evolog",
      data: {
        entries: [
          {
            change_id: "chg_at_0000",
            revision: "rev_at_0000",
            time: 1000,
            timestamp: "2026-01-01T00:00:00Z",
            signer: "bob",
            description: "working copy",
            op_type: "save",
            is_working_copy: true,
          },
        ],
      },
    },
  });

  try {
    const folderListeners: Array<(e: { added: unknown[]; removed: unknown[] }) => void> = [];
    const activeEditorListeners: Array<(editor: unknown) => void> = [];
    const harness = createVscodeHarness({
      folders: [repoA, repoB],
      executablePath: mockOrd,
    });
    const workspaceAny = harness.vscodeMock.workspace as Record<string, unknown>;
    workspaceAny.onDidChangeWorkspaceFolders = (
      listener: (e: { added: unknown[]; removed: unknown[] }) => void
    ) => {
      folderListeners.push(listener);
      return { dispose() {} };
    };
    const windowAny = harness.vscodeMock.window as Record<string, unknown>;
    windowAny.onDidChangeActiveTextEditor = (listener: (editor: unknown) => void) => {
      activeEditorListeners.push(listener);
      return { dispose() {} };
    };

    const setActiveFile = (filePath: string) => {
      const editor = { document: { uri: harness.vscodeMock.Uri.file(filePath) } };
      harness.vscodeMock.window.activeTextEditor = editor;
      for (const listener of [...activeEditorListeners]) {
        listener(editor);
      }
    };
    const setFolders = (newFolders: string[]) => {
      harness.vscodeMock.workspace.workspaceFolders = newFolders.map((f) => ({
        name: path.basename(f),
        uri: { scheme: "file", fsPath: f, path: f, query: "" },
      }));
      for (const listener of [...folderListeners]) {
        listener({ added: [], removed: [] });
      }
    };

    await withMockedVscode(harness.vscodeMock, async ({ ext, providers }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const evologProvider = harness.treeProviders.get("ordinality.evolog") as {
        getChildren: () => Promise<unknown[]>;
      };
      const inspectCmd = harness.registeredCommands.get("ordinality.inspectRevision");
      assert.ok(evologProvider && inspectCmd);

      const readEvologCalls = () =>
        readOrdCalls(logFile).filter((args) => args.includes("evolog"));

      // 1. Inspect rev_a_only in Repo A
      setActiveFile(path.join(repoA, "a.ts"));
      const itemA = new providers.LogTreeItem(
        { change_id: "chg_a_1111", revision: "rev_a_only", parents: [], effective_parents: [], time: 1000, timestamp: "2026-01-01T00:00:00Z", signer: "alice", description: "repo A revision", working_copy: false, has_conflict: false, branches: [], remotes: [], tags: [] },
        repoA
      );
      inspectCmd(itemA);
      fs.writeFileSync(logFile, "");
      await evologProvider.getChildren();
      let calls = readEvologCalls();
      assert.equal(calls.length, 1);
      assert.equal(calls[0][calls[0].indexOf("-C") + 1], repoA);
      assert.equal(calls[0][calls[0].indexOf("-r") + 1], "rev_a_only");

      // 2. Switch active editor to Repo B -> queries Repo B with "@" (not rev_a_only)
      setActiveFile(path.join(repoB, "b.ts"));
      fs.writeFileSync(logFile, "");
      await evologProvider.getChildren();
      calls = readEvologCalls();
      assert.equal(calls.length, 1);
      assert.equal(calls[0][calls[0].indexOf("-C") + 1], repoB);
      assert.equal(calls[0][calls[0].indexOf("-r") + 1], "@");

      // 3. Switch back to Repo A -> restores rev_a_only
      setActiveFile(path.join(repoA, "a.ts"));
      fs.writeFileSync(logFile, "");
      await evologProvider.getChildren();
      calls = readEvologCalls();
      assert.equal(calls.length, 1);
      assert.equal(calls[0][calls[0].indexOf("-C") + 1], repoA);
      assert.equal(calls[0][calls[0].indexOf("-r") + 1], "rev_a_only");

      // 4. Remove Repo A workspace folder -> clears Repo A's entry from EvologTreeProvider
      setFolders([repoB]);
      // Re-add Repo A and switch back -> must query "@" instead of stale rev_a_only
      setFolders([repoA, repoB]);
      setActiveFile(path.join(repoA, "a.ts"));
      fs.writeFileSync(logFile, "");
      await evologProvider.getChildren();
      calls = readEvologCalls();
      assert.equal(calls.length, 1);
      assert.equal(calls[0][calls[0].indexOf("-C") + 1], repoA);
      assert.equal(calls[0][calls[0].indexOf("-r") + 1], "@");

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.switch custom input attaches to local branches and detaches non-branch targets with --detach preview", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-switch-branch-aware-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "ord-calls.jsonl");

  const mockOrd = createMockOrdScript(base, logFile, {
    "branch list": {
      command: "branch list",
      data: {
        head: { state: "attached", branch: "main" },
        branches: [
          { name: "main", revision: "rev_main_1111", change_id: "chg_main_1111", active: true },
          { name: "feature/auth", revision: "rev_auth_2222", change_id: "chg_auth_2222", active: false },
        ],
      },
    },
    "switch --non-interactive --dry-run -- feature/auth": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "attached", branch: "feature/auth" },
        created_branch: false,
        revision: "rev_auth_2222",
        change_id: "chg_auth_2222",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive -- feature/auth": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "attached", branch: "feature/auth" },
        created_branch: false,
        revision: "rev_auth_2222",
        change_id: "chg_auth_2222",
        op_id: "op_sw_branch",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --detach --dry-run -- @-": {
      command: "switch",
      data: {
        dry_run: true,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_prev_3333",
        change_id: "chg_prev_3333",
        carried_edits: false,
        conflicts: [],
      },
    },
    "switch --non-interactive --detach -- @-": {
      command: "switch",
      data: {
        dry_run: false,
        head: { state: "detached", branch: null },
        created_branch: false,
        revision: "rev_prev_3333",
        change_id: "chg_prev_3333",
        op_id: "op_sw_detach",
        carried_edits: false,
        conflicts: [],
      },
    },
  });

  try {
    const harness = createVscodeHarness({
      folders: [repoDir],
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const switchCmd = harness.registeredCommands.get("ordinality.switch");
      assert.ok(switchCmd);

      // 1. Custom input matching an existing local branch (with surrounding whitespace) -> detach: false
      harness.queueQuickPicks((items) => items.find((i) => i.mode === "custom"));
      harness.queueInputs("  feature/auth  ");
      harness.queueWarnings("Switch");
      await switchCmd(repoDir);

      assert.equal(harness.warningPrompts.length, 1);
      assert.match(
        harness.warningPrompts[0].msg,
        /Dry-run preview for 'ord switch feature\/auth':/
      );
      assert.doesNotMatch(harness.warningPrompts[0].msg, /--detach/);

      // 2. Custom input with non-branch revision (@-) -> detach: true and modal shows --detach + detached HEAD note
      harness.queueQuickPicks((items) => items.find((i) => i.mode === "custom"));
      harness.queueInputs("@-");
      harness.queueWarnings("Switch");
      await switchCmd(repoDir);

      assert.equal(harness.warningPrompts.length, 2);
      assert.match(
        harness.warningPrompts[1].msg,
        /Dry-run preview for 'ord switch --detach @-':/
      );
      assert.match(harness.warningPrompts[1].msg, /detach HEAD/i);

      // Verify exact CLI invocations (no extra branch list calls beyond 1 per switch)
      const calls = readOrdCalls(logFile);
      const branchListCalls = calls.filter(
        (args) => args.includes("branch") && args.includes("list")
      );
      assert.equal(branchListCalls.length, 2);
      assert.ok(
        calls.some(
          (args) =>
            args.includes("switch") &&
            args.includes("feature/auth") &&
            !args.includes("--detach") &&
            !args.includes("--dry-run")
        ),
        "existing branch custom input must invoke switch without --detach"
      );
      assert.ok(
        calls.some(
          (args) =>
            args.includes("switch") &&
            args.includes("--detach") &&
            args.includes("@-") &&
            !args.includes("--dry-run")
        ),
        "non-branch custom input must invoke switch with --detach"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("formatSwitchDryRunMessage renders --detach flag and detached HEAD note when detach is true", () => {
  const detachedPreview = {
    dry_run: true,
    head: { state: "detached", branch: null },
    created_branch: false,
    revision: "abcdef1234567890",
    change_id: "1234567890abcdef",
    carried_edits: false,
    conflicts: [],
  };

  const detachedMsg = formatSwitchDryRunMessage("abcdef12", detachedPreview, {
    detach: true,
  });
  assert.match(detachedMsg, /^Dry-run preview for 'ord switch --detach abcdef12':/);
  assert.match(detachedMsg, /Will detach HEAD \(not attached to a branch\)\./);

  const attachedPreview = {
    ...detachedPreview,
    head: { state: "attached", branch: "main" },
  };
  const attachedMsg = formatSwitchDryRunMessage("main", attachedPreview, {
    detach: false,
  });
  assert.match(attachedMsg, /^Dry-run preview for 'ord switch main':/);
  assert.doesNotMatch(attachedMsg, /--detach/);
  assert.doesNotMatch(attachedMsg, /Will detach HEAD/);

  const createMsg = formatSwitchDryRunMessage("feat/new", {
    ...attachedPreview,
    created_branch: true,
  }, { create: true });
  assert.match(createMsg, /^Dry-run preview for 'ord switch -c feat\/new':/);
  assert.match(createMsg, /Will create new branch\./);
});
