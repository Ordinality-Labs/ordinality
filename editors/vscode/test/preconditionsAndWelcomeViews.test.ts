import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import type * as PrProviderModule from "../src/prProvider";
import { createPreconditionHarness } from "./preconditionsHarness";
import { createMockOrdScript } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");

const TREE_VIEW_IDS = [
  "ordinality.status",
  "ordinality.log",
  "ordinality.evolog",
  "ordinality.oplog",
  "ordinality.conflicts",
  "ordinality.agents",
  "ordinality.proof",
  "ordinality.prs",
] as const;

const ALL_VIEW_IDS = [
  "ordinality.status",
  "ordinality.log",
  "ordinality.graph",
  "ordinality.evolog",
  "ordinality.oplog",
  "ordinality.conflicts",
  "ordinality.agents",
  "ordinality.proof",
  "ordinality.prs",
] as const;

const REPO_DEPENDENT_COMMANDS = [
  "ordinality.init",
  "ordinality.clone",
  "ordinality.checkCli",
  "ordinality.blameActiveFile",
  "ordinality.save",
  "ordinality.describe",
  "ordinality.branch",
  "ordinality.switch",
  "ordinality.squash",
  "ordinality.rebase",
  "ordinality.undoAgentRun",
  "ordinality.verifyRepo",
  "ordinality.inspectProofBundle",
  "ordinality.stash",
  "ordinality.abandon",
  "ordinality.markConflictResolved",
  "ordinality.undo",
  "ordinality.redo",
  "ordinality.discardFile",
  "ordinality.restoreOperation",
  "ordinality.resolveConflict",
  "ordinality.gitPull",
  "ordinality.gitColocate",
  "ordinality.merge",
  "ordinality.split",
  "ordinality.revert",
  "ordinality.clean",
  "ordinality.agentReview",
  "ordinality.agentCheckpoint",
  "ordinality.agentRollback",
  "ordinality.gitFetch",
  "ordinality.pull",
  "ordinality.pullStack",
  "ordinality.gitPush",
  "ordinality.gitSync",
  "ordinality.remoteMenu",
  "ordinality.prRefresh",
  "ordinality.prCheck",
  "ordinality.prSync",
  "ordinality.prCreate",
  "ordinality.prCheckout",
  "ordinality.prReady",
  "ordinality.prViewDetails",
] as const;

test("package.json contributes viewsWelcome for all nine views in Restricted Mode and missing-repo states, plus onboarding commands and walkthrough", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    activationEvents?: string[];
    contributes?: {
      commands?: Array<{ command: string; title: string }>;
      views?: { ordinality?: Array<{ id: string }> };
      viewsWelcome?: Array<{ view: string; contents: string; when?: string }>;
      walkthroughs?: Array<{
        id: string;
        title: string;
        steps: Array<{
          id: string;
          title: string;
          description: string;
          completionEvents?: string[];
        }>;
      }>;
    };
  };
  const viewIds = (pkg.contributes?.views?.ordinality ?? []).map((v) => v.id);
  assert.deepEqual(viewIds, [...ALL_VIEW_IDS]);

  const activationEvents = new Set(pkg.activationEvents ?? []);
  const commandIds = new Set(
    (pkg.contributes?.commands ?? []).map((c) => c.command)
  );
  for (const cmd of [
    "ordinality.init",
    "ordinality.clone",
    "ordinality.checkCli",
  ]) {
    assert.ok(commandIds.has(cmd), `missing ${cmd} in contributes.commands`);
    assert.ok(
      activationEvents.has(`onCommand:${cmd}`),
      `missing onCommand:${cmd} in activationEvents`
    );
  }

  const welcome = pkg.contributes?.viewsWelcome ?? [];
  for (const viewId of ALL_VIEW_IDS) {
    const restricted = welcome.find(
      (entry) => entry.view === viewId && entry.when === "!isWorkspaceTrusted"
    );
    assert.ok(
      restricted,
      `missing !isWorkspaceTrusted viewsWelcome entry for ${viewId}`
    );
    assert.match(
      restricted.contents,
      /command:workbench\.action\.manageTrust/,
      `Restricted Mode welcome for ${viewId} must link to workbench.action.manageTrust`
    );

    const noRepo = welcome.find(
      (entry) =>
        entry.view === viewId &&
        entry.when === "isWorkspaceTrusted && !ordinality.hasRepo"
    );
    assert.ok(
      noRepo,
      `missing isWorkspaceTrusted && !ordinality.hasRepo viewsWelcome entry for ${viewId}`
    );
    assert.match(noRepo.contents, /\.ord/);
    const lines = noRepo.contents.split("\n");
    assert.ok(
      lines.some((line) => /^\[Initialize Repository\]\(command:ordinality\.init\)$/.test(line)),
      `${viewId} welcome must include standalone Initialize Repository button link`
    );
    assert.ok(
      lines.some((line) => /^\[Clone Repository\]\(command:ordinality\.clone\)$/.test(line)),
      `${viewId} welcome must include standalone Clone Repository button link`
    );
    assert.ok(
      lines.some((line) =>
        /^\[Open Getting Started Walkthrough\]\(command:workbench\.action\.openWalkthrough\?/.test(
          line
        )
      ),
      `${viewId} welcome must include standalone Open Getting Started Walkthrough button link`
    );
  }

  const walkthrough = (pkg.contributes?.walkthroughs ?? []).find(
    (w) => w.id === "ordinality.gettingStarted"
  );
  assert.ok(walkthrough, "missing ordinality.gettingStarted walkthrough");
  assert.ok(walkthrough.steps.length >= 3);
  assert.ok(
    walkthrough.steps.some((step) =>
      (step.completionEvents ?? []).includes("onContext:ordinality.hasRepo")
    ),
    "walkthrough must mark repository step complete on onContext:ordinality.hasRepo"
  );
  assert.ok(
    walkthrough.steps.some((step) =>
      (step.completionEvents ?? []).includes("onView:ordinality.status")
    ),
    "walkthrough must include working copy inspection step"
  );
});

test("untrusted workspace shows Restricted Mode notification with Manage Workspace Trust button and never spawns ord across all repository commands", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-untrusted-cmds-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {});

  try {
    const harness = createPreconditionHarness({
      folders: [repoDir],
      isTrusted: false,
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      for (const cmdId of REPO_DEPENDENT_COMMANDS) {
        const handler = harness.registeredCommands.get(cmdId);
        assert.ok(handler, `command ${cmdId} must be registered`);
        const prevWarnings = harness.warningMessages.length;
        const prevManageTrust = harness.executedCommands.filter(
          (c) => c.command === "workbench.action.manageTrust"
        ).length;

        harness.queueWarnings(ext.MANAGE_WORKSPACE_TRUST_ACTION);
        await handler();

        assert.equal(
          harness.warningMessages.length,
          prevWarnings + 1,
          `${cmdId} must emit a Restricted Mode warning in untrusted workspace`
        );
        assert.ok(
          harness.warningMessages[prevWarnings].actions.includes(
            ext.MANAGE_WORKSPACE_TRUST_ACTION
          ),
          `${cmdId} warning must include Manage Workspace Trust button`
        );
        const manageTrustCount = harness.executedCommands.filter(
          (c) => c.command === "workbench.action.manageTrust"
        ).length;
        assert.equal(
          manageTrustCount,
          prevManageTrust + 1,
          `clicking Manage Workspace Trust on ${cmdId} must execute workbench.action.manageTrust`
        );
      }

      assert.equal(
        harness.inputBoxCalls.length,
        0,
        "untrusted workspace commands must not prompt for input before checking trust"
      );
      assert.equal(
        fs.existsSync(logFile),
        false,
        "ord must never be spawned in an untrusted workspace"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("missing .ord repository shows informational notice, while cancelled multi-root picker stays silent", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-norepo-cancel-"));
  const plainDir = path.join(base, "plain");
  const repoA = path.join(base, "repo-a");
  const repoB = path.join(base, "repo-b");
  fs.mkdirSync(plainDir, { recursive: true });
  fs.mkdirSync(path.join(repoA, ".ord"), { recursive: true });
  fs.mkdirSync(path.join(repoB, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {});

  try {
    // 1. Trusted workspace with plain folder (no .ord)
    const noRepoHarness = createPreconditionHarness({
      folders: [plainDir],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(noRepoHarness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      for (const cmdId of [
        "ordinality.save",
        "ordinality.gitFetch",
        "ordinality.discardFile",
        "ordinality.resolveConflict",
        "ordinality.prReady",
        "ordinality.agentReview",
        "ordinality.prRefresh",
      ]) {
        const prevInfos = noRepoHarness.infoMessages.length;
        const handler = noRepoHarness.registeredCommands.get(cmdId);
        assert.ok(handler);
        await handler();
        assert.equal(
          noRepoHarness.infoMessages.length,
          prevInfos + 1,
          `${cmdId} must show missing-repository message when no .ord repo is open`
        );
        assert.match(
          noRepoHarness.infoMessages[prevInfos].msg,
          /\.ord/i
        );
      }

      assert.equal(
        noRepoHarness.inputBoxCalls.length,
        0,
        "missing-repo commands must not prompt for PR number or input"
      );
      assert.equal(
        fs.existsSync(logFile),
        false,
        "ord must not be spawned when no .ord repo exists"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });

    // 2. Multi-root workspace where user cancels repository QuickPick
    const multiHarness = createPreconditionHarness({
      folders: [repoA, repoB],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(multiHarness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      for (const cmdId of [
        "ordinality.save",
        "ordinality.gitFetch",
        "ordinality.discardFile",
        "ordinality.resolveConflict",
        "ordinality.prReady",
        "ordinality.agentReview",
      ]) {
        multiHarness.queueQuickPicks(() => undefined);
        const handler = multiHarness.registeredCommands.get(cmdId);
        assert.ok(handler);
        await handler();
      }

      assert.equal(
        multiHarness.infoMessages.length,
        0,
        "cancelling multi-root repo picker must not show info toast"
      );
      assert.equal(
        multiHarness.warningMessages.length,
        0,
        "cancelling multi-root repo picker must not show warning toast"
      );
      assert.equal(
        multiHarness.errorMessages.length,
        0,
        "cancelling multi-root repo picker must not show error toast"
      );
      assert.equal(
        fs.existsSync(logFile),
        false,
        "cancelling multi-root repo picker must not spawn ord"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.hasRepo context key syncs on activation and folder changes, all 8 providers return [] when unavailable, and trust grant refreshes all views", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-welcome-trust-"));
  const plainDir = path.join(base, "plain");
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(plainDir, { recursive: true });
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "status --no-snapshot": {
      command: "status",
      data: {
        working_copy: "chg12345678",
        working_copy_prefix: "chg12345",
        changes: [],
        conflicts: [],
        warnings: [],
      },
    },
  });

  try {
    const harness = createPreconditionHarness({
      folders: [plainDir],
      isTrusted: true,
      executablePath: mockOrd,
      enableScm: true,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const hasRepoCalls = () =>
        harness.executedCommands
          .filter(
            (c) =>
              c.command === "setContext" && c.args[0] === "ordinality.hasRepo"
          )
          .map((c) => c.args[1]);

      assert.deepEqual(hasRepoCalls(), [false]);

      // All 8 tree providers return [] when trusted with no .ord repository
      for (const viewId of TREE_VIEW_IDS) {
        const provider = harness.treeProviders.get(viewId);
        assert.ok(provider, `provider ${viewId} must be registered`);
        const children = await provider.getChildren();
        assert.deepEqual(
          children,
          [],
          `${viewId} must return [] when no .ord repo is open so viewsWelcome renders`
        );
      }

      // Switch to untrusted workspace with a real .ord repo
      harness.vscodeMock.workspace.isTrusted = false;
      harness.setWorkspaceFolders([repoDir]);
      assert.deepEqual(hasRepoCalls(), [false, true]);

      // All 8 tree providers return [] in Restricted Mode
      for (const viewId of TREE_VIEW_IDS) {
        const provider = harness.treeProviders.get(viewId);
        assert.ok(provider);
        const children = await provider.getChildren();
        assert.deepEqual(
          children,
          [],
          `${viewId} must return [] in Restricted Mode so viewsWelcome renders`
        );
      }

      // Subscribe to onDidChangeTreeData for all 8 providers and grant trust
      const refreshCounts = new Map<string, number>();
      for (const viewId of TREE_VIEW_IDS) {
        refreshCounts.set(viewId, 0);
        const provider = harness.treeProviders.get(viewId);
        provider?.onDidChangeTreeData?.(() => {
          refreshCounts.set(viewId, (refreshCounts.get(viewId) ?? 0) + 1);
        });
      }

      harness.grantWorkspaceTrust();

      for (const viewId of TREE_VIEW_IDS) {
        assert.ok(
          (refreshCounts.get(viewId) ?? 0) >= 1,
          `granting workspace trust must refresh ${viewId}`
        );
      }

      // Removing repo folder sets ordinality.hasRepo back to false
      harness.setWorkspaceFolders([plainDir]);
      assert.deepEqual(hasRepoCalls(), [false, true, false]);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.agentReview launches terminal with resolved executablePath (including spaces) via shellPath and shellArgs", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-agent-review-"));
  const repoDir = path.join(base, "repo");
  const binDirWithSpaces = path.join(base, "my custom tools");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  fs.mkdirSync(binDirWithSpaces, { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(binDirWithSpaces, logFile, {
    "agent list": {
      command: "agent list",
      data: {
        runs: [
          {
            run_id: "run_abcdef1234567890",
            status: "finished",
            operations: 3,
            description: "Refactor parser",
          },
        ],
      },
    },
    "agent review --dry-run -- run_abcdef1234567890": {
      command: "agent review",
      data: {
        run_id: "run_abcdef1234567890",
        noop: false,
        file_count: 1,
        change_count: 2,
        files: [{ path: "src/parser.ts", kind: "text", hunks: 2 }],
      },
    },
  });

  try {
    const harness = createPreconditionHarness({
      folders: [repoDir],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const agentReview = harness.registeredCommands.get(
        "ordinality.agentReview"
      );
      assert.ok(agentReview);

      harness.queueQuickPicks((items) => items[0]);
      harness.queueInfos("Open Interactive Review in Terminal");
      await agentReview();

      assert.equal(harness.createdTerminals.length, 1);
      const term = harness.createdTerminals[0];
      assert.equal(term.shown, true);
      assert.equal(term.sentTexts.length, 0, "should use shellPath/shellArgs rather than sendText");
      assert.equal(term.options.cwd, repoDir);
      if (process.platform === "win32" && /\.(?:m|c)?js$/i.test(mockOrd)) {
        assert.equal(term.options.shellPath, process.execPath);
        assert.deepEqual(term.options.shellArgs, [
          mockOrd,
          "agent",
          "review",
          "run_abcdef1234567890",
        ]);
      } else {
        assert.equal(term.options.shellPath, mockOrd);
        assert.deepEqual(term.options.shellArgs, [
          "agent",
          "review",
          "run_abcdef1234567890",
        ]);
      }

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.prReady supports Ready and Draft from Command Palette, handles cancel silently, and preserves PrTreeItem toggle", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-pr-ready-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "pr ready 42 --dry-run": {
      command: "pr ready",
      data: {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        draft: false,
        dry_run: true,
        command: ["gh", "pr", "ready", "42"],
      },
    },
    "pr ready 42": {
      command: "pr ready",
      data: {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        draft: false,
        dry_run: false,
        command: ["gh", "pr", "ready", "42"],
      },
    },
    "pr ready 42 --undo --dry-run": {
      command: "pr ready",
      data: {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        draft: true,
        dry_run: true,
        command: ["gh", "pr", "ready", "42", "--undo"],
      },
    },
    "pr ready 42 --undo": {
      command: "pr ready",
      data: {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        draft: true,
        dry_run: false,
        command: ["gh", "pr", "ready", "42", "--undo"],
      },
    },
  });

  try {
    const harness = createPreconditionHarness({
      folders: [repoDir],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const { PrTreeItem } = require("../src/prProvider") as typeof PrProviderModule;
      const context = {
        subscriptions: [] as Array<{ dispose?: () => void }>,
      };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const prReady = harness.registeredCommands.get("ordinality.prReady");
      assert.ok(prReady);

      // 1. Command Palette -> Convert to Draft (undo: true)
      harness.queueInputs("42");
      harness.queueQuickPicks((items) =>
        items.find((i) => i.label === "Convert to Draft")
      );
      harness.queueWarnings("Convert to Draft");
      await prReady();

      let calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"pr","ready","42","--undo","--dry-run"/);
      assert.match(calls, /"pr","ready","42","--undo"\]/);

      // 2. Command Palette -> Mark Ready for Review (undo: false)
      fs.writeFileSync(logFile, "", "utf8");
      harness.queueInputs("42");
      harness.queueQuickPicks((items) =>
        items.find((i) => i.label === "Mark Ready for Review")
      );
      harness.queueWarnings("Mark Ready for Review");
      await prReady();

      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"pr","ready","42","--dry-run"/);
      assert.match(calls, /"pr","ready","42"\]/);

      // 3. Command Palette -> cancel QuickPick -> no CLI call, no toast
      fs.writeFileSync(logFile, "", "utf8");
      const prevInfos = harness.infoMessages.length;
      const prevWarnings = harness.warningMessages.length;
      harness.queueInputs("42");
      harness.queueQuickPicks(() => undefined);
      await prReady();
      assert.equal(fs.readFileSync(logFile, "utf8"), "");
      assert.equal(harness.infoMessages.length, prevInfos);
      assert.equal(harness.warningMessages.length, prevWarnings);

      // 4. PrTreeItem invocation keeps automatic toggle without QuickPick
      const quickPickCountBefore = harness.quickPickCalls.length;
      const readyItem = new PrTreeItem({
        number: 42,
        title: "Feature PR",
        state: "OPEN",
        draft: false,
        head_ref: "feat/a",
        base_ref: "main",
      });
      harness.queueWarnings("Convert to Draft");
      await prReady(readyItem);
      assert.equal(
        harness.quickPickCalls.length,
        quickPickCountBefore,
        "PrTreeItem invocation must not show Ready/Draft QuickPick"
      );
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"pr","ready","42","--undo"\]/);

      fs.writeFileSync(logFile, "", "utf8");
      const draftItem = new PrTreeItem({
        number: 42,
        title: "Feature PR",
        state: "OPEN",
        draft: true,
        head_ref: "feat/a",
        base_ref: "main",
      });
      harness.queueWarnings("Mark Ready for Review");
      await prReady(draftItem);
      assert.equal(harness.quickPickCalls.length, quickPickCountBefore);
      calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"pr","ready","42"\]/);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
