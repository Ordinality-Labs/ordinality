import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { buildCloneArgs, buildInitArgs } from "../src/opsArgs";
import { OrdClient, OrdClientError } from "../src/ordClient";
import { createPreconditionHarness } from "./preconditionsHarness";
import { createMockOrdScript } from "./scmWorkflowsHarness";
import { withMockedVscode } from "./vscodeTestHelpers";

function createInitSideEffectOrdScript(
  base: string,
  logFile: string,
  options: { cloneTarget?: string; versionOut?: string } = {}
): string {
  const scriptPath = path.join(base, "mock-ord-onboarding.js");
  const script = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logFile)}, JSON.stringify(args) + "\\n");

if (args.includes("--version")) {
  process.stdout.write(${JSON.stringify(options.versionOut ?? "ord 0.1.0-dev\\n")});
  process.exit(0);
}

let repoDir = process.cwd();
const cIdx = args.indexOf("-C");
if (cIdx >= 0 && args[cIdx + 1]) {
  repoDir = args[cIdx + 1];
}
const jsonIdx = args.indexOf("--json");
const cmdArgs = jsonIdx >= 0 ? args.slice(jsonIdx + 1) : args;
const cmd = cmdArgs[0];

if (cmd === "init") {
  fs.mkdirSync(path.join(repoDir, ".ord"), { recursive: true });
  process.stdout.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "init",
    ok: true,
    data: {
      schema: "pqvcs/init/v1",
      root: repoDir,
      op_id: "0123456789abcdef",
      colocated: !cmdArgs.includes("--no-git"),
      git_colocation: cmdArgs.includes("--no-git") ? "off_no_git" : "active",
      signing_profile: "default",
      hash: "sha384",
      device_key_id: "abcdef012345",
      tracked_files: 0,
    },
  }));
  process.exit(0);
}

if (cmd === "clone") {
  const ddIdx = cmdArgs.indexOf("--");
  const url = ddIdx >= 0 ? cmdArgs[ddIdx + 1] : cmdArgs[1];
  const dest = ${JSON.stringify(options.cloneTarget ?? "")} || path.join(repoDir, "cloned-repo");
  fs.mkdirSync(path.join(dest, ".ord"), { recursive: true });
  process.stdout.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "clone",
    ok: true,
    data: {
      schema: "pqvcs/git/clone/v1",
      url,
      root: dest,
      branch: null,
      depth: null,
      filter: null,
      sparse: false,
      single_branch: false,
      recursive: false,
      colocated: true,
    },
  }));
  process.exit(0);
}

if (cmd === "status") {
  process.stdout.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "status",
    ok: true,
    data: {
      working_copy: "chg12345678",
      working_copy_prefix: "chg12345",
      changes: [],
      conflicts: [],
      warnings: [],
    },
  }));
  process.exit(0);
}

process.stdout.write(JSON.stringify({
  schema: "ordinality.cli.v1",
  command: cmd || "unknown",
  ok: false,
  error: { kind: "usage", message: "unexpected mock args: " + cmdArgs.join(" ") },
}));
process.exit(1);
`;
  fs.writeFileSync(scriptPath, script, { mode: 0o755 });
  return scriptPath;
}

test("buildInitArgs and buildCloneArgs format CLI arguments and OrdClient supports AbortSignal cancellation", async () => {
  assert.deepEqual(buildInitArgs(), ["init"]);
  assert.deepEqual(buildInitArgs({ git: true, strict: true, sha512: true, directory: "proj" }), [
    "init",
    "--git",
    "--strict",
    "--sha512",
    "--",
    "proj",
  ]);
  assert.deepEqual(buildInitArgs({ noGit: true }), ["init", "--no-git"]);
  assert.deepEqual(
    buildCloneArgs("https://example.com/repo.git", {
      branch: "main",
      depth: 1,
      filter: "blob:none",
      sparse: true,
      singleBranch: true,
      recursive: true,
      directory: "dest",
    }),
    [
      "clone",
      "--branch",
      "main",
      "--depth",
      "1",
      "--filter",
      "blob:none",
      "--sparse",
      "--single-branch",
      "--recursive",
      "--",
      "https://example.com/repo.git",
      "dest",
    ]
  );

  const client = new OrdClient({ executablePath: "ord", repoDir: os.tmpdir() });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    () => client.clone("https://example.com/repo.git", { signal: controller.signal }),
    (err: unknown) => err instanceof OrdClientError && err.kind === "cancelled"
  );
  await assert.rejects(
    () => client.init({ signal: controller.signal }),
    (err: unknown) => err instanceof OrdClientError && err.kind === "cancelled"
  );
});

test("ordinality.init initializes open folder, updates ordinality.hasRepo, and supports multi-root Quick Pick and empty-workspace folder picker", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-init-cmd-"));
  const folderA = path.join(base, "folder-a");
  const folderB = path.join(base, "folder-b");
  const customDir = path.join(base, "custom-dir");
  fs.mkdirSync(folderA, { recursive: true });
  fs.mkdirSync(folderB, { recursive: true });
  fs.mkdirSync(customDir, { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createInitSideEffectOrdScript(base, logFile);

  try {
    // 1. Multi-root Quick Pick selects folderB
    const multiHarness = createPreconditionHarness({
      folders: [folderA, folderB],
      isTrusted: true,
      executablePath: mockOrd,
      enableScm: true,
    });

    await withMockedVscode(multiHarness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const initCmd = multiHarness.registeredCommands.get("ordinality.init");
      assert.ok(initCmd);

      // Cancel Quick Pick -> no CLI call
      multiHarness.queueQuickPicks(() => undefined);
      await initCmd();
      assert.equal(fs.existsSync(logFile), false);

      // Pick folderB -> runs ord init --json, creates .ord, flips ordinality.hasRepo to true
      multiHarness.queueQuickPicks((items) =>
        items.find((i) => i.folderPath === folderB)
      );
      await initCmd();

      assert.equal(fs.existsSync(path.join(folderB, ".ord")), true);
      const hasRepoValues = multiHarness.executedCommands
        .filter((c) => c.command === "setContext" && c.args[0] === "ordinality.hasRepo")
        .map((c) => c.args[1]);
      assert.equal(hasRepoValues[0], false);
      assert.equal(hasRepoValues[hasRepoValues.length - 1], true);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });

    // 2. No workspace folder open -> uses showOpenDialog and offers Open / Open in New Window
    const emptyHarness = createPreconditionHarness({
      folders: [],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(emptyHarness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const initCmd = emptyHarness.registeredCommands.get("ordinality.init");
      assert.ok(initCmd);
      emptyHarness.queueOpenDialogs([customDir]);
      emptyHarness.queueInfos("Open");
      await initCmd();

      assert.equal(fs.existsSync(path.join(customDir, ".ord")), true);
      assert.ok(
        emptyHarness.executedCommands.some(
          (c) =>
            c.command === "vscode.openFolder" &&
            (c.args[0] as { fsPath?: string })?.fsPath === customDir &&
            c.args[1] === false
        ),
        "expected vscode.openFolder when initializing a folder outside the workspace"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.clone prompts for URL and destination, runs with cancellable progress, and opens cloned folder", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-clone-cmd-"));
  const parentDir = path.join(base, "projects");
  const clonedDir = path.join(parentDir, "demo");
  fs.mkdirSync(parentDir, { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createInitSideEffectOrdScript(base, logFile, {
    cloneTarget: clonedDir,
  });

  try {
    const harness = createPreconditionHarness({
      folders: [],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const cloneCmd = harness.registeredCommands.get("ordinality.clone");
      assert.ok(cloneCmd);

      harness.queueInputs("https://example.com/org/demo.git");
      harness.queueOpenDialogs([parentDir]);
      harness.queueInfos("Open in New Window");
      await cloneCmd();

      assert.equal(harness.progressCalls.length, 1);
      assert.equal(harness.progressCalls[0].cancellable, true);
      assert.equal(fs.existsSync(path.join(clonedDir, ".ord")), true);
      const calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"clone","--","https:\/\/example\.com\/org\/demo\.git"/);
      assert.ok(
        harness.executedCommands.some(
          (c) =>
            c.command === "vscode.openFolder" &&
            (c.args[0] as { fsPath?: string })?.fsPath === clonedDir &&
            c.args[1] === true
        ),
        "expected vscode.openFolder in new window after clone"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.gitColocate initializes a colocated repository when workspace has .git without .ord", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-git-colocate-init-"));
  const gitOnlyDir = path.join(base, "git-project");
  fs.mkdirSync(path.join(gitOnlyDir, ".git"), { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createInitSideEffectOrdScript(base, logFile);

  try {
    const harness = createPreconditionHarness({
      folders: [gitOnlyDir],
      isTrusted: true,
      executablePath: mockOrd,
      enableScm: true,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const gitColocate = harness.registeredCommands.get("ordinality.gitColocate");
      assert.ok(gitColocate);
      await gitColocate();

      assert.equal(fs.existsSync(path.join(gitOnlyDir, ".ord")), true);
      const calls = fs.readFileSync(logFile, "utf8");
      assert.match(calls, /"init","--git"/);
      const hasRepoValues = harness.executedCommands
        .filter((c) => c.command === "setContext" && c.args[0] === "ordinality.hasRepo")
        .map((c) => c.args[1]);
      assert.equal(hasRepoValues[hasRepoValues.length - 1], true);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("WorkspaceManager .ord watcher and ordinality.refresh discover repositories created externally without window reload", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-live-discovery-"));
  const folderWatch = path.join(base, "watch-folder");
  const folderRefresh = path.join(base, "refresh-folder");
  fs.mkdirSync(folderWatch, { recursive: true });
  fs.mkdirSync(folderRefresh, { recursive: true });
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
    // 1. Watcher-driven discovery
    const watchHarness = createPreconditionHarness({
      folders: [folderWatch],
      isTrusted: true,
      executablePath: mockOrd,
      enableScm: true,
    });

    await withMockedVscode(watchHarness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      let statusRefreshes = 0;
      watchHarness.treeProviders
        .get("ordinality.status")
        ?.onDidChangeTreeData?.(() => {
          statusRefreshes += 1;
        });

      const ordWatcher = watchHarness.watchers.find(
        (w) => (w.pattern as { pattern?: string })?.pattern === ".ord"
      );
      assert.ok(ordWatcher, "expected .ord discovery watcher for open workspace folder");

      fs.mkdirSync(path.join(folderWatch, ".ord"), { recursive: true });
      ordWatcher.emitCreate({
        scheme: "file",
        fsPath: path.join(folderWatch, ".ord"),
        path: path.join(folderWatch, ".ord"),
        query: "",
      });

      const hasRepoValues = watchHarness.executedCommands
        .filter((c) => c.command === "setContext" && c.args[0] === "ordinality.hasRepo")
        .map((c) => c.args[1]);
      assert.deepEqual(hasRepoValues, [false, true]);
      assert.ok(statusRefreshes >= 1, "expected status view to refresh on live .ord discovery");

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
      assert.equal(ordWatcher.disposed, true);
    });

    // 2. Manual refresh discovery (ordinality.refresh -> refreshManual -> syncWorkspaceFolders)
    const refreshHarness = createPreconditionHarness({
      folders: [folderRefresh],
      isTrusted: true,
      executablePath: mockOrd,
      enableScm: true,
    });

    await withMockedVscode(refreshHarness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      fs.mkdirSync(path.join(folderRefresh, ".ord"), { recursive: true });
      const refreshCmd = refreshHarness.registeredCommands.get("ordinality.refresh");
      assert.ok(refreshCmd);
      await refreshCmd();

      const hasRepoValues = refreshHarness.executedCommands
        .filter((c) => c.command === "setContext" && c.args[0] === "ordinality.hasRepo")
        .map((c) => c.args[1]);
      assert.deepEqual(hasRepoValues, [false, true]);

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("ordinality.checkCli sets ordinality.cliAvailable context key on success", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-check-cli-"));
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createInitSideEffectOrdScript(base, logFile, {
    versionOut: "ord 0.1.0-preview\n",
  });

  try {
    const harness = createPreconditionHarness({
      folders: [],
      isTrusted: true,
      executablePath: mockOrd,
    });

    await withMockedVscode(harness.vscodeMock, async ({ ext }) => {
      const context = { subscriptions: [] as Array<{ dispose?: () => void }> };
      ext.activate(context as unknown as vscode.ExtensionContext);

      const checkCli = harness.registeredCommands.get("ordinality.checkCli");
      assert.ok(checkCli);
      await checkCli();

      assert.ok(
        harness.executedCommands.some(
          (c) =>
            c.command === "setContext" &&
            c.args[0] === "ordinality.cliAvailable" &&
            c.args[1] === true
        ),
        "expected ordinality.cliAvailable context key to be set to true"
      );
      assert.ok(
        harness.infoMessages.some((m) => /0\.1\.0-preview/.test(m.msg)),
        "expected CLI version confirmation message"
      );

      for (const sub of context.subscriptions) {
        sub.dispose?.();
      }
    });
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient live CLI contracts for ord init --json and ord clone --json", async () => {
  const ordBin = path.resolve(
    __dirname,
    "..",
    "..",
    "..",
    "..",
    "target",
    "debug",
    process.platform === "win32" ? "ord.exe" : "ord"
  );
  assert.equal(
    fs.existsSync(ordBin),
    true,
    `expected built ord binary at ${ordBin}`
  );

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-live-init-clone-"));
  const initDir = path.join(base, "init-repo");
  const upstreamDir = path.join(base, "upstream");
  const cloneParent = path.join(base, "clones");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(initDir, { recursive: true });
  fs.mkdirSync(upstreamDir, { recursive: true });
  fs.mkdirSync(cloneParent, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });
  if (process.platform !== "win32") {
    fs.chmodSync(keyDir, 0o700);
  }
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PQVCS_KEY_DIR: keyDir,
    ORD_ALLOW_UNENCRYPTED_KEY: "1",
  };

  try {
    // 1. Live ord init --json
    const initClient = new OrdClient({
      executablePath: ordBin,
      repoDir: initDir,
      env,
    });
    const initRes = await initClient.init();
    assert.equal(initRes.schema, "pqvcs/init/v1");
    assert.equal(initRes.colocated, true);
    assert.equal(initRes.git_colocation, "active");
    assert.equal(fs.existsSync(path.join(initDir, ".ord")), true);

    // 2. Live ord clone --json from local Git upstream
    execFileSync("git", ["init", "-b", "main"], { cwd: upstreamDir, env });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: upstreamDir, env });
    execFileSync("git", ["config", "user.email", "test@ordinality.dev"], { cwd: upstreamDir, env });
    fs.writeFileSync(path.join(upstreamDir, "README.md"), "# Upstream\n", "utf8");
    execFileSync("git", ["add", "README.md"], { cwd: upstreamDir, env });
    execFileSync("git", ["commit", "-m", "initial"], { cwd: upstreamDir, env });

    const cloneClient = new OrdClient({
      executablePath: ordBin,
      repoDir: cloneParent,
      env,
    });
    const cloneRes = await cloneClient.clone(upstreamDir);
    assert.equal(cloneRes.colocated, true);
    assert.equal(cloneRes.url, upstreamDir);
    assert.equal(fs.existsSync(path.join(cloneRes.root, ".ord")), true);
    assert.equal(fs.existsSync(path.join(cloneRes.root, ".git")), true);
    assert.equal(fs.existsSync(path.join(cloneRes.root, "README.md")), true);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
