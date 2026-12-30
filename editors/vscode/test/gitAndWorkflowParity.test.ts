import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";

import { OrdClient } from "../src/ordClient";

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

function makeTempRepo(prefix: string): {
  base: string;
  repoDir: string;
  keyDir: string;
  env: NodeJS.ProcessEnv;
  runOrd: (args: string[]) => string;
} {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const repoDir = path.join(base, "repo");
  const keyDir = path.join(base, "keys");
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(keyDir, { recursive: true });
  if (process.platform !== "win32") {
    fs.chmodSync(keyDir, 0o700);
  }
  const env = { ...process.env, PQVCS_KEY_DIR: keyDir };
  const runOrd = (args: string[]): string =>
    execFileSync(ORD_BIN, args, { cwd: repoDir, env, encoding: "utf8" });
  return { base, repoDir, keyDir, env, runOrd };
}

test("package.json contributes Git sync, history/clean, and agent commands", () => {
  const pkgPath = path.resolve(__dirname, "..", "..", "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    contributes: {
      commands: Array<{ command: string; icon?: string }>;
      menus: { "scm/title": Array<{ command: string; group?: string }> };
    };
  };
  const cmdIds = new Set(pkg.contributes.commands.map((c) => c.command));
  for (const expected of [
    "ordinality.gitSync",
    "ordinality.gitFetch",
    "ordinality.gitPull",
    "ordinality.gitPush",
    "ordinality.gitColocate",
    "ordinality.merge",
    "ordinality.split",
    "ordinality.revert",
    "ordinality.clean",
    "ordinality.agentReview",
    "ordinality.agentCheckpoint",
    "ordinality.agentRollback",
  ]) {
    assert.ok(cmdIds.has(expected), `missing command ${expected} in package.json`);
  }
  const scmTitleEntries = pkg.contributes.menus["scm/title"];
  const scmTitleCmds = new Set(scmTitleEntries.map((m) => m.command));
  assert.ok(scmTitleCmds.has("ordinality.gitSync"));
  assert.ok(scmTitleCmds.has("ordinality.gitPull"));
  assert.ok(scmTitleCmds.has("ordinality.gitPush"));

  const undoEntry = scmTitleEntries.find((m) => m.command === "ordinality.undo");
  const redoEntry = scmTitleEntries.find((m) => m.command === "ordinality.redo");
  assert.ok(
    undoEntry?.group?.startsWith("navigation"),
    `expected ordinality.undo in scm/title navigation group, got ${undoEntry?.group}`
  );
  assert.ok(
    redoEntry?.group?.startsWith("navigation"),
    `expected ordinality.redo in scm/title navigation group, got ${redoEntry?.group}`
  );
  const undoCmd = pkg.contributes.commands.find((c) => c.command === "ordinality.undo");
  const redoCmd = pkg.contributes.commands.find((c) => c.command === "ordinality.redo");
  assert.ok(undoCmd?.icon, "expected icon on ordinality.undo");
  assert.ok(redoCmd?.icon, "expected icon on ordinality.redo");
});

test("OrdinalityScmProvider statusBarCommands includes Git Sync and updates conflict indicator on refresh", async () => {
  const createdScm = {
    quickDiffProvider: undefined as unknown,
    inputBox: { placeholder: "", value: "" },
    acceptInputCommand: undefined as unknown,
    count: 0,
    statusBarCommands: [] as Array<{
      command: string;
      title: string;
      tooltip?: string;
      arguments?: unknown[];
    }>,
    createResourceGroup: () => ({
      hideWhenEmpty: false,
      resourceStates: [],
      dispose: () => {},
    }),
    dispose: () => {},
  };
  const fakeVscode = {
    scm: { createSourceControl: () => createdScm },
    Uri: {
      file: (p: string) => ({ scheme: "file", fsPath: p }),
      from: (o: unknown) => o,
    },
    workspace: {},
    TreeItem: class {},
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    EventEmitter: class {
      public event = () => ({ dispose: () => {} });
      public fire() {}
      public dispose() {}
    },
    ThemeIcon: class {},
  } as unknown as typeof vscode;
  let currentConflicts: Array<{ path: string; kind: string }> = [];
  let clientAvailable = true;
  const fakeClient = {
    status: async () => ({
      working_copy: "abcdef1234567890",
      working_copy_prefix: "abcdef12",
      changes: [],
      conflicts: currentConflicts,
      git: { status: "colocated", head: { state: "branch", branch: "main" } },
      warnings: [],
    }),
  } as unknown as OrdClient;

  const modAny = Module as unknown as {
    _load: (req: string, parent: unknown, isMain: boolean) => unknown;
  };
  const origLoad = modAny._load;
  modAny._load = (req: string, parent: unknown, isMain: boolean) => {
    if (req === "vscode") {
      return fakeVscode;
    }
    return origLoad.call(Module, req, parent, isMain);
  };
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { OrdinalityScmProvider } = require("../src/scmProvider") as {
      OrdinalityScmProvider: new (
        vscodeApi: typeof vscode,
        repoRoot: string,
        label: string,
        getClient: () => OrdClient | undefined
      ) => { refresh: () => Promise<void>; dispose: () => void };
    };
    const provider = new OrdinalityScmProvider(
      fakeVscode,
      "/tmp/repo",
      "repo",
      () => (clientAvailable ? fakeClient : undefined)
    );
    await provider.refresh();
    assert.deepEqual(
      createdScm.statusBarCommands.map((c) => c.command),
      ["ordinality.switch", "ordinality.gitSync"]
    );

    // Conflicts present -> appends repo-scoped resolveConflict status bar entry
    currentConflicts = [
      { path: "a.txt", kind: "text" },
      { path: "b.txt", kind: "text" },
    ];
    await provider.refresh();
    assert.deepEqual(
      createdScm.statusBarCommands.map((c) => c.command),
      ["ordinality.switch", "ordinality.gitSync", "ordinality.resolveConflict"]
    );
    assert.match(createdScm.statusBarCommands[2].title, /2 Conflicts/);
    assert.deepEqual(createdScm.statusBarCommands[2].arguments, [
      undefined,
      undefined,
      "/tmp/repo",
    ]);

    // Single conflict uses singular label
    currentConflicts = [{ path: "a.txt", kind: "text" }];
    await provider.refresh();
    assert.match(createdScm.statusBarCommands[2].title, /1 Conflict$/);

    // Conflicts cleared -> removes third status bar entry
    currentConflicts = [];
    await provider.refresh();
    assert.deepEqual(
      createdScm.statusBarCommands.map((c) => c.command),
      ["ordinality.switch", "ordinality.gitSync"]
    );

    // Unavailable client -> resets statusBarCommands
    clientAvailable = false;
    await provider.refresh();
    assert.deepEqual(createdScm.statusBarCommands, []);

    provider.dispose();
  } finally {
    modAny._load = origLoad;
  }
});

test("OrdClient live CLI contracts for git, merge, split, revert, and clean", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);
  const { base, repoDir, env, runOrd } = makeTempRepo("ord-vscode-parity-");
  const remoteDir = path.join(base, "remote.git");

  try {
    execFileSync("git", ["init", "--bare", remoteDir], { encoding: "utf8" });
    runOrd(["init", "--no-git"]);
    fs.writeFileSync(path.join(repoDir, "a.txt"), "one\n");
    fs.writeFileSync(path.join(repoDir, "b.txt"), "two\n");
    runOrd(["save", "-m", "add a and b"]);

    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      env,
    });

    // Split dry-run & apply (ord save advances @ to a fresh empty change; @- has a.txt & b.txt)
    const splitPreview = await client.split({
      revision: "@-",
      paths: ["a.txt"],
      message: "first split",
      dryRun: true,
    });
    assert.equal(splitPreview.dry_run, true);
    assert.equal(splitPreview.schema, "pqvcs/split/v1");

    const splitApplied = await client.split({
      revision: "@-",
      paths: ["a.txt"],
      message: "first split",
    });
    assert.equal(splitApplied.dry_run, false);
    assert.ok(splitApplied.op_id);

    // Revert dry-run & apply
    const revertPreview = await client.revert(["@-"], { dryRun: true });
    assert.equal(revertPreview.dry_run, true);
    assert.equal(revertPreview.schema, "pqvcs/revert/v1");

    const revertApplied = await client.revert(["@-"]);
    assert.equal(revertApplied.dry_run, false);
    assert.ok(revertApplied.op_id);

    // Merge dry-run & apply (divergent branch)
    runOrd(["branch", "create", "feature"]);
    fs.writeFileSync(path.join(repoDir, "main.txt"), "main\n");
    runOrd(["save", "-m", "main work"]);
    runOrd(["switch", "--non-interactive", "feature"]);
    fs.writeFileSync(path.join(repoDir, "feat.txt"), "feat\n");
    runOrd(["save", "-m", "feature work"]);
    runOrd(["switch", "--non-interactive", "main"]);

    const mergePreview = await client.merge(["feature"], { dryRun: true });
    assert.equal(mergePreview.dry_run, true);
    assert.equal(mergePreview.up_to_date, false);
    const mergeApplied = await client.merge(["feature"], {
      message: "merge feature",
    });
    assert.equal(mergeApplied.dry_run, false);
    assert.ok(mergeApplied.op_id);

    // Clean dry-run & force
    fs.writeFileSync(path.join(repoDir, ".gitignore"), "*.tmp\n");
    fs.writeFileSync(path.join(repoDir, "junk.tmp"), "ignore me\n");
    const cleanPreview = await client.clean({ dryRun: true, ignored: true });
    assert.equal(cleanPreview.dry_run, true);
    assert.ok(cleanPreview.paths.some((p) => p.path === "junk.tmp"));
    assert.ok(fs.existsSync(path.join(repoDir, "junk.tmp")));

    const cleanApplied = await client.clean({ force: true, ignored: true });
    assert.equal(cleanApplied.dry_run, false);
    assert.ok(cleanApplied.removed >= 1);
    assert.ok(!fs.existsSync(path.join(repoDir, "junk.tmp")));

    // Git colocate, sync, push dry-run & push, fetch, pull dry-run
    const colocate = await client.gitColocate();
    assert.equal(colocate.colocated, true);
    const synced = await client.gitSync();
    assert.equal(synced.schema, "pqvcs/git-sync/v1");

    execFileSync("git", ["remote", "add", "origin", remoteDir], {
      cwd: repoDir,
      encoding: "utf8",
    });
    const pushPreview = await client.gitPush({
      remote: "origin",
      setUpstream: true,
      dryRun: true,
    });
    assert.equal(pushPreview.dry_run, true);
    assert.equal(pushPreview.remote, "origin");

    const pushApplied = await client.gitPush({
      remote: "origin",
      setUpstream: true,
    });
    assert.equal(pushApplied.dry_run, false);

    const fetched = await client.gitFetch({ remote: "origin" });
    assert.equal(fetched.schema, "pqvcs/git-fetch/v1");

    const pullPreview = await client.gitPull({
      remote: "origin",
      dryRun: true,
    });
    assert.equal(pullPreview.dry_run, true);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
