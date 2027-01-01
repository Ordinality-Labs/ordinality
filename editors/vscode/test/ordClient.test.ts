import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";

import {
  OrdClient,
  OrdClientError,
  parseEnvelope,
  resolveExecInvocation,
} from "../src/ordClient";
import { buildDiffArgs } from "../src/opsArgs";
import { createMockOrdScript } from "./scmWorkflowsHarness";

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

test("resolveExecInvocation wraps JS scripts with node on win32 without shell", () => {
  assert.deepEqual(
    resolveExecInvocation(
      "C:\\tmp\\mock-ord.mjs",
      ["--json", "status"],
      "win32",
      "C:\\Program Files\\nodejs\\node.exe"
    ),
    {
      command: "C:\\Program Files\\nodejs\\node.exe",
      args: ["C:\\tmp\\mock-ord.mjs", "--json", "status"],
    }
  );
  assert.deepEqual(
    resolveExecInvocation(
      "C:\\repo\\target\\debug\\ord.exe",
      ["--json", "status"],
      "win32",
      "C:\\Program Files\\nodejs\\node.exe"
    ),
    {
      command: "C:\\repo\\target\\debug\\ord.exe",
      args: ["--json", "status"],
    }
  );
  assert.deepEqual(
    resolveExecInvocation(
      "/tmp/mock-ord.mjs",
      ["--json", "status"],
      "linux",
      "/usr/bin/node"
    ),
    {
      command: "/tmp/mock-ord.mjs",
      args: ["--json", "status"],
    }
  );
});

test("parseEnvelope parses ordinality.cli.v1 success and error hints", () => {
  const okJson = JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "status",
    ok: true,
    data: { working_copy: "chg123", working_copy_prefix: "chg1", changes: [], conflicts: [], warnings: [] },
  });
  const parsed = parseEnvelope<{ working_copy: string }>("status", okJson, "", 0);
  assert.equal(parsed.working_copy, "chg123");

  const lockErrJson = JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "status",
    ok: false,
    error: {
      kind: "lock_busy",
      message: "repository lock is held by another process",
      hint: "retry with --lock-timeout 10s",
    },
  });
  assert.throws(
    () => parseEnvelope("status", "", lockErrJson, 1),
    (err: unknown) => {
      assert.ok(err instanceof OrdClientError);
      assert.equal(err.kind, "lock_busy");
      assert.equal(err.hint, "retry with --lock-timeout 10s");
      return true;
    }
  );
});

test("OrdClient integrates with a live .ord repository over ordinality.cli.v1 JSON", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-e2e-"));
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

  try {
    runOrd(["init", "--no-git"]);
    fs.writeFileSync(path.join(repoDir, "app.ts"), "export const x = 1;\n");
    runOrd(["save", "-m", "initial vscode fixture"]);

    // Run a coding agent that creates an agent file
    if (
      process.platform === "linux" &&
      process.env.CI &&
      fs.existsSync("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") &&
      fs
        .readFileSync(
          "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
          "utf8"
        )
        .trim() !== "0"
    ) {
      try {
        execFileSync(
          "sudo",
          ["-n", "sysctl", "-w", "kernel.apparmor_restrict_unprivileged_userns=0"],
          { stdio: "ignore" }
        );
      } catch {
        // Best-effort only; ord agent fails closed if userns remain restricted.
      }
    }
    if (process.platform === "win32") {
      runOrd([
        "agent",
        "--name",
        "vscode-agent",
        "--",
        "cmd",
        "/C",
        "echo agent > agent_out.txt",
      ]);
    } else {
      runOrd([
        "agent",
        "--name",
        "vscode-agent",
        "--",
        "sh",
        "-c",
        "printf 'agent\\n' > agent_out.txt",
      ]);
    }

    // Modify app.ts in working copy
    fs.writeFileSync(
      path.join(repoDir, "app.ts"),
      "export const x = 2;\nexport const y = 3;\n"
    );

    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    const status = await client.status();
    assert.ok(status.working_copy.length > 0);
    assert.ok(status.changes.some((c) => c.path === "app.ts"));

    const baseContent = await client.fileShow("app.ts", "@-");
    assert.equal(baseContent, "export const x = 1;\n");

    const log = await client.log(20);
    assert.ok(log.revisions.some((r) => r.description.includes("initial vscode fixture")));

    const blame = await client.blame("app.ts");
    assert.ok(blame.lines.length >= 1);
    assert.ok(blame.lines[0].change_id.length > 0);

    const evolog = await client.evolog("@");
    assert.ok(evolog.entries.length >= 1);

    const conflicts = await client.conflicts();
    assert.equal(conflicts.conflicts.length, 0);

    const verify = await client.verify();
    assert.ok(verify.operations >= 1);
    assert.ok(verify.signers.length >= 1);

    // Dry-run-first agent run undo
    const agents = await client.agentList();
    assert.equal(agents.runs.length, 1);
    const runId = agents.runs[0].run_id;

    const dryRun = await client.undoRunDryRun(runId);
    assert.equal(dryRun.dry_run, true);
    assert.ok(dryRun.plans.some((p) => p.path === "agent_out.txt"));
    assert.ok(fs.existsSync(path.join(repoDir, "agent_out.txt")));

    const applied = await client.undoRunConfirm(runId);
    assert.equal(applied.dry_run, false);
    assert.ok(applied.op_id);
    assert.equal(fs.existsSync(path.join(repoDir, "agent_out.txt")), false);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient terminates options before leading-dash filenames", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-leading-dash-"));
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

  try {
    runOrd(["init", "--no-git", "--non-interactive"]);
    fs.writeFileSync(path.join(repoDir, "--help"), "canary line\n");
    runOrd(["save", "-m", "add leading-dash filename", "--non-interactive"]);

    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    const content = await client.fileShow("--help", "@");
    assert.equal(content, "canary line\n");

    const blame = await client.blame("--help");
    assert.ok(blame.lines.some((line) => line.content.includes("canary line")));

    await assert.rejects(
      () => client.proofShow("--help"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "invalid_proof_bundle");
        return true;
      }
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient everyday write commands (save, describe, branch, switch, squash, rebase) work over ordinality.cli.v1 JSON", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-writes-"));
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

  try {
    runOrd(["init", "--no-git", "--non-interactive"]);
    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    // save
    fs.writeFileSync(path.join(repoDir, "base.txt"), "v1\n");
    const saved1 = await client.save("base commit");
    assert.equal(saved1.dry_run, false);
    assert.equal(saved1.description, "base commit");
    assert.equal(saved1.summary.added, 1);

    // describe (dry-run then apply on saved revision @-)
    const descDry = await client.describe("base commit updated", {
      revision: "@-",
      dryRun: true,
    });
    assert.equal(descDry.dry_run, true);
    assert.equal(descDry.description, "base commit updated");

    const descApplied = await client.describe("base commit updated", {
      revision: "@-",
    });
    assert.equal(descApplied.dry_run, false);
    assert.equal(descApplied.description, "base commit updated");

    // branch create & list
    const createdBranch = await client.branchCreate("feat");
    assert.equal(createdBranch.name, "feat");
    assert.equal(createdBranch.created, true);

    const branches = await client.branchList();
    assert.ok(branches.branches.some((b) => b.name === "feat"));

    // switch (dry-run then apply)
    const switchDry = await client.switchTarget("feat", { dryRun: true });
    assert.equal(switchDry.dry_run, true);
    assert.equal(switchDry.head.branch, "feat");

    const switched = await client.switchTarget("feat");
    assert.equal(switched.dry_run, false);
    assert.equal(switched.head.branch, "feat");

    // Create two changes on feat and squash the top one into its parent
    fs.writeFileSync(path.join(repoDir, "feat1.txt"), "one\n");
    await client.save("feat part 1");
    fs.writeFileSync(path.join(repoDir, "feat2.txt"), "two\n");
    await client.save("feat part 2");

    const squashDry = await client.squash({
      revision: "@",
      message: "feat combined",
      dryRun: true,
    });
    assert.equal(squashDry.dry_run, true);
    assert.ok(squashDry.source_change_prefix.length > 0);
    assert.ok(squashDry.dest_change_prefix.length > 0);

    const squashed = await client.squash({
      revision: "@",
      message: "feat combined",
    });
    assert.equal(squashed.dry_run, false);
    assert.ok(squashed.op_id);

    // Create a branch from root/main and rebase feat onto it
    const logBefore = await client.log(20);
    const baseRev = logBefore.revisions.find((r) =>
      r.description.includes("base commit updated")
    );
    assert.ok(baseRev, "expected base revision in log");

    await client.switchTarget(baseRev.revision, { detach: true });
    await client.branchCreate("mainline");
    await client.switchTarget("mainline");
    fs.writeFileSync(path.join(repoDir, "mainline.txt"), "main\n");
    await client.save("mainline advance");

    const rebaseDry = await client.rebase("mainline", {
      source: "feat",
      dryRun: true,
    });
    assert.equal(rebaseDry.dry_run, true);
    assert.equal(rebaseDry.noop, false);
    assert.ok(rebaseDry.rebased_count >= 1);

    const rebased = await client.rebase("mainline", { source: "feat" });
    assert.equal(rebased.dry_run, false);
    assert.ok(rebased.rebased_count >= 1);

    // branch delete
    const deleted = await client.branchDelete("feat");
    assert.equal(deleted.name, "feat");
    assert.ok(deleted.op_id);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient recovery, oplog, restore, and conflict resolution work over ordinality.cli.v1 JSON", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-recovery-"));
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

  try {
    runOrd(["init", "--no-git", "--non-interactive"]);
    const client = new OrdClient({
      executablePath: ORD_BIN,
      repoDir,
      lockTimeout: "5s",
      env,
    });

    // Save v1 and v2
    fs.writeFileSync(path.join(repoDir, "file.txt"), "v1\n");
    await client.save("save v1");
    fs.writeFileSync(path.join(repoDir, "file.txt"), "v2\n");
    await client.save("save v2");

    // 1. General undo (dry-run then apply) & redo (dry-run then apply) on an unsaved edit
    fs.writeFileSync(path.join(repoDir, "file.txt"), "v3-unsaved\n");
    const undoDry = await client.undo({ dryRun: true });
    assert.equal(undoDry.dry_run, true);
    assert.equal(undoDry.target_op_type, "snapshot");
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v3-unsaved\n");

    const undoApplied = await client.undo();
    assert.equal(undoApplied.dry_run, false);
    assert.ok(undoApplied.op_id);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v2\n");

    const redoDry = await client.redo({ dryRun: true });
    assert.equal(redoDry.dry_run, true);
    assert.ok(redoDry.target_op_id);

    const redoApplied = await client.redo();
    assert.equal(redoApplied.dry_run, false);
    assert.ok(redoApplied.op_id);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v3-unsaved\n");
    await client.restore(["file.txt"]);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v2\n");

    // 2. Single-file restore (dry-run then apply)
    fs.writeFileSync(path.join(repoDir, "file.txt"), "dirty\n");
    fs.writeFileSync(path.join(repoDir, "other.txt"), "keep-me\n");
    const restoreDry = await client.restore(["file.txt"], { dryRun: true });
    assert.equal(restoreDry.dry_run, true);
    assert.deepEqual(restoreDry.paths, ["file.txt"]);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "dirty\n");

    const restoreApplied = await client.restore(["file.txt"]);
    assert.equal(restoreApplied.dry_run, false);
    assert.ok(restoreApplied.op_id);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v2\n");
    assert.equal(fs.readFileSync(path.join(repoDir, "other.txt"), "utf8"), "keep-me\n");
    fs.unlinkSync(path.join(repoDir, "other.txt"));

    // 3. opLog, opShow, opRestore (dry-run then apply)
    const opLog = await client.opLog(20);
    assert.ok(opLog.operations.length >= 3);
    const saveOps = opLog.operations.filter((o) => o.op_type === "save");
    const saveV1Op = saveOps[saveOps.length - 1];
    assert.ok(saveV1Op, "expected earliest save operation");

    const shown = await client.opShow(saveV1Op.op_id, { stat: true });
    assert.equal(shown.op_id, saveV1Op.op_id);
    assert.ok(Array.isArray(shown.branches));

    await client.branchCreate("post-v2");
    const opRestoreDry = await client.opRestore(saveV1Op.op_id, { dryRun: true });
    assert.equal(opRestoreDry.dry_run, true);
    assert.equal(opRestoreDry.op_id, null);
    assert.equal(opRestoreDry.target_op_id, saveV1Op.op_id);
    assert.ok(opRestoreDry.branches.some((b) => b.name === "post-v2" && b.status === "deleted"));
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v2\n");

    const opRestoreApplied = await client.opRestore(saveV1Op.op_id);
    assert.equal(opRestoreApplied.dry_run, false);
    assert.ok(opRestoreApplied.op_id);
    assert.equal(opRestoreApplied.target_op_id, saveV1Op.op_id);
    assert.equal(fs.readFileSync(path.join(repoDir, "file.txt"), "utf8"), "v1\n");

    // 4. Conflict resolution: create a conflict via rebase, test resolveTake and resolveMarkResolved
    await client.branchCreate("base-br");
    await client.switchTarget("base-br");
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "base\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "base\n");
    await client.save("conflict base");

    // Branch sideA
    await client.branchCreate("sideA");
    await client.switchTarget("sideA");
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "sideA-c1\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "sideA-c2\n");
    await client.save("sideA edits");

    // Branch sideB from conflict base
    const logForBase = await client.log(20);
    const baseChange = logForBase.revisions.find((r) =>
      r.description.includes("conflict base")
    );
    assert.ok(baseChange);
    await client.switchTarget(baseChange.revision, { detach: true });
    await client.branchCreate("sideB");
    await client.switchTarget("sideB");
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "sideB-c1\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "sideB-c2\n");
    await client.save("sideB edits");

    // Rebase sideB onto sideA -> conflicts on c1.txt and c2.txt
    const rebased = await client.rebase("sideA", { source: "sideB" });
    assert.ok(Array.isArray(rebased.conflicts) && rebased.conflicts.length >= 1);
    await client.switchTarget("sideB");

    const conflictsBefore = await client.conflicts();
    assert.ok(conflictsBefore.conflicts.some((c) => c.path === "c1.txt"));
    assert.ok(conflictsBefore.conflicts.some((c) => c.path === "c2.txt"));

    // Resolve c1.txt via --take current (dry-run then apply)
    const takeDry = await client.resolveTake("current", ["c1.txt"], { dryRun: true });
    assert.equal(takeDry.dry_run, true);
    assert.equal(takeDry.mode, "take");
    assert.equal(takeDry.resolved[0].path, "c1.txt");

    const takeApplied = await client.resolveTake("current", ["c1.txt"]);
    assert.equal(takeApplied.dry_run, false);
    assert.ok(takeApplied.op_id);

    // c2.txt still contains conflict markers -> markResolved without --allow-markers MUST reject
    await assert.rejects(
      () => client.resolveMarkResolved(["c2.txt"], { dryRun: true }),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.match(err.message, /conflict markers/i);
        return true;
      }
    );

    // Manually edit c2.txt to remove markers, then markResolved (dry-run then apply)
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "manually-merged\n");
    const markDry = await client.resolveMarkResolved(["c2.txt"], { dryRun: true });
    assert.equal(markDry.dry_run, true);
    assert.equal(markDry.mode, "mark_resolved");

    const markApplied = await client.resolveMarkResolved(["c2.txt"]);
    assert.equal(markApplied.dry_run, false);
    assert.ok(markApplied.op_id);

    const conflictsAfter = await client.conflicts();
    assert.equal(conflictsAfter.conflicts.length, 0);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient.fileShow returns empty string only for PathNotFound and throws OrdClientError on operational failures", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-fileshow-err-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(repoDir, { recursive: true });

  const mockScript = path.join(base, "mock-ord.mjs");
  const scriptSource = `#!/usr/bin/env node
const args = process.argv.slice(2);
const revIdx = args.indexOf("-r");
const rev = revIdx >= 0 ? args[revIdx + 1] : "";
const file = args[args.length - 1];
if (file === "ok.txt") {
  process.stdout.write("hello world\\n");
  process.exit(0);
}
if (file === "missing-human.txt") {
  process.stderr.write("ord: path not found: missing-human.txt\\nhint: run 'ord status' or 'ord file list' to check tracked and working-copy paths\\n");
  process.exit(1);
}
if (file === "missing-json.txt") {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "file show",
    ok: false,
    error: { kind: "path_not_found", message: "path not found: missing-json.txt", hint: "run 'ord status'" }
  }) + "\\n");
  process.exit(1);
}
if (file === "locked.txt") {
  process.stderr.write("ord: timed out waiting for repository lock held by pid 4242\\nhint: retry with --lock-timeout 10s\\n");
  process.exit(1);
}
if (rev === "bad-rev") {
  process.stderr.write("ord: unknown revision: bad-rev\\nhint: run 'ord log' to see available revisions\\n");
  process.exit(1);
}
process.stderr.write("ord: unexpected io error\\n");
process.exit(1);
`;
  fs.writeFileSync(mockScript, scriptSource, { mode: 0o755 });
  if (process.platform !== "win32") {
    fs.chmodSync(mockScript, 0o755);
  }

  try {
    const client = new OrdClient({
      executablePath: mockScript,
      repoDir,
      lockTimeout: "1s",
    });

    assert.equal(await client.fileShow("ok.txt", "@-"), "hello world\n");
    assert.equal(await client.fileShow("missing-human.txt", "@-"), "");
    assert.equal(await client.fileShow("missing-json.txt", "@-"), "");

    await assert.rejects(
      () => client.fileShow("locked.txt", "@-"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.command, "file show");
        assert.equal(err.kind, "locked");
        assert.match(err.message, /timed out waiting for repository lock/i);
        assert.equal(err.hint, "retry with --lock-timeout 10s");
        return true;
      }
    );

    await assert.rejects(
      () => client.fileShow("any.txt", "bad-rev"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.command, "file show");
        assert.equal(err.kind, "unknown_revision");
        assert.match(err.message, /unknown revision: bad-rev/i);
        assert.match(err.hint ?? "", /ord log/i);
        return true;
      }
    );

    const missingBinClient = new OrdClient({
      executablePath: path.join(base, "definitely-missing-ord-bin"),
      repoDir,
      lockTimeout: "1s",
    });
    await assert.rejects(
      () => missingBinClient.fileShow("ok.txt", "@-"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.command, "file show");
        assert.equal(err.kind, "spawn_failed");
        assert.match(err.message, /could not find/i);
        return true;
      }
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient.resolveExtractContent returns empty string only for absent conflict sides and propagates other errors", async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-extract-err-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(repoDir, { recursive: true });

  const mockScript = path.join(base, "mock-ord.mjs");
  const scriptSource = `#!/usr/bin/env node
import * as fs from "node:fs";
const args = process.argv.slice(2);
const sideIdx = args.indexOf("--side");
const side = sideIdx >= 0 ? args[sideIdx + 1] : "";
const extractIdx = args.indexOf("--extract");
const dest = extractIdx >= 0 ? args[extractIdx + 1] : "";
const revIdx = args.indexOf("-r");
const rev = revIdx >= 0 ? args[revIdx + 1] : "";

if (rev === "bad-rev") {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "resolve",
    ok: false,
    error: { kind: "unknown_revision", message: "unknown revision: bad-rev", hint: "run 'ord log'" }
  }) + "\\n");
  process.exit(1);
}
if (side === "after") {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "resolve",
    ok: false,
    error: { kind: "resolve_error", message: "cannot extract after side of c.txt: side is absent" }
  }) + "\\n");
  process.exit(1);
}
if (side === "locked-side") {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "resolve",
    ok: false,
    error: { kind: "locked", message: "repository lock timed out", hint: "retry with --lock-timeout 10s" }
  }) + "\\n");
  process.exit(1);
}
if (side === "current") {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "resolve",
    ok: false,
    error: { kind: "resolve_error", message: "cannot select 'current' on 3-sided conflict at c.txt: pass an explicit side index ('side-1'..='side-3')" }
  }) + "\\n");
  process.exit(1);
}
fs.writeFileSync(dest, "extracted side content\\n");
process.stdout.write(JSON.stringify({
  schema: "ordinality.cli.v1",
  command: "resolve",
  ok: true,
  data: { schema: "ordinality.resolve.v1", mode: "extract", revision: "@", is_working_copy: true, path: "c.txt", side, destination: dest, kind: "file" }
}) + "\\n");
`;
  fs.writeFileSync(mockScript, scriptSource, { mode: 0o755 });
  if (process.platform !== "win32") {
    fs.chmodSync(mockScript, 0o755);
  }

  try {
    const client = new OrdClient({
      executablePath: mockScript,
      repoDir,
      lockTimeout: "1s",
    });

    assert.equal(
      await client.resolveExtractContent("c.txt", "side-1"),
      "extracted side content\n"
    );
    assert.equal(await client.resolveExtractContent("c.txt", "after"), "");

    await assert.rejects(
      () => client.resolveExtractContent("c.txt", "locked-side"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "locked");
        assert.match(err.hint ?? "", /lock-timeout/i);
        return true;
      }
    );

    await assert.rejects(
      () => client.resolveExtractContent("c.txt", "current"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "resolve_error");
        assert.match(err.message, /3-sided conflict/i);
        return true;
      }
    );

    await assert.rejects(
      () => client.resolveExtractContent("c.txt", "side-1", { revision: "bad-rev" }),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "unknown_revision");
        return true;
      }
    );

    const missingBinClient = new OrdClient({
      executablePath: path.join(base, "definitely-missing-ord-bin"),
      repoDir,
      lockTimeout: "1s",
    });
    await assert.rejects(
      () => missingBinClient.resolveExtractContent("c.txt", "side-1"),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "spawn_failed");
        return true;
      }
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient.diff formats --from, --to, and --stat arguments and parses DiffData", async () => {
  assert.deepEqual(buildDiffArgs({ from: "rev_a", to: "rev_b", stat: true }), ["diff", "--from", "rev_a", "--to", "rev_b", "--stat"]);
  assert.deepEqual(buildDiffArgs({ to: "rev_b" }), ["diff", "--to", "rev_b"]);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-diff-"));
  const repoDir = path.join(base, "repo");
  fs.mkdirSync(repoDir, { recursive: true });
  const logFile = path.join(base, "calls.jsonl");
  const mockOrd = createMockOrdScript(base, logFile, {
    "diff --from rev_pred_1 --to rev_snap_2 --stat": {
      command: "diff",
      data: {
        from: "rev_pred_1", to: "rev_snap_2", to_tree: "tree_2",
        files: [{ path: "src/a.ts", change: "modified", binary: false, insertions: 3, deletions: 1 }],
        summary: { files: 1, insertions: 3, deletions: 1 },
      },
    },
  });
  try {
    const client = new OrdClient({ executablePath: mockOrd, repoDir, lockTimeout: "1s" });
    const res = await client.diff({ from: "rev_pred_1", to: "rev_snap_2", stat: true });
    assert.deepEqual([res.from, res.to, res.files[0]?.path], ["rev_pred_1", "rev_snap_2", "src/a.ts"]);
    const logged = JSON.parse(fs.readFileSync(logFile, "utf8").trim()) as string[];
    assert.deepEqual(logged.slice(-6), ["diff", "--from", "rev_pred_1", "--to", "rev_snap_2", "--stat"]);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
