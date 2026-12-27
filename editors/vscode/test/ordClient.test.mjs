import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { OrdClient, OrdClientError, parseEnvelope } from "../out/ordClient.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

test("parseEnvelope parses ordinality.cli.v1 success and error hints", () => {
  const okJson = JSON.stringify({
    schema: "ordinality.cli.v1",
    command: "status",
    ok: true,
    data: { working_copy: "chg123", working_copy_prefix: "chg1", changes: [], conflicts: [], warnings: [] },
  });
  const parsed = parseEnvelope("status", okJson, "", 0);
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
    (err) => {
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
  const runOrd = (args) =>
    execFileSync(ORD_BIN, args, { cwd: repoDir, env, encoding: "utf8" });

  try {
    runOrd(["init", "--no-git"]);
    fs.writeFileSync(path.join(repoDir, "app.ts"), "export const x = 1;\n");
    runOrd(["save", "-m", "initial vscode fixture"]);

    // Run a coding agent that creates an agent file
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
  const runOrd = (args) =>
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
      (err) => {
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
  const runOrd = (args) =>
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
