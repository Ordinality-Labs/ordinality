import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";

import {
  collectConflictPaths,
  countConflicts,
  formatDescribeAppliedMessage,
  formatRebaseAppliedMessage,
  formatRebaseDryRunMessage,
  formatSquashAppliedMessage,
  formatSquashDryRunMessage,
  formatSwitchAppliedMessage,
  formatSwitchDryRunMessage,
} from "../src/dialogFormatting";
import { OrdClient, OrdClientError } from "../src/ordClient";
import {
  validateDescribeData,
  validateRebaseData,
  validateSquashData,
  validateSwitchData,
} from "../src/payloadValidation";

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const ORD_BIN = path.join(
  REPO_ROOT,
  "target",
  "debug",
  process.platform === "win32" ? "ord.exe" : "ord"
);

function createMockOrdScript(
  dir: string,
  responses: Record<string, { command?: string; data: unknown }>
): string {
  const scriptPath = path.join(dir, "mock-ord.mjs");
  const respFile = path.join(dir, "responses.json");
  fs.writeFileSync(respFile, JSON.stringify(responses, null, 2));
  const code = `#!/usr/bin/env node
import * as fs from "node:fs";
const args = process.argv.slice(2);
const responses = JSON.parse(fs.readFileSync(${JSON.stringify(respFile)}, "utf8"));
const jsonIdx = args.indexOf("--json");
const cmdArgs = jsonIdx >= 0 ? args.slice(jsonIdx + 1) : args;
const key = cmdArgs.join(" ");
const entry = responses[key] ?? responses[cmdArgs[0]];
if (!entry) {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: cmdArgs[0] ?? "ord",
    ok: false,
    error: { kind: "mock_unmatched", message: "no mock for: " + key }
  }) + "\\n");
  process.exit(1);
}
process.stdout.write(JSON.stringify({
  schema: "ordinality.cli.v1",
  command: entry.command ?? cmdArgs[0],
  ok: true,
  data: entry.data
}) + "\\n");
`;
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  if (process.platform !== "win32") {
    fs.chmodSync(scriptPath, 0o755);
  }
  return scriptPath;
}

test("live CLI JSON contracts for switch, rebase, squash, and describe match OrdClient validators and dialog formatters", async () => {
  assert.ok(fs.existsSync(ORD_BIN), `expected built ord binary at ${ORD_BIN}`);

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-contracts-"));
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

    // Base commit with shared files
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "base-c1\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "base-c2\n");
    fs.writeFileSync(path.join(repoDir, "only-a.txt"), "base-a\n");
    const baseSaved = await client.save("base");
    assert.ok(baseSaved.revision);

    // Describe (dry-run & applied)
    const descDry = await client.describe("base described", {
      revision: baseSaved.revision,
      dryRun: true,
    });
    assert.equal(descDry.dry_run, true);
    assert.ok(Array.isArray(descDry.conflicts));
    const descApplied = await client.describe("base described", {
      revision: baseSaved.revision,
    });
    assert.equal(descApplied.dry_run, false);
    assert.ok(Array.isArray(descApplied.conflicts));
    const descMsg = formatDescribeAppliedMessage(descApplied);
    assert.doesNotMatch(descMsg, /\[object Object\]/);
    assert.match(descMsg, /Updated description for/);

    // Branch A modifies c1.txt, c2.txt, only-a.txt
    await client.branchCreate("branch-a");
    await client.switchTarget("branch-a");
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "branch-a-c1\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "branch-a-c2\n");
    fs.writeFileSync(path.join(repoDir, "only-a.txt"), "branch-a-only\n");
    await client.save("branch-a changes");

    // Branch B from base modifies c1.txt and c2.txt differently
    const logAfterA = await client.log(20);
    const baseRev = logAfterA.revisions.find((r) =>
      r.description.includes("base described")
    );
    assert.ok(baseRev, "expected base revision in log");

    await client.switchTarget(baseRev.revision, { detach: true });
    await client.branchCreate("branch-b");
    await client.switchTarget("branch-b");
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "branch-b-c1\n");
    fs.writeFileSync(path.join(repoDir, "c2.txt"), "branch-b-c2\n");
    await client.save("branch-b part 1");

    // 1. switch --dry-run (clean, with file changes in preview.paths)
    const cleanSwitchDry = await client.switchTarget("branch-a", {
      dryRun: true,
    });
    assert.equal(cleanSwitchDry.dry_run, true);
    assert.ok(Array.isArray(cleanSwitchDry.conflicts));
    assert.equal(cleanSwitchDry.conflicts.length, 0);
    assert.ok(
      Array.isArray(cleanSwitchDry.paths) && cleanSwitchDry.paths.length > 0,
      "expected dry-run switch to emit non-empty paths array"
    );
    const cleanSwitchMsg = formatSwitchDryRunMessage("branch-a", cleanSwitchDry);
    assert.match(cleanSwitchMsg, /Working copy files: \d+ file change\(s\)/);
    assert.doesNotMatch(cleanSwitchMsg, /Conflicts:/);
    assert.doesNotMatch(cleanSwitchMsg, /\[object Object\]/);

    // 2. switch --dry-run --carry with conflicting unsaved edit -> conflicts is string[]
    fs.writeFileSync(path.join(repoDir, "c1.txt"), "unsaved-conflicting-c1\n");
    const conflictSwitchDry = await client.switchTarget("branch-a", {
      carry: true,
      dryRun: true,
    });
    assert.equal(conflictSwitchDry.dry_run, true);
    assert.ok(
      Array.isArray(conflictSwitchDry.conflicts) &&
        conflictSwitchDry.conflicts.includes("c1.txt"),
      `expected c1.txt in switch dry-run conflicts, got ${JSON.stringify(conflictSwitchDry.conflicts)}`
    );
    const conflictSwitchMsg = formatSwitchDryRunMessage(
      "branch-a",
      conflictSwitchDry
    );
    assert.match(conflictSwitchMsg, /Conflicts: 1 \(c1\.txt\)\./);
    assert.doesNotMatch(conflictSwitchMsg, /\[object Object\]/);

    // Restore unsaved edit before squash & rebase
    await client.restore(["c1.txt"]);

    // 3. squash --dry-run and squash (applied) on @- (combines part 2 into part 1)
    fs.writeFileSync(path.join(repoDir, "b-extra.txt"), "extra\n");
    await client.save("branch-b part 2");

    const squashDry = await client.squash({
      revision: "@-",
      message: "branch-b squashed",
      dryRun: true,
    });
    assert.equal(squashDry.dry_run, true);
    assert.ok(Array.isArray(squashDry.conflicts));
    const squashDryMsg = formatSquashDryRunMessage("@-", squashDry);
    assert.match(squashDryMsg, /Conflicts: 0/);
    assert.doesNotMatch(squashDryMsg, /\[object Object\]/);

    const squashApplied = await client.squash({
      revision: "@-",
      message: "branch-b squashed",
    });
    assert.equal(squashApplied.dry_run, false);
    assert.ok(Array.isArray(squashApplied.conflicts));
    const squashAppliedMsg = formatSquashAppliedMessage(squashApplied);
    assert.match(squashAppliedMsg, /Squashed /);
    assert.doesNotMatch(squashAppliedMsg, /\[object Object\]/);

    // 4. rebase --dry-run and rebase (applied) with real conflicts on c1.txt & c2.txt
    const rebaseDry = await client.rebase("branch-a", {
      source: "branch-b",
      dryRun: true,
    });
    assert.equal(rebaseDry.dry_run, true);
    assert.equal(rebaseDry.noop, false);
    assert.ok(
      Array.isArray(rebaseDry.conflicts) && rebaseDry.conflicts.length >= 1
    );
    assert.ok(countConflicts(rebaseDry.conflicts) >= 2);
    const rebaseDryPaths = collectConflictPaths(rebaseDry.conflicts);
    assert.ok(rebaseDryPaths.includes("c1.txt"));
    assert.ok(rebaseDryPaths.includes("c2.txt"));

    const rebaseDryMsg = formatRebaseDryRunMessage(
      "branch-b",
      "branch-a",
      rebaseDry
    );
    assert.match(rebaseDryMsg, /Conflicts: 2 (?:across \d+ revision\(s\) )?\(/);
    assert.match(rebaseDryMsg, /c1\.txt/);
    assert.match(rebaseDryMsg, /c2\.txt/);
    assert.doesNotMatch(rebaseDryMsg, /\[object Object\]/);

    const rebaseApplied = await client.rebase("branch-a", {
      source: "branch-b",
    });
    assert.equal(rebaseApplied.dry_run, false);
    assert.ok(
      Array.isArray(rebaseApplied.conflicts) &&
        rebaseApplied.conflicts.length >= 1
    );
    const rebaseAppliedMsg = formatRebaseAppliedMessage(
      "branch-a",
      rebaseApplied
    );
    assert.match(rebaseAppliedMsg, /2 conflict\(s\):/);
    assert.match(rebaseAppliedMsg, /c1\.txt/);
    assert.match(rebaseAppliedMsg, /c2\.txt/);
    assert.doesNotMatch(rebaseAppliedMsg, /\[object Object\]/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("OrdClient runtime payload validation rejects unexpected field types with protocol_error", async () => {
  const makeErr = (cmd: string, msg: string): OrdClientError =>
    new OrdClientError(cmd, "protocol_error", msg);

  // Numeric conflicts (the old mismatched shape) must throw
  assert.throws(
    () =>
      validateSwitchData(
        {
          dry_run: true,
          head: { state: "attached", branch: "main" },
          created_branch: false,
          revision: "rev1",
          change_id: "chg1",
          carried_edits: false,
          conflicts: 2,
        },
        makeErr
      ),
    (err: unknown) =>
      err instanceof OrdClientError &&
      err.kind === "protocol_error" &&
      /expected 'conflicts' to be an array of strings, got number/.test(
        err.message
      )
  );

  assert.throws(
    () =>
      validateDescribeData(
        {
          schema: "pqvcs/describe/v1",
          dry_run: false,
          change_prefix: "chg1",
          revision_prefix: "rev1",
          description: "msg",
          replayed_descendants: 0,
          conflicts: 0,
        },
        makeErr
      ),
    (err: unknown) =>
      err instanceof OrdClientError &&
      err.kind === "protocol_error" &&
      /expected 'conflicts' to be an array of conflict objects, got number/.test(
        err.message
      )
  );

  assert.throws(
    () =>
      validateSquashData(
        {
          schema: "pqvcs/squash/v1",
          dry_run: true,
          source_change_prefix: "chg1",
          dest_change_prefix: "chg2",
          dest_revision_prefix: "rev2",
          conflicts: [{ revision: null, paths: [42] }],
        },
        makeErr
      ),
    (err: unknown) =>
      err instanceof OrdClientError &&
      err.kind === "protocol_error" &&
      /expected 'conflicts\[0\]\.paths\[0\]' to be a string, got number/.test(
        err.message
      )
  );

  assert.throws(
    () =>
      validateRebaseData(
        {
          schema: "pqvcs/rebase/v1",
          dry_run: false,
          noop: false,
          rebased_count: 1,
          conflicts: "bad",
        },
        makeErr
      ),
    (err: unknown) =>
      err instanceof OrdClientError &&
      err.kind === "protocol_error" &&
      /expected 'conflicts' to be an array of conflict objects, got string/.test(
        err.message
      )
  );

  // End-to-end OrdClient rejection via mock CLI
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "ord-validate-mock-"));
  try {
    const mockOrd = createMockOrdScript(base, {
      "switch --non-interactive --dry-run -- main": {
        command: "switch",
        data: {
          dry_run: true,
          head: { state: "attached", branch: "main" },
          created_branch: false,
          revision: "rev1",
          change_id: "chg1",
          carried_edits: false,
          conflicts: 1,
        },
      },
      "rebase -s @ -d main --dry-run": {
        command: "rebase",
        data: {
          schema: "pqvcs/rebase/v1",
          dry_run: true,
          noop: false,
          rebased_count: 1,
          conflicts: 1,
        },
      },
    });
    const client = new OrdClient({ executablePath: mockOrd, repoDir: base });
    await assert.rejects(
      () => client.switchTarget("main", { dryRun: true }),
      (err: unknown) => err instanceof OrdClientError && err.kind === "protocol_error"
    );
    await assert.rejects(
      () => client.rebase("main", { source: "@", dryRun: true }),
      (err: unknown) => err instanceof OrdClientError && err.kind === "protocol_error"
    );
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test("dialogFormatting helpers render accurate counts, paths, and fallbacks without [object Object]", () => {
  const switchWithUpdated = formatSwitchDryRunMessage("main", {
    dry_run: false,
    head: { state: "attached", branch: "main" },
    created_branch: false,
    revision: "rev123456789",
    change_id: "chg123456789",
    updated: 3,
    removed: 1,
    carried_edits: true,
    conflicts: ["src/a.ts", "src/b.ts"],
  });
  assert.match(switchWithUpdated, /Working copy files: 3 updated, 1 removed\./);
  assert.match(switchWithUpdated, /Conflicts: 2 \(src\/a\.ts, src\/b\.ts\)\./);

  const switchApplied = formatSwitchAppliedMessage({
    dry_run: false,
    head: { state: "attached", branch: "feat" },
    created_branch: false,
    revision: "rev123456789",
    change_id: "chg123456789",
    carried_edits: true,
    conflicts: ["src/a.ts"],
  });
  assert.match(switchApplied, /1 conflict\(s\): src\/a\.ts/);

  const squashWithConflicts = formatSquashDryRunMessage("@", {
    schema: "pqvcs/squash/v1",
    dry_run: true,
    source_change_prefix: "src12345",
    dest_change_prefix: "dst12345",
    dest_revision_prefix: "rev12345",
    conflicts: [{ revision: null, paths: ["a.rs", "b.rs"] }],
  });
  assert.match(squashWithConflicts, /Conflicts: 2 \(a\.rs, b\.rs\)/);
  assert.doesNotMatch(squashWithConflicts, /\[object Object\]/);

  const squashAppliedWithConflicts = formatSquashAppliedMessage({
    schema: "pqvcs/squash/v1",
    dry_run: false,
    source_change_prefix: "src12345",
    dest_change_prefix: "dst12345",
    dest_revision_prefix: "rev12345",
    conflicts: [{ revision: "rev12345", paths: ["a.rs"] }],
  });
  assert.match(squashAppliedWithConflicts, /1 conflict\(s\): a\.rs/);
  assert.doesNotMatch(squashAppliedWithConflicts, /\[object Object\]/);
});
