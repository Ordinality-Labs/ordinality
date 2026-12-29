import assert from "node:assert/strict";
import * as fs from "node:fs";
import Module from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type * as vscode from "vscode";
import { OrdClient, OrdClientError } from "../src/ordClient";
import type * as ExtensionModule from "../src/extension";
import type * as PrProviderModule from "../src/prProvider";

const EXTENSION_DIR = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON_PATH = path.join(EXTENSION_DIR, "package.json");

type ModuleLoader = (
  request: string,
  parent: NodeJS.Module | undefined,
  isMain: boolean
) => unknown;
const moduleApi = Module as unknown as { _load: ModuleLoader };

function createMockOrdBinary(scriptBody: string): {
  dir: string;
  binPath: string;
  logPath: string;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ord-vscode-remote-test-"));
  const logPath = path.join(dir, "invocations.log");
  const scriptPath = path.join(dir, "mock-ord.js");
  fs.writeFileSync(scriptPath, scriptBody, "utf8");

  if (process.platform === "win32") {
    const binPath = path.join(dir, "mock-ord.cmd");
    fs.writeFileSync(
      binPath,
      `@echo off\r\n"${process.execPath}" "${scriptPath}" %*\r\n`,
      "utf8"
    );
    return { dir, binPath, logPath };
  }
  const binPath = path.join(dir, "mock-ord");
  fs.writeFileSync(
    binPath,
    `#!/bin/sh\nexec "${process.execPath}" "${scriptPath}" "$@"\n`,
    { mode: 0o755 }
  );
  return { dir, binPath, logPath };
}

test("OrdClient remote sync and PR methods parse ordinality.cli.v1 payloads", async () => {
  const mock = createMockOrdBinary(`
    const fs = require("node:fs");
    const args = process.argv.slice(2);
    const jsonIdx = args.indexOf("--json");
    const cmd = args.slice(jsonIdx + 1);
    const key = cmd.slice(0, 2).join(" ");
    const env = (command, data) => JSON.stringify({ schema: "ordinality.cli.v1", command, ok: true, data });
    if (key === "git fetch") {
      console.log(env("git fetch", {
        schema: "pqvcs/git-fetch/v1",
        prune: cmd.includes("--prune"),
        all: cmd.includes("--all"),
        remote: "origin",
        refspecs: [],
        imported_commits: 2,
        parked_refs: [],
      }));
    } else if (cmd[0] === "pull") {
      const isStack = cmd.includes("--stack");
      console.log(env("pull", {
        schema: "pqvcs/pull/v1",
        action: cmd.includes("--dry-run") ? "would-rebase" : "rebased",
        dry_run: cmd.includes("--dry-run"),
        remote: "origin",
        branch: "feat/remote",
        upstream: "origin/main",
        revision: "rev1234",
        stack_branches: isStack ? ["feat/a", "feat/b"] : undefined,
        rebased_count: isStack ? 2 : undefined,
      }));
    } else if (key === "git push") {
      console.log(env("git push", {
        schema: "pqvcs/git-push/v1",
        dry_run: cmd.includes("--dry-run"),
        up_to_date: false,
        remote: "origin",
        force_with_lease: cmd.includes("--force-with-lease"),
        refspecs: ["refs/heads/feat/remote"],
        exported_commits: 1,
      }));
    } else if (key === "git sync") {
      console.log(env("git sync", {
        schema: "pqvcs/git-sync/v1",
        changed: true,
        imported_commits: 1,
        parked_refs: [],
        exported_commits: 2,
        updated_refs: [{ action: "updated", name: "refs/heads/main" }],
      }));
    } else if (key === "pr status" && cmd.includes("--stack")) {
      console.log(env("pr status", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        trunk: "main",
        branch: "feat/b",
        stack: true,
        entries: [{
          position: 1,
          head_ref: "feat/a",
          base_ref: "main",
          is_current: false,
          pr: { number: 10, title: "Part A", state: "OPEN", draft: false, base_ref: "main", head_ref: "feat/a", url: "https://example/10" },
          checks: { summary: "pass", total: 2, pass: 2, fail: 0, pending: 0, skipping: 0, cancel: 0 },
          review_decision: "APPROVED",
          unresolved_threads: 0,
          ready: true,
        }],
      }));
    } else if (key === "pr status") {
      console.log(env("pr status", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        branch: "feat/a",
        current_branch: { number: 10, title: "Part A", state: "OPEN", author: "alice", base_ref: "main", head_ref: "feat/a", head_oid: "abc", url: "https://example/10" },
        created_by_you: [],
        review_requested: [],
        warnings: [],
      }));
    } else if (key === "pr list") {
      console.log(env("pr list", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        state: "open",
        requests: [{ number: 10, title: "Part A", state: "OPEN", author: "alice", base_ref: "main", head_ref: "feat/a", head_oid: "abc", url: "https://example/10" }],
      }));
    } else if (key === "pr view") {
      console.log(env("pr view", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 10,
        title: "Part A",
        state: "OPEN",
        author: "alice",
        base_ref: "main",
        head_ref: "feat/a",
        head_oid: "abc",
        url: "https://example/10",
        body: "details",
        draft: false,
        diff: null,
      }));
    } else if (key === "pr checks") {
      console.log(env("pr checks", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 10,
        checks: [{ name: "ci/build", state: "SUCCESS", bucket: "pass", url: "https://example/check" }],
      }));
    } else if (key === "pr comments") {
      console.log(env("pr comments", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 10,
        unresolved_only: false,
        review_decision: "APPROVED",
        reviews: [{ author: "bob", state: "APPROVED", body: "LGTM", submitted_at: "2026-01-01T00:00:00Z" }],
        comments: [{ author: "carol", body: "Looks clean", created_at: "2026-01-01T00:00:00Z" }],
        threads: [{ path: "src/lib.rs", line: 42, resolved: false, comments: [{ author: "bob", body: "nit", created_at: "2026-01-01T00:00:00Z" }] }],
      }));
    } else if (key === "pr check") {
      console.log(env("pr check", {
        status: "ready",
        ready: true,
        stack: false,
        advisory_note: "advisory",
        verification: { status: "verified", operations: 5, signers: 1, objects: 10, error: null },
        warnings: [],
        working_copy_conflicts: [],
        reasons: [],
        branches: [{ head_ref: "feat/a", base_ref: "main", status: "ready", reasons: [], branch_conflicts: [] }],
      }));
    } else if (key === "pr create") {
      console.log(env("pr create", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        dry_run: cmd.includes("--dry-run"),
        stack: cmd.includes("--stack"),
        pushed_branches: ["feat/a"],
        requests: [{ action: "created", number: 11, head_ref: "feat/a", base_ref: "main", title: "New PR", url: "https://example/11", draft: false, proof_digest: null }],
      }));
    } else if (key === "pr sync") {
      console.log(env("pr sync", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        remote: "origin",
        trunk: "main",
        dry_run: cmd.includes("--dry-run"),
        stack_branches: [{ head_ref: "feat/a", base_ref: "main" }],
        pruned_branches: [],
        rebased_branches: ["feat/a"],
        pushed_branches: ["feat/a"],
        retargeted: [],
        refreshed_descriptions: [],
      }));
    } else if (key === "pr checkout") {
      console.log(env("pr checkout", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 10,
        dry_run: cmd.includes("--dry-run"),
        colocated_synced: true,
        warnings: [],
        command: ["gh", "pr", "checkout", "10"],
      }));
    } else if (key === "pr ready") {
      console.log(env("pr ready", {
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 10,
        draft: cmd.includes("--undo"),
        dry_run: cmd.includes("--dry-run"),
        command: ["gh", "pr", "ready", "10"],
      }));
    }
  `);

  try {
    const client = new OrdClient({
      executablePath: mock.binPath,
      repoDir: mock.dir,
    });

    const fetched = await client.gitFetch({ prune: true });
    assert.equal(fetched.imported_commits, 2);
    assert.equal(fetched.prune, true);

    const pullDry = await client.pull({ stack: true, dryRun: true });
    assert.equal(pullDry.dry_run, true);
    assert.deepEqual(pullDry.stack_branches, ["feat/a", "feat/b"]);

    const pushDry = await client.gitPush({ dryRun: true, forceWithLease: true });
    assert.equal(pushDry.force_with_lease, true);
    assert.equal(pushDry.exported_commits, 1);

    const synced = await client.gitSync();
    assert.equal(synced.changed, true);
    assert.equal(synced.updated_refs.length, 1);

    const prStatus = await client.prStatus();
    assert.equal(prStatus.current_branch?.number, 10);

    const stackStatus = await client.prStackStatus();
    assert.equal(stackStatus.entries[0]?.ready, true);

    const prList = await client.prList({ state: "open" });
    assert.equal(prList.requests.length, 1);

    const prView = await client.prView(10, { noDiff: true });
    assert.equal(prView.title, "Part A");

    const prChecks = await client.prChecks(10);
    assert.equal(prChecks.checks[0]?.bucket, "pass");

    const prComments = await client.prComments(10);
    assert.equal(prComments.review_decision, "APPROVED");
    assert.equal(prComments.threads[0]?.path, "src/lib.rs");

    const readiness = await client.prCheck();
    assert.equal(readiness.ready, true);

    const created = await client.prCreate({ title: "New PR", push: true });
    assert.equal(created.requests[0]?.number, 11);

    const prSynced = await client.prSync();
    assert.deepEqual(prSynced.rebased_branches, ["feat/a"]);

    const checkedOut = await client.prCheckout(10);
    assert.equal(checkedOut.colocated_synced, true);

    const ready = await client.prReady(10, { undo: true });
    assert.equal(ready.draft, true);
  } finally {
    fs.rmSync(mock.dir, { recursive: true, force: true });
  }
});

test("OrdClient.callJson supports per-command timeout and AbortSignal cancellation", async () => {
  const slowMock = createMockOrdBinary(`
    setTimeout(() => {
      console.log(JSON.stringify({ schema: "ordinality.cli.v1", command: "git fetch", ok: true, data: {} }));
    }, 5000);
  `);

  try {
    const client = new OrdClient({
      executablePath: slowMock.binPath,
      repoDir: slowMock.dir,
    });

    const controller = new AbortController();
    setTimeout(() => controller.abort(), 80);
    await assert.rejects(
      () => client.gitFetch({ signal: controller.signal, timeoutMs: 4000 }),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "cancelled");
        return true;
      }
    );

    await assert.rejects(
      () => client.gitFetch({ timeoutMs: 120 }),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "timeout");
        assert.ok(err.hint && err.hint.length > 0);
        return true;
      }
    );
  } finally {
    fs.rmSync(slowMock.dir, { recursive: true, force: true });
  }
});

test("OrdClient surfaces forge authentication errors with kind and hint", async () => {
  const errMock = createMockOrdBinary(`
    console.error(JSON.stringify({
      schema: "ordinality.cli.v1",
      command: "pr status",
      ok: false,
      error: {
        kind: "forge_auth_failed",
        message: "GitHub CLI is not authenticated",
        hint: "run 'gh auth login' to authenticate with GitHub",
      },
    }));
    process.exit(1);
  `);

  try {
    const client = new OrdClient({
      executablePath: errMock.binPath,
      repoDir: errMock.dir,
    });
    await assert.rejects(
      () => client.prStatus(),
      (err: unknown) => {
        assert.ok(err instanceof OrdClientError);
        assert.equal(err.kind, "forge_auth_failed");
        assert.equal(err.hint, "run 'gh auth login' to authenticate with GitHub");
        assert.ok(err.formatForUser().includes("[forge_auth_failed]"));
        assert.ok(err.formatForUser().includes("gh auth login"));
        return true;
      }
    );
  } finally {
    fs.rmSync(errMock.dir, { recursive: true, force: true });
  }
});

test("package.json contributes Pull Requests & Stack view, remote sync commands, and menus", () => {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8")) as {
    contributes?: {
      views?: { ordinality?: Array<{ id: string; name: string }> };
      commands?: Array<{ command: string }>;
      menus?: {
        "scm/title"?: Array<{ command: string; group?: string }>;
        "view/title"?: Array<{ command: string; when?: string }>;
        "view/item/context"?: Array<{ command: string; when?: string }>;
      };
    };
  };

  const views = pkg.contributes?.views?.ordinality ?? [];
  assert.ok(
    views.some((v) => v.id === "ordinality.prs" && v.name === "Pull Requests & Stack"),
    "expected ordinality.prs view contribution"
  );

  const commands = new Set((pkg.contributes?.commands ?? []).map((c) => c.command));
  for (const id of [
    "ordinality.gitFetch",
    "ordinality.pull",
    "ordinality.pullStack",
    "ordinality.gitPush",
    "ordinality.gitSync",
    "ordinality.prRefresh",
    "ordinality.prCheck",
    "ordinality.prSync",
    "ordinality.prCreate",
    "ordinality.prCheckout",
    "ordinality.prReady",
  ]) {
    assert.ok(commands.has(id), `expected command contribution ${id}`);
  }

  const scmTitle = pkg.contributes?.menus?.["scm/title"] ?? [];
  for (const id of [
    "ordinality.gitFetch",
    "ordinality.pull",
    "ordinality.pullStack",
    "ordinality.gitPush",
    "ordinality.gitSync",
  ]) {
    assert.ok(
      scmTitle.some((m) => m.command === id),
      `expected scm/title menu entry for ${id}`
    );
  }

  const viewTitle = pkg.contributes?.menus?.["view/title"] ?? [];
  assert.ok(
    viewTitle.some(
      (m) => m.command === "ordinality.prRefresh" && m.when === "view == ordinality.prs"
    )
  );
  const itemContext = pkg.contributes?.menus?.["view/item/context"] ?? [];
  assert.ok(itemContext.some((m) => m.command === "ordinality.prCheckout"));
  assert.ok(itemContext.some((m) => m.command === "ordinality.prReady"));
});

test("PrTreeProvider stays offline by default and renders PRs, checks, and comments after opt-in refresh", async () => {
  class EventEmitter<T = unknown> {
    private listeners: Array<(v: T) => void> = [];
    readonly event = (l: (v: T) => void) => {
      this.listeners.push(l);
      return { dispose: () => {} };
    };
    fire(v: T) {
      for (const l of this.listeners) {
        l(v);
      }
    }
  }
  class TreeItem {
    constructor(
      public label: string,
      public collapsibleState = 0
    ) {}
  }
  class ThemeIcon {
    constructor(public id: string) {}
  }
  const vscodeMock = {
    EventEmitter,
    TreeItem,
    ThemeIcon,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
  };

  const originalLoad = moduleApi._load;
  moduleApi._load = (request, parent, isMain) => {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad(request, parent, isMain);
  };

  let forgeCalls = 0;
  try {
    delete require.cache[require.resolve("../src/prProvider")];
    const { PrTreeProvider, PrTreeItem } = require("../src/prProvider") as typeof PrProviderModule;

    const fakeClient = {
      prStatus: async () => {
        forgeCalls += 1;
        return {
          forge: "github",
          repo: "Ordinality-Labs/ordinality",
          branch: "feat/a",
          current_branch: {
            number: 42,
            title: "Add remote sync",
            state: "OPEN",
            author: "alice",
            base_ref: "main",
            head_ref: "feat/a",
            head_oid: "abc",
            url: "https://example/42",
          },
          created_by_you: [],
          review_requested: [],
          warnings: [],
        };
      },
      prStackStatus: async () => ({
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        trunk: "main",
        branch: "feat/a",
        stack: true,
        entries: [],
      }),
      prList: async () => ({
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        state: "open",
        requests: [
          {
            number: 42,
            title: "Add remote sync",
            state: "OPEN",
            author: "alice",
            base_ref: "main",
            head_ref: "feat/a",
            head_oid: "abc",
            url: "https://example/42",
          },
        ],
      }),
      prChecks: async () => ({
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        checks: [{ name: "ci/test", state: "SUCCESS", bucket: "pass", url: "" }],
      }),
      prComments: async () => ({
        forge: "github",
        repo: "Ordinality-Labs/ordinality",
        number: 42,
        unresolved_only: false,
        review_decision: "APPROVED",
        reviews: [],
        comments: [],
        threads: [
          {
            path: "src/app.rs",
            line: 10,
            resolved: false,
            comments: [{ author: "bob", body: "nice", created_at: "" }],
          },
        ],
      }),
    } as unknown as OrdClient;

    const provider = new PrTreeProvider(() => fakeClient);
    const offlineItems = await provider.getChildren();
    assert.equal(forgeCalls, 0, "PrTreeProvider must not contact forge before opt-in refresh");
    assert.ok(
      offlineItems.some((i) => String(i.label).includes("Load Pull Requests"))
    );

    provider.requestForgeRefresh();
    const rootSections = await provider.getChildren();
    assert.equal(forgeCalls, 1);
    assert.ok(rootSections.some((s) => String(s.label).includes("Current Branch PR")));
    assert.ok(rootSections.some((s) => String(s.label).includes("Open Pull Requests")));

    const openSection = rootSections.find((s) =>
      String(s.label).includes("Open Pull Requests")
    );
    const openPrs = await provider.getChildren(openSection);
    assert.equal(openPrs.length, 1);
    assert.ok(openPrs[0] instanceof PrTreeItem);

    const prChildren = await provider.getChildren(openPrs[0]);
    const checksGroup = prChildren.find((c) => String(c.label) === "CI Checks");
    const commentsGroup = prChildren.find((c) =>
      String(c.label).includes("Review Comments")
    );
    const checks = await provider.getChildren(checksGroup);
    assert.ok(checks.some((c) => String(c.label) === "ci/test"));

    const comments = await provider.getChildren(commentsGroup);
    assert.ok(comments.some((c) => String(c.label).includes("APPROVED")));
    assert.ok(comments.some((c) => String(c.label).includes("src/app.rs:10")));
  } finally {
    moduleApi._load = originalLoad;
  }
});
