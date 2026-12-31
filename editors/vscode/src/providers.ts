import * as path from "node:path";
import * as vscode from "vscode";
import { formatRelativeTime } from "./formatting";
import { OrdClient, OrdClientError } from "./ordClient";
import {
  AgentRunSummary,
  EvologEntry,
  LogRevision,
  OpEntry,
  ResolveConflict,
  ShowFileEntry,
  StatusChange,
  VerifyData,
} from "./types";

export const REV_SCHEME = "ordinality-rev";
export const BLAME_SCHEME = "ordinality-blame";
export const CONFLICT_SCHEME = "ordinality-conflict";

function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

function errorItem(err: unknown): vscode.TreeItem {
  const msg =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  const item = new vscode.TreeItem(msg, vscode.TreeItemCollapsibleState.None);
  item.iconPath = new vscode.ThemeIcon("warning");
  item.tooltip = msg;
  return item;
}

export class OrdinalityContentProvider
  implements vscode.TextDocumentContentProvider
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<vscode.Uri>();
  public readonly onDidChange = this.onDidChangeEmitter.event;

  constructor(
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined
  ) {}

  public notifyDidChange(uri: vscode.Uri): void {
    this.onDidChangeEmitter.fire(uri);
  }

  public refresh(repoRoot?: string): void {
    const docs = vscode.workspace.textDocuments ?? [];
    const normalizedTarget = repoRoot ? path.resolve(repoRoot) : undefined;
    for (const doc of docs) {
      if (
        doc.uri.scheme === REV_SCHEME ||
        doc.uri.scheme === BLAME_SCHEME ||
        doc.uri.scheme === CONFLICT_SCHEME
      ) {
        if (normalizedTarget) {
          const params = new URLSearchParams(doc.uri.query ?? "");
          const docRepo = params.get("repo");
          if (!docRepo || path.resolve(docRepo) !== normalizedTarget) {
            continue;
          }
        }
        this.onDidChangeEmitter.fire(doc.uri);
      }
    }
  }

  public async provideTextDocumentContent(uri: vscode.Uri): Promise<string> {
    const params = new URLSearchParams(uri.query);
    if (uri.scheme === REV_SCHEME && params.get("empty") === "1") {
      return "";
    }
    const repoRoot = params.get("repo") ?? undefined;
    const client = this.getClient(repoRoot);
    if (!client) {
      return "";
    }
    const relPath = uri.path.replace(/^\/+/, "");
    if (uri.scheme === REV_SCHEME) {
      const rev = params.get("rev") ?? "@-";
      return client.fileShow(relPath, rev);
    }
    if (uri.scheme === CONFLICT_SCHEME) {
      const side = params.get("side") ?? "current";
      const rev = params.get("rev") ?? undefined;
      return client.resolveExtractContent(relPath, side, { revision: rev });
    }
    if (uri.scheme === BLAME_SCHEME) {
      try {
        const blame = await client.blame(relPath);
        return blame.lines
          .map((l) => {
            const chg = shortId(l.change_id, 8);
            const signer = l.signer.slice(0, 18).padEnd(18, " ");
            const num = String(l.line_number).padStart(4, " ");
            return `${chg}  ${signer}  ${l.timestamp}  ${num} | ${l.content}`;
          })
          .join("\n");
      } catch (err) {
        return err instanceof OrdClientError
          ? err.formatForUser()
          : String(err);
      }
    }
    return "";
  }
}

export class StatusChangeTreeItem extends vscode.TreeItem {
  public readonly repoRoot: string;
  public readonly change: StatusChange;
  public readonly path: string;
  public readonly relPath: string;
  public readonly kind: string;
  public readonly changeKind: string;

  constructor(root: string, change: StatusChange) {
    super(change.path, vscode.TreeItemCollapsibleState.None);
    this.repoRoot = root;
    this.change = change;
    this.path = change.path;
    this.relPath = change.path;
    this.kind = change.kind;
    this.changeKind = change.kind;
    this.resourceUri = vscode.Uri.file(path.join(root, change.path));
    this.description = change.kind;
    this.contextValue = "statusChange";
    this.iconPath = new vscode.ThemeIcon(
      change.kind === "added"
        ? "diff-added"
        : change.kind === "deleted"
          ? "diff-removed"
          : "diff-modified"
    );
    this.command = {
      command: "ordinality.openDiff",
      title: "Open Diff",
      arguments: [path.join(root, change.path), change.path, root, change.kind],
    };
  }
}

export class StatusTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  constructor(
    private readonly getClient: () => OrdClient | undefined,
    private readonly getWorkspaceRoot: () => string | undefined
  ) {}

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const client = this.getClient();
    const root = this.getWorkspaceRoot();
    if (!client || !root) {
      return [];
    }
    try {
      const status = await client.status();
      const items: vscode.TreeItem[] = [];

      const header = new vscode.TreeItem(
        `Change: ${status.working_copy_prefix || shortId(status.working_copy, 8)}`
      );
      header.description = status.parent_prefix
        ? `parent ${status.parent_prefix}`
        : "(root)";
      header.tooltip = `Working copy Change ID: ${status.working_copy}`;
      header.iconPath = new vscode.ThemeIcon("git-commit");
      items.push(header);

      if (status.git) {
        const gitItem = new vscode.TreeItem(`Git bridge: ${status.git.status}`);
        gitItem.description = status.git.head?.branch ?? status.git.reason ?? "";
        gitItem.iconPath = new vscode.ThemeIcon("git-branch");
        items.push(gitItem);
      }

      if (status.changes.length === 0) {
        const clean = new vscode.TreeItem("Working copy clean");
        clean.iconPath = new vscode.ThemeIcon("check");
        items.push(clean);
      } else {
        for (const change of status.changes) {
          items.push(this.changeItem(root, change));
        }
      }

      for (const warning of status.warnings) {
        const w = new vscode.TreeItem(warning);
        w.iconPath = new vscode.ThemeIcon("warning");
        items.push(w);
      }

      return items;
    } catch (err) {
      return [errorItem(err)];
    }
  }

  private changeItem(root: string, change: StatusChange): StatusChangeTreeItem {
    return new StatusChangeTreeItem(root, change);
  }
}

export class LogFileTreeItem extends vscode.TreeItem {
  public readonly repoRoot?: string;
  public readonly fromRev?: string | null;
  public readonly toRev: string;
  public readonly file: ShowFileEntry;

  constructor(
    file: ShowFileEntry,
    fromRev: string | null | undefined,
    toRev: string,
    repoRoot?: string
  ) {
    super(file.path, vscode.TreeItemCollapsibleState.None);
    this.file = file;
    this.fromRev = fromRev;
    this.toRev = toRev;
    this.repoRoot = repoRoot;

    const stats: string[] = [file.change];
    if (
      typeof file.insertions === "number" ||
      typeof file.deletions === "number"
    ) {
      stats.push(`+${file.insertions ?? 0} -${file.deletions ?? 0}`);
    }
    this.description = stats.join(" · ");
    this.tooltip = file.old_path
      ? `${file.change}: ${file.old_path} -> ${file.path}`
      : `${file.change}: ${file.path}`;
    this.contextValue = "logRevisionFile";
    this.iconPath = new vscode.ThemeIcon(
      file.change === "added"
        ? "diff-added"
        : file.change === "deleted"
          ? "diff-removed"
          : file.change === "renamed" || file.change === "copied"
            ? "diff-renamed"
            : "diff-modified"
    );
    this.command = {
      command: "ordinality.openRevisionFileDiff",
      title: "Open Revision File Diff",
      arguments: [
        repoRoot,
        fromRev ?? undefined,
        toRev,
        file.path,
        file.change,
        file.old_path,
      ],
    };
  }
}

export class LogTreeItem extends vscode.TreeItem {
  public readonly repoRoot?: string;

  constructor(public readonly revision: LogRevision, repoRoot?: string) {
    const marker = revision.working_copy
      ? "@ "
      : revision.has_conflict
        ? "x "
        : "o ";
    const firstLine =
      revision.description.split(/\r?\n/)[0] || "(no description)";
    super(
      `${marker}${shortId(revision.change_id, 8)} ${firstLine}`,
      vscode.TreeItemCollapsibleState.Collapsed
    );
    this.repoRoot = repoRoot;
    const refs = [...revision.branches, ...revision.tags].join(", ");
    this.description = refs
      ? `[${refs}] ${revision.signer}`
      : `${shortId(revision.revision, 8)} ${revision.signer}`;
    this.tooltip = [
      `Change ID: ${revision.change_id}`,
      `Revision:  ${revision.revision}`,
      `Signer:    ${revision.signer}`,
      `Time:      ${revision.timestamp}`,
      revision.agent_run ? `Agent Run: ${revision.agent_run}` : "",
      "",
      revision.description || "(no description)",
    ]
      .filter(Boolean)
      .join("\n");
    this.contextValue = "logRevision";
    this.iconPath = new vscode.ThemeIcon(
      revision.has_conflict
        ? "error"
        : revision.working_copy
          ? "target"
          : "circle-outline"
    );
    this.command = {
      command: "ordinality.inspectRevision",
      title: "Inspect Evolution Log",
      arguments: [this],
    };
  }
}

export class LogTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  constructor(
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined
  ) {}

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(
    element?: vscode.TreeItem
  ): Promise<vscode.TreeItem[]> {
    const client = this.getClient(
      element instanceof LogTreeItem ? element.repoRoot : undefined
    );
    if (!client) {
      return [];
    }
    try {
      const repoRoot =
        typeof client.getRepoDir === "function"
          ? client.getRepoDir()
          : undefined;
      if (element instanceof LogTreeItem) {
        const shown = await client.show(element.revision.revision, {
          stat: true,
        });
        if (!shown.files || shown.files.length === 0) {
          const empty = new vscode.TreeItem("(no file changes)");
          empty.iconPath = new vscode.ThemeIcon("dash");
          return [empty];
        }
        const itemRepoRoot = element.repoRoot ?? repoRoot;
        const fromRev = shown.from ?? element.revision.parents[0] ?? null;
        return shown.files.map(
          (f) => new LogFileTreeItem(f, fromRev, shown.to || element.revision.revision, itemRepoRoot)
        );
      }
      const log = await client.log(50);
      return log.revisions.map((r) => new LogTreeItem(r, repoRoot));
    } catch (err) {
      return [errorItem(err)];
    }
  }
}

function resolveProviderRepoKey(
  repoRoot?: string,
  getWorkspaceRoot?: () => string | undefined,
  client?: OrdClient
): string | undefined {
  const raw =
    repoRoot ??
    getWorkspaceRoot?.() ??
    (client && typeof client.getRepoDir === "function"
      ? client.getRepoDir()
      : undefined);
  return raw ? path.resolve(raw) : undefined;
}

export class EvologTreeItem extends vscode.TreeItem {
  public readonly entry: EvologEntry;
  public readonly repoRoot?: string;

  constructor(entry: EvologEntry, repoRoot?: string) {
    const marker = entry.is_working_copy ? "@ " : "o ";
    const op = entry.op_type ?? "op";
    super(
      `${marker}${shortId(entry.change_id, 8)} [${op}]`,
      vscode.TreeItemCollapsibleState.Collapsed
    );
    this.entry = entry;
    this.repoRoot = repoRoot;
    const relTime = formatRelativeTime(entry.time, entry.timestamp);
    this.description = relTime
      ? `${shortId(entry.revision, 8)} · ${relTime} · ${entry.signer}`
      : `${shortId(entry.revision, 8)} · ${entry.signer}`;
    const predecessors =
      Array.isArray(entry.predecessors) && entry.predecessors.length > 0
        ? entry.predecessors.join(", ")
        : "(none)";
    this.tooltip = [
      `Change ID:    ${entry.change_id}`,
      `Revision:     ${entry.revision}`,
      `Op Type:      ${op}`,
      `Time:         ${entry.timestamp}`,
      `Signer:       ${entry.signer}`,
      `Predecessors: ${predecessors}`,
      "",
      entry.description || "(no description)",
    ].join("\n");
    this.contextValue = "evologEntry";
    this.iconPath = new vscode.ThemeIcon("history");
  }
}

export class EvologTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;
  private readonly targetRevisions = new Map<string, string>();
  private fallbackTargetRevision = "@";

  constructor(
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined,
    private readonly getWorkspaceRoot?: () => string | undefined
  ) {}

  public setTarget(revision: string, repoRoot?: string): void {
    const repoKey =
      resolveProviderRepoKey(repoRoot, this.getWorkspaceRoot) ??
      resolveProviderRepoKey(undefined, undefined, this.getClient());
    if (repoKey) {
      this.targetRevisions.set(repoKey, revision);
    } else {
      this.fallbackTargetRevision = revision;
    }
    this.onDidChangeEmitter.fire();
  }

  public getTarget(repoRoot?: string): string {
    const repoKey =
      resolveProviderRepoKey(repoRoot, this.getWorkspaceRoot) ??
      resolveProviderRepoKey(undefined, undefined, this.getClient());
    return repoKey
      ? (this.targetRevisions.get(repoKey) ?? "@")
      : this.fallbackTargetRevision;
  }

  public removeRepo(repoRoot: string): void {
    if (this.targetRevisions.delete(path.resolve(repoRoot))) {
      this.onDidChangeEmitter.fire();
    }
  }

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(
    element?: vscode.TreeItem
  ): Promise<vscode.TreeItem[]> {
    const client = this.getClient(
      element instanceof EvologTreeItem ? element.repoRoot : undefined
    );
    if (!client) {
      return [];
    }
    try {
      const repoRoot =
        typeof client.getRepoDir === "function"
          ? client.getRepoDir()
          : undefined;
      if (element instanceof EvologTreeItem) {
        const shown = await client.show(element.entry.revision, {
          stat: true,
        });
        if (!shown.files || shown.files.length === 0) {
          const empty = new vscode.TreeItem(
            "(no file changes)",
            vscode.TreeItemCollapsibleState.None
          );
          empty.iconPath = new vscode.ThemeIcon("dash");
          return [empty];
        }
        const itemRepoRoot = element.repoRoot ?? repoRoot;
        const fromRev = shown.from || element.entry.predecessors?.[0] || null;
        return shown.files.map(
          (f) =>
            new LogFileTreeItem(
              f,
              fromRev,
              shown.to || element.entry.revision,
              itemRepoRoot
            )
        );
      }
      if (element) {
        return [];
      }
      const repoKey = resolveProviderRepoKey(
        undefined,
        this.getWorkspaceRoot,
        client
      );
      const targetRevision = repoKey
        ? (this.targetRevisions.get(repoKey) ?? "@")
        : this.fallbackTargetRevision;
      const itemRepoRoot = repoRoot ?? repoKey;
      const evolog = await client.evolog(targetRevision);
      return evolog.entries.map(
        (e: EvologEntry) => new EvologTreeItem(e, itemRepoRoot)
      );
    } catch (err) {
      return [errorItem(err)];
    }
  }
}

export class OpLogTreeItem extends vscode.TreeItem {
  public readonly entry: OpEntry;
  public readonly repoRoot?: string;

  constructor(entry: OpEntry, repoRoot?: string) {
    super(
      `${shortId(entry.op_id, 10)} ${entry.op_type}${entry.undone ? " (undone)" : ""}`,
      vscode.TreeItemCollapsibleState.None
    );
    this.entry = entry;
    this.repoRoot = repoRoot;
    this.description = `${formatRelativeTime(entry.time, entry.timestamp)} · ${entry.signer}`;
    this.tooltip = [
      `Op ID:     ${entry.op_id}`,
      `Type:      ${entry.op_type}`,
      `Time:      ${entry.timestamp}`,
      `Signer:    ${entry.signer}`,
      `Undone:    ${entry.undone}`,
      entry.workload ? `Workload:  ${entry.workload}` : "",
      entry.agent_run ? `Agent Run: ${entry.agent_run}` : "",
      entry.created.length > 0 ? `Created:   ${entry.created.length} revision(s)` : "",
    ]
      .filter(Boolean)
      .join("\n");
    this.contextValue = "opLogEntry";
    this.iconPath = new vscode.ThemeIcon(
      entry.undone ? "history" : "git-commit"
    );
  }
}

export class OpLogTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  constructor(
    private readonly getClient: () => OrdClient | undefined,
    private readonly getWorkspaceRoot?: () => string | undefined
  ) {}

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const client = this.getClient();
    if (!client) {
      return [];
    }
    const root = this.getWorkspaceRoot?.();
    try {
      const res = await client.opLog(50);
      if (res.operations.length === 0) {
        return [new vscode.TreeItem("No operations recorded")];
      }
      return res.operations.map((entry) => new OpLogTreeItem(entry, root));
    } catch (err) {
      return [errorItem(err)];
    }
  }
}

export class ConflictTreeItem extends vscode.TreeItem {
  public readonly conflict: ResolveConflict;
  public readonly repoRoot: string;
  public readonly path: string;
  public readonly kind: string;
  public readonly modified: boolean;

  constructor(root: string, conflict: ResolveConflict) {
    super(conflict.path, vscode.TreeItemCollapsibleState.None);
    this.conflict = conflict;
    this.repoRoot = root;
    this.path = conflict.path;
    this.kind = conflict.kind;
    this.modified = Boolean(conflict.modified ?? conflict.modified_on_disk);
    const uri = vscode.Uri.file(path.join(root, conflict.path));
    this.resourceUri = uri;
    this.contextValue = "conflictFile";
    this.description = `${conflict.kind}${this.modified ? " (modified)" : ""}`;
    this.tooltip = [
      `Path:     ${conflict.path}`,
      `Kind:     ${conflict.kind}`,
      conflict.origin ? `Origin:   ${conflict.origin}` : "",
      `Modified: ${this.modified}`,
    ]
      .filter(Boolean)
      .join("\n");
    this.iconPath = new vscode.ThemeIcon("error");
    this.command = {
      command: "vscode.open",
      title: "Open Conflicted File",
      arguments: [uri],
    };
  }
}

export class ConflictsTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  constructor(
    private readonly getClient: () => OrdClient | undefined,
    private readonly getWorkspaceRoot: () => string | undefined
  ) {}

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const client = this.getClient();
    const root = this.getWorkspaceRoot();
    if (!client || !root) {
      return [];
    }
    try {
      const res = await client.conflicts();
      if (res.conflicts.length === 0) {
        const clean = new vscode.TreeItem("No active conflicts");
        clean.iconPath = new vscode.ThemeIcon("check");
        return [clean];
      }
      return res.conflicts.map(
        (c: ResolveConflict) => new ConflictTreeItem(root, c)
      );
    } catch (err) {
      return [errorItem(err)];
    }
  }
}

export class AgentRunTreeItem extends vscode.TreeItem {
  public readonly repoRoot?: string;

  constructor(public readonly run: AgentRunSummary, repoRoot?: string) {
    const workload = run.workload ?? "agent";
    super(
      `${shortId(run.run_id, 10)} (${workload})`,
      vscode.TreeItemCollapsibleState.None
    );
    this.repoRoot = repoRoot;
    this.description = `${run.status} · ${run.operations} ops${run.undone ? " · undone" : ""}`;
    this.tooltip = [
      `Run ID:     ${run.run_id}`,
      `Workload:   ${workload}`,
      `Status:     ${run.status}`,
      `Started:    ${run.started_at}`,
      run.ended_at ? `Ended:      ${run.ended_at}` : "",
      `Operations: ${run.operations}`,
      `Undone:     ${run.undone}`,
    ]
      .filter(Boolean)
      .join("\n");
    this.contextValue = "agentRun";
    this.iconPath = new vscode.ThemeIcon(run.undone ? "history" : "hubot");
  }
}

export class AgentsTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  constructor(private readonly getClient: () => OrdClient | undefined) {}

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const client = this.getClient();
    if (!client) {
      return [];
    }
    const repoRoot =
      typeof client.getRepoDir === "function"
        ? client.getRepoDir()
        : undefined;
    try {
      const list = await client.agentList();
      if (list.runs.length === 0) {
        return [new vscode.TreeItem("No agent runs recorded")];
      }
      return list.runs.map((r) => new AgentRunTreeItem(r, repoRoot));
    } catch (err) {
      return [errorItem(err)];
    }
  }
}

interface CachedVerifyEntry {
  verify: VerifyData;
  stale: boolean;
}

export class ProofTreeProvider
  implements vscode.TreeDataProvider<vscode.TreeItem>
{
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;
  private readonly verifyCache = new Map<string, CachedVerifyEntry>();

  constructor(
    private readonly getClient: () => OrdClient | undefined,
    private readonly getWorkspaceRoot?: () => string | undefined
  ) {}

  public setVerifyData(repoRoot: string, verify: VerifyData): void {
    this.verifyCache.set(path.resolve(repoRoot), { verify, stale: false });
    this.onDidChangeEmitter.fire();
  }

  public getCachedVerifyData(repoRoot: string): VerifyData | undefined {
    return this.verifyCache.get(path.resolve(repoRoot))?.verify;
  }

  public markStale(repoRoot?: string): void {
    if (repoRoot !== undefined) {
      const entry = this.verifyCache.get(path.resolve(repoRoot));
      if (entry && !entry.stale) {
        entry.stale = true;
        this.onDidChangeEmitter.fire();
      }
      return;
    }

    let changed = false;
    for (const entry of this.verifyCache.values()) {
      if (!entry.stale) {
        entry.stale = true;
        changed = true;
      }
    }
    if (changed) {
      this.onDidChangeEmitter.fire();
    }
  }

  public refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(): Promise<vscode.TreeItem[]> {
    const client = this.getClient();
    if (!client) {
      return [];
    }
    const repoKey = resolveProviderRepoKey(undefined, this.getWorkspaceRoot, client);
    try {
      let entry = repoKey ? this.verifyCache.get(repoKey) : undefined;
      if (!entry) {
        const verify = await client.verify();
        entry = { verify, stale: false };
        if (repoKey) {
          this.verifyCache.set(repoKey, entry);
        }
      }
      const { verify, stale } = entry;
      const items: vscode.TreeItem[] = [];

      if (stale) {
        const staleItem = new vscode.TreeItem(
          "Offline Verification: STALE (last PASS)"
        );
        staleItem.description = `${verify.operations} ops · ${verify.objects} objects`;
        staleItem.iconPath = new vscode.ThemeIcon("warning");
        staleItem.tooltip =
          "Repository changed since last offline verification. Click to re-run ordinality.verifyRepo.";
        staleItem.command = {
          command: "ordinality.verifyRepo",
          title: "Verify Repository (Offline)",
        };
        items.push(staleItem);

        const verifyAction = new vscode.TreeItem("Re-run Offline Verification");
        verifyAction.description = "ordinality.verifyRepo";
        verifyAction.iconPath = new vscode.ThemeIcon("refresh");
        verifyAction.command = {
          command: "ordinality.verifyRepo",
          title: "Verify Repository (Offline)",
        };
        items.push(verifyAction);
      } else {
        const pass = new vscode.TreeItem("Offline Verification: PASS");
        pass.description = `${verify.operations} ops · ${verify.objects} objects`;
        pass.iconPath = new vscode.ThemeIcon("verified");
        items.push(pass);
      }

      for (const signer of verify.signers) {
        const s = new vscode.TreeItem(
          `[${signer.kind}] ${shortId(signer.key_id, 12)}`
        );
        s.description = `${signer.trusted ? "trusted" : "untrusted"}${signer.label ? ` · ${signer.label}` : ""}`;
        s.iconPath = new vscode.ThemeIcon(signer.trusted ? "key" : "question");
        items.push(s);
      }

      for (const warning of verify.warnings) {
        const w = new vscode.TreeItem(warning);
        w.iconPath = new vscode.ThemeIcon("warning");
        items.push(w);
      }

      return items;
    } catch (err) {
      return [errorItem(err)];
    }
  }
}
