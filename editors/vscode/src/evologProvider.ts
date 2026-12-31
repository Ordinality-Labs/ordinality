import * as path from "node:path";
import * as vscode from "vscode";
import { formatRelativeTime } from "./formatting";
import { OrdClient } from "./ordClient";
import {
  LogFileTreeItem,
  errorItem,
  resolveProviderRepoKey,
  shortId,
} from "./providerHelpers";
import { EvologEntry } from "./types";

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
