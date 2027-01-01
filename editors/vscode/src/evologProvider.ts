import * as path from "node:path";
import * as vscode from "vscode";
import { formatRelativeTime, shortId } from "./formatting";
import { OrdClient } from "./ordClient";
import {
  LogFileTreeItem,
  errorItem,
  resolveProviderRepoKey,
} from "./providerHelpers";
import { EvologEntry } from "./types";

export type EvologDiffMode = "predecessor" | "parent";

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
  private diffMode: EvologDiffMode = "predecessor";

  constructor(
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined,
    private readonly getWorkspaceRoot?: () => string | undefined
  ) {}

  public getDiffMode(): EvologDiffMode {
    return this.diffMode;
  }

  public setDiffMode(mode: EvologDiffMode): void {
    if (this.diffMode !== mode) {
      this.diffMode = mode;
      this.onDidChangeEmitter.fire();
    }
  }

  public toggleDiffMode(): EvologDiffMode {
    this.diffMode =
      this.diffMode === "predecessor" ? "parent" : "predecessor";
    this.onDidChangeEmitter.fire();
    return this.diffMode;
  }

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
        const itemRepoRoot = element.repoRoot ?? repoRoot;
        const firstPredecessor = element.entry.predecessors
          ?.map((p) => p.trim())
          .find((p) => p.length > 0);
        if (this.diffMode === "predecessor" && firstPredecessor) {
          const diff = await client.diff({
            from: firstPredecessor,
            to: element.entry.revision,
            stat: true,
          });
          if (!diff.files || diff.files.length === 0) {
            const empty = new vscode.TreeItem(
              "(no file changes)",
              vscode.TreeItemCollapsibleState.None
            );
            empty.iconPath = new vscode.ThemeIcon("dash");
            return [empty];
          }
          const fromRev = diff.from || firstPredecessor;
          const toRev = diff.to || element.entry.revision;
          return diff.files.map(
            (f) => new LogFileTreeItem(f, fromRev, toRev, itemRepoRoot)
          );
        }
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
        const fromRev = shown.from || firstPredecessor || null;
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
