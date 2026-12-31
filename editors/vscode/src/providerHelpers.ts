import * as path from "node:path";
import * as vscode from "vscode";
import { OrdClient, OrdClientError } from "./ordClient";
import { ShowFileEntry } from "./types";

export function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

export function errorItem(err: unknown): vscode.TreeItem {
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

export function resolveProviderRepoKey(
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

export function inferChangeKindFromDecorations(
  changeKind: string | undefined,
  decorations?: { strikeThrough?: boolean; tooltip?: string }
): string | undefined {
  if (changeKind) {
    return changeKind;
  }
  if (decorations?.strikeThrough) {
    return "deleted";
  }
  if (
    typeof decorations?.tooltip === "string" &&
    decorations.tooltip.startsWith("added:")
  ) {
    return "added";
  }
  return undefined;
}

export function buildOpenDiffSpec(
  revScheme: string,
  absPath: string,
  relPath: string,
  repoRoot: string | undefined,
  changeKind: string | undefined
): { baseUri: vscode.Uri; workingUri: vscode.Uri; title: string } {
  const isAdded = changeKind === "added";
  const isDeleted = changeKind === "deleted";
  const emptyQuery = repoRoot
    ? `empty=1&repo=${encodeURIComponent(repoRoot)}`
    : "empty=1";
  const revQuery = repoRoot
    ? `rev=@-&repo=${encodeURIComponent(repoRoot)}`
    : "rev=@-";
  const baseUri = vscode.Uri.from({
    scheme: revScheme,
    path: `/${relPath}`,
    query: isAdded ? emptyQuery : revQuery,
  });
  const workingUri = isDeleted
    ? vscode.Uri.from({
        scheme: revScheme,
        path: `/${relPath}`,
        query: emptyQuery,
      })
    : vscode.Uri.file(absPath);
  const title = isDeleted
    ? `${relPath} (@- ↔ Deleted)`
    : `${relPath} (@- ↔ Working Copy)`;
  return { baseUri, workingUri, title };
}
