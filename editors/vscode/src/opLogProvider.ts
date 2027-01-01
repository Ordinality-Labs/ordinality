import * as vscode from "vscode";
import { formatRelativeTime, shortId } from "./formatting";
import { OrdClient } from "./ordClient";
import { errorItem } from "./providerHelpers";
import {
  BranchDelta,
  OpCreatedRevision,
  OpEntry,
  OpFileDiff,
  OpShowData,
  OpWorkingCopyDelta,
} from "./types";

export const OP_SHOW_SCHEME = "ordinality-op-show";

export function buildOpShowUri(opId: string, repoRoot?: string): vscode.Uri {
  const query = repoRoot
    ? `op=${encodeURIComponent(opId)}&repo=${encodeURIComponent(repoRoot)}`
    : `op=${encodeURIComponent(opId)}`;
  return vscode.Uri.from({
    scheme: OP_SHOW_SCHEME,
    path: `/operation-${shortId(opId, 10)}.txt`,
    query,
  });
}

function formatFileStatSuffix(file: OpFileDiff): string | undefined {
  if (file.binary) {
    return "binary";
  }
  if (
    typeof file.insertions === "number" ||
    typeof file.deletions === "number"
  ) {
    return `+${file.insertions ?? 0} -${file.deletions ?? 0}`;
  }
  return undefined;
}

function formatBranchDeltaRange(branch: BranchDelta): string {
  const before = branch.before ? shortId(branch.before, 8) : undefined;
  const after = branch.after ? shortId(branch.after, 8) : undefined;
  if (before && after) {
    return `${before} → ${after}`;
  }
  if (after) {
    return `→ ${after}`;
  }
  if (before) {
    return `${before} → (deleted)`;
  }
  return "";
}

function formatWorkingCopyItem(wc: OpWorkingCopyDelta): vscode.TreeItem {
  const before = wc.before ? shortId(wc.before, 8) : "(none)";
  const after = shortId(wc.after, 8);
  const item = new vscode.TreeItem(
    `Working copy: ${before} → ${after}`,
    vscode.TreeItemCollapsibleState.None
  );
  item.description = "working copy";
  item.iconPath = new vscode.ThemeIcon("target");
  item.tooltip = [
    "Working copy changed",
    `Before: ${wc.before ?? "(none)"}`,
    `After:  ${wc.after}`,
  ].join("\n");
  return item;
}

function formatBranchDeltaItem(branch: BranchDelta): vscode.TreeItem {
  const item = new vscode.TreeItem(
    branch.name,
    vscode.TreeItemCollapsibleState.None
  );
  const range = formatBranchDeltaRange(branch);
  item.description = range ? `${branch.status} · ${range}` : branch.status;
  item.iconPath = new vscode.ThemeIcon("git-branch");
  item.tooltip = [
    `Branch: ${branch.name}`,
    `Status: ${branch.status}`,
    branch.before ? `Before: ${branch.before}` : "",
    branch.after ? `After:  ${branch.after}` : "",
  ]
    .filter(Boolean)
    .join("\n");
  return item;
}

function formatCreatedRevisionItem(rev: OpCreatedRevision): vscode.TreeItem {
  const firstLine = rev.description.split(/\r?\n/)[0] || "(no description)";
  const item = new vscode.TreeItem(
    `${shortId(rev.change_id, 8)} ${firstLine}`,
    vscode.TreeItemCollapsibleState.None
  );
  item.description = `created · ${shortId(rev.revision, 8)}`;
  item.iconPath = new vscode.ThemeIcon("git-commit");
  item.tooltip = [
    `Change ID: ${rev.change_id}`,
    `Revision:  ${rev.revision}`,
    "",
    rev.description || "(no description)",
  ].join("\n");
  return item;
}

function formatOpFileItem(file: OpFileDiff): vscode.TreeItem {
  const item = new vscode.TreeItem(
    file.path,
    vscode.TreeItemCollapsibleState.None
  );
  const suffix = formatFileStatSuffix(file);
  item.description = suffix ? `${file.status} · ${suffix}` : file.status;
  item.tooltip = suffix
    ? `${file.status}: ${file.path} (${suffix})`
    : `${file.status}: ${file.path}`;
  item.iconPath = new vscode.ThemeIcon(
    file.status === "added"
      ? "diff-added"
      : file.status === "deleted"
        ? "diff-removed"
        : file.status === "renamed" || file.status === "copied"
          ? "diff-renamed"
          : "diff-modified"
  );
  return item;
}

export function formatOpShowDocument(data: OpShowData): string {
  const lines: string[] = [
    `Operation:  ${data.op_id}`,
    `Type:       ${data.op_type}${data.undone ? " (undone)" : ""}`,
    `Time:       ${data.timestamp}`,
    `Signer:     ${data.signer}`,
  ];
  if (data.workload) {
    lines.push(`Workload:   ${data.workload}`);
  }
  if (data.agent_run) {
    lines.push(`Agent Run:  ${data.agent_run}`);
  }

  lines.push("");
  if (data.working_copy?.changed) {
    lines.push(
      `Working Copy: ${data.working_copy.before ?? "(none)"} -> ${data.working_copy.after}`
    );
  } else if (data.working_copy) {
    lines.push(`Working Copy: unchanged (${data.working_copy.after})`);
  }

  const branches = data.branches ?? [];
  if (branches.length > 0) {
    lines.push("", `Branches (${branches.length}):`);
    for (const branch of branches) {
      const range = formatBranchDeltaRange(branch);
      lines.push(
        range
          ? `  [${branch.status}] ${branch.name} (${range})`
          : `  [${branch.status}] ${branch.name}`
      );
    }
  }

  const created = data.created_revisions ?? [];
  if (created.length > 0) {
    lines.push("", `Created Revisions (${created.length}):`);
    for (const rev of created) {
      const firstLine = rev.description.split(/\r?\n/)[0] || "(no description)";
      lines.push(
        `  ${shortId(rev.change_id, 12)} (${shortId(rev.revision, 12)}) ${firstLine}`
      );
    }
  }

  const files = data.stat ?? [];
  if (files.length > 0) {
    lines.push("", `Files (${files.length}):`);
    for (const file of files) {
      const suffix = formatFileStatSuffix(file);
      lines.push(
        suffix
          ? `  [${file.status}] ${file.path} (${suffix})`
          : `  [${file.status}] ${file.path}`
      );
    }
  }

  const patches = files.filter(
    (f) => typeof f.patch === "string" && f.patch.length > 0
  );
  if (patches.length > 0) {
    lines.push("", "Patches:");
    for (const file of patches) {
      lines.push("", `--- ${file.path} ---`, file.patch!);
    }
  }

  return `${lines.join("\n")}\n`;
}

export class OpLogTreeItem extends vscode.TreeItem {
  public readonly entry: OpEntry;
  public readonly repoRoot?: string;

  constructor(entry: OpEntry, repoRoot?: string) {
    super(
      `${shortId(entry.op_id, 10)} ${entry.op_type}${entry.undone ? " (undone)" : ""}`,
      vscode.TreeItemCollapsibleState.Collapsed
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
      entry.created.length > 0
        ? `Created:   ${entry.created.length} revision(s)`
        : "",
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
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined,
    private readonly getWorkspaceRoot?: () => string | undefined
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
      element instanceof OpLogTreeItem ? element.repoRoot : undefined
    );
    if (!client) {
      return [];
    }
    try {
      if (element instanceof OpLogTreeItem) {
        const details = await client.opShow(element.entry.op_id, {
          stat: true,
        });
        const items: vscode.TreeItem[] = [];
        if (details.working_copy?.changed) {
          items.push(formatWorkingCopyItem(details.working_copy));
        }
        for (const branch of details.branches ?? []) {
          items.push(formatBranchDeltaItem(branch));
        }
        for (const rev of details.created_revisions ?? []) {
          items.push(formatCreatedRevisionItem(rev));
        }
        for (const file of details.stat ?? []) {
          items.push(formatOpFileItem(file));
        }
        if (items.length === 0) {
          const empty = new vscode.TreeItem(
            "(no operation details)",
            vscode.TreeItemCollapsibleState.None
          );
          empty.iconPath = new vscode.ThemeIcon("dash");
          return [empty];
        }
        return items;
      }
      if (element) {
        return [];
      }
      const root =
        this.getWorkspaceRoot?.() ??
        (typeof client.getRepoDir === "function"
          ? client.getRepoDir()
          : undefined);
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
