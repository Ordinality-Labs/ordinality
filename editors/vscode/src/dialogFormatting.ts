import type * as vscode from "vscode";
import { OrdClientError } from "./ordClient";
import {
  DescribeData,
  DryRunWcChange,
  RebaseData,
  RevisionConflict,
  SquashData,
  SwitchData,
} from "./types";

const MAX_DISPLAYED_PATHS = 8;

export type ConflictList = readonly string[] | readonly RevisionConflict[];

export function collectConflictPaths(conflicts: ConflictList): string[] {
  const paths: string[] = [];
  const seen = new Set<string>();
  for (const entry of conflicts) {
    if (typeof entry === "string") {
      if (!seen.has(entry)) {
        seen.add(entry);
        paths.push(entry);
      }
    } else if (entry && Array.isArray(entry.paths)) {
      for (const p of entry.paths) {
        if (typeof p === "string" && !seen.has(p)) {
          seen.add(p);
          paths.push(p);
        }
      }
    }
  }
  return paths;
}

export function countConflicts(conflicts: ConflictList): number {
  if (conflicts.length === 0) {
    return 0;
  }
  const uniquePaths = collectConflictPaths(conflicts);
  return uniquePaths.length > 0 ? uniquePaths.length : conflicts.length;
}

export function formatConflictPathsInline(
  conflicts: ConflictList,
  maxPaths = MAX_DISPLAYED_PATHS
): string {
  const paths = collectConflictPaths(conflicts);
  if (paths.length === 0) {
    return "";
  }
  const shown = paths.slice(0, maxPaths);
  const remaining = paths.length - shown.length;
  return remaining > 0
    ? `${shown.join(", ")}, and ${remaining} more`
    : shown.join(", ");
}

export function formatConflictDetail(conflicts: ConflictList): string {
  const count = countConflicts(conflicts);
  if (count === 0) {
    return "0";
  }
  const inlinePaths = formatConflictPathsInline(conflicts);
  const isRevisionEntries =
    conflicts.length > 1 && typeof conflicts[0] !== "string";
  if (isRevisionEntries) {
    return inlinePaths
      ? `${count} across ${conflicts.length} revision(s) (${inlinePaths})`
      : `${count} across ${conflicts.length} revision(s)`;
  }
  return inlinePaths ? `${count} (${inlinePaths})` : String(count);
}

export function formatSwitchPathsSummary(
  paths?: readonly DryRunWcChange[],
  updated?: number,
  removed?: number
): string | undefined {
  if (Array.isArray(paths)) {
    if (paths.length === 0) {
      return "Working copy files: 0 changes.";
    }
    let revert = 0;
    let remove = 0;
    let restore = 0;
    for (const change of paths) {
      if (change.action === "revert") {
        revert += 1;
      } else if (change.action === "remove") {
        remove += 1;
      } else if (change.action === "restore") {
        restore += 1;
      }
    }
    const breakdown: string[] = [];
    if (revert > 0) {
      breakdown.push(`${revert} revert`);
    }
    if (remove > 0) {
      breakdown.push(`${remove} remove`);
    }
    if (restore > 0) {
      breakdown.push(`${restore} restore`);
    }
    const suffix = breakdown.length > 0 ? ` (${breakdown.join(", ")})` : "";
    return `Working copy files: ${paths.length} file change(s)${suffix}.`;
  }
  if (typeof updated === "number" || typeof removed === "number") {
    return `Working copy files: ${updated ?? 0} updated, ${removed ?? 0} removed.`;
  }
  return undefined;
}

export function formatSwitchDryRunMessage(
  target: string,
  preview: SwitchData,
  options: { create?: boolean; detach?: boolean } = {}
): string {
  const headLabel = preview.head.branch
    ? `${preview.head.branch} (${preview.head.state})`
    : preview.head.state;
  const details: string[] = [
    `Target: ${headLabel} (change ${preview.change_id.slice(0, 8)}, rev ${preview.revision.slice(0, 8)})`,
  ];
  if (preview.created_branch) {
    details.push("Will create new branch.");
  }
  if (options.detach) {
    details.push("Will detach HEAD (not attached to a branch).");
  }
  const filesSummary = formatSwitchPathsSummary(
    preview.paths,
    preview.updated,
    preview.removed
  );
  if (filesSummary) {
    details.push(filesSummary);
  }
  if (preview.orphaned_change_id) {
    details.push(
      `Orphaned working copy change: ${preview.orphaned_change_id.slice(0, 8)}.`
    );
  }
  if (countConflicts(preview.conflicts) > 0) {
    details.push(`Conflicts: ${formatConflictDetail(preview.conflicts)}.`);
  }
  const flags: string[] = [];
  if (options.create) {
    flags.push("-c");
  }
  if (options.detach) {
    flags.push("--detach");
  }
  const flagPrefix = flags.length > 0 ? `${flags.join(" ")} ` : "";
  return `Dry-run preview for 'ord switch ${flagPrefix}${target}':\n${details.join("\n")}`;
}

export function formatSwitchAppliedMessage(applied: SwitchData): string {
  const appliedHead = applied.head.branch ?? applied.head.state;
  const conflictCount = countConflicts(applied.conflicts);
  if (conflictCount > 0) {
    const inlinePaths = formatConflictPathsInline(applied.conflicts);
    const conflictSummary = inlinePaths
      ? `${conflictCount} conflict(s): ${inlinePaths}`
      : `${conflictCount} conflict(s)`;
    return `Switched to ${appliedHead} (change ${applied.change_id.slice(0, 8)}, ${conflictSummary}).`;
  }
  return `Switched to ${appliedHead} (change ${applied.change_id.slice(0, 8)}).`;
}

export function formatSquashDryRunMessage(
  revision: string,
  preview: SquashData
): string {
  return (
    `Dry-run preview for 'ord squash -r ${revision}':\n` +
    `Source change: ${preview.source_change_prefix}\n` +
    `Destination change: ${preview.dest_change_prefix} (rev ${preview.dest_revision_prefix})\n` +
    `Conflicts: ${formatConflictDetail(preview.conflicts)}`
  );
}

export function formatSquashAppliedMessage(applied: SquashData): string {
  const conflictCount = countConflicts(applied.conflicts);
  if (conflictCount > 0) {
    const inlinePaths = formatConflictPathsInline(applied.conflicts);
    const conflictSummary = inlinePaths
      ? `${conflictCount} conflict(s): ${inlinePaths}`
      : `${conflictCount} conflict(s)`;
    return `Squashed ${applied.source_change_prefix} into ${applied.dest_change_prefix} (rev ${applied.dest_revision_prefix}, ${conflictSummary}).`;
  }
  return `Squashed ${applied.source_change_prefix} into ${applied.dest_change_prefix} (rev ${applied.dest_revision_prefix}).`;
}

export function formatRebaseDryRunMessage(
  source: string,
  destination: string,
  preview: RebaseData
): string {
  return (
    `Dry-run preview for 'ord rebase -s ${source} -d ${destination}':\n` +
    `Revisions to rebase: ${preview.rebased_count}\n` +
    `Conflicts: ${formatConflictDetail(preview.conflicts)}`
  );
}

export function formatRebaseAppliedMessage(
  destination: string,
  applied: RebaseData
): string {
  const conflictCount = countConflicts(applied.conflicts);
  if (conflictCount > 0) {
    const inlinePaths = formatConflictPathsInline(applied.conflicts);
    const conflictSummary = inlinePaths
      ? `${conflictCount} conflict(s): ${inlinePaths}`
      : `${conflictCount} conflict(s)`;
    return `Rebased ${applied.rebased_count} revision(s) onto ${destination} (${conflictSummary}).`;
  }
  return `Rebased ${applied.rebased_count} revision(s) onto ${destination} (0 conflict(s)).`;
}

export function formatDescribeAppliedMessage(described: DescribeData): string {
  const conflictCount = countConflicts(described.conflicts);
  if (conflictCount > 0) {
    const inlinePaths = formatConflictPathsInline(described.conflicts);
    const conflictSummary = inlinePaths
      ? `${conflictCount} conflict(s): ${inlinePaths}`
      : `${conflictCount} conflict(s)`;
    return `Updated description for ${described.change_prefix} (rev ${described.revision_prefix}, ${conflictSummary}).`;
  }
  return `Updated description for ${described.change_prefix} (rev ${described.revision_prefix}).`;
}

export type MutationToastAction = "Undo" | "Redo" | "Show Conflicts";

export interface MutationToastOptions {
  repoRoot: string;
  action?: "undo" | "redo";
  hasConflicts?: boolean;
  showError?: (err: unknown) => void;
  vscodeApi?: Pick<typeof vscode, "window" | "commands">;
}

function defaultShowToastError(
  api: Pick<typeof vscode, "window">,
  err: unknown
): void {
  const message =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  void api.window.showErrorMessage(message);
}

export function showMutationToast(
  message: string,
  options: MutationToastOptions
): void {
  const api =
    options.vscodeApi ??
    // Lazy require avoids loading the VS Code host module in pure unit tests.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    (require("vscode") as typeof vscode);
  const buttons: MutationToastAction[] = [
    options.action === "redo" ? "Redo" : "Undo",
  ];
  if (options.hasConflicts) {
    buttons.push("Show Conflicts");
  }
  const onError = (err: unknown): void => {
    if (options.showError) {
      options.showError(err);
    } else {
      defaultShowToastError(api, err);
    }
  };
  void Promise.resolve(
    api.window.showInformationMessage(message, ...buttons)
  ).then((selected) => {
    if (selected === "Undo") {
      return Promise.resolve()
        .then(() =>
          api.commands.executeCommand("ordinality.undo", options.repoRoot)
        )
        .catch(onError);
    }
    if (selected === "Redo") {
      return Promise.resolve()
        .then(() =>
          api.commands.executeCommand("ordinality.redo", options.repoRoot)
        )
        .catch(onError);
    }
    if (selected === "Show Conflicts") {
      return Promise.resolve()
        .then(() =>
          api.commands.executeCommand(
            "ordinality.resolveConflict",
            undefined,
            undefined,
            options.repoRoot
          )
        )
        .catch(onError);
    }
    return undefined;
  }, onError);
}
