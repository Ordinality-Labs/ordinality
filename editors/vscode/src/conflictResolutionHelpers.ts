import type { MultiSidedOption } from "./scmCommands";

export type ResolveConflictSide =
  | "current"
  | "before"
  | "after"
  | "ours"
  | "theirs"
  | "base"
  | `side-${number}`
  | `base-${number}`;

export type ResolveConflictAction =
  | ResolveConflictSide
  | "merge"
  | "diff"
  | "mark-resolved"
  | {
      mode: "merge" | "diff" | "take" | "mark-resolved";
      side?: ResolveConflictSide;
    };

export interface NormalizedResolveChoice {
  mode: "merge" | "diff" | "take" | "mark-resolved";
  side?: ResolveConflictSide;
}

export interface ResolveConflictQuickPickItem extends NormalizedResolveChoice {
  label: string;
  description: string;
  detail?: string;
}

export function buildResolveConflictQuickPickItems(
  isMultiSided: boolean,
  multiSides: readonly MultiSidedOption[],
  validHunk: number | undefined
): ResolveConflictQuickPickItem[] {
  const scopeLabel =
    validHunk !== undefined ? `hunk ${validHunk}` : "whole file";
  const hunkFlagHint =
    validHunk !== undefined ? ` --hunk ${validHunk}` : "";

  if (isMultiSided) {
    return [
      {
        label: "Compare Conflict Sides (Diff)",
        description: "Pick two sides to compare in a diff view",
        mode: "diff",
        side: undefined,
      },
      ...multiSides.map((opt) => ({
        label: `Take ${opt.side}${opt.kind ? ` (${opt.kind})` : ""} — ${scopeLabel}`,
        description: `ord resolve --take ${opt.side}${hunkFlagHint}`,
        detail: opt.detail,
        mode: "take" as const,
        side: opt.side as ResolveConflictSide,
      })),
      {
        label: "Mark resolved (use file on disk)",
        description: "ord resolve --mark-resolved",
        mode: "mark-resolved",
        side: undefined,
      },
    ];
  }

  return [
    {
      label: "Open 3-Way Merge View",
      description: "Open conflict sides in VS Code merge editor",
      mode: "merge",
      side: undefined,
    },
    {
      label: "Compare Conflict Sides (Diff)",
      description: "Diff current (ours) against before (theirs)",
      mode: "diff",
      side: undefined,
    },
    {
      label: `Take current (ours) — ${scopeLabel}`,
      description: `ord resolve --take current${hunkFlagHint}`,
      mode: "take",
      side: "current",
    },
    {
      label: `Take before (theirs) — ${scopeLabel}`,
      description: `ord resolve --take before${hunkFlagHint}`,
      mode: "take",
      side: "before",
    },
    {
      label: `Take after (base) — ${scopeLabel}`,
      description: `ord resolve --take after${hunkFlagHint}`,
      mode: "take",
      side: "after",
    },
    {
      label: "Mark resolved (use file on disk)",
      description: "ord resolve --mark-resolved",
      mode: "mark-resolved",
      side: undefined,
    },
  ];
}
