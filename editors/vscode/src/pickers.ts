import * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { BranchInfo, LogRevision, OpEntry, ShowFileEntry } from "./types";

function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

interface ValueQuickPickItem extends vscode.QuickPickItem {
  readonly value: string;
  readonly custom?: boolean;
}

export interface PickRevisionOptions {
  placeHolder: string;
  inputPrompt: string;
  inputPlaceHolder?: string;
  defaultValue?: string;
  includeBranches?: boolean;
  limit?: number;
}

export interface PickRevisionFilesOptions {
  placeHolder?: string;
  inputPrompt?: string;
  inputPlaceHolder?: string;
}

export interface PickOperationOptions {
  placeHolder?: string;
  inputPrompt?: string;
  inputPlaceHolder?: string;
  limit?: number;
}

async function loadBranchAndRevisionItems(
  client: OrdClient,
  options: { includeBranches?: boolean; limit?: number }
): Promise<ValueQuickPickItem[]> {
  const includeBranches = options.includeBranches ?? true;
  const limit = options.limit ?? 50;

  let branches: BranchInfo[] = [];
  if (includeBranches) {
    try {
      const listed = await client.branchList();
      branches = listed.branches ?? [];
    } catch {
      branches = [];
    }
  }

  let revisions: LogRevision[] = [];
  try {
    const log = await client.log(limit);
    revisions = log.revisions ?? [];
  } catch {
    revisions = [];
  }

  const items: ValueQuickPickItem[] = [];

  for (const b of branches) {
    items.push({
      label: `$(git-branch) ${b.name}`,
      description: `${b.active ? "(active) " : ""}${shortId(b.change_id, 8)}`,
      detail: `branch · rev ${shortId(b.revision, 8)}`,
      value: b.name,
    });
  }

  for (const r of revisions) {
    const marker = r.working_copy ? "@ " : r.has_conflict ? "x " : "o ";
    const firstLine = r.description.split(/\r?\n/)[0] || "(no description)";
    const refs = [...r.branches, ...r.tags].join(", ");
    items.push({
      label: `${marker}${shortId(r.change_id, 8)} ${firstLine}`,
      description: refs
        ? `[${refs}] ${shortId(r.revision, 8)}`
        : `${shortId(r.revision, 8)} ${r.signer}`,
      detail: r.timestamp,
      value: r.revision,
    });
  }

  return items;
}

function customRevsetItem(): ValueQuickPickItem {
  return {
    label: "$(edit) Enter custom revset or ID...",
    description: "Type a revision, change ID, branch, or revset",
    value: "",
    custom: true,
  };
}

export async function pickRevision(
  client: OrdClient,
  options: PickRevisionOptions
): Promise<string | undefined> {
  const entries = await loadBranchAndRevisionItems(client, options);
  if (entries.length === 0) {
    const raw = await vscode.window.showInputBox({
      prompt: options.inputPrompt,
      placeHolder: options.inputPlaceHolder,
      value: options.defaultValue,
    });
    const trimmed = raw?.trim();
    return trimmed ? trimmed : undefined;
  }

  const picked = await vscode.window.showQuickPick(
    [...entries, customRevsetItem()],
    { placeHolder: options.placeHolder }
  );
  if (!picked) {
    return undefined;
  }
  if (picked.custom) {
    const raw = await vscode.window.showInputBox({
      prompt: options.inputPrompt,
      placeHolder: options.inputPlaceHolder,
      value: options.defaultValue,
    });
    const trimmed = raw?.trim();
    return trimmed ? trimmed : undefined;
  }
  return picked.value;
}

export async function pickRevisions(
  client: OrdClient,
  options: PickRevisionOptions
): Promise<string[] | undefined> {
  const entries = await loadBranchAndRevisionItems(client, options);
  if (entries.length === 0) {
    const raw = await vscode.window.showInputBox({
      prompt: options.inputPrompt,
      placeHolder: options.inputPlaceHolder,
      value: options.defaultValue,
    });
    if (!raw?.trim()) {
      return undefined;
    }
    return raw.trim().split(/\s+/);
  }

  const picked = await vscode.window.showQuickPick(
    [...entries, customRevsetItem()],
    { placeHolder: options.placeHolder, canPickMany: true }
  );
  if (!picked || picked.length === 0) {
    return undefined;
  }

  const values: string[] = [];
  let wantsCustom = false;
  for (const item of picked) {
    if (item.custom) {
      wantsCustom = true;
    } else if (item.value) {
      values.push(item.value);
    }
  }

  if (wantsCustom) {
    const raw = await vscode.window.showInputBox({
      prompt: options.inputPrompt,
      placeHolder: options.inputPlaceHolder,
      value: options.defaultValue,
    });
    if (raw === undefined) {
      return undefined;
    }
    if (raw.trim()) {
      values.push(...raw.trim().split(/\s+/));
    }
  }

  const unique = Array.from(new Set(values));
  return unique.length > 0 ? unique : undefined;
}

function formatFilePickItem(file: ShowFileEntry): ValueQuickPickItem {
  const stats: string[] = [file.change];
  if (
    typeof file.insertions === "number" ||
    typeof file.deletions === "number"
  ) {
    stats.push(`+${file.insertions ?? 0} -${file.deletions ?? 0}`);
  }
  return {
    label: file.path,
    description: stats.join(" · "),
    detail: file.old_path ? `from ${file.old_path}` : undefined,
    value: file.path,
  };
}

export async function pickRevisionFiles(
  client: OrdClient,
  revision: string,
  options: PickRevisionFilesOptions = {}
): Promise<string[] | undefined> {
  const inputPrompt =
    options.inputPrompt ??
    "Paths to place in the first revision (space-separated)";
  const inputPlaceHolder = options.inputPlaceHolder ?? "src/foo.ts src/bar.ts";
  const placeHolder =
    options.placeHolder ??
    "Select files to place in the first split revision";

  let files: ShowFileEntry[] = [];
  try {
    const shown = await client.show(revision, { stat: true });
    files = shown.files ?? [];
  } catch {
    files = [];
  }

  if (files.length === 0) {
    const raw = await vscode.window.showInputBox({
      prompt: inputPrompt,
      placeHolder: inputPlaceHolder,
    });
    if (!raw?.trim()) {
      return undefined;
    }
    return raw.trim().split(/\s+/);
  }

  const items: ValueQuickPickItem[] = [
    ...files.map(formatFilePickItem),
    {
      label: "$(edit) Enter custom file paths...",
      description: "Space-separated relative paths",
      value: "",
      custom: true,
    },
  ];

  const picked = await vscode.window.showQuickPick(items, {
    placeHolder,
    canPickMany: true,
  });
  if (!picked || picked.length === 0) {
    return undefined;
  }

  const paths: string[] = [];
  let wantsCustom = false;
  for (const item of picked) {
    if (item.custom) {
      wantsCustom = true;
    } else if (item.value) {
      paths.push(item.value);
    }
  }

  if (wantsCustom) {
    const raw = await vscode.window.showInputBox({
      prompt: inputPrompt,
      placeHolder: inputPlaceHolder,
    });
    if (raw === undefined) {
      return undefined;
    }
    if (raw.trim()) {
      paths.push(...raw.trim().split(/\s+/));
    }
  }

  const unique = Array.from(new Set(paths));
  return unique.length > 0 ? unique : undefined;
}

function formatOperationPickItem(op: OpEntry): ValueQuickPickItem {
  return {
    label: `${shortId(op.op_id, 10)} ${op.op_type}${op.undone ? " (undone)" : ""}`,
    description: `${op.timestamp} · ${op.signer}`,
    detail: op.workload
      ? `workload: ${op.workload}`
      : op.created.length > 0
        ? `created ${op.created.length} revision(s)`
        : undefined,
    value: op.op_id,
  };
}

export async function pickOperation(
  client: OrdClient,
  options: PickOperationOptions = {}
): Promise<string | undefined> {
  const inputPrompt =
    options.inputPrompt ?? "Enter Operation ID prefix to preview restore";
  const inputPlaceHolder = options.inputPlaceHolder ?? "e.g. a1b2c3d4 or @";
  const placeHolder =
    options.placeHolder ?? "Select operation to preview restore";
  const limit = options.limit ?? 50;

  let operations: OpEntry[] = [];
  try {
    const res = await client.opLog(limit);
    operations = res.operations ?? [];
  } catch {
    operations = [];
  }

  if (operations.length === 0) {
    const raw = await vscode.window.showInputBox({
      prompt: inputPrompt,
      placeHolder: inputPlaceHolder,
    });
    const trimmed = raw?.trim();
    return trimmed ? trimmed : undefined;
  }

  const items: ValueQuickPickItem[] = [
    ...operations.map(formatOperationPickItem),
    {
      label: "$(edit) Enter custom Operation ID...",
      description: "Type an Operation ID prefix or @",
      value: "",
      custom: true,
    },
  ];

  const picked = await vscode.window.showQuickPick(items, { placeHolder });
  if (!picked) {
    return undefined;
  }
  if (picked.custom) {
    const raw = await vscode.window.showInputBox({
      prompt: inputPrompt,
      placeHolder: inputPlaceHolder,
    });
    const trimmed = raw?.trim();
    return trimmed ? trimmed : undefined;
  }
  return picked.value;
}
