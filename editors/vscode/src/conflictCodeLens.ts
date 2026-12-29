import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { WorkspaceManager } from "./workspaceManager";

export interface ConflictBlock {
  startLine: number;
  endLine: number;
  hasBase: boolean;
}

const CONFLICT_START_RE = /^<{7}(?:\s|$)/;
const CONFLICT_BASE_RE = /^\|{7}(?:\s|$)/;
const CONFLICT_SEP_RE = /^={7}(?:\s|$)/;
const CONFLICT_END_RE = /^>{7}(?:\s|$)/;

/**
 * Scans document lines for standard 2-way or diff3 conflict marker blocks.
 */
export function findConflictBlocks(lines: readonly string[]): ConflictBlock[] {
  const blocks: ConflictBlock[] = [];
  let startLine = -1;
  let sawSeparator = false;
  let hasBase = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (startLine === -1) {
      if (CONFLICT_START_RE.test(line)) {
        startLine = i;
        sawSeparator = false;
        hasBase = false;
      }
      continue;
    }
    if (CONFLICT_BASE_RE.test(line)) {
      hasBase = true;
    } else if (CONFLICT_SEP_RE.test(line)) {
      sawSeparator = true;
    } else if (CONFLICT_END_RE.test(line) && sawSeparator) {
      blocks.push({ startLine, endLine: i, hasBase });
      startLine = -1;
      sawSeparator = false;
      hasBase = false;
    } else if (CONFLICT_START_RE.test(line)) {
      startLine = i;
      sawSeparator = false;
      hasBase = false;
    }
  }
  return blocks;
}

export class OrdinalityConflictCodeLensProvider
  implements vscode.CodeLensProvider
{
  private readonly vscodeApi: typeof vscode;
  private readonly getRepoRootForUri: (uri: vscode.Uri) => string | undefined;

  constructor(
    vscodeApi: typeof vscode,
    getRepoRootForUri: (uri: vscode.Uri) => string | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.getRepoRootForUri = getRepoRootForUri;
  }

  public provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    if (document.uri.scheme !== "file" || !document.uri.fsPath) {
      return [];
    }
    const repoRoot = this.getRepoRootForUri(document.uri);
    if (!repoRoot) {
      return [];
    }
    const relPath = path
      .relative(repoRoot, document.uri.fsPath)
      .split(path.sep)
      .join("/");
    if (!relPath || relPath.startsWith("..") || path.isAbsolute(relPath)) {
      return [];
    }

    const lines: string[] = [];
    for (let i = 0; i < document.lineCount; i += 1) {
      lines.push(document.lineAt(i).text);
    }
    const blocks = findConflictBlocks(lines);
    if (blocks.length === 0) {
      return [];
    }

    const lenses: vscode.CodeLens[] = [];
    for (const block of blocks) {
      const range = new this.vscodeApi.Range(
        block.startLine,
        0,
        block.startLine,
        0
      );
      lenses.push(
        new this.vscodeApi.CodeLens(range, {
          title: "Accept Current (Ours)",
          command: "ordinality.resolveConflictSide",
          arguments: [repoRoot, relPath, "current"],
        }),
        new this.vscodeApi.CodeLens(range, {
          title: "Accept Other (Theirs)",
          command: "ordinality.resolveConflictSide",
          arguments: [repoRoot, relPath, "other"],
        }),
        new this.vscodeApi.CodeLens(range, {
          title: "Accept Base",
          command: "ordinality.resolveConflictSide",
          arguments: [repoRoot, relPath, "base"],
        }),
        new this.vscodeApi.CodeLens(range, {
          title: "Open 3-Way Merge",
          command: "ordinality.openConflictMerge",
          arguments: [document.uri.fsPath, relPath, repoRoot],
        }),
        new this.vscodeApi.CodeLens(range, {
          title: "Mark Resolved",
          command: "ordinality.markConflictResolved",
          arguments: [document.uri.fsPath, relPath, repoRoot],
        })
      );
    }
    return lenses;
  }
}

export interface ConflictCodeLensDeps {
  vscodeApi: typeof vscode;
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

export function registerConflictCodeLens(
  deps: ConflictCodeLensDeps
): vscode.Disposable[] {
  const { vscodeApi, workspaceManager, getClient, refreshAll, showError } = deps;
  const provider = new OrdinalityConflictCodeLensProvider(vscodeApi, (uri) =>
    workspaceManager.getRepoRootForUri(uri)
  );
  const disposables: vscode.Disposable[] = [];

  if (typeof vscodeApi.languages?.registerCodeLensProvider === "function") {
    disposables.push(
      vscodeApi.languages.registerCodeLensProvider({ scheme: "file" }, provider)
    );
  }

  disposables.push(
    vscodeApi.commands.registerCommand(
      "ordinality.resolveConflictSide",
      async (repoRoot?: string, relPath?: string, side?: string) => {
        if (!repoRoot || !relPath || !side) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        try {
          const applied = await client.resolveTake(side, [relPath]);
          refreshAll(repoRoot);
          void vscodeApi.window.showInformationMessage(
            `Resolved '${relPath}' using side '${side}' (op ${applied.op_id?.slice(0, 12) ?? "-"}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    )
  );

  return disposables;
}
