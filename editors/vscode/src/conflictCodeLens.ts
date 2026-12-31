import * as path from "node:path";
import type * as vscode from "vscode";
import type { ResolveConflictAction } from "./recoveryCommands";

export type ConflictBlockKind = "undo-run" | "merge" | "rebase" | "multi";

export interface ConflictBlock {
  readonly hunkIndex: number;
  readonly kind: ConflictBlockKind;
  readonly startLine: number;
  readonly endLine: number;
  readonly availableSides: readonly string[];
  readonly sidesCount?: number;
}

interface Diff3MarkerSpec {
  readonly kind: "undo-run" | "merge" | "rebase";
  readonly current: string;
  readonly base: string;
  readonly other: string;
  readonly end: string;
}

const DIFF3_MARKER_SPECS: readonly Diff3MarkerSpec[] = [
  {
    kind: "undo-run",
    current: "<<<<<<< current",
    base: "||||||| after agent run",
    other: "=======",
    end: ">>>>>>> before agent run",
  },
  {
    kind: "merge",
    current: "<<<<<<< ours",
    base: "||||||| base",
    other: "=======",
    end: ">>>>>>> theirs",
  },
  {
    kind: "rebase",
    current: "<<<<<<< ours (destination)",
    base: "||||||| base",
    other: "=======",
    end: ">>>>>>> theirs (rebased)",
  },
];

const STACKED_MULTI_OPEN_RE = /^<<<<<<< conflict \(([1-9]\d*) sides\)$/;
const STACKED_MULTI_SIDE_RE = /^\+{7} side ([1-9]\d*)$/;
const STACKED_MULTI_BASE_RE = /^-{7} base ([1-9]\d*)$/;
const STACKED_MULTI_END = ">>>>>>> conflict ends";

type OpenCandidate =
  | {
      readonly kind: "diff3";
      readonly spec: Diff3MarkerSpec;
      readonly startLine: number;
      seenBase: boolean;
      seenOther: boolean;
    }
  | {
      readonly kind: "multi";
      readonly startLine: number;
      readonly sidesCount: number;
      readonly availableSides: string[];
    };

function matchOpeningLine(line: string, lineIndex: number): OpenCandidate | undefined {
  for (const spec of DIFF3_MARKER_SPECS) {
    if (line === spec.current) {
      return {
        kind: "diff3",
        spec,
        startLine: lineIndex,
        seenBase: false,
        seenOther: false,
      };
    }
  }
  const multiMatch = STACKED_MULTI_OPEN_RE.exec(line);
  if (multiMatch) {
    return {
      kind: "multi",
      startLine: lineIndex,
      sidesCount: Number.parseInt(multiMatch[1], 10),
      availableSides: [],
    };
  }
  return undefined;
}

function isKnownClosingOrSeparatorOutsideBlock(line: string): boolean {
  if (line === STACKED_MULTI_END || line === "=======") {
    return true;
  }
  for (const spec of DIFF3_MARKER_SPECS) {
    if (line === spec.base || line === spec.end) {
      return true;
    }
  }
  return false;
}

export function findConflictBlocksFromLines(lines: readonly string[]): ConflictBlock[] {
  const blocks: ConflictBlock[] = [];
  let current: OpenCandidate | undefined;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;

    const maybeOpen = matchOpeningLine(line, i);
    if (maybeOpen) {
      if (current) {
        // Fail closed on nested or unclosed conflict markers.
        return [];
      }
      current = maybeOpen;
      continue;
    }

    if (!current) {
      if (isKnownClosingOrSeparatorOutsideBlock(line)) {
        return [];
      }
      continue;
    }

    if (current.kind === "diff3") {
      if (line === current.spec.base) {
        if (current.seenBase || current.seenOther) {
          return [];
        }
        current.seenBase = true;
      } else if (line === current.spec.other) {
        if (current.seenOther) {
          return [];
        }
        current.seenOther = true;
      } else if (line === current.spec.end) {
        if (!current.seenOther) {
          return [];
        }
        const availableSides =
          current.spec.kind === "undo-run"
            ? current.seenBase
              ? ["current", "after", "before"]
              : ["current", "before"]
            : current.seenBase
              ? ["ours", "base", "theirs"]
              : ["ours", "theirs"];
        blocks.push({
          hunkIndex: blocks.length + 1,
          kind: current.spec.kind,
          startLine: current.startLine,
          endLine: i,
          availableSides,
        });
        current = undefined;
      } else if (
        line === STACKED_MULTI_END ||
        (() => {
          const activeSpec = current.spec;
          return DIFF3_MARKER_SPECS.some(
            (spec) => spec !== activeSpec && line === spec.end
          );
        })()
      ) {
        // Mismatched closing marker: fail closed.
        return [];
      }
    } else if (line === STACKED_MULTI_END) {
      if (current.availableSides.length === 0) {
        return [];
      }
      blocks.push({
        hunkIndex: blocks.length + 1,
        kind: "multi",
        startLine: current.startLine,
        endLine: i,
        availableSides: current.availableSides,
        sidesCount: current.sidesCount,
      });
      current = undefined;
    } else {
      const sideMatch = STACKED_MULTI_SIDE_RE.exec(line);
      if (sideMatch) {
        const key = `side-${sideMatch[1]}`;
        if (!current.availableSides.includes(key)) {
          current.availableSides.push(key);
        }
        continue;
      }
      const baseMatch = STACKED_MULTI_BASE_RE.exec(line);
      if (baseMatch) {
        const key = `base-${baseMatch[1]}`;
        if (!current.availableSides.includes(key)) {
          current.availableSides.push(key);
        }
        continue;
      }
      if (DIFF3_MARKER_SPECS.some((spec) => line === spec.end)) {
        return [];
      }
    }
  }

  // Unclosed marker block at EOF: fail closed.
  if (current) {
    return [];
  }

  return blocks;
}

export function findConflictBlocks(text: string): ConflictBlock[] {
  if (!text) {
    return [];
  }
  return findConflictBlocksFromLines(text.split(/\r?\n/));
}

function getDocumentLines(document: vscode.TextDocument): string[] {
  if (
    typeof document.lineCount === "number" &&
    typeof document.lineAt === "function"
  ) {
    const lines: string[] = [];
    for (let i = 0; i < document.lineCount; i++) {
      lines.push(document.lineAt(i).text);
    }
    return lines;
  }
  if (typeof document.getText === "function") {
    const text = document.getText();
    return text ? text.split(/\r?\n/) : [];
  }
  return [];
}

function toPosixRepoRelative(repoRoot: string, fsPath: string): string | undefined {
  const rel = path.relative(repoRoot, fsPath);
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  return rel.split(path.sep).join("/");
}

function createRange(vscodeApi: typeof vscode, line: number): vscode.Range {
  if (typeof vscodeApi.Range === "function") {
    return new vscodeApi.Range(line, 0, line, 0);
  }
  return {
    start: { line, character: 0 },
    end: { line, character: 0 },
  } as unknown as vscode.Range;
}

function createCodeLens(
  vscodeApi: typeof vscode,
  range: vscode.Range,
  command: vscode.Command
): vscode.CodeLens {
  if (typeof vscodeApi.CodeLens === "function") {
    return new vscodeApi.CodeLens(range, command);
  }
  return {
    range,
    command,
    isResolved: true,
  } as vscode.CodeLens;
}

export class ConflictCodeLensProvider
  implements vscode.CodeLensProvider, vscode.Disposable
{
  private readonly vscodeApi: typeof vscode;
  private readonly getRepoRootForUri: (uri?: vscode.Uri) => string | undefined;
  private readonly emitter: vscode.EventEmitter<void>;
  public readonly onDidChangeCodeLenses: vscode.Event<void>;

  constructor(
    vscodeApi: typeof vscode,
    getRepoRootForUri: (uri?: vscode.Uri) => string | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.getRepoRootForUri = getRepoRootForUri;
    this.emitter = new vscodeApi.EventEmitter<void>();
    this.onDidChangeCodeLenses = this.emitter.event;
  }

  public refresh(): void {
    this.emitter.fire();
  }

  public provideCodeLenses(
    document: vscode.TextDocument,
    token?: vscode.CancellationToken
  ): vscode.CodeLens[] {
    if (token?.isCancellationRequested) {
      return [];
    }
    if (!this.vscodeApi.workspace.isTrusted) {
      return [];
    }
    if (!document?.uri || document.uri.scheme !== "file" || !document.uri.fsPath) {
      return [];
    }

    const repoRoot = this.getRepoRootForUri(document.uri);
    if (!repoRoot) {
      return [];
    }

    const relPath = toPosixRepoRelative(repoRoot, document.uri.fsPath);
    if (!relPath) {
      return [];
    }

    const blocks = findConflictBlocksFromLines(getDocumentLines(document));
    if (blocks.length === 0) {
      return [];
    }

    const fsPath = document.uri.fsPath;
    const lenses: vscode.CodeLens[] = [];

    for (const block of blocks) {
      const range = createRange(this.vscodeApi, block.startLine);

      if (block.kind === "multi") {
        const availableSides = [...block.availableSides];
        lenses.push(
          createCodeLens(this.vscodeApi, range, {
            title: "Pick Side to Take",
            command: "ordinality.resolveConflict",
            arguments: [
              fsPath,
              relPath,
              repoRoot,
              undefined,
              block.hunkIndex,
              availableSides,
            ],
          })
        );
        lenses.push(
          createCodeLens(this.vscodeApi, range, {
            title: "Compare Sides",
            command: "ordinality.resolveConflict",
            arguments: [
              fsPath,
              relPath,
              repoRoot,
              "diff",
              block.hunkIndex,
              availableSides,
            ],
          })
        );
      } else {
        lenses.push(
          createCodeLens(this.vscodeApi, range, {
            title: "Open 3-Way Merge",
            command: "ordinality.openConflictMerge",
            arguments: [fsPath, relPath, repoRoot],
          })
        );

        if (block.kind === "undo-run") {
          const sides: Array<{ title: string; action: ResolveConflictAction }> = [
            { title: "Take Current", action: "current" },
            { title: "Take Before", action: "before" },
          ];
          if (block.availableSides.includes("after")) {
            sides.push({ title: "Take After", action: "after" });
          }
          for (const side of sides) {
            lenses.push(
              createCodeLens(this.vscodeApi, range, {
                title: side.title,
                command: "ordinality.resolveConflict",
                arguments: [
                  fsPath,
                  relPath,
                  repoRoot,
                  side.action,
                  block.hunkIndex,
                ],
              })
            );
          }
        } else {
          const sides: Array<{ title: string; action: ResolveConflictAction }> = [
            { title: "Take Ours", action: "ours" },
            { title: "Take Theirs", action: "theirs" },
          ];
          if (block.availableSides.includes("base")) {
            sides.push({ title: "Take Base", action: "base" });
          }
          for (const side of sides) {
            lenses.push(
              createCodeLens(this.vscodeApi, range, {
                title: side.title,
                command: "ordinality.resolveConflict",
                arguments: [
                  fsPath,
                  relPath,
                  repoRoot,
                  side.action,
                  block.hunkIndex,
                ],
              })
            );
          }
        }
      }

      lenses.push(
        createCodeLens(this.vscodeApi, range, {
          title: "Mark Resolved",
          command: "ordinality.markConflictResolved",
          arguments: [fsPath, relPath, repoRoot],
        })
      );
    }

    return lenses;
  }

  public dispose(): void {
    this.emitter.dispose();
  }
}
