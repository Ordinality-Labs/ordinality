import type * as vscode from "vscode";
import { toPosixRepoRelative } from "./paths";
import type { ResolveConflictAction } from "./recoveryCommands";

export type ConflictBlockKind = "undo-run" | "merge" | "rebase" | "multi";

export type ConflictSectionRole = "current" | "base" | "incoming" | "multi";

export type ConflictMarkerRole = "current" | "common" | "incoming";

export interface ConflictSection {
  readonly selector: string;
  readonly role: ConflictSectionRole;
  readonly startLine: number;
  readonly endLine: number;
}

export interface ConflictMarker {
  readonly line: number;
  readonly role: ConflictMarkerRole;
}

export interface ConflictBlock {
  readonly hunkIndex: number;
  readonly kind: ConflictBlockKind;
  readonly startLine: number;
  readonly endLine: number;
  readonly availableSides: readonly string[];
  readonly sidesCount?: number;
  readonly markerLines: readonly number[];
  readonly markers: readonly ConflictMarker[];
  readonly sections: readonly ConflictSection[];
}

export interface ConflictParseResult {
  readonly blocks: ConflictBlock[];
  readonly error?: string;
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

interface MutableConflictSection {
  readonly selector: string;
  readonly role: ConflictSectionRole;
  readonly startLine: number;
  endLine: number;
}

type OpenCandidate =
  | {
      readonly kind: "diff3";
      readonly spec: Diff3MarkerSpec;
      readonly startLine: number;
      seenBase: boolean;
      seenOther: boolean;
      readonly markerLines: number[];
      readonly markers: ConflictMarker[];
      readonly currentStart: number;
      currentEnd?: number;
      baseStart?: number;
      baseEnd?: number;
      otherStart?: number;
    }
  | {
      readonly kind: "multi";
      readonly startLine: number;
      readonly sidesCount: number;
      readonly availableSides: string[];
      readonly markerLines: number[];
      readonly markers: ConflictMarker[];
      readonly sections: ConflictSection[];
      activeSection?: MutableConflictSection;
      sideMarkerOrdinal: number;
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
        markerLines: [lineIndex],
        markers: [{ line: lineIndex, role: "current" }],
        currentStart: lineIndex + 1,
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
      markerLines: [lineIndex],
      markers: [{ line: lineIndex, role: "current" }],
      sections: [],
      sideMarkerOrdinal: 0,
    };
  }
  return undefined;
}

function isKnownClosingOrSeparatorOutsideBlock(line: string): boolean {
  if (
    line === STACKED_MULTI_END ||
    line === "=======" ||
    STACKED_MULTI_SIDE_RE.test(line) ||
    STACKED_MULTI_BASE_RE.test(line)
  ) {
    return true;
  }
  for (const spec of DIFF3_MARKER_SPECS) {
    if (line === spec.base || line === spec.end) {
      return true;
    }
  }
  return false;
}

export function parseConflictBlocksFromLines(
  lines: readonly string[]
): ConflictParseResult {
  const blocks: ConflictBlock[] = [];
  let current: OpenCandidate | undefined;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;

    const maybeOpen = matchOpeningLine(line, i);
    if (maybeOpen) {
      if (current) {
        // Fail closed on nested or unclosed conflict markers.
        return {
          blocks: [],
          error: `Nested or unclosed conflict marker at line ${i + 1}.`,
        };
      }
      current = maybeOpen;
      continue;
    }

    if (!current) {
      if (isKnownClosingOrSeparatorOutsideBlock(line)) {
        return {
          blocks: [],
          error: `Stray conflict marker outside block at line ${i + 1}.`,
        };
      }
      continue;
    }

    if (current.kind === "diff3") {
      if (line === current.spec.base) {
        if (current.seenBase || current.seenOther) {
          return {
            blocks: [],
            error: `Unexpected base conflict marker at line ${i + 1}.`,
          };
        }
        current.seenBase = true;
        current.currentEnd = i - 1;
        current.baseStart = i + 1;
        current.markerLines.push(i);
        current.markers.push({ line: i, role: "common" });
      } else if (line === current.spec.other) {
        if (current.seenOther) {
          return {
            blocks: [],
            error: `Duplicate separator marker at line ${i + 1}.`,
          };
        }
        current.seenOther = true;
        if (current.seenBase) {
          current.baseEnd = i - 1;
        } else {
          current.currentEnd = i - 1;
        }
        current.otherStart = i + 1;
        current.markerLines.push(i);
        current.markers.push({ line: i, role: "common" });
      } else if (line === current.spec.end) {
        if (!current.seenOther) {
          return {
            blocks: [],
            error: `Closing conflict marker before '=======' at line ${i + 1}.`,
          };
        }
        current.markerLines.push(i);
        current.markers.push({ line: i, role: "incoming" });

        const isUndo = current.spec.kind === "undo-run";
        const oursSelector = isUndo ? "current" : "ours";
        const baseSelector = isUndo ? "after" : "base";
        const theirsSelector = isUndo ? "before" : "theirs";

        const availableSides = current.seenBase
          ? [oursSelector, baseSelector, theirsSelector]
          : [oursSelector, theirsSelector];

        const sections: ConflictSection[] = [];
        if (
          current.currentEnd !== undefined &&
          current.currentStart <= current.currentEnd
        ) {
          sections.push({
            selector: oursSelector,
            role: "current",
            startLine: current.currentStart,
            endLine: current.currentEnd,
          });
        }
        if (
          current.seenBase &&
          current.baseStart !== undefined &&
          current.baseEnd !== undefined &&
          current.baseStart <= current.baseEnd
        ) {
          sections.push({
            selector: baseSelector,
            role: "base",
            startLine: current.baseStart,
            endLine: current.baseEnd,
          });
        }
        if (current.otherStart !== undefined && current.otherStart <= i - 1) {
          sections.push({
            selector: theirsSelector,
            role: "incoming",
            startLine: current.otherStart,
            endLine: i - 1,
          });
        }

        blocks.push({
          hunkIndex: blocks.length + 1,
          kind: current.spec.kind,
          startLine: current.startLine,
          endLine: i,
          availableSides,
          markerLines: current.markerLines,
          markers: current.markers,
          sections,
        });
        current = undefined;
      } else if (isKnownClosingOrSeparatorOutsideBlock(line)) {
        // Mismatched closing or foreign marker inside diff3 block: fail closed.
        return {
          blocks: [],
          error: `Mismatched conflict marker inside ${current.spec.kind} block at line ${i + 1}.`,
        };
      }
    } else if (line === STACKED_MULTI_END) {
      if (current.activeSection) {
        current.activeSection.endLine = i - 1;
        if (current.activeSection.startLine <= current.activeSection.endLine) {
          current.sections.push({
            selector: current.activeSection.selector,
            role: current.activeSection.role,
            startLine: current.activeSection.startLine,
            endLine: current.activeSection.endLine,
          });
        }
        current.activeSection = undefined;
      }
      if (current.availableSides.length === 0) {
        return {
          blocks: [],
          error: `Stacked multi-sided conflict starting at line ${current.startLine + 1} has no sides.`,
        };
      }
      current.markerLines.push(i);
      current.markers.push({ line: i, role: "incoming" });
      blocks.push({
        hunkIndex: blocks.length + 1,
        kind: "multi",
        startLine: current.startLine,
        endLine: i,
        availableSides: current.availableSides,
        sidesCount: current.sidesCount,
        markerLines: current.markerLines,
        markers: current.markers,
        sections: current.sections,
      });
      current = undefined;
    } else {
      const sideMatch = STACKED_MULTI_SIDE_RE.exec(line);
      if (sideMatch) {
        if (current.activeSection) {
          current.activeSection.endLine = i - 1;
          if (current.activeSection.startLine <= current.activeSection.endLine) {
            current.sections.push({
              selector: current.activeSection.selector,
              role: current.activeSection.role,
              startLine: current.activeSection.startLine,
              endLine: current.activeSection.endLine,
            });
          }
        }
        current.sideMarkerOrdinal += 1;
        current.markerLines.push(i);
        current.markers.push({
          line: i,
          role: current.sideMarkerOrdinal % 2 === 1 ? "current" : "incoming",
        });
        const key = `side-${sideMatch[1]}`;
        if (!current.availableSides.includes(key)) {
          current.availableSides.push(key);
        }
        current.activeSection = {
          selector: key,
          role: "multi",
          startLine: i + 1,
          endLine: i,
        };
        continue;
      }
      const baseMatch = STACKED_MULTI_BASE_RE.exec(line);
      if (baseMatch) {
        if (current.activeSection) {
          current.activeSection.endLine = i - 1;
          if (current.activeSection.startLine <= current.activeSection.endLine) {
            current.sections.push({
              selector: current.activeSection.selector,
              role: current.activeSection.role,
              startLine: current.activeSection.startLine,
              endLine: current.activeSection.endLine,
            });
          }
        }
        current.markerLines.push(i);
        current.markers.push({ line: i, role: "common" });
        const key = `base-${baseMatch[1]}`;
        if (!current.availableSides.includes(key)) {
          current.availableSides.push(key);
        }
        current.activeSection = {
          selector: key,
          role: "base",
          startLine: i + 1,
          endLine: i,
        };
        continue;
      }
      if (isKnownClosingOrSeparatorOutsideBlock(line)) {
        return {
          blocks: [],
          error: `Mismatched conflict marker inside multi-sided block at line ${i + 1}.`,
        };
      }
    }
  }

  // Unclosed marker block at EOF: fail closed.
  if (current) {
    return {
      blocks: [],
      error: `Unclosed conflict block starting at line ${current.startLine + 1}.`,
    };
  }

  return { blocks };
}

export function findConflictBlocksFromLines(lines: readonly string[]): ConflictBlock[] {
  return parseConflictBlocksFromLines(lines).blocks;
}

export function findConflictBlocks(text: string): ConflictBlock[] {
  if (!text) {
    return [];
  }
  return findConflictBlocksFromLines(text.split(/\r?\n/));
}

export function getDocumentLines(document: vscode.TextDocument): string[] {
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
