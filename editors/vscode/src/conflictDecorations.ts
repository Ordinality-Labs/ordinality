import type * as vscode from "vscode";
import {
  ConflictCodeLensProvider,
  getDocumentLines,
  parseConflictBlocksFromLines,
  type ConflictBlock,
} from "./conflictCodeLens";
import { toPosixRepoRelative } from "./paths";

export const CONFLICT_DECORATIONS_SETTING = "conflictDecorations.enabled";
export const CONFLICT_DECORATIONS_CONFIG_KEY = `ordinality.${CONFLICT_DECORATIONS_SETTING}`;
export const HAS_CONFLICT_HUNKS_CONTEXT = "ordinality.hasConflictHunks";

const DEFAULT_EDIT_DEBOUNCE_MS = 80;
const STATUS_MESSAGE_TIMEOUT_MS = 3000;

export type ConflictDecorationSlot =
  | "currentHeader"
  | "currentContent"
  | "commonHeader"
  | "commonContent"
  | "incomingHeader"
  | "incomingContent";

interface DecorationSlotSpec {
  readonly backgroundColorId: string;
  readonly overviewRulerColorId: string;
}

export const CONFLICT_DECORATION_SPECS: Record<
  ConflictDecorationSlot,
  DecorationSlotSpec
> = {
  currentHeader: {
    backgroundColorId: "merge.currentHeaderBackground",
    overviewRulerColorId: "editorOverviewRuler.currentContentForeground",
  },
  currentContent: {
    backgroundColorId: "merge.currentContentBackground",
    overviewRulerColorId: "editorOverviewRuler.currentContentForeground",
  },
  commonHeader: {
    backgroundColorId: "merge.commonHeaderBackground",
    overviewRulerColorId: "editorOverviewRuler.commonContentForeground",
  },
  commonContent: {
    backgroundColorId: "merge.commonContentBackground",
    overviewRulerColorId: "editorOverviewRuler.commonContentForeground",
  },
  incomingHeader: {
    backgroundColorId: "merge.incomingHeaderBackground",
    overviewRulerColorId: "editorOverviewRuler.incomingContentForeground",
  },
  incomingContent: {
    backgroundColorId: "merge.incomingContentBackground",
    overviewRulerColorId: "editorOverviewRuler.incomingContentForeground",
  },
};

function makeThemeColor(
  vscodeApi: typeof vscode,
  colorId: string
): vscode.ThemeColor | string {
  return typeof vscodeApi.ThemeColor === "function"
    ? new vscodeApi.ThemeColor(colorId)
    : colorId;
}

function makeRange(
  vscodeApi: typeof vscode,
  startLine: number,
  endLine: number
): vscode.Range {
  if (typeof vscodeApi.Range === "function") {
    return new vscodeApi.Range(startLine, 0, endLine, 0);
  }
  return {
    start: { line: startLine, character: 0 },
    end: { line: endLine, character: 0 },
  } as unknown as vscode.Range;
}

function makePosition(vscodeApi: typeof vscode, line: number): vscode.Position {
  if (typeof vscodeApi.Position === "function") {
    return new vscodeApi.Position(line, 0);
  }
  return { line, character: 0 } as unknown as vscode.Position;
}

function makeSelection(
  vscodeApi: typeof vscode,
  line: number
): vscode.Selection {
  const pos = makePosition(vscodeApi, line);
  if (typeof vscodeApi.Selection === "function") {
    return new vscodeApi.Selection(pos, pos);
  }
  return {
    anchor: pos,
    active: pos,
    start: pos,
    end: pos,
  } as unknown as vscode.Selection;
}

function isDocumentInTrustedRepo(
  vscodeApi: typeof vscode,
  getRepoRootForUri: (uri?: vscode.Uri) => string | undefined,
  document?: vscode.TextDocument
): boolean {
  if (!vscodeApi.workspace.isTrusted) {
    return false;
  }
  if (!document?.uri || document.uri.scheme !== "file" || !document.uri.fsPath) {
    return false;
  }
  const repoRoot = getRepoRootForUri(document.uri);
  if (!repoRoot) {
    return false;
  }
  return Boolean(toPosixRepoRelative(repoRoot, document.uri.fsPath));
}

function documentKey(uri?: vscode.Uri): string {
  if (!uri) {
    return "";
  }
  return uri.fsPath || uri.path || String(uri);
}

export function collectDecorationRanges(
  vscodeApi: typeof vscode,
  blocks: readonly ConflictBlock[]
): Record<ConflictDecorationSlot, vscode.Range[]> {
  const ranges: Record<ConflictDecorationSlot, vscode.Range[]> = {
    currentHeader: [],
    currentContent: [],
    commonHeader: [],
    commonContent: [],
    incomingHeader: [],
    incomingContent: [],
  };

  for (const block of blocks) {
    for (const marker of block.markers) {
      const slot: ConflictDecorationSlot =
        marker.role === "current"
          ? "currentHeader"
          : marker.role === "common"
            ? "commonHeader"
            : "incomingHeader";
      ranges[slot].push(makeRange(vscodeApi, marker.line, marker.line));
    }

    let multiSideOrdinal = 0;
    for (const section of block.sections) {
      if (section.startLine > section.endLine) {
        continue;
      }
      let slot: ConflictDecorationSlot;
      if (section.role === "current") {
        slot = "currentContent";
      } else if (section.role === "base") {
        slot = "commonContent";
      } else if (section.role === "incoming") {
        slot = "incomingContent";
      } else {
        multiSideOrdinal += 1;
        slot =
          multiSideOrdinal % 2 === 1 ? "currentContent" : "incomingContent";
      }
      ranges[slot].push(makeRange(vscodeApi, section.startLine, section.endLine));
    }
  }

  return ranges;
}

export interface ConflictDecorationControllerOptions {
  readonly debounceMs?: number;
}

export class ConflictDecorationController implements vscode.Disposable {
  private readonly vscodeApi: typeof vscode;
  private readonly getRepoRootForUri: (uri?: vscode.Uri) => string | undefined;
  private readonly debounceMs: number;
  private readonly disposables: vscode.Disposable[] = [];
  private readonly decorationTypes = new Map<
    ConflictDecorationSlot,
    vscode.TextEditorDecorationType
  >();
  private readonly documentTimers = new Map<
    string,
    ReturnType<typeof setTimeout>
  >();
  private enabled: boolean;
  private lastHasConflictHunks?: boolean;
  private disposed = false;

  constructor(
    vscodeApi: typeof vscode,
    getRepoRootForUri: (uri?: vscode.Uri) => string | undefined,
    options: ConflictDecorationControllerOptions = {}
  ) {
    this.vscodeApi = vscodeApi;
    this.getRepoRootForUri = getRepoRootForUri;
    this.debounceMs = options.debounceMs ?? DEFAULT_EDIT_DEBOUNCE_MS;

    const cfg = vscodeApi.workspace.getConfiguration?.("ordinality");
    this.enabled =
      cfg?.get<boolean>(CONFLICT_DECORATIONS_SETTING, true) ?? true;

    if (typeof vscodeApi.window.createTextEditorDecorationType === "function") {
      const lane = vscodeApi.OverviewRulerLane?.Full ?? 7;
      for (const slot of Object.keys(
        CONFLICT_DECORATION_SPECS
      ) as ConflictDecorationSlot[]) {
        const spec = CONFLICT_DECORATION_SPECS[slot];
        const decorationType = vscodeApi.window.createTextEditorDecorationType({
          isWholeLine: true,
          backgroundColor: makeThemeColor(vscodeApi, spec.backgroundColorId),
          overviewRulerColor: makeThemeColor(
            vscodeApi,
            spec.overviewRulerColorId
          ),
          overviewRulerLane: lane,
        });
        this.decorationTypes.set(slot, decorationType);
        this.disposables.push(decorationType);
      }
    }

    if (typeof vscodeApi.window.onDidChangeActiveTextEditor === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeActiveTextEditor((editor) => {
          if (this.disposed) {
            return;
          }
          if (editor) {
            this.updateEditor(editor);
          } else {
            this.setHasConflictHunksContext(false);
          }
        })
      );
    }

    if (typeof vscodeApi.window.onDidChangeVisibleTextEditors === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeVisibleTextEditors((editors) => {
          if (this.disposed) {
            return;
          }
          const targets = Array.isArray(editors)
            ? editors
            : this.getTargetEditors();
          for (const editor of targets) {
            this.updateEditor(editor);
          }
          this.syncActiveEditorContext();
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidChangeTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidChangeTextDocument((event) => {
          if (this.disposed || !event?.document) {
            return;
          }
          this.scheduleDocumentRefresh(event.document);
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidSaveTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidSaveTextDocument((doc) => {
          if (this.disposed || !doc) {
            return;
          }
          this.cancelDocumentTimer(doc.uri);
          this.refreshEditorsForDocument(doc);
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidCloseTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidCloseTextDocument((doc) => {
          if (doc?.uri) {
            this.cancelDocumentTimer(doc.uri);
          }
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidChangeConfiguration === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidChangeConfiguration((event) => {
          if (
            !this.disposed &&
            event.affectsConfiguration(CONFLICT_DECORATIONS_CONFIG_KEY)
          ) {
            const nextCfg =
              this.vscodeApi.workspace.getConfiguration?.("ordinality");
            const nextEnabled =
              nextCfg?.get<boolean>(CONFLICT_DECORATIONS_SETTING, true) ?? true;
            this.setEnabled(nextEnabled);
          }
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidGrantWorkspaceTrust === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidGrantWorkspaceTrust(() => {
          this.refreshAll();
        })
      );
    }

    this.refreshAll();
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public setEnabled(enabled: boolean): void {
    if (this.disposed) {
      return;
    }
    this.enabled = enabled;
    if (!enabled) {
      this.clearAllTimers();
      for (const editor of this.getTargetEditors()) {
        this.clearEditor(editor);
      }
      this.syncActiveEditorContext();
      return;
    }
    this.refreshAll();
  }

  public refreshAll(): void {
    if (this.disposed) {
      return;
    }
    const editors = this.getTargetEditors();
    for (const editor of editors) {
      this.updateEditor(editor);
    }
    this.syncActiveEditorContext();
  }

  public updateEditor(editor?: vscode.TextEditor): void {
    if (this.disposed || !editor) {
      return;
    }
    const isActive = this.vscodeApi.window.activeTextEditor === editor;
    const doc = editor.document;

    if (!isDocumentInTrustedRepo(this.vscodeApi, this.getRepoRootForUri, doc)) {
      this.clearEditor(editor);
      if (isActive) {
        this.setHasConflictHunksContext(false);
      }
      return;
    }

    const parsed = parseConflictBlocksFromLines(getDocumentLines(doc));
    const hasConflicts = !parsed.error && parsed.blocks.length > 0;
    if (isActive) {
      this.setHasConflictHunksContext(hasConflicts);
    }

    if (!this.enabled || !hasConflicts) {
      this.clearEditor(editor);
      return;
    }

    if (
      this.decorationTypes.size === 0 ||
      typeof editor.setDecorations !== "function"
    ) {
      return;
    }

    const grouped = collectDecorationRanges(this.vscodeApi, parsed.blocks);
    for (const [slot, decorationType] of this.decorationTypes.entries()) {
      editor.setDecorations(decorationType, grouped[slot]);
    }
  }

  public clearEditor(editor?: vscode.TextEditor): void {
    if (
      !editor ||
      this.decorationTypes.size === 0 ||
      typeof editor.setDecorations !== "function"
    ) {
      return;
    }
    for (const decorationType of this.decorationTypes.values()) {
      editor.setDecorations(decorationType, []);
    }
  }

  private getTargetEditors(): vscode.TextEditor[] {
    const editors: vscode.TextEditor[] = [];
    const visible = this.vscodeApi.window.visibleTextEditors;
    if (Array.isArray(visible)) {
      for (const editor of visible) {
        if (editor && !editors.includes(editor)) {
          editors.push(editor);
        }
      }
    }
    const active = this.vscodeApi.window.activeTextEditor;
    if (active && !editors.includes(active)) {
      editors.push(active);
    }
    return editors;
  }

  private refreshEditorsForDocument(doc: vscode.TextDocument): void {
    const targetKey = documentKey(doc.uri);
    let matchedActive = false;
    for (const editor of this.getTargetEditors()) {
      if (
        editor.document === doc ||
        (targetKey && documentKey(editor.document?.uri) === targetKey)
      ) {
        this.updateEditor(editor);
        if (editor === this.vscodeApi.window.activeTextEditor) {
          matchedActive = true;
        }
      }
    }
    if (!matchedActive) {
      this.syncActiveEditorContext();
    }
  }

  private scheduleDocumentRefresh(doc: vscode.TextDocument): void {
    if (!doc.uri || doc.uri.scheme !== "file") {
      return;
    }
    const key = documentKey(doc.uri);
    if (!key) {
      return;
    }
    this.cancelDocumentTimer(doc.uri);
    if (this.debounceMs <= 0) {
      this.refreshEditorsForDocument(doc);
      return;
    }
    const timer = setTimeout(() => {
      this.documentTimers.delete(key);
      if (!this.disposed) {
        this.refreshEditorsForDocument(doc);
      }
    }, this.debounceMs);
    this.documentTimers.set(key, timer);
  }

  private cancelDocumentTimer(uri?: vscode.Uri): void {
    const key = documentKey(uri);
    if (!key) {
      return;
    }
    const existing = this.documentTimers.get(key);
    if (existing !== undefined) {
      clearTimeout(existing);
      this.documentTimers.delete(key);
    }
  }

  private clearAllTimers(): void {
    for (const timer of this.documentTimers.values()) {
      clearTimeout(timer);
    }
    this.documentTimers.clear();
  }

  private syncActiveEditorContext(): void {
    const active = this.vscodeApi.window.activeTextEditor;
    if (
      !active ||
      !isDocumentInTrustedRepo(
        this.vscodeApi,
        this.getRepoRootForUri,
        active.document
      )
    ) {
      this.setHasConflictHunksContext(false);
      return;
    }
    const parsed = parseConflictBlocksFromLines(
      getDocumentLines(active.document)
    );
    this.setHasConflictHunksContext(!parsed.error && parsed.blocks.length > 0);
  }

  private setHasConflictHunksContext(hasConflicts: boolean): void {
    if (hasConflicts === this.lastHasConflictHunks) {
      return;
    }
    this.lastHasConflictHunks = hasConflicts;
    if (typeof this.vscodeApi.commands?.executeCommand === "function") {
      void this.vscodeApi.commands.executeCommand(
        "setContext",
        HAS_CONFLICT_HUNKS_CONTEXT,
        hasConflicts
      );
    }
  }

  public dispose(): void {
    this.disposed = true;
    this.clearAllTimers();
    for (const editor of this.getTargetEditors()) {
      this.clearEditor(editor);
    }
    if (this.lastHasConflictHunks) {
      this.setHasConflictHunksContext(false);
    }
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
    this.decorationTypes.clear();
  }
}

export function navigateConflictHunk(
  vscodeApi: typeof vscode,
  getRepoRootForUri: (uri?: vscode.Uri) => string | undefined,
  direction: 1 | -1
): ConflictBlock | undefined {
  if (!vscodeApi.workspace.isTrusted) {
    void vscodeApi.window.showWarningMessage?.(
      "Ordinality requires a trusted workspace to navigate conflict hunks."
    );
    return undefined;
  }

  const editor = vscodeApi.window.activeTextEditor;
  if (
    !editor ||
    !isDocumentInTrustedRepo(vscodeApi, getRepoRootForUri, editor.document)
  ) {
    void vscodeApi.window.showInformationMessage?.(
      "Open a file inside an Ordinality repository to navigate conflict hunks."
    );
    return undefined;
  }

  const parsed = parseConflictBlocksFromLines(
    getDocumentLines(editor.document)
  );
  if (parsed.error) {
    void vscodeApi.window.showWarningMessage?.(
      `Ordinality: Malformed conflict markers — ${parsed.error}`
    );
    return undefined;
  }

  const blocks = parsed.blocks;
  if (blocks.length === 0) {
    void vscodeApi.window.showInformationMessage?.(
      "Ordinality: No conflict hunks in active file."
    );
    return undefined;
  }

  const cursorLine = editor.selection?.active?.line ?? 0;
  let target: ConflictBlock | undefined;
  let wrapped = false;

  if (direction > 0) {
    for (const block of blocks) {
      if (block.startLine > cursorLine) {
        target = block;
        break;
      }
    }
    if (!target) {
      target = blocks[0];
      wrapped = true;
    }
  } else {
    for (let i = blocks.length - 1; i >= 0; i--) {
      if (blocks[i].startLine < cursorLine) {
        target = blocks[i];
        break;
      }
    }
    if (!target) {
      target = blocks[blocks.length - 1];
      wrapped = true;
    }
  }

  editor.selection = makeSelection(vscodeApi, target.startLine);
  const revealRange = makeRange(vscodeApi, target.startLine, target.startLine);
  const revealType =
    vscodeApi.TextEditorRevealType?.InCenterIfOutsideViewport ?? 2;
  editor.revealRange?.(revealRange, revealType);

  const wrapNote = wrapped
    ? direction > 0
      ? " (wrapped to first)"
      : " (wrapped to last)"
    : "";
  const statusMsg = `Ordinality: Conflict hunk ${target.hunkIndex}/${blocks.length} (${target.kind})${wrapNote}`;
  if (typeof vscodeApi.window.setStatusBarMessage === "function") {
    vscodeApi.window.setStatusBarMessage(statusMsg, STATUS_MESSAGE_TIMEOUT_MS);
  }

  return target;
}

export function registerConflictNavigationCommands(
  vscodeApi: typeof vscode,
  getRepoRootForUri: (uri?: vscode.Uri) => string | undefined
): vscode.Disposable[] {
  return [
    vscodeApi.commands.registerCommand("ordinality.nextConflictHunk", () =>
      navigateConflictHunk(vscodeApi, getRepoRootForUri, 1)
    ),
    vscodeApi.commands.registerCommand("ordinality.previousConflictHunk", () =>
      navigateConflictHunk(vscodeApi, getRepoRootForUri, -1)
    ),
  ];
}

export function registerConflictUiProviders(
  vscodeApi: typeof vscode,
  getRepoRootForUri: (uri?: vscode.Uri) => string | undefined
): {
  refresh: () => void;
  disposables: vscode.Disposable[];
} {
  const codeLensProvider = new ConflictCodeLensProvider(
    vscodeApi,
    getRepoRootForUri
  );
  const decorationController = new ConflictDecorationController(
    vscodeApi,
    getRepoRootForUri
  );
  const disposables: vscode.Disposable[] = [
    codeLensProvider,
    decorationController,
    ...registerConflictNavigationCommands(vscodeApi, getRepoRootForUri),
    ...(typeof vscodeApi.languages?.registerCodeLensProvider === "function"
      ? [
          vscodeApi.languages.registerCodeLensProvider(
            { scheme: "file" },
            codeLensProvider
          ),
        ]
      : []),
  ];
  return {
    refresh: () => {
      codeLensProvider.refresh();
      decorationController.refreshAll();
    },
    disposables,
  };
}
