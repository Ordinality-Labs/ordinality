import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { BlameData, BlameLine, BlameProvenance } from "./types";

interface CachedBlame {
  snapshotId: number;
  data: BlameData;
}

const SELECTION_DEBOUNCE_MS = 50;

type GutterBucket =
  | "human-trusted"
  | "agent-trusted"
  | "untrusted"
  | "revoked"
  | "working-copy"
  | "unknown";

interface GutterBadgeSpec {
  readonly letter: string;
  readonly lightFill: string;
  readonly darkFill: string;
  readonly lightText: string;
  readonly darkText: string;
  readonly themeColorId: string;
}

const GUTTER_SPECS: Record<GutterBucket, GutterBadgeSpec> = {
  "human-trusted": {
    letter: "H",
    lightFill: "#1a7f37",
    darkFill: "#3fb950",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "charts.green",
  },
  "agent-trusted": {
    letter: "A",
    lightFill: "#0969da",
    darkFill: "#58a6ff",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "charts.blue",
  },
  untrusted: {
    letter: "U",
    lightFill: "#9a6700",
    darkFill: "#d29922",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorWarning.foreground",
  },
  revoked: {
    letter: "!",
    lightFill: "#cf222e",
    darkFill: "#f85149",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorError.foreground",
  },
  "working-copy": {
    letter: "W",
    lightFill: "#8250df",
    darkFill: "#bc8cff",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorInfo.foreground",
  },
  unknown: {
    letter: "?",
    lightFill: "#6e7781",
    darkFill: "#8b949e",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorCodeLens.foreground",
  },
};

function makeBadgeSvgUri(
  vscodeApi: typeof vscode,
  letter: string,
  fill: string,
  textColor: string
): vscode.Uri | string {
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">` +
    `<rect x="1" y="1" width="14" height="14" rx="3" fill="${fill}"/>` +
    `<text x="8" y="11.5" text-anchor="middle" font-family="monospace" font-size="10" font-weight="700" fill="${textColor}">${letter}</text>` +
    `</svg>`;
  const dataUri = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  return typeof vscodeApi.Uri?.parse === "function"
    ? vscodeApi.Uri.parse(dataUri)
    : dataUri;
}

function classifyGutterBucket(prov?: BlameProvenance): GutterBucket | undefined {
  if (!prov) {
    return undefined;
  }
  if (prov.signer_kind === "working_copy" || prov.trust_status === "unsaved") {
    return "working-copy";
  }
  if (prov.revoked || prov.trust_status === "revoked") {
    return "revoked";
  }
  if (prov.signer_kind === "human") {
    return prov.trusted || prov.trust_status === "trusted"
      ? "human-trusted"
      : "untrusted";
  }
  if (prov.signer_kind === "agent") {
    return prov.trusted || prov.trust_status === "trusted"
      ? "agent-trusted"
      : "untrusted";
  }
  return "unknown";
}

function formatProvenanceTag(prov?: BlameProvenance): string {
  if (!prov) {
    return "";
  }
  if (prov.signer_kind === "working_copy" || prov.trust_status === "unsaved") {
    return " · [working copy · unsaved]";
  }
  if (prov.revoked || prov.trust_status === "revoked") {
    return ` · [${prov.signer_kind} · revoked]`;
  }
  return ` · [${prov.signer_kind} · ${prov.trust_status}]`;
}

function shortId(id: string, len = 8): string {
  const colonIdx = id.indexOf(":");
  const body = colonIdx >= 0 ? id.slice(colonIdx + 1) : id;
  return body.length > len ? body.slice(0, len) : body;
}

function toPosixRelPath(repoRoot: string, fsPath: string): string | undefined {
  const rel = path.relative(repoRoot, fsPath);
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    return undefined;
  }
  return rel.split(path.sep).join("/");
}

export class InlineBlameController
  implements vscode.HoverProvider, vscode.Disposable
{
  private readonly vscodeApi: typeof vscode;
  private readonly getRepoRootForUri: (uri?: vscode.Uri) => string | undefined;
  private readonly getClient: (repoRoot?: string) => OrdClient | undefined;
  private readonly cache = new Map<string, CachedBlame>();
  private readonly inflight = new Map<string, Promise<CachedBlame | undefined>>();
  private readonly keyInvalidationGen = new Map<string, number>();
  private readonly selectionTimers = new Map<vscode.TextEditor, ReturnType<typeof setTimeout>>();
  private appliedGutterSnapshot = new WeakMap<vscode.TextEditor, CachedBlame>();
  private cacheGeneration = 0;
  private globalInvalidationGen = 0;
  private nextSnapshotId = 0;
  private readonly disposables: vscode.Disposable[] = [];
  private readonly decorationType?: vscode.TextEditorDecorationType;
  private readonly gutterDecorationTypes = new Map<
    GutterBucket,
    vscode.TextEditorDecorationType
  >();
  private enabled: boolean;
  private gutterEnabled: boolean;
  private disposed = false;

  constructor(
    vscodeApi: typeof vscode,
    getRepoRootForUri: (uri?: vscode.Uri) => string | undefined,
    getClient: (repoRoot?: string) => OrdClient | undefined
  ) {
    this.vscodeApi = vscodeApi;
    this.getRepoRootForUri = getRepoRootForUri;
    this.getClient = getClient;

    const cfg = vscodeApi.workspace.getConfiguration?.("ordinality");
    this.enabled = cfg?.get<boolean>("inlineBlame.enabled", true) ?? true;
    this.gutterEnabled = cfg?.get<boolean>("inlineBlame.gutter", true) ?? true;

    if (typeof vscodeApi.window.createTextEditorDecorationType === "function") {
      const color =
        typeof vscodeApi.ThemeColor === "function"
          ? new vscodeApi.ThemeColor("editorCodeLens.foreground")
          : "#888888";
      this.decorationType = vscodeApi.window.createTextEditorDecorationType({
        after: {
          margin: "0 0 0 2em",
          color,
        },
      });
      this.disposables.push(this.decorationType);

      const lane = vscodeApi.OverviewRulerLane?.Left ?? 1;
      for (const bucket of Object.keys(GUTTER_SPECS) as GutterBucket[]) {
        const spec = GUTTER_SPECS[bucket];
        const overviewColor =
          typeof vscodeApi.ThemeColor === "function"
            ? new vscodeApi.ThemeColor(spec.themeColorId)
            : spec.darkFill;
        const gutterType = vscodeApi.window.createTextEditorDecorationType({
          gutterIconSize: "contain",
          overviewRulerColor: overviewColor,
          overviewRulerLane: lane,
          light: {
            gutterIconPath: makeBadgeSvgUri(
              vscodeApi,
              spec.letter,
              spec.lightFill,
              spec.lightText
            ),
          },
          dark: {
            gutterIconPath: makeBadgeSvgUri(
              vscodeApi,
              spec.letter,
              spec.darkFill,
              spec.darkText
            ),
          },
        });
        this.gutterDecorationTypes.set(bucket, gutterType);
        this.disposables.push(gutterType);
      }
    }

    if (typeof vscodeApi.languages?.registerHoverProvider === "function") {
      this.disposables.push(
        vscodeApi.languages.registerHoverProvider({ scheme: "file" }, this)
      );
    }

    if (typeof vscodeApi.window.onDidChangeActiveTextEditor === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeActiveTextEditor((editor) => {
          void this.updateEditor(editor);
        })
      );
    }

    if (typeof vscodeApi.window.onDidChangeVisibleTextEditors === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeVisibleTextEditors((editors) => {
          if (this.disposed || (!this.enabled && !this.gutterEnabled)) {
            return;
          }
          const targets = Array.isArray(editors) ? editors : this.getTargetEditors();
          for (const editor of targets) {
            void this.updateEditor(editor);
          }
        })
      );
    }

    if (typeof vscodeApi.window.onDidChangeTextEditorSelection === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeTextEditorSelection((event) => {
          this.scheduleSelectionUpdate(event.textEditor);
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidSaveTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidSaveTextDocument((doc) => {
          this.invalidateDocument(doc.uri);
          if (this.disposed || (!this.enabled && !this.gutterEnabled)) {
            return;
          }
          const savedKey = this.cacheKey(doc.uri);
          for (const editor of this.getTargetEditors()) {
            if (editor.document?.uri && this.cacheKey(editor.document.uri) === savedKey) {
              void this.updateEditor(editor);
            }
          }
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidCloseTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidCloseTextDocument((doc) => {
          this.invalidateDocument(doc.uri);
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidChangeConfiguration === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidChangeConfiguration((event) => {
          if (event.affectsConfiguration("ordinality.inlineBlame.enabled")) {
            const nextCfg =
              this.vscodeApi.workspace.getConfiguration?.("ordinality");
            const nextEnabled =
              nextCfg?.get<boolean>("inlineBlame.enabled", true) ?? true;
            this.setEnabled(nextEnabled);
          }
          if (event.affectsConfiguration("ordinality.inlineBlame.gutter")) {
            const nextCfg =
              this.vscodeApi.workspace.getConfiguration?.("ordinality");
            const nextGutter =
              nextCfg?.get<boolean>("inlineBlame.gutter", true) ?? true;
            this.setGutterEnabled(nextGutter);
          }
        })
      );
    }

    if (this.enabled || this.gutterEnabled) {
      for (const editor of this.getTargetEditors()) {
        void this.updateEditor(editor);
      }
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

  public isEnabled(): boolean {
    return this.enabled;
  }

  public isGutterEnabled(): boolean {
    return this.gutterEnabled;
  }

  public setEnabled(enabled: boolean): void {
    if (this.disposed) {
      return;
    }
    this.enabled = enabled;
    const editors = this.getTargetEditors();
    if (!enabled) {
      this.clearSelectionTimers();
      for (const editor of editors) {
        this.clearInlineDecoration(editor);
        if (!this.gutterEnabled) {
          this.clearGutterDecorations(editor);
        }
      }
      return;
    }
    for (const editor of editors) {
      void this.updateEditor(editor);
    }
  }

  public setGutterEnabled(enabled: boolean): void {
    if (this.disposed) {
      return;
    }
    this.gutterEnabled = enabled;
    const editors = this.getTargetEditors();
    if (!enabled) {
      for (const editor of editors) {
        this.clearGutterDecorations(editor);
      }
      return;
    }
    for (const editor of editors) {
      void this.updateEditor(editor);
    }
  }

  public toggle(): boolean {
    this.setEnabled(!this.enabled);
    return this.enabled;
  }

  public invalidateDocument(uri: vscode.Uri): void {
    const key = this.cacheKey(uri);
    this.cacheGeneration += 1;
    this.keyInvalidationGen.set(key, this.cacheGeneration);
    this.cache.delete(key);
    this.inflight.delete(key);
  }

  public invalidateAll(): void {
    this.cacheGeneration += 1;
    this.globalInvalidationGen = this.cacheGeneration;
    this.keyInvalidationGen.clear();
    this.cache.clear();
    this.inflight.clear();
    if (this.disposed) {
      return;
    }
    if (this.enabled || this.gutterEnabled) {
      for (const editor of this.getTargetEditors()) {
        void this.updateEditor(editor);
      }
    }
  }

  private isKeyInvalidatedSince(key: string, gen: number): boolean {
    return this.globalInvalidationGen > gen || (this.keyInvalidationGen.get(key) ?? 0) > gen;
  }

  private clearSelectionTimers(): void {
    for (const timer of this.selectionTimers.values()) {
      clearTimeout(timer);
    }
    this.selectionTimers.clear();
  }

  private scheduleSelectionUpdate(editor?: vscode.TextEditor): void {
    if (this.disposed || !this.enabled || !editor || !this.vscodeApi.workspace.isTrusted) {
      return;
    }
    const doc = editor.document;
    if (!doc?.uri || doc.uri.scheme !== "file" || !doc.uri.fsPath) {
      return;
    }
    const existing = this.selectionTimers.get(editor);
    if (existing !== undefined) {
      clearTimeout(existing);
    }
    const timer = setTimeout(() => {
      this.selectionTimers.delete(editor);
      if (!this.disposed && this.enabled) {
        void this.updateInlineForEditor(editor);
      }
    }, SELECTION_DEBOUNCE_MS);
    this.selectionTimers.set(editor, timer);
  }

  private clearInlineDecoration(editor?: vscode.TextEditor): void {
    if (editor && this.decorationType && typeof editor.setDecorations === "function") {
      editor.setDecorations(this.decorationType, []);
    }
  }

  private clearGutterDecorations(editor?: vscode.TextEditor): void {
    if (!editor) {
      return;
    }
    this.appliedGutterSnapshot.delete(editor);
    if (typeof editor.setDecorations !== "function") {
      return;
    }
    for (const gutterType of this.gutterDecorationTypes.values()) {
      editor.setDecorations(gutterType, []);
    }
  }

  public clearEditor(editor?: vscode.TextEditor): void {
    this.clearGutterDecorations(editor);
    this.clearInlineDecoration(editor);
  }

  private makeRange(
    startLine: number,
    startChar: number,
    endLine: number,
    endChar: number
  ): vscode.Range {
    return typeof this.vscodeApi.Range === "function"
      ? new this.vscodeApi.Range(startLine, startChar, endLine, endChar)
      : ({
          start: { line: startLine, character: startChar },
          end: { line: endLine, character: endChar },
        } as vscode.Range);
  }

  private applyGutterDecorations(
    editor: vscode.TextEditor,
    snapshot: CachedBlame
  ): void {
    if (!this.gutterEnabled) {
      if (this.appliedGutterSnapshot.has(editor)) {
        this.clearGutterDecorations(editor);
      }
      return;
    }
    if (this.appliedGutterSnapshot.get(editor) === snapshot) {
      return;
    }
    const grouped = new Map<GutterBucket, vscode.DecorationOptions[]>();
    for (const bucket of this.gutterDecorationTypes.keys()) {
      grouped.set(bucket, []);
    }
    for (const lineInfo of snapshot.data.lines) {
      const bucket = classifyGutterBucket(lineInfo.provenance);
      if (!bucket) {
        continue;
      }
      const zeroLine = Math.max(0, lineInfo.line_number - 1);
      grouped.get(bucket)?.push({
        range: this.makeRange(zeroLine, 0, zeroLine, 0),
      });
    }
    for (const [bucket, gutterType] of this.gutterDecorationTypes.entries()) {
      const entries = grouped.get(bucket) ?? [];
      editor.setDecorations(gutterType, entries);
    }
    this.appliedGutterSnapshot.set(editor, snapshot);
  }

  private applyInlineDecoration(
    editor: vscode.TextEditor,
    blame: BlameData
  ): void {
    if (!this.decorationType || !this.enabled) {
      this.clearInlineDecoration(editor);
      return;
    }
    const doc = editor.document;
    const activeLine = editor.selection?.active?.line ?? 0;
    const lineInfo = this.findLine(blame, activeLine + 1);
    if (!lineInfo) {
      this.clearInlineDecoration(editor);
      return;
    }
    const provenanceTag = formatProvenanceTag(lineInfo.provenance);
    const contentText = `${shortId(lineInfo.change_id, 8)} · ${lineInfo.signer} · ${lineInfo.timestamp}${provenanceTag}`;
    const lineEndChar =
      typeof doc.lineAt === "function"
        ? doc.lineAt(activeLine).range.end.character
        : 0;
    const range = this.makeRange(activeLine, lineEndChar, activeLine, lineEndChar);
    editor.setDecorations(this.decorationType, [
      {
        range,
        renderOptions: {
          after: {
            contentText,
          },
        },
      },
    ]);
  }

  private async updateInlineForEditor(editor?: vscode.TextEditor): Promise<void> {
    if (this.disposed || !editor || !this.decorationType || !this.enabled || !this.vscodeApi.workspace.isTrusted) {
      return;
    }
    const doc = editor.document;
    if (!doc?.uri || doc.uri.scheme !== "file" || !doc.uri.fsPath) {
      this.clearInlineDecoration(editor);
      return;
    }
    const key = this.cacheKey(doc.uri);
    const requestGen = this.cacheGeneration;
    const snapshot = await this.getBlameSnapshotForDocument(doc);
    if (this.disposed || !this.enabled || this.isKeyInvalidatedSince(key, requestGen)) {
      return;
    }
    if (!snapshot) {
      this.clearInlineDecoration(editor);
      return;
    }
    this.applyInlineDecoration(editor, snapshot.data);
  }

  public async updateEditor(editor?: vscode.TextEditor): Promise<void> {
    if (this.disposed || !editor || !this.decorationType) {
      return;
    }
    if ((!this.enabled && !this.gutterEnabled) || !this.vscodeApi.workspace.isTrusted) {
      this.clearEditor(editor);
      return;
    }
    const doc = editor.document;
    if (!doc?.uri || doc.uri.scheme !== "file" || !doc.uri.fsPath) {
      this.clearEditor(editor);
      return;
    }
    const key = this.cacheKey(doc.uri);
    const requestGen = this.cacheGeneration;
    const snapshot = await this.getBlameSnapshotForDocument(doc);
    if (this.disposed || this.isKeyInvalidatedSince(key, requestGen)) {
      return;
    }
    if ((!this.enabled && !this.gutterEnabled) || !snapshot) {
      this.clearEditor(editor);
      return;
    }

    // Apply gutter badges across all attributed lines when snapshot/mode changed,
    // then apply or clear active-line ghost text independently.
    this.applyGutterDecorations(editor, snapshot);
    this.applyInlineDecoration(editor, snapshot.data);
  }

  public async provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): Promise<vscode.Hover | undefined> {
    if (
      this.disposed ||
      (!this.enabled && !this.gutterEnabled) ||
      !this.vscodeApi.workspace.isTrusted ||
      document.uri.scheme !== "file"
    ) {
      return undefined;
    }
    if (!this.gutterEnabled) {
      const activeEditor = this.vscodeApi.window.activeTextEditor;
      if (
        activeEditor &&
        activeEditor.document.uri.fsPath === document.uri.fsPath &&
        activeEditor.selection?.active?.line !== position.line
      ) {
        return undefined;
      }
    }
    const blame = await this.getBlameForDocument(document);
    if (!blame) {
      return undefined;
    }
    const lineInfo = this.findLine(blame, position.line + 1);
    if (!lineInfo) {
      return undefined;
    }
    const lines = [
      `**Ordinality Blame** (line ${lineInfo.line_number})`,
      "",
      `- **Change ID:** \`${lineInfo.change_id}\``,
      `- **Revision:** \`${lineInfo.revision}\``,
      `- **Signer:** ${lineInfo.signer}`,
      `- **Timestamp:** ${lineInfo.timestamp}`,
    ];
    if (lineInfo.origin_path) {
      lines.push(`- **Origin Path:** \`${lineInfo.origin_path}\``);
    }
    const prov = lineInfo.provenance;
    if (prov) {
      lines.push(`- **Signer Kind:** \`${prov.signer_kind}\``);
      lines.push(`- **Trust Status:** \`${prov.trust_status}\``);
      if (prov.key_id) {
        const localNote = prov.is_local_device ? " (local device)" : "";
        lines.push(`- **Key ID:** \`${prov.key_id}\`${localNote}`);
      }
      if (prov.label) {
        lines.push(`- **Label:** ${prov.label}`);
      }
      if (prov.revocation_reason) {
        lines.push(`- **Revocation Reason:** ${prov.revocation_reason}`);
      }
      if (prov.run_id) {
        lines.push(`- **Agent Run ID:** \`${prov.run_id}\``);
      }
      if (prov.workload) {
        lines.push(`- **Workload:** \`${prov.workload}\``);
      }
      if (prov.delegator) {
        const del = prov.delegator;
        const delParts: string[] = [];
        if (del.label) {
          delParts.push(del.label);
        }
        if (del.key_id) {
          delParts.push(`\`${del.key_id}\``);
        }
        delParts.push(`(${del.trust_status})`);
        if (del.revocation_reason) {
          delParts.push(`— ${del.revocation_reason}`);
        }
        lines.push(`- **Delegator:** ${delParts.join(" ")}`);
      }
      if (prov.operation_tag) {
        lines.push(`- **Operation Tag:** \`${prov.operation_tag}\``);
      }
    }
    const markdown =
      typeof this.vscodeApi.MarkdownString === "function"
        ? new this.vscodeApi.MarkdownString(lines.join("\n"))
        : ({ value: lines.join("\n") } as vscode.MarkdownString);
    return typeof this.vscodeApi.Hover === "function"
      ? new this.vscodeApi.Hover(markdown)
      : ({ contents: [markdown] } as vscode.Hover);
  }

  private async getBlameForDocument(
    doc: vscode.TextDocument
  ): Promise<BlameData | undefined> {
    const snapshot = await this.getBlameSnapshotForDocument(doc);
    return snapshot?.data;
  }

  private async getBlameSnapshotForDocument(
    doc: vscode.TextDocument
  ): Promise<CachedBlame | undefined> {
    if (!this.vscodeApi.workspace.isTrusted) {
      return undefined;
    }
    const repoRoot = this.getRepoRootForUri(doc.uri);
    if (!repoRoot) {
      return undefined;
    }
    const relPath = toPosixRelPath(repoRoot, doc.uri.fsPath);
    if (!relPath) {
      return undefined;
    }
    const key = this.cacheKey(doc.uri);
    const cached = this.cache.get(key);
    if (cached) {
      return cached;
    }

    const existing = this.inflight.get(key);
    if (existing) {
      return existing;
    }

    const client = this.getClient(repoRoot);
    if (!client) {
      return undefined;
    }

    const startGen = this.cacheGeneration;
    let promise: Promise<CachedBlame | undefined>;
    promise = client
      .blame(relPath)
      .then((data) => {
        if (this.disposed || this.isKeyInvalidatedSince(key, startGen)) {
          return undefined;
        }
        const snapshot: CachedBlame = {
          snapshotId: ++this.nextSnapshotId,
          data,
        };
        this.cache.set(key, snapshot);
        return snapshot;
      })
      .catch(() => undefined)
      .finally(() => {
        if (this.inflight.get(key) === promise) {
          this.inflight.delete(key);
        }
      });

    this.inflight.set(key, promise);
    return promise;
  }

  private findLine(blame: BlameData, lineNumber: number): BlameLine | undefined {
    return blame.lines.find((l) => l.line_number === lineNumber);
  }

  private cacheKey(uri: vscode.Uri): string {
    return uri.fsPath || uri.path || String(uri);
  }

  public dispose(): void {
    this.disposed = true;
    this.clearSelectionTimers();
    for (const editor of this.getTargetEditors()) {
      this.clearEditor(editor);
    }
    this.cache.clear();
    this.inflight.clear();
    this.keyInvalidationGen.clear();
    this.appliedGutterSnapshot = new WeakMap();
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}
