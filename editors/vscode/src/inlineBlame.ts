import * as path from "node:path";
import type * as vscode from "vscode";
import { OrdClient } from "./ordClient";
import { BlameData, BlameLine } from "./types";

interface CachedBlame {
  version: number;
  data: BlameData;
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
  private readonly inflight = new Map<string, Promise<BlameData | undefined>>();
  private readonly disposables: vscode.Disposable[] = [];
  private readonly decorationType?: vscode.TextEditorDecorationType;
  private enabled: boolean;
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

    if (typeof vscodeApi.window.onDidChangeTextEditorSelection === "function") {
      this.disposables.push(
        vscodeApi.window.onDidChangeTextEditorSelection((event) => {
          void this.updateEditor(event.textEditor);
        })
      );
    }

    if (typeof vscodeApi.workspace.onDidSaveTextDocument === "function") {
      this.disposables.push(
        vscodeApi.workspace.onDidSaveTextDocument((doc) => {
          this.invalidateDocument(doc.uri);
          const active = this.vscodeApi.window.activeTextEditor;
          if (active && active.document.uri.fsPath === doc.uri.fsPath) {
            void this.updateEditor(active);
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
          if (
            !this.disposed &&
            event.affectsConfiguration("ordinality.inlineBlame.enabled")
          ) {
            const nextCfg =
              this.vscodeApi.workspace.getConfiguration?.("ordinality");
            const nextEnabled =
              nextCfg?.get<boolean>("inlineBlame.enabled", true) ?? true;
            this.setEnabled(nextEnabled);
          }
        })
      );
    }

    if (this.enabled && vscodeApi.window.activeTextEditor) {
      void this.updateEditor(vscodeApi.window.activeTextEditor);
    }
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  private getTargetEditors(): vscode.TextEditor[] {
    const editors: vscode.TextEditor[] = [];
    const seen = new Set<vscode.TextEditor>();
    const visible = this.vscodeApi.window.visibleTextEditors;
    if (Array.isArray(visible)) {
      for (const editor of visible) {
        if (editor && !seen.has(editor)) {
          seen.add(editor);
          editors.push(editor);
        }
      }
    }
    const active = this.vscodeApi.window.activeTextEditor;
    if (active && !seen.has(active)) {
      editors.push(active);
    }
    return editors;
  }

  public setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    const editors = this.getTargetEditors();
    if (!enabled) {
      for (const editor of editors) {
        this.clearEditor(editor);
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
    this.cache.delete(key);
    this.inflight.delete(key);
  }

  public invalidateAll(): void {
    this.cache.clear();
    this.inflight.clear();
    if (this.enabled) {
      void this.updateEditor(this.vscodeApi.window.activeTextEditor);
    }
  }

  public clearEditor(editor?: vscode.TextEditor): void {
    if (editor && this.decorationType && typeof editor.setDecorations === "function") {
      editor.setDecorations(this.decorationType, []);
    }
  }

  public async updateEditor(editor?: vscode.TextEditor): Promise<void> {
    if (this.disposed || !editor || !this.decorationType) {
      return;
    }
    if (!this.enabled || !this.vscodeApi.workspace.isTrusted) {
      this.clearEditor(editor);
      return;
    }
    const doc = editor.document;
    if (!doc?.uri || doc.uri.scheme !== "file" || !doc.uri.fsPath) {
      this.clearEditor(editor);
      return;
    }
    const blame = await this.getBlameForDocument(doc);
    if (this.disposed || !this.enabled || !blame) {
      this.clearEditor(editor);
      return;
    }
    const activeLine = editor.selection?.active?.line ?? 0;
    const lineInfo = this.findLine(blame, activeLine + 1);
    if (!lineInfo) {
      this.clearEditor(editor);
      return;
    }
    const contentText = `${shortId(lineInfo.change_id, 8)} · ${lineInfo.signer} · ${lineInfo.timestamp}`;
    const lineEndChar =
      typeof doc.lineAt === "function"
        ? doc.lineAt(activeLine).range.end.character
        : 0;
    const range =
      typeof this.vscodeApi.Range === "function"
        ? new this.vscodeApi.Range(activeLine, lineEndChar, activeLine, lineEndChar)
        : ({
            start: { line: activeLine, character: lineEndChar },
            end: { line: activeLine, character: lineEndChar },
          } as vscode.Range);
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

  public async provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): Promise<vscode.Hover | undefined> {
    if (
      this.disposed ||
      !this.enabled ||
      !this.vscodeApi.workspace.isTrusted ||
      document.uri.scheme !== "file"
    ) {
      return undefined;
    }
    const activeEditor = this.vscodeApi.window.activeTextEditor;
    if (
      activeEditor &&
      activeEditor.document.uri.fsPath === document.uri.fsPath &&
      activeEditor.selection?.active?.line !== position.line
    ) {
      return undefined;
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
    const version = doc.version ?? 0;
    const cached = this.cache.get(key);
    if (cached && cached.version === version) {
      return cached.data;
    }

    const existing = this.inflight.get(key);
    if (existing) {
      return existing;
    }

    const client = this.getClient(repoRoot);
    if (!client) {
      return undefined;
    }

    const promise = client
      .blame(relPath)
      .then((data) => {
        if (!this.disposed) {
          this.cache.set(key, { version, data });
        }
        return data;
      })
      .catch(() => undefined)
      .finally(() => {
        this.inflight.delete(key);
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
    for (const editor of this.getTargetEditors()) {
      this.clearEditor(editor);
    }
    this.cache.clear();
    this.inflight.clear();
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables.length = 0;
  }
}
