import * as fs from "node:fs";
import * as path from "node:path";

export interface MockUri {
  scheme: string;
  path: string;
  fsPath: string;
  query: string;
}

export type CommandHandler = (...args: unknown[]) => unknown;
export type QuickPickSelector = (items: Array<Record<string, unknown>>) => unknown;

export function createMockOrdScript(
  dir: string,
  logFile: string,
  responses: Record<string, unknown>
): string {
  const scriptPath = path.join(dir, "mock-ord.mjs");
  const respFile = path.join(dir, "responses.json");
  fs.writeFileSync(respFile, JSON.stringify(responses, null, 2));
  const code = `#!/usr/bin/env node
import * as fs from "node:fs";
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logFile)}, JSON.stringify(args) + "\\n");
const responses = JSON.parse(fs.readFileSync(${JSON.stringify(respFile)}, "utf8"));
const jsonIdx = args.indexOf("--json");
const cmdArgs = jsonIdx >= 0 ? args.slice(jsonIdx + 1) : args;
const key = cmdArgs.join(" ");
const entry = responses[key] ?? responses[cmdArgs[0]];
if (!entry) {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: cmdArgs[0] ?? "ord",
    ok: false,
    error: { kind: "mock_unmatched", message: "no mock for: " + key, hint: "check test fixture" }
  }) + "\\n");
  process.exit(1);
}
if (entry.writeExtractTo) {
  const extractIdx = cmdArgs.indexOf("--extract");
  if (extractIdx >= 0 && cmdArgs[extractIdx + 1]) {
    fs.writeFileSync(cmdArgs[extractIdx + 1], entry.writeExtractTo);
  }
}
if (entry.error) {
  process.stderr.write(JSON.stringify({
    schema: "ordinality.cli.v1",
    command: entry.command ?? cmdArgs[0],
    ok: false,
    error: entry.error
  }) + "\\n");
  process.exit(1);
}
process.stdout.write(JSON.stringify({
  schema: "ordinality.cli.v1",
  command: entry.command ?? cmdArgs[0],
  ok: true,
  data: entry.data
}) + "\\n");
`;
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  if (process.platform !== "win32") {
    fs.chmodSync(scriptPath, 0o755);
  }
  return scriptPath;
}

export interface MockDecorationEntry {
  renderOptions?: { after?: { contentText?: string } };
}

export function createMockTextEditor(
  uri: MockUri,
  decos: Array<MockDecorationEntry[]>
) {
  return {
    document: {
      uri,
      version: 1,
      lineAt: () => ({ range: { end: { character: 12 } } }),
    },
    selection: { active: { line: 0, character: 0 } },
    setDecorations: (_type: unknown, d: MockDecorationEntry[]) => {
      decos.push(d);
    },
  };
}

export function createVscodeHarness({
  folders = [],
  executablePath = "ord",
  isTrusted = true,
  inlineBlameEnabled = true,
  failMergeEditor = false,
  disableConfigUpdate = false,
  failConfigUpdate = false,
}: {
  folders?: string[];
  executablePath?: string;
  isTrusted?: boolean;
  inlineBlameEnabled?: boolean;
  failMergeEditor?: boolean;
  disableConfigUpdate?: boolean;
  failConfigUpdate?: boolean;
} = {}) {
  let inlineBlameSetting = inlineBlameEnabled;
  const configUpdates: Array<{
    section: string;
    key: string;
    value: unknown;
    target: unknown;
  }> = [];
  const registeredCommands = new Map<string, CommandHandler>();
  const executedCommands: Array<{ command: string; args: unknown[] }> = [];
  const contentProviders = new Map<string, unknown>();
  const treeProviders = new Map<string, unknown>();
  const hoverProviders: Array<{ selector: unknown; provider: unknown }> = [];
  const warningPrompts: Array<{
    msg: string;
    opts?: { modal?: boolean };
    actions: unknown[];
  }> = [];
  const infoMessages: string[] = [];
  const errorMessages: string[] = [];
  const nextWarningResponses: Array<string | undefined> = [];
  const nextInputResponses: Array<string | undefined> = [];
  const nextQuickPickResponses: Array<QuickPickSelector | unknown> = [];
  const activeEditorListeners: Array<(editor: unknown) => void> = [];
  const selectionListeners: Array<(event: { textEditor: unknown }) => void> = [];
  const saveListeners: Array<(doc: unknown) => void> = [];
  const closeListeners: Array<(doc: unknown) => void> = [];
  const configChangeListeners: Array<
    (event: { affectsConfiguration: (section: string) => boolean }) => void
  > = [];

  class EventEmitter<T = unknown> {
    private _listeners: Array<(data: T) => void> = [];
    readonly event = (listener: (data: T) => void) => {
      this._listeners.push(listener);
      return { dispose() {} };
    };
    fire(data: T) {
      for (const listener of [...this._listeners]) {
        listener(data);
      }
    }
    dispose() {
      this._listeners.length = 0;
    }
  }

  class TreeItem {
    label: string;
    collapsibleState: number;
    constructor(label: string, collapsibleState = 0) {
      this.label = label;
      this.collapsibleState = collapsibleState;
    }
  }

  class ThemeIcon {
    id: string;
    constructor(id: string) {
      this.id = id;
    }
  }

  class ThemeColor {
    id: string;
    constructor(id: string) {
      this.id = id;
    }
  }

  class RelativePattern {
    base: unknown;
    pattern: string;
    constructor(base: unknown, pattern: string) {
      this.base = base;
      this.pattern = pattern;
    }
  }

  class Range {
    start: { line: number; character: number };
    end: { line: number; character: number };
    constructor(
      startLine: number,
      startChar: number,
      endLine: number,
      endChar: number
    ) {
      this.start = { line: startLine, character: startChar };
      this.end = { line: endLine, character: endChar };
    }
  }

  class MarkdownString {
    value: string;
    constructor(value: string) {
      this.value = value;
    }
  }

  class Hover {
    contents: unknown[];
    constructor(contents: unknown) {
      this.contents = Array.isArray(contents) ? contents : [contents];
    }
  }

  const workspaceFolders = folders.map((f) => ({
    name: path.basename(f),
    uri: { scheme: "file", fsPath: f, path: f, query: "" },
  }));

  const emitConfigurationChange = (changedSection: string) => {
    const event = {
      affectsConfiguration: (section: string) =>
        section === changedSection ||
        changedSection.startsWith(`${section}.`) ||
        section.startsWith(`${changedSection}.`),
    };
    for (const listener of [...configChangeListeners]) {
      listener(event);
    }
  };

  const vscodeMock = {
    EventEmitter,
    TreeItem,
    TreeItemCollapsibleState: { None: 0, Collapsed: 1, Expanded: 2 },
    ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 },
    ThemeIcon,
    ThemeColor,
    RelativePattern,
    Range,
    MarkdownString,
    Hover,
    Uri: {
      file: (fsPath: string): MockUri => ({
        scheme: "file",
        path: fsPath,
        fsPath,
        query: "",
      }),
      from: (parts: { scheme: string; path?: string; query?: string }): MockUri => ({
        scheme: parts.scheme,
        path: parts.path ?? "",
        query: parts.query ?? "",
        fsPath: parts.path ?? "",
      }),
    },
    languages: {
      registerHoverProvider: (selector: unknown, provider: unknown) => {
        hoverProviders.push({ selector, provider });
        return { dispose() {} };
      },
    },
    workspace: {
      isTrusted,
      workspaceFolders,
      textDocuments: [],
      getConfiguration: (section = "ordinality") => {
        const cfg: {
          get: (key: string, defaultValue?: unknown) => unknown;
          inspect: (key: string) => unknown;
          update?: (key: string, value: unknown, target?: unknown) => Promise<void>;
        } = {
          get: (key: string, defaultValue?: unknown) => {
            if (key === "lockTimeout") {
              return "5s";
            }
            if (key === "inlineBlame.enabled") {
              return inlineBlameSetting;
            }
            return defaultValue;
          },
          inspect: (key: string) =>
            key === "executablePath"
              ? {
                  key: "ordinality.executablePath",
                  defaultValue: "ord",
                  globalValue: executablePath,
                }
              : undefined,
        };
        if (!disableConfigUpdate) {
          cfg.update = async (key: string, value: unknown, target?: unknown) => {
            if (failConfigUpdate) {
              throw new Error("configuration update failed");
            }
            configUpdates.push({ section, key, value, target });
            if (section === "ordinality" && key === "inlineBlame.enabled") {
              inlineBlameSetting = Boolean(value);
              emitConfigurationChange("ordinality.inlineBlame.enabled");
            }
          };
        }
        return cfg;
      },
      registerTextDocumentContentProvider: (scheme: string, provider: unknown) => {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher: () => ({
        onDidChange: () => ({ dispose() {} }),
        onDidCreate: () => ({ dispose() {} }),
        onDidDelete: () => ({ dispose() {} }),
        dispose() {},
      }),
      onDidSaveTextDocument: (listener: (doc: unknown) => void) => {
        saveListeners.push(listener);
        return { dispose() {} };
      },
      onDidCloseTextDocument: (listener: (doc: unknown) => void) => {
        closeListeners.push(listener);
        return { dispose() {} };
      },
      onDidChangeConfiguration: (
        listener: (event: { affectsConfiguration: (section: string) => boolean }) => void
      ) => {
        configChangeListeners.push(listener);
        return {
          dispose() {
            const idx = configChangeListeners.indexOf(listener);
            if (idx >= 0) {
              configChangeListeners.splice(idx, 1);
            }
          },
        };
      },
      onDidGrantWorkspaceTrust: () => ({ dispose() {} }),
    },
    window: {
      activeTextEditor: undefined as unknown,
      visibleTextEditors: [] as unknown[],
      createTextEditorDecorationType: (opts: unknown) => ({
        opts,
        disposed: false,
        dispose() {
          this.disposed = true;
        },
      }),
      onDidChangeActiveTextEditor: (listener: (editor: unknown) => void) => {
        activeEditorListeners.push(listener);
        return { dispose() {} };
      },
      onDidChangeTextEditorSelection: (
        listener: (event: { textEditor: unknown }) => void
      ) => {
        selectionListeners.push(listener);
        return { dispose() {} };
      },
      registerTreeDataProvider: (id: string, provider: unknown) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showWarningMessage: (
        msg: string,
        opts?: { modal?: boolean },
        ...actions: unknown[]
      ) => {
        warningPrompts.push({ msg, opts, actions });
        return Promise.resolve(nextWarningResponses.shift());
      },
      showErrorMessage: (msg: string) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInformationMessage: (msg: string) => {
        infoMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInputBox: () => Promise.resolve(nextInputResponses.shift()),
      showQuickPick: (items: Array<Record<string, unknown>>) => {
        const selector = nextQuickPickResponses.shift();
        if (typeof selector === "function") {
          return Promise.resolve((selector as QuickPickSelector)(items));
        }
        return Promise.resolve(selector ?? items[0]);
      },
    },
    commands: {
      registerCommand: (id: string, handler: CommandHandler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
      executeCommand: async (command: string, ...args: unknown[]) => {
        if (command === "_openMergeEditor" && failMergeEditor) {
          throw new Error("merge editor unavailable");
        }
        executedCommands.push({ command, args });
        return undefined;
      },
    },
  };

  return {
    vscodeMock,
    registeredCommands,
    executedCommands,
    contentProviders,
    treeProviders,
    hoverProviders,
    warningPrompts,
    infoMessages,
    errorMessages,
    configUpdates,
    setInlineBlameEnabled(value: boolean) {
      inlineBlameSetting = value;
    },
    emitConfigurationChange,
    getConfigChangeListenerCount() {
      return configChangeListeners.length;
    },
    queueWarnings(...vals: Array<string | undefined>) {
      nextWarningResponses.push(...vals);
    },
    queueInputs(...vals: Array<string | undefined>) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals: QuickPickSelector[]) {
      nextQuickPickResponses.push(...vals);
    },
    emitSelectionChange(editor: unknown) {
      for (const l of selectionListeners) {
        l({ textEditor: editor });
      }
    },
    emitSave(doc: unknown) {
      for (const l of saveListeners) {
        l(doc);
      }
    },
  };
}
