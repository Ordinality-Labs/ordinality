import * as fs from "node:fs";
import * as path from "node:path";
import {
  createMockUriApi,
  MockEventEmitter,
  MockRelativePattern,
  MockThemeColor,
  MockThemeIcon,
  MockTreeItem,
  TreeItemCollapsibleState,
  type MockUri,
} from "./vscodeTestHelpers";

export type { MockUri } from "./vscodeTestHelpers";

export type CommandHandler = (...args: unknown[]) => unknown;
export type QuickPickOptions = { placeHolder?: string; canPickMany?: boolean };
export type QuickPickSelector = (
  items: Array<Record<string, unknown>>,
  options?: QuickPickOptions
) => unknown;
export type QuickPickResponse =
  | QuickPickSelector
  | Record<string, unknown>
  | Array<Record<string, unknown>>
  | undefined;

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
  onExecuteCommand,
}: {
  folders?: string[];
  executablePath?: string;
  isTrusted?: boolean;
  inlineBlameEnabled?: boolean;
  failMergeEditor?: boolean;
  disableConfigUpdate?: boolean;
  failConfigUpdate?: boolean;
  onExecuteCommand?: (command: string, args: unknown[]) => unknown;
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
  const infoPrompts: Array<{ msg: string; actions: unknown[] }> = [];
  const errorMessages: string[] = [];
  const nextWarningResponses: Array<string | undefined> = [];
  const nextInfoResponses: Array<string | undefined> = [];
  const nextInputResponses: Array<string | undefined> = [];
  const nextQuickPickResponses: QuickPickResponse[] = [];
  const quickPickCalls: Array<{
    items: Array<Record<string, unknown>>;
    options?: QuickPickOptions;
  }> = [];
  const clipboardWrites: string[] = [];
  const activeEditorListeners: Array<(editor: unknown) => void> = [];
  const visibleEditorsListeners: Array<(editors: unknown[]) => void> = [];
  const selectionListeners: Array<(event: { textEditor: unknown }) => void> = [];
  const saveListeners: Array<(doc: unknown) => void> = [];
  const closeListeners: Array<(doc: unknown) => void> = [];
  const configChangeListeners: Array<
    (event: { affectsConfiguration: (section: string) => boolean }) => void
  > = [];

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
    supportThemeIcons?: boolean;
    isTrusted?: boolean | { readonly enabledCommands: readonly string[] };
    constructor(value: string, supportThemeIcons?: boolean) {
      this.value = value;
      this.supportThemeIcons = supportThemeIcons;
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
    EventEmitter: MockEventEmitter,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 },
    ThemeIcon: MockThemeIcon,
    ThemeColor: MockThemeColor,
    RelativePattern: MockRelativePattern,
    Range,
    MarkdownString,
    Hover,
    Uri: createMockUriApi(),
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
      onDidChangeVisibleTextEditors: (listener: (editors: unknown[]) => void) => {
        visibleEditorsListeners.push(listener);
        return {
          dispose() {
            const idx = visibleEditorsListeners.indexOf(listener);
            if (idx >= 0) {
              visibleEditorsListeners.splice(idx, 1);
            }
          },
        };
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
      showInformationMessage: (msg: string, ...actions: unknown[]) => {
        infoMessages.push(msg);
        infoPrompts.push({ msg, actions });
        return Promise.resolve(nextInfoResponses.shift());
      },
      showInputBox: () => Promise.resolve(nextInputResponses.shift()),
      showQuickPick: (
        items: Array<Record<string, unknown>>,
        options?: QuickPickOptions
      ) => {
        quickPickCalls.push({ items, options });
        if (nextQuickPickResponses.length > 0) {
          const selector = nextQuickPickResponses.shift();
          if (typeof selector === "function") {
            return Promise.resolve(
              (selector as QuickPickSelector)(items, options)
            );
          }
          return Promise.resolve(selector);
        }
        return Promise.resolve(
          options?.canPickMany ? (items.length > 0 ? [items[0]] : []) : items[0]
        );
      },
    },
    env: {
      clipboard: {
        writeText: async (text: string) => {
          clipboardWrites.push(text);
        },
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
        if (onExecuteCommand) {
          return await onExecuteCommand(command, args);
        }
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
    infoPrompts,
    errorMessages,
    configUpdates,
    quickPickCalls,
    clipboardWrites,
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
    queueInfoResponses(...vals: Array<string | undefined>) {
      nextInfoResponses.push(...vals);
    },
    queueInputs(...vals: Array<string | undefined>) {
      nextInputResponses.push(...vals);
    },
    queueQuickPicks(...vals: QuickPickResponse[]) {
      nextQuickPickResponses.push(...vals);
    },
    emitVisibleEditorsChange(editors: unknown[]) {
      vscodeMock.window.visibleTextEditors = editors;
      for (const l of [...visibleEditorsListeners]) {
        l(editors);
      }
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
