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

export type CommandHandler = (...args: unknown[]) => unknown;
export type QuickPickSelector = (items: Array<Record<string, unknown>>) => unknown;

export function createPreconditionHarness({
  folders = [],
  isTrusted = true,
  executablePath = "ord",
  enableScm = false,
}: {
  folders?: string[];
  isTrusted?: boolean;
  executablePath?: string;
  enableScm?: boolean;
} = {}) {
  const registeredCommands = new Map<string, CommandHandler>();
  const executedCommands: Array<{ command: string; args: unknown[] }> = [];
  const treeProviders = new Map<
    string,
    {
      getChildren: (el?: unknown) => Promise<unknown[]>;
      onDidChangeTreeData?: (listener: () => void) => { dispose: () => void };
    }
  >();
  const warningMessages: Array<{ msg: string; actions: unknown[] }> = [];
  const infoMessages: Array<{ msg: string; actions: unknown[] }> = [];
  const errorMessages: string[] = [];
  const inputBoxCalls: Array<Record<string, unknown>> = [];
  const quickPickCalls: Array<{
    items: Array<Record<string, unknown>>;
    options?: Record<string, unknown>;
  }> = [];
  const createdTerminals: Array<{
    options: Record<string, unknown>;
    shown: boolean;
    sentTexts: string[];
  }> = [];
  const folderListeners: Array<
    (e: { added: unknown[]; removed: unknown[] }) => void
  > = [];
  const trustListeners: Array<() => void> = [];
  const warningQueue: Array<string | undefined> = [];
  const infoQueue: Array<string | undefined> = [];
  const inputQueue: Array<string | undefined> = [];
  const quickPickQueue: Array<QuickPickSelector | undefined> = [];
  const openDialogQueue: Array<string[] | undefined> = [];
  const openDialogCalls: Array<Record<string, unknown>> = [];
  const progressCalls: Array<{
    title?: string;
    cancellable?: boolean;
    cancel: () => void;
  }> = [];
  const watchers: Array<{
    pattern: unknown;
    disposed: boolean;
    emitCreate: (uri?: MockUri) => void;
    emitDelete: (uri?: MockUri) => void;
    emitChange: (uri?: MockUri) => void;
  }> = [];

  let currentTrusted = isTrusted;
  let workspaceFolders = folders.map((f) => ({
    name: path.basename(f),
    uri: { scheme: "file", fsPath: f, path: f, query: "" },
  }));

  const vscodeMock = {
    EventEmitter: MockEventEmitter,
    TreeItem: MockTreeItem,
    TreeItemCollapsibleState,
    ThemeIcon: MockThemeIcon,
    ThemeColor: MockThemeColor,
    RelativePattern: MockRelativePattern,
    ProgressLocation: { Notification: 15 },
    Uri: createMockUriApi(),
    scm: enableScm
      ? {
          createSourceControl: (id: string, label: string, rootUri: MockUri) => ({
            id,
            label,
            rootUri,
            inputBox: { value: "", placeholder: "" },
            count: 0,
            createResourceGroup: (gid: string, glabel: string) => ({
              id: gid,
              label: glabel,
              resourceStates: [],
              hideWhenEmpty: false,
              dispose() {},
            }),
            dispose() {},
          }),
        }
      : undefined,
    workspace: {
      get isTrusted() {
        return currentTrusted;
      },
      set isTrusted(v: boolean) {
        currentTrusted = v;
      },
      get workspaceFolders() {
        return workspaceFolders;
      },
      textDocuments: [],
      onDidChangeWorkspaceFolders: (
        listener: (e: { added: unknown[]; removed: unknown[] }) => void
      ) => {
        folderListeners.push(listener);
        return { dispose() {} };
      },
      onDidGrantWorkspaceTrust: (listener: () => void) => {
        trustListeners.push(listener);
        return { dispose() {} };
      },
      getConfiguration: () => ({
        get: (key: string, defaultValue?: unknown) =>
          key === "lockTimeout" ? "5s" : defaultValue,
        inspect: (key: string) =>
          key === "executablePath"
            ? {
                key: "ordinality.executablePath",
                defaultValue: "ord",
                globalValue: executablePath,
              }
            : undefined,
      }),
      registerTextDocumentContentProvider: () => ({ dispose() {} }),
      createFileSystemWatcher: (pattern: unknown) => {
        const onChange = new MockEventEmitter<MockUri | undefined>();
        const onCreate = new MockEventEmitter<MockUri | undefined>();
        const onDelete = new MockEventEmitter<MockUri | undefined>();
        const rec = {
          pattern,
          disposed: false,
          emitCreate: (uri?: MockUri) => onCreate.fire(uri),
          emitDelete: (uri?: MockUri) => onDelete.fire(uri),
          emitChange: (uri?: MockUri) => onChange.fire(uri),
        };
        watchers.push(rec);
        return {
          onDidChange: onChange.event,
          onDidCreate: onCreate.event,
          onDidDelete: onDelete.event,
          dispose() {
            rec.disposed = true;
            onChange.dispose();
            onCreate.dispose();
            onDelete.dispose();
          },
        };
      },
    },
    window: {
      activeTextEditor: undefined as unknown,
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      registerTreeDataProvider: (
        id: string,
        provider: {
          getChildren: (el?: unknown) => Promise<unknown[]>;
          onDidChangeTreeData?: (listener: () => void) => { dispose: () => void };
        }
      ) => {
        treeProviders.set(id, provider);
        return { dispose() {} };
      },
      showWarningMessage: (msg: string, ...rest: unknown[]) => {
        const actions =
          rest[0] && typeof rest[0] === "object" ? rest.slice(1) : rest;
        warningMessages.push({ msg, actions });
        return Promise.resolve(warningQueue.shift());
      },
      showInformationMessage: (msg: string, ...rest: unknown[]) => {
        const actions =
          rest[0] && typeof rest[0] === "object" ? rest.slice(1) : rest;
        infoMessages.push({ msg, actions });
        return Promise.resolve(infoQueue.shift());
      },
      showErrorMessage: (msg: string) => {
        errorMessages.push(msg);
        return Promise.resolve(undefined);
      },
      showInputBox: (opts?: Record<string, unknown>) => {
        inputBoxCalls.push(opts ?? {});
        return Promise.resolve(inputQueue.shift());
      },
      showQuickPick: (
        items: Array<Record<string, unknown>>,
        options?: Record<string, unknown>
      ) => {
        quickPickCalls.push({ items, options });
        const selector = quickPickQueue.shift();
        if (typeof selector === "function") {
          return Promise.resolve(selector(items));
        }
        return Promise.resolve(undefined);
      },
      showOpenDialog: (opts?: Record<string, unknown>) => {
        openDialogCalls.push(opts ?? {});
        const paths = openDialogQueue.shift();
        if (!paths) {
          return Promise.resolve(undefined);
        }
        return Promise.resolve(
          paths.map((fsPath) => ({ scheme: "file", fsPath, path: fsPath, query: "" }))
        );
      },
      withProgress: async (
        opts: { title?: string; cancellable?: boolean } | undefined,
        task: (
          progress: unknown,
          token: {
            isCancellationRequested: boolean;
            onCancellationRequested: (cb: () => void) => { dispose: () => void };
          }
        ) => Promise<unknown>
      ) => {
        const cancelEmitter = new MockEventEmitter<void>();
        const token = {
          isCancellationRequested: false,
          onCancellationRequested: cancelEmitter.event,
        };
        const record = {
          title: opts?.title,
          cancellable: opts?.cancellable,
          cancel: () => {
            token.isCancellationRequested = true;
            cancelEmitter.fire();
          },
        };
        progressCalls.push(record);
        try {
          return await task({}, token);
        } finally {
          cancelEmitter.dispose();
        }
      },
      createTerminal: (options: Record<string, unknown>) => {
        const rec = { options, shown: false, sentTexts: [] as string[] };
        createdTerminals.push(rec);
        return {
          show: () => {
            rec.shown = true;
          },
          sendText: (text: string) => {
            rec.sentTexts.push(text);
          },
        };
      },
    },
    commands: {
      registerCommand: (id: string, handler: CommandHandler) => {
        registeredCommands.set(id, handler);
        return { dispose() {} };
      },
      executeCommand: async (command: string, ...args: unknown[]) => {
        executedCommands.push({ command, args });
        return undefined;
      },
    },
  };

  return {
    vscodeMock,
    registeredCommands,
    executedCommands,
    treeProviders,
    warningMessages,
    infoMessages,
    errorMessages,
    inputBoxCalls,
    quickPickCalls,
    openDialogCalls,
    progressCalls,
    watchers,
    createdTerminals,
    queueWarnings: (...vals: Array<string | undefined>) => {
      warningQueue.push(...vals);
    },
    queueInfos: (...vals: Array<string | undefined>) => {
      infoQueue.push(...vals);
    },
    queueInputs: (...vals: Array<string | undefined>) => {
      inputQueue.push(...vals);
    },
    queueQuickPicks: (...vals: Array<QuickPickSelector | undefined>) => {
      quickPickQueue.push(...vals);
    },
    queueOpenDialogs: (...vals: Array<string[] | undefined>) => {
      openDialogQueue.push(...vals);
    },
    setWorkspaceFolders: (newFolders: string[]) => {
      workspaceFolders = newFolders.map((f) => ({
        name: path.basename(f),
        uri: { scheme: "file", fsPath: f, path: f, query: "" },
      }));
      for (const l of folderListeners) {
        l({ added: [], removed: [] });
      }
    },
    grantWorkspaceTrust: () => {
      currentTrusted = true;
      for (const l of trustListeners) {
        l();
      }
    },
  };
}
