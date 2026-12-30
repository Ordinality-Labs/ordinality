import * as fs from "node:fs";
import Module from "node:module";
import * as path from "node:path";
import type * as ExtensionModule from "../src/extension";
import type * as InlineBlameModule from "../src/inlineBlame";
import type * as OrdClientModule from "../src/ordClient";
import type * as ProvidersModule from "../src/providers";
import type * as WatcherFilterModule from "../src/watcherFilter";

type ModuleLoader = (
  request: string,
  parent: NodeJS.Module | undefined,
  isMain: boolean
) => unknown;

const moduleApi = Module as unknown as { _load: ModuleLoader };
const EXTENSION_SRC_DIR = path.resolve(__dirname, "..", "src");

export interface MockUri {
  scheme: string;
  path: string;
  fsPath: string;
  query: string;
}

export const TreeItemCollapsibleState = {
  None: 0,
  Collapsed: 1,
  Expanded: 2,
} as const;

export class MockEventEmitter<T = unknown> {
  private _listeners: Array<(data: T) => void> = [];

  readonly event = (listener: (data: T) => void) => {
    this._listeners.push(listener);
    return {
      dispose: () => {
        const idx = this._listeners.indexOf(listener);
        if (idx >= 0) {
          this._listeners.splice(idx, 1);
        }
      },
    };
  };

  fire(data: T): void {
    for (const listener of [...this._listeners]) {
      listener(data);
    }
  }

  dispose(): void {
    this._listeners.length = 0;
  }
}

export class MockTreeItem {
  label: string;
  collapsibleState: number;

  constructor(label: string, collapsibleState = 0) {
    this.label = label;
    this.collapsibleState = collapsibleState;
  }
}

export class MockThemeIcon {
  id: string;

  constructor(id: string) {
    this.id = id;
  }
}

export class MockThemeColor {
  id: string;

  constructor(id: string) {
    this.id = id;
  }
}

export class MockRelativePattern {
  base: unknown;
  pattern: string;

  constructor(base: unknown, pattern: string) {
    this.base = base;
    this.pattern = pattern;
  }
}

export function createMockUriApi() {
  return {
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
  };
}

export function clearExtensionModuleCache(): void {
  for (const cachedPath of Object.keys(require.cache)) {
    const rel = path.relative(EXTENSION_SRC_DIR, cachedPath);
    if (
      rel !== "" &&
      rel !== ".." &&
      !rel.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(rel)
    ) {
      delete require.cache[cachedPath];
    }
  }
}

export interface MockedExtensionModules {
  readonly ext: typeof ExtensionModule;
  readonly providers: typeof ProvidersModule;
  readonly watcherFilter: typeof WatcherFilterModule;
  readonly inlineBlame: typeof InlineBlameModule;
  readonly ordClient: typeof OrdClientModule;
}

export async function removeTempDir(dirPath: string): Promise<void> {
  await fs.promises.rm(dirPath, {
    recursive: true,
    force: true,
    maxRetries: 10,
    retryDelay: 50,
  });
}

export async function waitFor(
  predicate: () => boolean,
  timeoutMs = 5000,
  intervalMs = 20,
  description = "condition"
): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error(
        `Timed out after ${timeoutMs}ms waiting for ${description}`
      );
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

export function withMockedVscode<T>(
  vscodeMock: unknown,
  fn: (modules: MockedExtensionModules) => T | Promise<T>
): Promise<T> {
  const originalLoad = moduleApi._load;
  clearExtensionModuleCache();
  moduleApi._load = function patchedLoad(
    this: unknown,
    request: string,
    parent: NodeJS.Module | undefined,
    isMain: boolean
  ) {
    if (request === "vscode") {
      return vscodeMock;
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  const modules: MockedExtensionModules = {
    get ext() {
      return require("../src/extension") as typeof ExtensionModule;
    },
    get providers() {
      return require("../src/providers") as typeof ProvidersModule;
    },
    get watcherFilter() {
      return require("../src/watcherFilter") as typeof WatcherFilterModule;
    },
    get inlineBlame() {
      return require("../src/inlineBlame") as typeof InlineBlameModule;
    },
    get ordClient() {
      return require("../src/ordClient") as typeof OrdClientModule;
    },
  };
  return Promise.resolve()
    .then(() => fn(modules))
    .finally(() => {
      moduleApi._load = originalLoad;
      clearExtensionModuleCache();
    });
}
