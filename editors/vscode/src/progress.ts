import * as vscode from "vscode";

export async function withCancellableProgress<T>(
  title: string,
  task: (signal: AbortSignal) => Promise<T>
): Promise<T> {
  if (typeof vscode.window.withProgress !== "function") {
    const controller = new AbortController();
    return task(controller.signal);
  }
  return vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title,
      cancellable: true,
    },
    async (_progress, token) => {
      const controller = new AbortController();
      if (token.isCancellationRequested) {
        controller.abort();
      }
      const sub = token.onCancellationRequested(() => {
        controller.abort();
      });
      try {
        return await task(controller.signal);
      } finally {
        sub.dispose();
      }
    }
  );
}
