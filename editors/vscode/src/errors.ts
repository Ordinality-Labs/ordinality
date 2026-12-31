import * as vscode from "vscode";
import { OrdClientError } from "./ordClient";

/**
 * Formats an `OrdClientError`, `Error`, or unknown value and displays it via
 * `vscode.window.showErrorMessage`.
 */
export function showError(err: unknown): void {
  const message =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  void vscode.window.showErrorMessage(message);
}
