import * as vscode from "vscode";
import { showMutationToast } from "./dialogFormatting";
import { OrdClient } from "./ordClient";
import { pickRevision, pickRevisionFiles, pickRevisions } from "./pickers";
import { LogTreeItem } from "./providers";
import { WorkspaceManager } from "./workspaceManager";

export interface HistoryCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

export function registerHistoryCommands(
  deps: HistoryCommandDeps
): vscode.Disposable[] {
  const { workspaceManager, getClient, refreshAll, showError } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.merge",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const repoHint = target instanceof LogTreeItem ? target.repoRoot : target;
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(repoHint);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const revisions =
          target instanceof LogTreeItem
            ? [target.revision.revision]
            : await pickRevisions(client, {
                placeHolder: "Select revision(s) or branch(es) to merge",
                inputPrompt: "Revision(s) or branch(es) to merge (space-separated)",
                inputPlaceHolder: "feature-branch",
              });
        if (!revisions || revisions.length === 0) {
          return;
        }
        const message = await vscode.window.showInputBox({
          prompt: "Optional merge description (leave empty for default)",
          placeHolder: "Merge branch...",
        });
        if (message === undefined) {
          return;
        }
        const opts = message.trim() ? { message: message.trim() } : {};
        try {
          const preview = await client.merge(revisions, {
            ...opts,
            dryRun: true,
          });
          if (preview.up_to_date) {
            void vscode.window.showInformationMessage(
              "Merge is already up to date."
            );
            return;
          }
          const details = [
            preview.summary ?? `Merge ${revisions.join(", ")}`,
            `Conflicts: ${preview.conflicts.length}`,
          ];
          if (preview.working_copy_summary) {
            details.push(
              `Working copy changes: ${preview.working_copy_summary.total} file(s)`
            );
          }
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord merge ${revisions.join(" ")}':\n${details.join("\n")}`,
            { modal: true },
            "Execute Merge"
          );
          if (choice !== "Execute Merge") {
            return;
          }
          const applied = await client.merge(revisions, opts);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            applied.summary ||
              `Merged ${revisions.join(", ")} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
            {
              repoRoot,
              hasConflicts: applied.conflicts.length > 0,
              showError,
            }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.split",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const repoHint = target instanceof LogTreeItem ? target.repoRoot : target;
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(repoHint);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const revision =
          target instanceof LogTreeItem
            ? target.revision.revision
            : await pickRevision(client, {
                placeHolder: "Select revision to split",
                inputPrompt: "Revision to split",
                defaultValue: "@",
              });
        if (!revision?.trim()) {
          return;
        }
        const paths = await pickRevisionFiles(client, revision.trim());
        if (!paths || paths.length === 0) {
          return;
        }
        const message = await vscode.window.showInputBox({
          prompt: "Optional description for the first split revision",
          placeHolder: "Leave empty to keep original description",
        });
        if (message === undefined) {
          return;
        }
        const opts = {
          revision: revision.trim(),
          paths,
          ...(message.trim() ? { message: message.trim() } : {}),
        };
        try {
          const preview = await client.split({ ...opts, dryRun: true });
          const details = [
            `Target change: ${preview.target_change_prefix}`,
            `First revision: ${preview.first_change_prefix} (${preview.first_revision_prefix})`,
            `Second revision: ${preview.second_change_prefix} (${preview.second_revision_prefix})`,
            `Paths in first revision: ${paths.join(", ")}`,
            `Conflicts: ${preview.conflicts.length}`,
          ];
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord split -r ${opts.revision}':\n${details.join("\n")}`,
            { modal: true },
            "Execute Split"
          );
          if (choice !== "Execute Split") {
            return;
          }
          const applied = await client.split(opts);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            `Split ${applied.target_change_prefix} into ${applied.first_change_prefix} and ${applied.second_change_prefix}.`,
            {
              repoRoot,
              hasConflicts: applied.conflicts.length > 0,
              showError,
            }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.revert",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const repoHint = target instanceof LogTreeItem ? target.repoRoot : target;
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(repoHint);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const revisions =
          target instanceof LogTreeItem
            ? [target.revision.revision]
            : await pickRevisions(client, {
                placeHolder: "Select revision(s) to revert",
                inputPrompt: "Revision(s) to revert (space-separated)",
                defaultValue: "@",
              });
        if (!revisions || revisions.length === 0) {
          return;
        }
        const mode = await vscode.window.showQuickPick(
          [
            { label: "Create inverse commit(s)", noCommit: false },
            { label: "Apply to working copy without committing (--no-commit)", noCommit: true },
          ],
          { placeHolder: "Select revert mode" }
        );
        if (!mode) {
          return;
        }
        const opts = { noCommit: mode.noCommit };
        try {
          const preview = await client.revert(revisions, {
            ...opts,
            dryRun: true,
          });
          const details = [
            ...preview.summary,
            `Conflicts: ${preview.conflicts.length}`,
          ];
          if (preview.working_copy_summary) {
            details.push(
              `Working copy changes: ${preview.working_copy_summary.total} file(s)`
            );
          }
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord revert ${revisions.join(" ")}':\n${details.join("\n")}`,
            { modal: true },
            "Execute Revert"
          );
          if (choice !== "Execute Revert") {
            return;
          }
          const applied = await client.revert(revisions, opts);
          refreshAll(repoRoot);
          showMutationToast(
            vscode,
            applied.summary.join("; ") ||
              `Reverted ${revisions.join(", ")} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`,
            {
              repoRoot,
              hasConflicts: applied.conflicts.length > 0,
              showError,
            }
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.clean",
      async (target?: string | vscode.SourceControl) => {
        const repoRoot = await workspaceManager.resolveTargetRepoRoot(target);
        if (!repoRoot) {
          return;
        }
        const client = getClient(repoRoot);
        if (!client) {
          return;
        }
        const scope = await vscode.window.showQuickPick(
          [
            { label: "Ignored and oversized untracked files (default)", ignored: false, tooLarge: false },
            { label: "Ignored untracked files only (--ignored)", ignored: true, tooLarge: false },
            { label: "Oversized untracked files only (--too-large)", ignored: false, tooLarge: true },
          ],
          { placeHolder: "Select clean scope" }
        );
        if (!scope) {
          return;
        }
        const scopeOpts = {
          ignored: scope.ignored,
          tooLarge: scope.tooLarge,
        };
        try {
          const preview = await client.clean({ ...scopeOpts, dryRun: true });
          if (preview.paths.length === 0) {
            void vscode.window.showInformationMessage(
              "Ordinality clean: nothing to clean."
            );
            return;
          }
          const shown = preview.paths
            .slice(0, 12)
            .map((p) => `  [${p.reason}] ${p.path}${p.kind === "directory" ? "/" : ""}`);
          if (preview.paths.length > shown.length) {
            shown.push(`  ... and ${preview.paths.length - shown.length} more path(s)`);
          }
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord clean' (${preview.paths.length} path(s)):\n${shown.join("\n")}`,
            { modal: true },
            "Delete Untracked Paths"
          );
          if (choice !== "Delete Untracked Paths") {
            return;
          }
          const applied = await client.clean({ ...scopeOpts, force: true });
          refreshAll(repoRoot);
          void vscode.window.showInformationMessage(
            `Cleaned ${applied.removed} untracked path(s).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),
  ];
}
