import * as vscode from "vscode";
import { showError } from "./errors";
import type { RepoClientResolver } from "./extension";
import { OrdClient } from "./ordClient";
import { withCancellableProgress } from "./progress";
import { PrTreeItem, PrTreeProvider } from "./prProvider";
import { RepoTargetHint, WorkspaceManager } from "./workspaceManager";

export interface RemoteCommandsDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  resolveRepoClient: RepoClientResolver;
  refreshAll: (repoRoot?: string) => void;
  prProvider: PrTreeProvider;
}

async function resolvePrNumber(
  target?: PrTreeItem | number
): Promise<number | undefined> {
  if (target instanceof PrTreeItem) {
    return target.prNumber;
  }
  if (typeof target === "number" && Number.isInteger(target) && target > 0) {
    return target;
  }
  const raw = await vscode.window.showInputBox({
    prompt: "Enter pull request number",
    placeHolder: "42",
  });
  if (!raw?.trim()) {
    return undefined;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    void vscode.window.showErrorMessage(
      `Invalid pull request number '${raw.trim()}'.`
    );
    return undefined;
  }
  return parsed;
}

export function registerRemoteCommands(
  deps: RemoteCommandsDeps
): vscode.Disposable[] {
  const { workspaceManager, resolveRepoClient, refreshAll, prProvider } = deps;

  const resolveClient = (target?: RepoTargetHint) => resolveRepoClient(target);

  return [
    vscode.commands.registerCommand(
      "ordinality.remoteMenu",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        const picked = await vscode.window.showQuickPick(
          [
            {
              label: "$(sync) Sync Git Bridge",
              description: "ord git sync",
              detail: "Import/export refs and commits with the colocated Git bridge",
              command: "ordinality.gitSync",
            },
            {
              label: "$(cloud-download) Fetch from Remote",
              description: "ord git fetch --prune",
              detail: "Fetch remote refs and import new commits",
              command: "ordinality.gitFetch",
            },
            {
              label: "$(repo-pull) Pull Current Branch",
              description: "ord pull",
              detail: "Preview and pull updates for the current branch",
              command: "ordinality.pull",
            },
            {
              label: "$(layers) Pull Stack",
              description: "ord pull --stack",
              detail: "Preview and pull/rebase the current branch stack",
              command: "ordinality.pullStack",
            },
            {
              label: "$(repo-pull) Git Pull (Choose Strategy)",
              description: "ord git pull",
              detail: "Preview and pull using --ff-only, --rebase, or --merge",
              command: "ordinality.gitPull",
            },
            {
              label: "$(cloud-upload) Push to Remote",
              description: "ord git push",
              detail: "Preview and push commits to the Git remote",
              command: "ordinality.gitPush",
            },
            {
              label: "$(link) Git Colocate",
              description: "ord git colocate",
              detail: "Enable Git colocation for this Ordinality repository",
              command: "ordinality.gitColocate",
            },
          ],
          { placeHolder: "Select a Git remote or sync action" }
        );
        if (!picked) {
          return;
        }
        await vscode.commands.executeCommand(picked.command, resolved.repoRoot);
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitFetch",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const result = await withCancellableProgress(
            "Ordinality: Fetching from remote...",
            (signal) => resolved.client.gitFetch({ prune: true, signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            `Fetched ${result.remote ?? "default remote"} (${result.imported_commits} imported commit(s)).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.pull",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const preview = await withCancellableProgress(
            "Ordinality: Previewing pull (--dry-run)...",
            (signal) => resolved.client.pull({ dryRun: true, signal })
          );
          const detail = [
            `Dry-run preview for 'ord pull':`,
            `Remote: ${preview.remote}`,
            `Branch: ${preview.branch ?? "(detached)"}`,
            `Upstream: ${preview.upstream}`,
            `Action: ${preview.action}`,
          ].join("\n");
          const confirm = await vscode.window.showWarningMessage(
            detail,
            { modal: true },
            "Pull"
          );
          if (confirm !== "Pull") {
            return;
          }
          const applied = await withCancellableProgress(
            "Ordinality: Pulling from remote...",
            (signal) => resolved.client.pull({ signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            `Pulled ${applied.branch ?? applied.upstream} (${applied.action}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.pullStack",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const preview = await withCancellableProgress(
            "Ordinality: Previewing pull --stack (--dry-run)...",
            (signal) =>
              resolved.client.pull({ stack: true, dryRun: true, signal })
          );
          const branches = preview.stack_branches ?? [];
          const detail = [
            `Dry-run preview for 'ord pull --stack':`,
            `Remote: ${preview.remote} (${preview.upstream})`,
            `Action: ${preview.action}`,
            `Stack branches (${branches.length}): ${branches.join(", ") || "(none)"}`,
            `Rebased: ${preview.rebased_count ?? 0}`,
          ].join("\n");
          const confirm = await vscode.window.showWarningMessage(
            detail,
            { modal: true },
            "Pull Stack"
          );
          if (confirm !== "Pull Stack") {
            return;
          }
          const applied = await withCancellableProgress(
            "Ordinality: Pulling stack...",
            (signal) => resolved.client.pull({ stack: true, signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            `Pulled stack (${applied.action}, rebased ${applied.rebased_count ?? 0} branch(es)).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitPush",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const preview = await withCancellableProgress(
            "Ordinality: Previewing push (--dry-run)...",
            (signal) => resolved.client.gitPush({ dryRun: true, signal })
          );
          const detail = [
            `Dry-run preview for 'ord git push':`,
            `Remote: ${preview.remote}`,
            `Up to date: ${preview.up_to_date ? "yes" : "no"}`,
            `Exported commits: ${preview.exported_commits}`,
            `Refspecs: ${preview.refspecs.join(", ") || "(default)"}`,
          ].join("\n");
          const choice = await vscode.window.showWarningMessage(
            detail,
            { modal: true },
            "Push",
            "Push (--force-with-lease)"
          );
          if (choice !== "Push" && choice !== "Push (--force-with-lease)") {
            return;
          }
          const forceWithLease = choice === "Push (--force-with-lease)";
          const applied = await withCancellableProgress(
            "Ordinality: Pushing to remote...",
            (signal) => resolved.client.gitPush({ forceWithLease, signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            applied.up_to_date
              ? `Remote '${applied.remote}' is already up to date.`
              : `Pushed to '${applied.remote}' (${applied.exported_commits} exported commit(s)).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.gitSync",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const result = await withCancellableProgress(
            "Ordinality: Syncing colocated Git bridge...",
            (signal) => resolved.client.gitSync({ signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            result.changed
              ? `Git sync complete: imported ${result.imported_commits}, exported ${result.exported_commits}, updated ${result.updated_refs.length} ref(s).`
              : "Git sync complete: already in sync."
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand("ordinality.prRefresh", async () => {
      const activeRoot = workspaceManager.getActiveRepoRoot();
      const resolved = await resolveClient(activeRoot);
      if (!resolved) {
        return;
      }
      prProvider.requestForgeRefresh();
    }),

    vscode.commands.registerCommand(
      "ordinality.prCheck",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const report = await withCancellableProgress(
            "Ordinality: Running offline PR readiness check...",
            (signal) => resolved.client.prCheck({ signal })
          );
          prProvider.setReadinessReport(report);
          if (report.ready) {
            void vscode.window.showInformationMessage(
              `PR readiness: READY (${report.branches.length} branch(es) verified offline).`
            );
          } else {
            void vscode.window.showWarningMessage(
              `PR readiness: ${report.status.toUpperCase()} — ${report.reasons.join("; ") || "see Pull Requests & Stack view"}`
            );
          }
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.prSync",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        try {
          const preview = await withCancellableProgress(
            "Ordinality: Previewing PR stack sync (--dry-run)...",
            (signal) => resolved.client.prSync({ dryRun: true, signal })
          );
          const branches = (preview.stack_branches ?? []).map(
            (b) => `${b.head_ref} -> ${b.base_ref}`
          );
          const detail = [
            `Dry-run preview for 'ord pr sync':`,
            `Forge: ${preview.forge} (${preview.repo})`,
            `Remote/Trunk: ${preview.remote}/${preview.trunk}`,
            `Stack branches (${branches.length}): ${branches.join(", ") || "(none)"}`,
          ].join("\n");
          const confirm = await vscode.window.showWarningMessage(
            detail,
            { modal: true },
            "Sync PR Stack"
          );
          if (confirm !== "Sync PR Stack") {
            return;
          }
          const applied = await withCancellableProgress(
            "Ordinality: Syncing PR stack...",
            (signal) => resolved.client.prSync({ signal })
          );
          refreshAll(resolved.repoRoot);
          if (prProvider.isLoadedFromForge()) {
            prProvider.requestForgeRefresh();
          }
          void vscode.window.showInformationMessage(
            `PR stack sync complete: pruned ${applied.pruned_branches.length}, rebased ${applied.rebased_branches.length}, pushed ${applied.pushed_branches.length}, retargeted ${applied.retargeted.length}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.prCreate",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveClient(target);
        if (!resolved) {
          return;
        }
        const mode = await vscode.window.showQuickPick(
          [
            { label: "Current Branch PR", stack: false, draft: false },
            { label: "Current Branch Draft PR", stack: false, draft: true },
            { label: "Stacked PRs (--stack)", stack: true, draft: false },
            { label: "Stacked Draft PRs (--stack --draft)", stack: true, draft: true },
          ],
          { placeHolder: "Select PR creation mode" }
        );
        if (!mode) {
          return;
        }
        const title = await vscode.window.showInputBox({
          prompt: "Optional PR title (leave empty to use revision description)",
          placeHolder: "Leave empty for default title",
        });
        if (title === undefined) {
          return;
        }
        try {
          const opts = {
            title: title.trim() || undefined,
            stack: mode.stack,
            draft: mode.draft,
            push: true,
          };
          const preview = await withCancellableProgress(
            "Ordinality: Previewing PR creation (--dry-run)...",
            (signal) => resolved.client.prCreate({ ...opts, dryRun: true, signal })
          );
          const planned = preview.requests
            .map((r) => `${r.head_ref} -> ${r.base_ref}: ${r.title}`)
            .join("\n");
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord pr create' (${preview.repo}):\n${planned || "(no requests planned)"}`,
            { modal: true },
            "Create PR"
          );
          if (confirm !== "Create PR") {
            return;
          }
          const created = await withCancellableProgress(
            "Ordinality: Creating pull request(s)...",
            (signal) => resolved.client.prCreate({ ...opts, signal })
          );
          refreshAll(resolved.repoRoot);
          if (prProvider.isLoadedFromForge()) {
            prProvider.requestForgeRefresh();
          }
          const summary = created.requests
            .map((r) => `#${r.number} (${r.action})`)
            .join(", ");
          void vscode.window.showInformationMessage(
            `PR create complete: ${summary || "done"}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.prCheckout",
      async (target?: PrTreeItem | number) => {
        const resolved = await resolveClient(
          target instanceof PrTreeItem ? target : undefined
        );
        if (!resolved) {
          return;
        }
        const number = await resolvePrNumber(target);
        if (!number) {
          return;
        }
        try {
          const preview = await withCancellableProgress(
            `Ordinality: Previewing checkout of PR #${number}...`,
            (signal) => resolved.client.prCheckout(number, { dryRun: true, signal })
          );
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord pr checkout ${number}' (${preview.repo}):\nCommand: ${(preview.command ?? []).join(" ")}`,
            { modal: true },
            "Checkout PR"
          );
          if (confirm !== "Checkout PR") {
            return;
          }
          await withCancellableProgress(
            `Ordinality: Checking out PR #${number}...`,
            (signal) => resolved.client.prCheckout(number, { signal })
          );
          refreshAll(resolved.repoRoot);
          void vscode.window.showInformationMessage(
            `Checked out PR #${number}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.prReady",
      async (target?: PrTreeItem | number) => {
        const resolved = await resolveClient(
          target instanceof PrTreeItem ? target : undefined
        );
        if (!resolved) {
          return;
        }
        const number = await resolvePrNumber(target);
        if (!number) {
          return;
        }
        let undo: boolean;
        if (target instanceof PrTreeItem) {
          undo = !target.draft;
        } else {
          const pickedState = await vscode.window.showQuickPick(
            [
              {
                label: "Mark Ready for Review",
                description: `ord pr ready ${number}`,
                undo: false,
              },
              {
                label: "Convert to Draft",
                description: `ord pr ready ${number} --undo`,
                undo: true,
              },
            ],
            {
              placeHolder: `Select state for PR #${number}`,
            }
          );
          if (!pickedState) {
            return;
          }
          undo = pickedState.undo;
        }
        const actionLabel = undo ? "Convert to Draft" : "Mark Ready for Review";
        try {
          const preview = await withCancellableProgress(
            `Ordinality: Previewing PR #${number} ready state...`,
            (signal) =>
              resolved.client.prReady(number, { undo, dryRun: true, signal })
          );
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord pr ready ${number}${undo ? " --undo" : ""}' (${preview.repo}):\nCommand: ${(preview.command ?? []).join(" ")}`,
            { modal: true },
            actionLabel
          );
          if (confirm !== actionLabel) {
            return;
          }
          await withCancellableProgress(
            `Ordinality: Updating PR #${number}...`,
            (signal) => resolved.client.prReady(number, { undo, signal })
          );
          if (prProvider.isLoadedFromForge()) {
            prProvider.requestForgeRefresh();
          }
          void vscode.window.showInformationMessage(
            `PR #${number} marked as ${undo ? "draft" : "ready for review"}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.prViewDetails",
      async (target?: PrTreeItem | number) => {
        const resolved = await resolveClient(
          target instanceof PrTreeItem ? target : undefined
        );
        if (!resolved) {
          return;
        }
        const number = await resolvePrNumber(target);
        if (!number) {
          return;
        }
        try {
          const view = await withCancellableProgress(
            `Ordinality: Loading PR #${number}...`,
            (signal) =>
              resolved.client.prView(number, {
                noDiff: true,
                comments: true,
                signal,
              })
          );
          const summary = `PR #${view.number} [${view.draft ? "DRAFT" : view.state}] ${view.title} (${view.head_ref} -> ${view.base_ref})${view.url ? ` — ${view.url}` : ""}`;
          void vscode.window.showInformationMessage(summary);
        } catch (err) {
          showError(err);
        }
      }
    ),
  ];
}
