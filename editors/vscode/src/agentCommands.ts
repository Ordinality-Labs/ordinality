import * as vscode from "vscode";
import type { RepoClientResolver } from "./extension";
import { OrdClient, resolveExecInvocation } from "./ordClient";
import { AgentRunTreeItem } from "./providers";
import { WorkspaceManager } from "./workspaceManager";

export interface AgentCommandDeps {
  workspaceManager: WorkspaceManager;
  getClient: (repoRoot?: string) => OrdClient | undefined;
  resolveRepoClient: RepoClientResolver;
  refreshAll: (repoRoot?: string) => void;
  showError: (err: unknown) => void;
}

async function resolveAgentRunId(
  client: OrdClient,
  item?: AgentRunTreeItem,
  placeHolder = "Select an agent run"
): Promise<string | undefined> {
  if (item?.run.run_id) {
    return item.run.run_id;
  }
  const listed = await client.agentList();
  if (listed.runs.length === 0) {
    const manual = await vscode.window.showInputBox({
      prompt: "Enter Agent Run ID prefix",
    });
    return manual?.trim() || undefined;
  }
  const picked = await vscode.window.showQuickPick(
    listed.runs.map((r) => ({
      label: `${r.run_id.slice(0, 12)} (${r.status})`,
      description: r.workload ?? undefined,
      detail: r.description ?? `operations: ${r.operations}`,
      runId: r.run_id,
    })),
    { placeHolder }
  );
  return picked?.runId;
}

export function registerAgentCommands(
  deps: AgentCommandDeps
): vscode.Disposable[] {
  const { resolveRepoClient, refreshAll, showError } = deps;

  return [
    vscode.commands.registerCommand(
      "ordinality.agentReview",
      async (item?: AgentRunTreeItem) => {
        const resolved = await resolveRepoClient(item);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          const runId = await resolveAgentRunId(
            client,
            item,
            "Select a finished agent run to review"
          );
          if (!runId) {
            return;
          }
          const preview = await client.agentReviewDryRun(runId);
          if (preview.noop || preview.files.length === 0) {
            void vscode.window.showInformationMessage(
              `Nothing to review for agent run ${preview.run_id.slice(0, 12)}.`
            );
            return;
          }
          const fileLines = preview.files
            .slice(0, 12)
            .map(
              (f) =>
                `  ${f.path} (${f.kind === "text" ? `${f.hunks} hunk(s)` : f.summary ?? "whole file"})`
            );
          if (preview.files.length > fileLines.length) {
            fileLines.push(
              `  ... and ${preview.files.length - fileLines.length} more file(s)`
            );
          }
          const choice = await vscode.window.showInformationMessage(
            `Agent run ${preview.run_id.slice(0, 12)}: ${preview.file_count} file(s), ${preview.change_count} reviewable change(s):\n${fileLines.join("\n")}`,
            { modal: true },
            "Open Interactive Review in Terminal"
          );
          if (choice === "Open Interactive Review in Terminal") {
            const invocation = resolveExecInvocation(
              client.getExecutablePath(),
              ["agent", "review", preview.run_id]
            );
            const term = vscode.window.createTerminal?.({
              name: `Ordinality Review ${preview.run_id.slice(0, 8)}`,
              cwd: repoRoot,
              shellPath: invocation.command,
              shellArgs: invocation.args,
            });
            term?.show();
          }
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.agentCheckpoint",
      async (item?: AgentRunTreeItem) => {
        const resolved = await resolveRepoClient(item);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const action = await vscode.window.showQuickPick(
          [
            { label: "List Checkpoints for Agent Run", mode: "list" as const },
            { label: "Create Checkpoint (Active Agent Run)", mode: "create" as const },
          ],
          { placeHolder: "Select agent checkpoint action" }
        );
        if (!action) {
          return;
        }
        try {
          if (action.mode === "create") {
            const name = await vscode.window.showInputBox({
              prompt: "Checkpoint name (no spaces)",
              placeHolder: "before-refactor",
            });
            if (!name?.trim()) {
              return;
            }
            const message = await vscode.window.showInputBox({
              prompt: "Optional checkpoint message",
              placeHolder: "Clean baseline before edit",
            });
            if (message === undefined) {
              return;
            }
            const created = await client.agentCheckpointCreate(name.trim(), {
              ...(message.trim() ? { message: message.trim() } : {}),
            });
            refreshAll(repoRoot);
            void vscode.window.showInformationMessage(
              `Recorded checkpoint '${created.name}' on run ${created.run_id.slice(0, 12)} (op ${created.op_id.slice(0, 12)}).`
            );
            return;
          }

          const runId = await resolveAgentRunId(
            client,
            item,
            "Select an agent run to list checkpoints"
          );
          if (!runId) {
            return;
          }
          const listed = await client.agentCheckpointList(runId);
          if (listed.checkpoints.length === 0) {
            void vscode.window.showInformationMessage(
              `No checkpoints recorded for agent run ${listed.run_id.slice(0, 12)}.`
            );
            return;
          }
          const picked = await vscode.window.showQuickPick(
            listed.checkpoints.map((cp) => ({
              label: cp.name,
              description: cp.op_id.slice(0, 12),
              detail: cp.message ?? cp.created_at,
              checkpoint: cp,
            })),
            {
              placeHolder: `Checkpoints for run ${listed.run_id.slice(0, 12)}`,
            }
          );
          if (picked) {
            void vscode.window.showInformationMessage(
              `Checkpoint '${picked.checkpoint.name}' -> op ${picked.checkpoint.op_id.slice(0, 12)} (${picked.checkpoint.created_at}).`
            );
          }
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.agentRollback",
      async (item?: AgentRunTreeItem) => {
        const resolved = await resolveRepoClient(item);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          const runId = await resolveAgentRunId(
            client,
            item,
            "Select an agent run to roll back"
          );
          if (!runId) {
            return;
          }
          const listed = await client.agentCheckpointList(runId);
          const choices: Array<{
            label: string;
            description?: string;
            toStart: boolean;
            name?: string;
          }> = [
            {
              label: "Roll back to run start (--to-start)",
              description: `run ${runId.slice(0, 12)}`,
              toStart: true,
            },
            ...listed.checkpoints.map((cp) => ({
              label: `Checkpoint: ${cp.name}`,
              description: cp.message ?? cp.op_id.slice(0, 12),
              toStart: false,
              name: cp.name,
            })),
          ];
          const picked = await vscode.window.showQuickPick(choices, {
            placeHolder: "Select rollback target",
          });
          if (!picked) {
            return;
          }
          const opts = picked.toStart
            ? { runId, toStart: true }
            : { runId, name: picked.name };
          const preview = await client.agentRollback({ ...opts, dryRun: true });
          const targetDesc = preview.to_start
            ? "run start"
            : `checkpoint '${preview.checkpoint ?? picked.name ?? ""}'`;
          const details = [
            `Run: ${preview.run_id.slice(0, 12)}`,
            `Target: ${targetDesc} (op ${preview.target_op_id.slice(0, 12)})`,
          ];
          if (preview.working_copy_summary) {
            details.push(
              `Working copy changes: ${preview.working_copy_summary.total} file(s)`
            );
          }
          const confirm = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord agent rollback':\n${details.join("\n")}`,
            { modal: true },
            "Execute Rollback"
          );
          if (confirm !== "Execute Rollback") {
            return;
          }
          const applied = await client.agentRollback(opts);
          refreshAll(repoRoot);
          void vscode.window.showInformationMessage(
            `Rolled back agent run ${applied.run_id.slice(0, 12)} to ${targetDesc} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),
  ];
}
