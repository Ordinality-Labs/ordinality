import * as path from "node:path";
import * as vscode from "vscode";
import {
  notifyCommandPreconditionFailure,
  resolveCommandPrecondition,
  resolveExecutablePath,
  type RepoClientResolver,
} from "./commandPreconditions";
import { ConflictCodeLensProvider } from "./conflictCodeLens";
import {
  formatDescribeAppliedMessage,
  formatRebaseAppliedMessage,
  formatRebaseDryRunMessage,
  formatSquashAppliedMessage,
  formatSquashDryRunMessage,
  formatSwitchAppliedMessage,
  formatSwitchDryRunMessage,
  showMutationToast,
} from "./dialogFormatting";
import { OrdinalityFileDecorationProvider } from "./fileDecorationProvider";
import { registerWorkflowParityCommands } from "./gitCommands";
import { registerHistoryUiProviders } from "./historyUiRegistration";
import { InlineBlameController } from "./inlineBlame";
import { OrdClient, OrdClientError } from "./ordClient";
import { pickRevision } from "./pickers";
import {
  AgentRunTreeItem,
  AgentsTreeProvider,
  BLAME_SCHEME,
  CONFLICT_SCHEME,
  ConflictsTreeProvider,
  EvologTreeItem,
  EvologTreeProvider,
  LogTreeItem,
  LogTreeProvider,
  OpLogTreeProvider,
  OrdinalityContentProvider,
  ProofTreeProvider,
  REV_SCHEME,
  StatusTreeProvider,
} from "./providers";
import { PrTreeProvider } from "./prProvider";
import { registerRecoveryCommands } from "./recoveryCommands";
import { registerRemoteCommands } from "./remoteCommands";
import {
  copyChangeId,
  createInspectRevisionHandler,
} from "./revisionCommands";
import { registerScmCommands } from "./scmCommands";
import { WorkspaceManager } from "./workspaceManager";

export * from "./commandPreconditions";

let warnedWorkspaceExecutablePath = false;

function createClientForDir(repoDir: string): OrdClient | undefined {
  if (!vscode.workspace.isTrusted) {
    return undefined;
  }
  const config = vscode.workspace.getConfiguration("ordinality");
  const { executablePath, ignoredWorkspaceOverride } =
    resolveExecutablePath(config);
  if (ignoredWorkspaceOverride && !warnedWorkspaceExecutablePath) {
    warnedWorkspaceExecutablePath = true;
    void vscode.window.showWarningMessage?.(
      "Ordinality ignored 'ordinality.executablePath' from workspace settings. Configure it in User or Remote (Machine) settings instead."
    );
  }
  const lockTimeout = config.get<string>("lockTimeout", "5s");
  return new OrdClient({ executablePath, repoDir, lockTimeout });
}

function showError(err: unknown): void {
  const message =
    err instanceof OrdClientError
      ? err.formatForUser()
      : err instanceof Error
        ? err.message
        : String(err);
  void vscode.window.showErrorMessage(message);
}

function notifyMutation(msg: string, repoRoot: string, hasConflicts = false): void {
  showMutationToast(vscode, msg, { repoRoot, hasConflicts, showError });
}

async function performGuardedSwitch(
  client: OrdClient,
  repoRoot: string,
  target: string,
  options: { create?: boolean; detach?: boolean } = {}
): Promise<boolean> {
  const preview = await client.switchTarget(target, {
    create: options.create,
    detach: options.detach,
    dryRun: true,
  });

  const choice = await vscode.window.showWarningMessage(
    formatSwitchDryRunMessage(target, preview, { create: options.create, detach: options.detach }),
    { modal: true },
    "Switch",
    "Switch (Carry Edits)"
  );
  if (choice !== "Switch" && choice !== "Switch (Carry Edits)") {
    return false;
  }

  const applied = await client.switchTarget(target, {
    create: options.create,
    detach: options.detach,
    carry: choice === "Switch (Carry Edits)",
  });
  notifyMutation(formatSwitchAppliedMessage(applied), repoRoot, applied.conflicts.length > 0);
  return true;
}

export function activate(context: vscode.ExtensionContext): void {
  warnedWorkspaceExecutablePath = false;

  const initialFileDecorationsEnabled =
    vscode.workspace
      .getConfiguration?.("ordinality")
      ?.get<boolean>("fileDecorations.enabled", true) ?? true;
  const fileDecorationProvider = new OrdinalityFileDecorationProvider(
    vscode,
    initialFileDecorationsEnabled
  );

  let refreshWorkingCopy = (_repoRoot: string): void => {};
  let refreshRepoState = (_repoRoot: string): void => {};
  let refreshActiveRepo = (_repoRoot?: string): void => {};
  let refreshWorkspaceFolders = (): void => {};
  let removeRepoEvolog = (_repoRoot: string): void => {};
  const workspaceManager = new WorkspaceManager(vscode, createClientForDir, {
    onWorkingCopyChanged: (repoRoot) => refreshWorkingCopy(repoRoot),
    onRepoStateChanged: (repoRoot) => refreshRepoState(repoRoot),
    onActiveRepoChanged: (repoRoot) => refreshActiveRepo(repoRoot),
    onWorkspaceFoldersChanged: () => refreshWorkspaceFolders(),
    onStatusUpdated: (repoRoot, status) =>
      fileDecorationProvider.updateRepoStatus(repoRoot, status),
    onRepoRemoved: (repoRoot) => {
      fileDecorationProvider.removeRepo(repoRoot);
      removeRepoEvolog(repoRoot);
    },
  });

  const getClient = (repoRoot?: string): OrdClient | undefined =>
    workspaceManager.createClient(repoRoot);
  const getActiveRoot = (): string | undefined =>
    workspaceManager.getActiveRepoRoot();
  const resolveRepoClient: RepoClientResolver = async (target) => {
    const result = await resolveCommandPrecondition(workspaceManager, getClient, target);
    if (result.status !== "ready") {
      notifyCommandPreconditionFailure(result);
      return undefined;
    }
    return { repoRoot: result.repoRoot, client: result.client };
  };

  const contentProvider = new OrdinalityContentProvider(getClient);
  const statusProvider = new StatusTreeProvider(() => getClient(), getActiveRoot);
  const logProvider = new LogTreeProvider(getClient);
  const evologProvider = new EvologTreeProvider(getClient, getActiveRoot);
  removeRepoEvolog = (repoRoot: string): void => evologProvider.removeRepo(repoRoot);
  const opLogProvider = new OpLogTreeProvider(() => getClient(), getActiveRoot);
  const conflictsProvider = new ConflictsTreeProvider(() => getClient(), getActiveRoot);
  const agentsProvider = new AgentsTreeProvider(() => getClient());
  const proofProvider = new ProofTreeProvider(() => getClient(), getActiveRoot);
  const prProvider = new PrTreeProvider(getClient);
  const inlineBlame = new InlineBlameController(vscode, (uri) => workspaceManager.getRepoRootForUri(uri), getClient);
  const conflictCodeLensProvider = new ConflictCodeLensProvider(vscode, (uri) => workspaceManager.getRepoRootForUri(uri));
  const { timelineProvider, commitGraphProvider, disposables: historyUiDisposables } = registerHistoryUiProviders(vscode, context, workspaceManager, getClient, getActiveRoot);

  const refreshWorkingCopyViews = (): void => {
    statusProvider.refresh();
    conflictsProvider.refresh();
    conflictCodeLensProvider.refresh();
  };

  const refreshHistoryViews = (): void => {
    logProvider.refresh();
    evologProvider.refresh();
    opLogProvider.refresh();
    agentsProvider.refresh();
    timelineProvider.refresh();
    void commitGraphProvider.refresh();
  };

  refreshWorkingCopy = (repoRoot: string): void => {
    refreshWorkingCopyViews();
    contentProvider.refresh(repoRoot);
  };

  refreshRepoState = (repoRoot: string): void => {
    refreshWorkingCopyViews();
    refreshHistoryViews();
    contentProvider.refresh(repoRoot);
    inlineBlame.invalidateAll();
    proofProvider.markStale(repoRoot);
  };

  refreshActiveRepo = (): void => {
    refreshWorkingCopyViews();
    refreshHistoryViews();
    proofProvider.refresh();
    prProvider.resetToOffline();
  };

  refreshWorkspaceFolders = (): void => {
    refreshWorkingCopyViews();
    refreshHistoryViews();
    proofProvider.refresh();
    prProvider.resetToOffline();
  };

  const refreshRepositoryMutation = (repoRoot?: string): void => {
    refreshWorkingCopyViews();
    refreshHistoryViews();
    contentProvider.refresh(repoRoot);
    inlineBlame.invalidateAll();
    proofProvider.markStale(repoRoot);
    void workspaceManager.refreshScm(repoRoot);
  };

  const refreshManual = (): void => {
    refreshWorkingCopyViews();
    refreshHistoryViews();
    contentProvider.refresh();
    inlineBlame.invalidateAll();
    proofProvider.markStale();
    void workspaceManager.refreshAllScm();
  };

  context.subscriptions.push(
    workspaceManager,
    fileDecorationProvider,
    inlineBlame,
    ...(typeof vscode.window.registerFileDecorationProvider === "function"
      ? [vscode.window.registerFileDecorationProvider(fileDecorationProvider)]
      : []),
    ...(typeof vscode.workspace.onDidChangeConfiguration === "function"
      ? [
          vscode.workspace.onDidChangeConfiguration((event) => {
            if (
              event.affectsConfiguration("ordinality.fileDecorations.enabled")
            ) {
              const enabled =
                vscode.workspace
                  .getConfiguration?.("ordinality")
                  ?.get<boolean>("fileDecorations.enabled", true) ?? true;
              fileDecorationProvider.setEnabled(enabled);
            }
          }),
        ]
      : []),
    conflictCodeLensProvider,
    ...(typeof vscode.languages?.registerCodeLensProvider === "function"
      ? [
          vscode.languages.registerCodeLensProvider(
            { scheme: "file" },
            conflictCodeLensProvider
          ),
        ]
      : []),
    vscode.workspace.registerTextDocumentContentProvider(
      REV_SCHEME,
      contentProvider
    ),
    vscode.workspace.registerTextDocumentContentProvider(
      BLAME_SCHEME,
      contentProvider
    ),
    vscode.workspace.registerTextDocumentContentProvider(
      CONFLICT_SCHEME,
      contentProvider
    ),
    ...registerScmCommands({
      workspaceManager,
      getClient,
      getActiveRoot,
      resolveRepoClient,
      refreshAll: refreshRepositoryMutation,
      inlineBlame,
    }),
    ...registerRemoteCommands({
      workspaceManager,
      getClient,
      resolveRepoClient,
      refreshAll: refreshRepositoryMutation,
      prProvider,
    }),
    ...historyUiDisposables,
    vscode.window.registerTreeDataProvider("ordinality.status", statusProvider),
    vscode.window.registerTreeDataProvider("ordinality.log", logProvider),
    vscode.window.registerTreeDataProvider("ordinality.evolog", evologProvider),
    vscode.window.registerTreeDataProvider("ordinality.oplog", opLogProvider),
    vscode.window.registerTreeDataProvider(
      "ordinality.conflicts",
      conflictsProvider
    ),
    vscode.window.registerTreeDataProvider("ordinality.agents", agentsProvider),
    vscode.window.registerTreeDataProvider("ordinality.proof", proofProvider),
    vscode.window.registerTreeDataProvider("ordinality.prs", prProvider),

    vscode.commands.registerCommand("ordinality.refresh", refreshManual),

    vscode.commands.registerCommand(
      "ordinality.openDiff",
      async (
        absPathOrState?: string | vscode.SourceControlResourceState,
        relPathArg?: string,
        repoRootArg?: string,
        changeKindArg?: string
      ) => {
        let absPath: string;
        let relPath: string;
        let repoRoot = repoRootArg;
        let changeKind = changeKindArg;

        if (
          typeof absPathOrState === "string" &&
          absPathOrState.trim().length > 0
        ) {
          absPath = absPathOrState;
          relPath =
            relPathArg ??
            (repoRoot
              ? path.relative(repoRoot, absPath).split(path.sep).join("/")
              : path.basename(absPath));
        } else if (
          absPathOrState &&
          typeof absPathOrState === "object" &&
          absPathOrState.resourceUri?.fsPath
        ) {
          absPath = absPathOrState.resourceUri.fsPath;
          repoRoot =
            repoRoot ??
            workspaceManager.getRepoRootForUri(absPathOrState.resourceUri) ??
            getActiveRoot();
          relPath = repoRoot
            ? path.relative(repoRoot, absPath).split(path.sep).join("/")
            : path.basename(absPath);
          if (!changeKind && absPathOrState.decorations?.strikeThrough) {
            changeKind = "deleted";
          }
        } else {
          void vscode.window.showInformationMessage(
            "Select a changed file in the Ordinality view to open a diff."
          );
          return;
        }

        const query = repoRoot
          ? `rev=@-&repo=${encodeURIComponent(repoRoot)}`
          : "rev=@-";
        const baseUri = vscode.Uri.from({
          scheme: REV_SCHEME,
          path: `/${relPath}`,
          query,
        });
        const isDeleted = changeKind === "deleted";
        const workingUri = isDeleted
          ? vscode.Uri.from({
              scheme: REV_SCHEME,
              path: `/${relPath}`,
              query: repoRoot
                ? `empty=1&repo=${encodeURIComponent(repoRoot)}`
                : "empty=1",
            })
          : vscode.Uri.file(absPath);
        const title = isDeleted
          ? `${relPath} (@- ↔ Deleted)`
          : `${relPath} (@- ↔ Working Copy)`;
        await vscode.commands.executeCommand(
          "vscode.diff",
          baseUri,
          workingUri,
          title
        );
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.inspectRevision",
      createInspectRevisionHandler(evologProvider, getActiveRoot)
    ),
    vscode.commands.registerCommand("ordinality.evologResetTarget", () => {
      evologProvider.setTarget("@", getActiveRoot());
    }),
    vscode.commands.registerCommand(
      "ordinality.copyChangeId",
      copyChangeId
    ),

    vscode.commands.registerCommand(
      "ordinality.copyRevisionId",
      async (item?: LogTreeItem | EvologTreeItem) => {
        const revisionId =
          item instanceof EvologTreeItem
            ? item.entry?.revision?.trim()
            : item?.revision?.revision?.trim();
        if (!revisionId) {
          void vscode.window.showInformationMessage(
            "Select a revision in the Ordinality Revision Log or Evolution Log to copy its revision ID."
          );
          return;
        }
        await vscode.env.clipboard.writeText(revisionId);
        void vscode.window.showInformationMessage(
          `Copied revision ID ${revisionId.slice(0, 12)} to clipboard.`
        );
      }
    ),

    vscode.commands.registerCommand("ordinality.blameActiveFile", async () => {
      if (!vscode.workspace.isTrusted) {
        notifyCommandPreconditionFailure({ status: "untrusted" });
        return;
      }
      const editor = vscode.window.activeTextEditor;
      if (
        !editor ||
        (editor.document.uri.scheme && editor.document.uri.scheme !== "file") ||
        !editor.document.uri.fsPath
      ) {
        void vscode.window.showInformationMessage(
          "Open a file inside an Ordinality repository to view blame."
        );
        return;
      }
      const root = workspaceManager.getRepoRootForUri(editor.document.uri);
      if (!root) {
        void vscode.window.showInformationMessage(
          "Open a file inside an Ordinality repository to view blame."
        );
        return;
      }
      const relNative = path.relative(root, editor.document.uri.fsPath);
      if (
        !relNative ||
        relNative === "." ||
        relNative.startsWith("..") ||
        path.isAbsolute(relNative)
      ) {
        void vscode.window.showInformationMessage(
          "Open a file inside an Ordinality repository to view blame."
        );
        return;
      }
      const relPath = relNative.split(path.sep).join("/");
      const blameUri = vscode.Uri.from({
        scheme: BLAME_SCHEME,
        path: `/${relPath}`,
        query: `repo=${encodeURIComponent(root)}`,
      });
      const doc = await vscode.workspace.openTextDocument(blameUri);
      await vscode.window.showTextDocument(doc, { preview: true });
    }),

    vscode.commands.registerCommand(
      "ordinality.save",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const scm = workspaceManager.getScmProvider(repoRoot);
        const inputMsg = scm?.getInputBoxMessage() ?? "";
        const message =
          inputMsg.length > 0
            ? inputMsg
            : (await vscode.window.showInputBox({
                prompt: "Enter save message for working copy",
                placeHolder: "Describe your changes",
              })) ?? "";
        if (!message.trim()) {
          return;
        }
        try {
          const saved = await client.save(message.trim());
          scm?.clearInputBox();
          refreshRepositoryMutation(repoRoot);
          notifyMutation(
            `Saved ${saved.change_id.slice(0, 8)} (+${saved.summary.added} ~${saved.summary.modified} -${saved.summary.deleted}): ${saved.description}`,
            repoRoot
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.describe",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const revision =
          target instanceof LogTreeItem ? target.revision.revision : undefined;
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const scm = workspaceManager.getScmProvider(repoRoot);
        const inputMsg = !revision ? (scm?.getInputBoxMessage() ?? "") : "";
        const message =
          inputMsg.length > 0
            ? inputMsg
            : (await vscode.window.showInputBox({
                prompt: revision
                  ? `Enter new description for revision ${revision.slice(0, 8)}`
                  : "Enter new description for current working-copy change (@)",
                placeHolder: "Updated change description",
              })) ?? "";
        if (!message.trim()) {
          return;
        }
        try {
          const described = await client.describe(message.trim(), { revision });
          if (!revision) {
            scm?.clearInputBox();
          }
          refreshRepositoryMutation(repoRoot);
          notifyMutation(formatDescribeAppliedMessage(described), repoRoot, described.conflicts.length > 0);
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.branch",
      async (target?: string | vscode.SourceControl) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const action = await vscode.window.showQuickPick(
          [
            { label: "Create Branch", action: "create" as const },
            { label: "Switch to Branch", action: "switch" as const },
            { label: "Delete Branch", action: "delete" as const },
          ],
          { placeHolder: "Select branch action" }
        );
        if (!action) {
          return;
        }
        try {
          if (action.action === "create") {
            const name = await vscode.window.showInputBox({
              prompt: "Enter new branch name",
              placeHolder: "feature/my-change",
            });
            if (!name?.trim()) {
              return;
            }
            const created = await client.branchCreate(name.trim());
            refreshRepositoryMutation(repoRoot);
            void vscode.window.showInformationMessage(
              `Created branch '${created.name}' at ${created.change_id.slice(0, 8)}.`
            );
            return;
          }

          const listed = await client.branchList();
          if (listed.branches.length === 0) {
            void vscode.window.showInformationMessage(
              "No branches exist in this repository."
            );
            return;
          }
          const picked = await vscode.window.showQuickPick(
            listed.branches.map((b) => ({
              label: b.name,
              description: `${b.active ? "(active) " : ""}${b.change_id.slice(0, 8)}`,
              branch: b,
            })),
            {
              placeHolder:
                action.action === "delete"
                  ? "Select branch to delete"
                  : "Select branch to switch to",
            }
          );
          if (!picked) {
            return;
          }

          if (action.action === "switch") {
            const switched = await performGuardedSwitch(client, repoRoot, picked.branch.name);
            if (switched) {
              refreshRepositoryMutation(repoRoot);
            }
            return;
          }

          const confirm = await vscode.window.showWarningMessage(
            `Delete branch '${picked.branch.name}' pointing to ${picked.branch.change_id.slice(0, 8)}?`,
            { modal: true },
            "Delete Branch"
          );
          if (confirm !== "Delete Branch") {
            return;
          }
          const deleted = await client.branchDelete(picked.branch.name);
          refreshRepositoryMutation(repoRoot);
          void vscode.window.showInformationMessage(
            `Deleted branch '${deleted.name}'${deleted.detached_head ? " (HEAD detached)" : ""}.`
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.switch",
      async (
        target?: string | vscode.SourceControl | LogTreeItem | EvologTreeItem
      ) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        try {
          if (target instanceof LogTreeItem) {
            const branch = target.revision.branches[0];
            const switchTarget = branch || target.revision.revision;
            const switched = await performGuardedSwitch(client, repoRoot, switchTarget, {
              detach: !branch,
            });
            if (switched) {
              refreshRepositoryMutation(repoRoot);
            }
            return;
          }
          if (target instanceof EvologTreeItem) {
            const switchTarget = target.entry?.revision?.trim();
            if (!switchTarget) {
              return;
            }
            const switched = await performGuardedSwitch(client, repoRoot, switchTarget, {
              detach: true,
            });
            if (switched) {
              refreshRepositoryMutation(repoRoot);
            }
            return;
          }
          const listed = await client.branchList();
          const items = [
            ...listed.branches.map((b) => ({
              label: b.name,
              description: `${b.active ? "(active) " : ""}${b.change_id.slice(0, 8)}`,
              mode: "branch" as const,
            })),
            {
              label: "$(plus) Create and switch to new branch...",
              description: "ord switch -c <name>",
              mode: "create" as const,
            },
            {
              label: "$(git-commit) Switch to revision or change ID...",
              description: "ord switch <rev>",
              mode: "custom" as const,
            },
          ];
          const picked = await vscode.window.showQuickPick(items, {
            placeHolder: "Select branch or revision to switch to",
          });
          if (!picked) {
            return;
          }
          let switchTarget = picked.label;
          let create = false;
          let detach = false;
          if (picked.mode === "create") {
            const name = await vscode.window.showInputBox({
              prompt: "Enter new branch name to create and switch to",
              placeHolder: "feature/my-branch",
            });
            if (!name?.trim()) {
              return;
            }
            switchTarget = name.trim();
            create = true;
          } else if (picked.mode === "custom") {
            const rev = await vscode.window.showInputBox({
              prompt: "Enter revision, change ID, or branch name to switch to",
              placeHolder: "@-",
            });
            if (!rev?.trim()) {
              return;
            }
            switchTarget = rev.trim();
            detach = !listed.branches.some((b) => b.name === switchTarget);
          }
          const switched = await performGuardedSwitch(
            client, repoRoot, switchTarget,
            { create, detach }
          );
          if (switched) {
            refreshRepositoryMutation(repoRoot);
          }
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.squash",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const revision =
          target instanceof LogTreeItem
            ? target.revision.revision
            : await pickRevision(client, {
                placeHolder: "Select revision to squash into its parent",
                inputPrompt: "Revision to squash into its parent",
                defaultValue: "@",
              });
        if (!revision?.trim()) { return; }
        const message = await vscode.window.showInputBox({
          prompt: "Optional combined description (leave empty to keep existing)",
          placeHolder: "Leave empty to keep destination description",
        });
        if (message === undefined) { return; }
        const opts = {
          revision: revision.trim(),
          ...(message.trim().length > 0 ? { message: message.trim() } : {}),
        };
        try {
          const preview = await client.squash({ ...opts, dryRun: true });
          const confirm = await vscode.window.showWarningMessage(
            formatSquashDryRunMessage(opts.revision, preview),
            { modal: true },
            "Execute Squash"
          );
          if (confirm !== "Execute Squash") { return; }
          const applied = await client.squash(opts);
          refreshRepositoryMutation(repoRoot);
          notifyMutation(formatSquashAppliedMessage(applied), repoRoot, applied.conflicts.length > 0);
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand(
      "ordinality.rebase",
      async (target?: string | vscode.SourceControl | LogTreeItem) => {
        const resolved = await resolveRepoClient(target);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const source =
          target instanceof LogTreeItem
            ? target.revision.revision
            : await pickRevision(client, {
                placeHolder: "Select source revision or subtree root to rebase (-s)",
                inputPrompt: "Source revision or subtree root to rebase (-s)",
                defaultValue: "@",
              });
        if (!source?.trim()) { return; }
        const destination = await pickRevision(client, {
          placeHolder: "Select destination revision or branch (-d)",
          inputPrompt: "Destination revision or branch (-d)",
          inputPlaceHolder: "main",
        });
        if (!destination?.trim()) { return; }
        try {
          const preview = await client.rebase(destination.trim(), {
            source: source.trim(),
            dryRun: true,
          });
          if (preview.noop) {
            void vscode.window.showInformationMessage(
              `Rebase is a no-op (${source.trim()} is already based on ${destination.trim()}).`
            );
            return;
          }
          const confirm = await vscode.window.showWarningMessage(
            formatRebaseDryRunMessage(source.trim(), destination.trim(), preview),
            { modal: true },
            "Execute Rebase"
          );
          if (confirm !== "Execute Rebase") { return; }
          const applied = await client.rebase(destination.trim(), {
            source: source.trim(),
          });
          refreshRepositoryMutation(repoRoot);
          notifyMutation(
            formatRebaseAppliedMessage(destination.trim(), applied),
            repoRoot,
            applied.conflicts.length > 0
          );
        } catch (err) {
          showError(err);
        }
      }
    ),

    ...registerRecoveryCommands({ workspaceManager, getClient, getActiveRoot, resolveRepoClient, refreshAll: refreshRepositoryMutation, showError }),
    ...registerWorkflowParityCommands({ workspaceManager, getClient, resolveRepoClient, refreshAll: refreshRepositoryMutation, showError }),

    vscode.commands.registerCommand(
      "ordinality.undoAgentRun",
      async (item?: AgentRunTreeItem) => {
        const resolved = await resolveRepoClient(item);
        if (!resolved) {
          return;
        }
        const { repoRoot, client } = resolved;
        const runId =
          item?.run.run_id ??
          (await vscode.window.showInputBox({
            prompt: "Enter Agent Run ID prefix to preview undo",
          }));
        if (!runId) {
          return;
        }
        try {
          const preview = await client.undoRunDryRun(runId);
          if (preview.noop || preview.plans.length === 0) {
            void vscode.window.showInformationMessage(
              `Nothing to undo for agent run ${runId}.`
            );
            return;
          }
          const planSummary = preview.plans
            .map((p) => `[${p.action}] ${p.path}`)
            .join("\n");
          const choice = await vscode.window.showWarningMessage(
            `Dry-run preview for 'ord undo --run ${runId}':\n${planSummary}`,
            { modal: true },
            "Execute Undo"
          );
          if (choice !== "Execute Undo") {
            return;
          }
          const applied = await client.undoRunConfirm(runId);
          refreshRepositoryMutation(repoRoot);
          notifyMutation(`Undid agent run ${runId} (op ${applied.op_id?.slice(0, 12) ?? "-"}).`, repoRoot);
        } catch (err) {
          showError(err);
        }
      }
    ),

    vscode.commands.registerCommand("ordinality.verifyRepo", async () => {
      const resolved = await resolveRepoClient();
      if (!resolved) {
        return;
      }
      const { repoRoot, client } = resolved;
      try {
        const verify = await client.verify();
        proofProvider.setVerifyData(repoRoot, verify);
        void vscode.window.showInformationMessage(
          `Ordinality offline verify PASS: ${verify.operations} operations, ${verify.objects} objects, ${verify.signers.length} signer(s).`
        );
      } catch (err) {
        showError(err);
      }
    }),

    vscode.commands.registerCommand(
      "ordinality.inspectProofBundle",
      async () => {
        const resolved = await resolveRepoClient();
        if (!resolved) {
          return;
        }
        const { client } = resolved;
        const picked = await vscode.window.showOpenDialog({
          canSelectMany: false,
          filters: { "Ordinality Proof Bundles": ["ocp"] },
        });
        if (!picked?.[0]) {
          return;
        }
        try {
          const shown = await client.proofShow(picked[0].fsPath);
          void vscode.window.showInformationMessage(
            `Proof bundle (${shown.schema ?? "unknown"}): change_id=${shown.ids?.change_id ?? "-"}, bundle_id=${shown.ids?.bundle_id ?? "-"}`
          );
        } catch (err) {
          showError(err);
        }
      }
    )
  );

  if (typeof vscode.workspace.onDidGrantWorkspaceTrust === "function") {
    context.subscriptions.push(
      vscode.workspace.onDidGrantWorkspaceTrust(() => {
        refreshManual();
        proofProvider.refresh();
        prProvider.resetToOffline();
      })
    );
  }
}

export function deactivate(): void {
  // All SCM providers and watchers are disposed via context.subscriptions.
}
