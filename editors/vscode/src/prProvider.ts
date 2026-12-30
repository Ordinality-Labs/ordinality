import * as vscode from "vscode";
import { OrdClient, OrdClientError } from "./ordClient";
import {
  PrCheckItem,
  PrReadinessData,
  PrStackEntry,
  PrSummary,
} from "./types";

function formatError(err: unknown): string {
  return err instanceof OrdClientError
    ? err.formatForUser()
    : err instanceof Error
      ? err.message
      : String(err);
}

function errorTreeItem(err: unknown): vscode.TreeItem {
  const msg = formatError(err);
  const item = new vscode.TreeItem(msg, vscode.TreeItemCollapsibleState.None);
  item.iconPath = new vscode.ThemeIcon("warning");
  item.tooltip = msg;
  return item;
}

export class PrSectionTreeItem extends vscode.TreeItem {
  constructor(
    label: string,
    public readonly children: vscode.TreeItem[],
    icon = "list-tree",
    description?: string
  ) {
    super(
      label,
      children.length > 0
        ? vscode.TreeItemCollapsibleState.Expanded
        : vscode.TreeItemCollapsibleState.None
    );
    this.iconPath = new vscode.ThemeIcon(icon);
    this.description = description;
  }
}

export class PrTreeItem extends vscode.TreeItem {
  public readonly repoRoot?: string;
  public readonly prNumber: number;
  public readonly title: string;
  public readonly state: string;
  public readonly draft: boolean;
  public readonly headRef: string;
  public readonly baseRef: string;
  public readonly author: string;
  public readonly url: string;

  constructor(
    pr: {
      number: number;
      title: string;
      state: string;
      draft?: boolean;
      head_ref: string;
      base_ref: string;
      author?: string;
      url?: string;
      badge?: string;
    },
    repoRoot?: string
  ) {
    const stateLabel = pr.draft ? "DRAFT" : pr.state;
    super(
      `#${pr.number} ${pr.title}`,
      vscode.TreeItemCollapsibleState.Collapsed
    );
    this.repoRoot = repoRoot;
    this.prNumber = pr.number;
    this.title = pr.title;
    this.state = pr.state;
    this.draft = Boolean(pr.draft);
    this.headRef = pr.head_ref;
    this.baseRef = pr.base_ref;
    this.author = pr.author ?? "";
    this.url = pr.url ?? "";
    const refs =
      pr.base_ref && pr.head_ref ? `${pr.head_ref} -> ${pr.base_ref}` : pr.head_ref;
    this.description = [stateLabel, pr.badge, refs].filter(Boolean).join(" · ");
    this.tooltip = [
      `PR #${pr.number}: ${pr.title}`,
      `State: ${stateLabel}`,
      pr.author ? `Author: @${pr.author}` : "",
      refs ? `Refs: ${refs}` : "",
      pr.url ? `URL: ${pr.url}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    this.contextValue = this.draft ? "prItemDraft" : "prItem";
    this.iconPath = new vscode.ThemeIcon(
      pr.draft
        ? "git-pull-request-draft"
        : pr.state.toUpperCase() === "MERGED"
          ? "git-merge"
          : pr.state.toUpperCase() === "CLOSED"
            ? "git-pull-request-closed"
            : "git-pull-request"
    );
  }
}

class PrChecksGroupItem extends vscode.TreeItem {
  constructor(
    public readonly prNumber: number,
    public readonly repoRoot?: string
  ) {
    super("CI Checks", vscode.TreeItemCollapsibleState.Collapsed);
    this.iconPath = new vscode.ThemeIcon("checklist");
    this.contextValue = "prChecksGroup";
  }
}

class PrCommentsGroupItem extends vscode.TreeItem {
  constructor(
    public readonly prNumber: number,
    public readonly repoRoot?: string
  ) {
    super("Review Comments & Threads", vscode.TreeItemCollapsibleState.Collapsed);
    this.iconPath = new vscode.ThemeIcon("comment-discussion");
    this.contextValue = "prCommentsGroup";
  }
}

function checkIcon(check: PrCheckItem): string {
  switch (check.bucket) {
    case "pass":
      return "pass";
    case "fail":
      return "error";
    case "cancel":
      return "circle-slash";
    case "skipping":
      return "debug-step-over";
    default:
      return "sync";
  }
}

function stackEntryItem(entry: PrStackEntry, repoRoot?: string): vscode.TreeItem {
  const marker = entry.is_current ? "* " : "";
  const checkStr =
    entry.checks.total === 0
      ? "checks:none"
      : `checks:${entry.checks.summary}(${entry.checks.pass}/${entry.checks.total})`;
  const reviewStr = entry.review_decision
    ? `review:${entry.review_decision}`
    : "review:none";
  const unresolvedStr =
    entry.unresolved_threads > 0 ? `unresolved:${entry.unresolved_threads}` : "";
  const badge = [
    entry.ready ? "READY" : "",
    checkStr,
    reviewStr,
    unresolvedStr,
  ]
    .filter(Boolean)
    .join(" ");

  if (entry.pr) {
    return new PrTreeItem(
      {
        number: entry.pr.number,
        title: `${marker}${entry.position}. ${entry.pr.title}`,
        state: entry.pr.state,
        draft: entry.pr.draft,
        head_ref: entry.head_ref,
        base_ref: entry.base_ref,
        url: entry.pr.url,
        badge,
      },
      repoRoot
    );
  }

  const item = new vscode.TreeItem(
    `${marker}${entry.position}. ${entry.head_ref} -> ${entry.base_ref}`,
    vscode.TreeItemCollapsibleState.None
  );
  item.description = "(no PR)";
  item.iconPath = new vscode.ThemeIcon("git-branch");
  return item;
}

export class PrTreeProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeTreeData = this.onDidChangeEmitter.event;

  private loadedFromForge = false;
  private lastReadiness: PrReadinessData | undefined;
  private activeAbort: AbortController | undefined;

  constructor(
    private readonly getClient: (repoRoot?: string) => OrdClient | undefined
  ) {}

  public isLoadedFromForge(): boolean {
    return this.loadedFromForge;
  }

  public requestForgeRefresh(): void {
    this.activeAbort?.abort();
    this.loadedFromForge = true;
    this.onDidChangeEmitter.fire();
  }

  public cancelActiveLoad(): void {
    this.activeAbort?.abort();
    this.activeAbort = undefined;
  }

  public setReadinessReport(report: PrReadinessData): void {
    this.lastReadiness = report;
    this.onDidChangeEmitter.fire();
  }

  public resetToOffline(): void {
    this.activeAbort?.abort();
    this.activeAbort = undefined;
    this.loadedFromForge = false;
    this.lastReadiness = undefined;
    this.onDidChangeEmitter.fire();
  }

  public getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(
    element?: vscode.TreeItem
  ): Promise<vscode.TreeItem[]> {
    const elementRepoRoot =
      element instanceof PrTreeItem ||
      element instanceof PrChecksGroupItem ||
      element instanceof PrCommentsGroupItem
        ? element.repoRoot
        : undefined;
    const client = this.getClient(elementRepoRoot);
    if (!client) {
      return [new vscode.TreeItem("Open a folder containing an .ord repository")];
    }
    const repoRoot =
      elementRepoRoot ??
      (typeof client.getRepoDir === "function"
        ? client.getRepoDir()
        : undefined);

    if (element instanceof PrSectionTreeItem) {
      return element.children;
    }

    if (element instanceof PrTreeItem) {
      const meta = new vscode.TreeItem(
        `${element.headRef || "?"} -> ${element.baseRef || "?"}`,
        vscode.TreeItemCollapsibleState.None
      );
      meta.description = [
        element.draft ? "DRAFT" : element.state,
        element.author ? `@${element.author}` : "",
      ]
        .filter(Boolean)
        .join(" · ");
      meta.iconPath = new vscode.ThemeIcon("info");
      meta.command = {
        command: "ordinality.prViewDetails",
        title: "View PR Details",
        arguments: [element],
      };
      return [
        meta,
        new PrChecksGroupItem(element.prNumber, repoRoot),
        new PrCommentsGroupItem(element.prNumber, repoRoot),
      ];
    }

    if (element instanceof PrChecksGroupItem) {
      try {
        const data = await client.prChecks(element.prNumber);
        if (data.checks.length === 0) {
          const empty = new vscode.TreeItem("No CI checks reported");
          empty.iconPath = new vscode.ThemeIcon("dash");
          return [empty];
        }
        return data.checks.map((c) => {
          const item = new vscode.TreeItem(
            c.name,
            vscode.TreeItemCollapsibleState.None
          );
          item.description = `${c.bucket} (${c.state})`;
          item.tooltip = c.url ? `${c.name}: ${c.state}\n${c.url}` : `${c.name}: ${c.state}`;
          item.iconPath = new vscode.ThemeIcon(checkIcon(c));
          return item;
        });
      } catch (err) {
        return [errorTreeItem(err)];
      }
    }

    if (element instanceof PrCommentsGroupItem) {
      try {
        const data = await client.prComments(element.prNumber);
        const items: vscode.TreeItem[] = [];
        const decision = new vscode.TreeItem(
          `Review decision: ${data.review_decision ?? "none"}`,
          vscode.TreeItemCollapsibleState.None
        );
        decision.iconPath = new vscode.ThemeIcon(
          data.review_decision === "APPROVED"
            ? "pass"
            : data.review_decision === "CHANGES_REQUESTED"
              ? "warning"
              : "comment"
        );
        items.push(decision);

        for (const rev of data.reviews) {
          const body = rev.body.trim();
          const item = new vscode.TreeItem(
            `[${rev.state}] @${rev.author || "unknown"}`,
            vscode.TreeItemCollapsibleState.None
          );
          item.description = body.slice(0, 80);
          item.tooltip = body || `${rev.state} by @${rev.author}`;
          item.iconPath = new vscode.ThemeIcon("account");
          items.push(item);
        }

        for (const comment of data.comments) {
          const body = comment.body.trim();
          const item = new vscode.TreeItem(
            `@${comment.author || "unknown"}: ${body.slice(0, 80)}`,
            vscode.TreeItemCollapsibleState.None
          );
          item.tooltip = body;
          item.iconPath = new vscode.ThemeIcon("comment");
          items.push(item);
        }

        for (const thread of data.threads) {
          const loc = thread.line ? `${thread.path}:${thread.line}` : thread.path;
          const first = thread.comments[0];
          const item = new vscode.TreeItem(
            `${loc} [${thread.resolved ? "resolved" : "unresolved"}]`,
            vscode.TreeItemCollapsibleState.None
          );
          item.description = first
            ? `@${first.author}: ${first.body.trim().slice(0, 60)}`
            : `${thread.comments.length} comment(s)`;
          item.tooltip = thread.comments
            .map((c) => `@${c.author}: ${c.body.trim()}`)
            .join("\n---\n");
          item.iconPath = new vscode.ThemeIcon(
            thread.resolved ? "check" : "comment-unresolved"
          );
          items.push(item);
        }

        return items;
      } catch (err) {
        return [errorTreeItem(err)];
      }
    }

    const rootItems: vscode.TreeItem[] = [];

    if (this.lastReadiness) {
      const readinessChildren: vscode.TreeItem[] = [
        new vscode.TreeItem(
          `Status: ${this.lastReadiness.status} (verify: ${this.lastReadiness.verification.status})`
        ),
        ...this.lastReadiness.reasons.map((r) => {
          const item = new vscode.TreeItem(r);
          item.iconPath = new vscode.ThemeIcon("warning");
          return item;
        }),
        ...this.lastReadiness.branches.map((b) => {
          const item = new vscode.TreeItem(`${b.head_ref} -> ${b.base_ref}`);
          item.description = b.status;
          item.iconPath = new vscode.ThemeIcon(
            b.status === "ready" ? "pass" : "warning"
          );
          return item;
        }),
      ];
      rootItems.push(
        new PrSectionTreeItem(
          "Local PR Readiness",
          readinessChildren,
          this.lastReadiness.ready ? "pass" : "warning",
          this.lastReadiness.status
        )
      );
    }

    if (!this.loadedFromForge) {
      const loadItem = new vscode.TreeItem(
        "Load Pull Requests & Stack from Forge",
        vscode.TreeItemCollapsibleState.None
      );
      loadItem.description = "offline by default";
      loadItem.iconPath = new vscode.ThemeIcon("cloud-download");
      loadItem.command = {
        command: "ordinality.prRefresh",
        title: "Refresh Pull Requests & Stack",
      };
      rootItems.push(loadItem);

      const checkItem = new vscode.TreeItem(
        "Run Offline PR Readiness Check",
        vscode.TreeItemCollapsibleState.None
      );
      checkItem.description = "ord pr check";
      checkItem.iconPath = new vscode.ThemeIcon("checklist");
      checkItem.command = {
        command: "ordinality.prCheck",
        title: "Check PR Readiness (Offline)",
      };
      rootItems.push(checkItem);
      return rootItems;
    }

    this.activeAbort?.abort();
    const controller = new AbortController();
    this.activeAbort = controller;

    try {
      const [statusRes, stackRes, listRes] = await Promise.allSettled([
        client.prStatus({ signal: controller.signal }),
        client.prStackStatus({ signal: controller.signal }),
        client.prList({ state: "open", limit: 30, signal: controller.signal }),
      ]);

      if (statusRes.status === "fulfilled") {
        const status = statusRes.value;
        const currentChildren: vscode.TreeItem[] = [];
        if (status.current_branch) {
          currentChildren.push(new PrTreeItem(status.current_branch, repoRoot));
        } else {
          const none = new vscode.TreeItem(
            status.branch
              ? `No open PR for branch '${status.branch}'`
              : "No current branch PR"
          );
          none.iconPath = new vscode.ThemeIcon("dash");
          currentChildren.push(none);
        }
        rootItems.push(
          new PrSectionTreeItem(
            "Current Branch PR",
            currentChildren,
            "git-branch",
            status.repo
          )
        );
      } else {
        rootItems.push(errorTreeItem(statusRes.reason));
      }

      if (stackRes.status === "fulfilled") {
        const stack = stackRes.value;
        if (stack.entries.length > 0) {
          rootItems.push(
            new PrSectionTreeItem(
              `PR Stack (trunk: ${stack.trunk})`,
              stack.entries.map((entry) => stackEntryItem(entry, repoRoot)),
              "layers",
              `${stack.entries.length} branch(es)`
            )
          );
        }
      }

      if (listRes.status === "fulfilled") {
        const requests: PrSummary[] = listRes.value.requests;
        const openChildren =
          requests.length > 0
            ? requests.map((pr) => new PrTreeItem(pr, repoRoot))
            : [new vscode.TreeItem("No open pull requests")];
        rootItems.push(
          new PrSectionTreeItem(
            "Open Pull Requests",
            openChildren,
            "git-pull-request",
            String(requests.length)
          )
        );
      } else if (statusRes.status === "fulfilled") {
        rootItems.push(errorTreeItem(listRes.reason));
      }

      return rootItems;
    } finally {
      if (this.activeAbort === controller) {
        this.activeAbort = undefined;
      }
    }
  }
}
