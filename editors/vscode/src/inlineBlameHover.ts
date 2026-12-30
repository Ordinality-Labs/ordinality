import type * as vscode from "vscode";
import {
  buildCommandUri,
  escapeMarkdown,
  formatInlineCode,
  formatRelativeTime,
} from "./formatting";
import type { BlameLine, ShowData } from "./types";

const HOVER_ALLOWED_COMMANDS: readonly string[] = [
  "ordinality.openRevisionFileDiff",
  "ordinality.inspectRevision",
  "ordinality.blameActiveFile",
  "ordinality.copyChangeId",
];

export function renderInlineBlameHover(
  vscodeApi: typeof vscode,
  lineInfo: BlameLine,
  showData: ShowData | undefined,
  repoRoot: string | undefined,
  relPath: string | undefined
): vscode.Hover {
  const relativeTime = formatRelativeTime(lineInfo.time, lineInfo.timestamp);
  const lines: string[] = [
    `$(git-commit) **Ordinality Blame** (line ${lineInfo.line_number})`,
  ];

  const rawDesc = showData?.description?.trim();
  if (rawDesc) {
    const descLines = rawDesc
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    if (descLines.length > 0) {
      lines.push("", `**${escapeMarkdown(descLines[0])}**`);
      for (const extra of descLines.slice(1)) {
        lines.push(escapeMarkdown(extra));
      }
    }
  }

  lines.push(
    "",
    `- **Change ID:** ${formatInlineCode(lineInfo.change_id)}`,
    `- **Revision:** ${formatInlineCode(lineInfo.revision)}`,
    `- **Signer:** ${escapeMarkdown(lineInfo.signer)}`,
    `- **Timestamp:** ${relativeTime} (${escapeMarkdown(lineInfo.timestamp)})`
  );

  if (showData?.branches && showData.branches.length > 0) {
    const branchList = showData.branches
      .map((b) => `$(git-branch) ${escapeMarkdown(b)}`)
      .join(", ");
    lines.push(`- **Branches:** ${branchList}`);
  }
  if (showData?.tags && showData.tags.length > 0) {
    const tagList = showData.tags
      .map((t) => `$(tag) ${escapeMarkdown(t)}`)
      .join(", ");
    lines.push(`- **Tags:** ${tagList}`);
  }
  if (showData?.agent_run) {
    lines.push(`- **Agent Run:** ${formatInlineCode(showData.agent_run)}`);
  }
  if (showData?.summary) {
    lines.push(
      `- **Diff Summary:** ${showData.summary.files} file(s), +${showData.summary.insertions} -${showData.summary.deletions}`
    );
  }
  if (lineInfo.origin_path) {
    lines.push(`- **Origin Path:** ${formatInlineCode(lineInfo.origin_path)}`);
  }

  const prov = lineInfo.provenance;
  if (prov) {
    lines.push(`- **Signer Kind:** ${formatInlineCode(prov.signer_kind)}`);
    lines.push(`- **Trust Status:** ${formatInlineCode(prov.trust_status)}`);
    if (prov.key_id) {
      const localNote = prov.is_local_device ? " (local device)" : "";
      lines.push(`- **Key ID:** ${formatInlineCode(prov.key_id)}${localNote}`);
    }
    if (prov.label) {
      lines.push(`- **Label:** ${escapeMarkdown(prov.label)}`);
    }
    if (prov.revocation_reason) {
      lines.push(
        `- **Revocation Reason:** ${escapeMarkdown(prov.revocation_reason)}`
      );
    }
    if (prov.run_id) {
      lines.push(`- **Agent Run ID:** ${formatInlineCode(prov.run_id)}`);
    }
    if (prov.workload) {
      lines.push(`- **Workload:** ${formatInlineCode(prov.workload)}`);
    }
    if (prov.delegator) {
      const del = prov.delegator;
      const delParts: string[] = [];
      if (del.label) {
        delParts.push(escapeMarkdown(del.label));
      }
      if (del.key_id) {
        delParts.push(formatInlineCode(del.key_id));
      }
      delParts.push(`(${del.trust_status})`);
      if (del.revocation_reason) {
        delParts.push(`— ${escapeMarkdown(del.revocation_reason)}`);
      }
      lines.push(`- **Delegator:** ${delParts.join(" ")}`);
    }
    if (prov.operation_tag) {
      lines.push(
        `- **Operation Tag:** ${formatInlineCode(prov.operation_tag)}`
      );
    }
  }

  const actions: string[] = [];
  if (repoRoot && relPath) {
    const fromRev =
      showData?.parents && showData.parents.length > 0
        ? showData.parents[0]
        : undefined;
    const fileEntry = showData?.files?.find(
      (f) =>
        f.path === relPath ||
        (lineInfo.origin_path !== undefined && f.path === lineInfo.origin_path)
    );
    const diffArgs: unknown[] = [repoRoot, fromRev, lineInfo.revision, relPath];
    if (fileEntry?.change !== undefined) {
      diffArgs.push(fileEntry.change);
      if (fileEntry.old_path !== undefined) {
        diffArgs.push(fileEntry.old_path);
      }
    }
    actions.push(
      `[$(diff) Show Diff](${buildCommandUri("ordinality.openRevisionFileDiff", diffArgs)})`
    );
  }
  actions.push(
    `[$(history) Inspect Evolution](${buildCommandUri("ordinality.inspectRevision", [lineInfo.revision])})`
  );
  actions.push(
    `[$(file-code) Open Full Blame](${buildCommandUri("ordinality.blameActiveFile")})`
  );
  actions.push(
    `[$(copy) Copy Change ID](${buildCommandUri("ordinality.copyChangeId", [lineInfo.change_id])})`
  );
  lines.push("", "---", actions.join(" · "));

  const content = lines.join("\n");
  const markdown =
    typeof vscodeApi.MarkdownString === "function"
      ? new vscodeApi.MarkdownString(content, true)
      : ({ value: content } as vscode.MarkdownString);
  markdown.supportThemeIcons = true;
  markdown.isTrusted = {
    enabledCommands: [...HOVER_ALLOWED_COMMANDS],
  };
  return typeof vscodeApi.Hover === "function"
    ? new vscodeApi.Hover(markdown)
    : ({ contents: [markdown] } as vscode.Hover);
}
