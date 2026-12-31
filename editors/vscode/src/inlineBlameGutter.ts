import type * as vscode from "vscode";
import type { BlameProvenance } from "./types";

export type GutterBucket =
  | "human-trusted"
  | "agent-trusted"
  | "untrusted"
  | "revoked"
  | "working-copy"
  | "unknown";

export interface GutterBadgeSpec {
  readonly letter: string;
  readonly lightFill: string;
  readonly darkFill: string;
  readonly lightText: string;
  readonly darkText: string;
  readonly themeColorId: string;
}

export const GUTTER_SPECS: Record<GutterBucket, GutterBadgeSpec> = {
  "human-trusted": {
    letter: "H",
    lightFill: "#1a7f37",
    darkFill: "#3fb950",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "charts.green",
  },
  "agent-trusted": {
    letter: "A",
    lightFill: "#0969da",
    darkFill: "#58a6ff",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "charts.blue",
  },
  untrusted: {
    letter: "U",
    lightFill: "#9a6700",
    darkFill: "#d29922",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorWarning.foreground",
  },
  revoked: {
    letter: "!",
    lightFill: "#cf222e",
    darkFill: "#f85149",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorError.foreground",
  },
  "working-copy": {
    letter: "W",
    lightFill: "#8250df",
    darkFill: "#bc8cff",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorInfo.foreground",
  },
  unknown: {
    letter: "?",
    lightFill: "#6e7781",
    darkFill: "#8b949e",
    lightText: "#ffffff",
    darkText: "#0d1117",
    themeColorId: "editorCodeLens.foreground",
  },
};

export function makeBadgeSvgUri(
  vscodeApi: typeof vscode,
  letter: string,
  fill: string,
  textColor: string
): vscode.Uri | string {
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">` +
    `<rect x="1" y="1" width="14" height="14" rx="3" fill="${fill}"/>` +
    `<text x="8" y="11.5" text-anchor="middle" font-family="monospace" font-size="10" font-weight="700" fill="${textColor}">${letter}</text>` +
    `</svg>`;
  const dataUri = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  return typeof vscodeApi.Uri?.parse === "function"
    ? vscodeApi.Uri.parse(dataUri)
    : dataUri;
}

export function classifyGutterBucket(
  prov?: BlameProvenance
): GutterBucket | undefined {
  if (!prov) {
    return undefined;
  }
  if (prov.signer_kind === "working_copy" || prov.trust_status === "unsaved") {
    return "working-copy";
  }
  if (prov.revoked || prov.trust_status === "revoked") {
    return "revoked";
  }
  if (prov.signer_kind === "human") {
    return prov.trusted || prov.trust_status === "trusted"
      ? "human-trusted"
      : "untrusted";
  }
  if (prov.signer_kind === "agent") {
    return prov.trusted || prov.trust_status === "trusted"
      ? "agent-trusted"
      : "untrusted";
  }
  return "unknown";
}

export function formatProvenanceTag(prov?: BlameProvenance): string {
  if (!prov) {
    return "";
  }
  if (prov.signer_kind === "working_copy" || prov.trust_status === "unsaved") {
    return " · [working copy · unsaved]";
  }
  if (prov.revoked || prov.trust_status === "revoked") {
    return ` · [${prov.signer_kind} · revoked]`;
  }
  return ` · [${prov.signer_kind} · ${prov.trust_status}]`;
}

export function createGutterDecorationTypes(
  vscodeApi: typeof vscode
): Map<GutterBucket, vscode.TextEditorDecorationType> {
  const types = new Map<GutterBucket, vscode.TextEditorDecorationType>();
  const lane = vscodeApi.OverviewRulerLane?.Left ?? 1;
  for (const bucket of Object.keys(GUTTER_SPECS) as GutterBucket[]) {
    const spec = GUTTER_SPECS[bucket];
    const overviewColor =
      typeof vscodeApi.ThemeColor === "function"
        ? new vscodeApi.ThemeColor(spec.themeColorId)
        : spec.darkFill;
    const gutterType = vscodeApi.window.createTextEditorDecorationType({
      gutterIconSize: "contain",
      overviewRulerColor: overviewColor,
      overviewRulerLane: lane,
      light: {
        gutterIconPath: makeBadgeSvgUri(
          vscodeApi,
          spec.letter,
          spec.lightFill,
          spec.lightText
        ),
      },
      dark: {
        gutterIconPath: makeBadgeSvgUri(
          vscodeApi,
          spec.letter,
          spec.darkFill,
          spec.darkText
        ),
      },
    });
    types.set(bucket, gutterType);
  }
  return types;
}
