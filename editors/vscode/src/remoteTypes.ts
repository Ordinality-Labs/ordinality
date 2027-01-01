export interface GitSyncRefUpdate {
  action: string;
  name: string;
}

export interface GitSyncData {
  schema: string;
  changed: boolean;
  imported_commits: number;
  parked_refs: string[];
  exported_commits: number;
  updated_refs: GitSyncRefUpdate[];
}

export interface GitFetchData {
  schema: string;
  prune: boolean;
  all: boolean;
  remote?: string | null;
  refspecs: string[];
  imported_commits: number;
  parked_refs: string[];
}

export interface GitPushData {
  schema: string;
  dry_run: boolean;
  up_to_date: boolean;
  remote: string;
  force_with_lease: boolean;
  refspecs: string[];
  exported_commits: number;
}

export interface PullData {
  schema: string;
  action: string;
  dry_run: boolean;
  remote: string;
  branch?: string | null;
  upstream: string;
  revision?: string | null;
  stack_branches?: string[];
  rebased_count?: number;
  auto_resolved?: string[];
  pruned_branches?: string[];
  skipped_prune_branches?: string[];
}

export interface PrSummary {
  number: number;
  title: string;
  state: string;
  author: string;
  base_ref: string;
  head_ref: string;
  head_oid: string;
  url: string;
}

export interface PrStatusData {
  forge: string;
  repo: string;
  branch?: string | null;
  current_branch?: PrSummary | null;
  created_by_you: PrSummary[];
  review_requested: PrSummary[];
  warnings: string[];
}

export interface PrCheckBuckets {
  summary: string;
  total: number;
  pass: number;
  fail: number;
  pending: number;
  skipping: number;
  cancel: number;
}

export interface PrStackPrInfo {
  number: number;
  title: string;
  state: string;
  draft: boolean;
  base_ref: string;
  head_ref: string;
  url: string;
}

export interface PrStackEntry {
  position: number;
  head_ref: string;
  base_ref: string;
  is_current: boolean;
  pr?: PrStackPrInfo | null;
  checks: PrCheckBuckets;
  review_decision?: string | null;
  unresolved_threads: number;
  ready: boolean;
}

export interface PrStackStatusData {
  forge: string;
  repo: string;
  trunk: string;
  branch?: string | null;
  stack: boolean;
  entries: PrStackEntry[];
}

export interface PrListData {
  forge: string;
  repo: string;
  state: string;
  requests: PrSummary[];
}

export interface PrReviewEntry {
  author: string;
  state: string;
  body: string;
  submitted_at: string;
}

export interface PrTopLevelComment {
  author: string;
  body: string;
  created_at: string;
}

export interface PrInlineComment {
  author: string;
  body: string;
  created_at: string;
}

export interface PrInlineThread {
  path: string;
  line?: number | null;
  resolved: boolean;
  comments: PrInlineComment[];
}

export interface PrViewData {
  forge: string;
  repo: string;
  number: number;
  title: string;
  state: string;
  author: string;
  base_ref: string;
  head_ref: string;
  head_oid: string;
  url: string;
  body: string;
  draft: boolean;
  diff?: string | null;
  review_decision?: string | null;
  reviews?: PrReviewEntry[];
  comments?: PrTopLevelComment[];
  threads?: PrInlineThread[];
}

export interface PrCheckItem {
  name: string;
  state: string;
  bucket: string;
  url: string;
}

export interface PrChecksData {
  forge: string;
  repo: string;
  number: number;
  checks: PrCheckItem[];
}

export interface PrCommentsData {
  forge: string;
  repo: string;
  number: number;
  unresolved_only: boolean;
  review_decision?: string | null;
  reviews: PrReviewEntry[];
  comments: PrTopLevelComment[];
  threads: PrInlineThread[];
}

export interface PrReadinessVerification {
  status: string;
  operations: number;
  signers: number;
  objects: number;
  error?: string | null;
}

export interface PrReadinessBranch {
  head_ref: string;
  base_ref: string;
  status: string;
  reasons: string[];
  branch_conflicts: string[];
}

export interface PrReadinessData {
  status: string;
  ready: boolean;
  stack: boolean;
  advisory_note: string;
  verification: PrReadinessVerification;
  warnings: string[];
  working_copy_conflicts: string[];
  reasons: string[];
  branches: PrReadinessBranch[];
}

export interface PrCreateOutcome {
  action: string;
  number: number;
  head_ref: string;
  base_ref: string;
  title: string;
  url: string;
  draft: boolean;
  proof_digest?: string | null;
  command?: string[];
}

export interface PrCreateData {
  forge: string;
  repo: string;
  dry_run: boolean;
  stack: boolean;
  pushed_branches: string[];
  requests: PrCreateOutcome[];
}

export interface PrSyncStackBranch {
  head_ref: string;
  base_ref: string;
}

export interface PrSyncRetarget {
  number: number;
  head_ref: string;
  base_ref: string;
}

export interface PrSyncRefresh {
  number: number;
  head_ref: string;
  base_ref: string;
  stack_updated: boolean;
  proof_digest?: string | null;
}

export interface PrSyncData {
  forge: string;
  repo: string;
  remote: string;
  trunk: string;
  dry_run: boolean;
  push?: boolean;
  stack_branches?: PrSyncStackBranch[];
  pruned_branches: string[];
  rebased_branches: string[];
  pushed_branches: string[];
  retargeted: PrSyncRetarget[];
  refreshed_descriptions: PrSyncRefresh[];
  conflicts?: string[];
  auto_resolved?: string[];
  warnings?: string[];
}

export interface PrCheckoutData {
  forge: string;
  repo: string;
  number: number;
  dry_run: boolean;
  colocated_synced: boolean;
  warnings: string[];
  command?: string[];
}

export interface PrReadyData {
  forge: string;
  repo: string;
  number: number;
  draft: boolean;
  dry_run: boolean;
  command?: string[];
}

export interface InitData {
  schema: string;
  root: string;
  op_id: string;
  colocated: boolean;
  git_colocation: string;
  signing_profile: string;
  hash: string;
  device_key_id: string;
  tracked_files: number;
}

export interface CloneData {
  schema: string;
  url: string;
  root: string;
  branch?: string | null;
  depth?: number | null;
  filter?: string | null;
  sparse: boolean;
  single_branch: boolean;
  recursive: boolean;
  colocated: boolean;
}
