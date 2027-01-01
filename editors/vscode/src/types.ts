export const ENVELOPE_SCHEMA = "ordinality.cli.v1";

export interface EnvelopeError {
  kind: string;
  message: string;
  hint?: string;
}

export interface CliEnvelope<T> {
  schema: string;
  command: string;
  ok: boolean;
  data?: T;
  error?: EnvelopeError;
}

export interface StatusChange {
  path: string;
  kind: string;
  line_endings?: string;
}

export interface StatusConflict {
  path: string;
  kind: string;
  origin?: string | null;
  current?: string;
  base?: string;
  other?: string;
}

export interface StatusGitHead {
  state: string;
  branch?: string | null;
  oid_prefix?: string | null;
}

export interface StatusGit {
  status: string;
  reason?: string;
  message?: string;
  head?: StatusGitHead;
  pending_index?: boolean;
  operation?: string | null;
}

export interface StatusData {
  working_copy: string;
  working_copy_prefix: string;
  parent?: string | null;
  parent_prefix?: string | null;
  changes: StatusChange[];
  conflicts: StatusConflict[];
  git?: StatusGit | null;
  warnings: string[];
}

export interface LogRevision {
  change_id: string;
  revision: string;
  parents: string[];
  effective_parents: string[];
  time: number;
  timestamp: string;
  signer: string;
  agent_run?: string | null;
  description: string;
  working_copy: boolean;
  has_conflict: boolean;
  branches: string[];
  remotes: string[];
  tags: string[];
}

export interface LogData {
  schema: string;
  mode: string;
  revisions: LogRevision[];
}

export type BlameSignerKind = "human" | "agent" | "working_copy" | "unknown";

export type BlameTrustStatus = "trusted" | "untrusted" | "revoked" | "unsaved";

export interface BlameDelegator {
  key_id: string | null;
  key_id_prefix: string | null;
  label: string | null;
  trusted: boolean;
  revoked: boolean;
  revocation_reason: string | null;
  trust_status: "trusted" | "untrusted" | "revoked";
}

export interface BlameProvenance {
  signer_kind: BlameSignerKind;
  key_id: string | null;
  key_id_prefix: string | null;
  is_local_device: boolean;
  label: string | null;
  trusted: boolean;
  revoked: boolean;
  revocation_reason: string | null;
  trust_status: BlameTrustStatus;
  operation_tag: string | null;
  run_id: string | null;
  run_id_prefix: string | null;
  workload: string | null;
  delegator: BlameDelegator | null;
}

export interface BlameLine {
  line_number: number;
  change_id: string;
  revision: string;
  time: number;
  timestamp: string;
  signer: string;
  provenance?: BlameProvenance;
  origin_path?: string;
  content: string;
}

export interface BlameData {
  revision: string;
  path: string;
  lines: BlameLine[];
}

export interface EvologEntry {
  change_id: string;
  revision: string;
  time: number;
  timestamp: string;
  signer: string;
  op_id?: string | null;
  op_type?: string | null;
  tags: string[];
  description: string;
  predecessors: string[];
  is_working_copy: boolean;
}

export interface EvologData {
  revision: string;
  entries: EvologEntry[];
}

export interface ResolveSideSummary {
  role: string;
  label: string;
  kind: string;
  detail?: string | null;
}

export interface ResolveHunkInfo {
  index: number;
  kind: string;
  start_line: number;
  end_line: number;
  available_sides: string[];
}

export interface ResolveConflict {
  path: string;
  kind: string;
  origin?: string | null;
  modified?: boolean;
  modified_on_disk?: boolean;
  multi_sided?: boolean;
  hunk_count?: number | null;
  hunks?: ResolveHunkInfo[];
  sides?: ResolveSideSummary[];
  current?: string | null;
  base?: string | null;
  other?: string | null;
}

export interface ResolveListData {
  schema: string;
  mode: string;
  revision: string;
  is_working_copy: boolean;
  conflicts: ResolveConflict[];
}

export interface ResolveExtractData {
  schema: string;
  mode: string;
  revision: string;
  is_working_copy: boolean;
  path: string;
  side: string;
  destination: string;
  kind: string;
}

export interface ResolveActionDetail {
  path: string;
  action: string;
  hunk?: number | null;
}

export type ResolveAppliedEntry = ResolveActionDetail;

export interface ResolveReplayConflict {
  revision: string;
  paths: string[];
}

export interface CheckoutSummary {
  written: number;
  removed: number;
  rescued: number;
  unmaterialized: number;
  pending: number;
}

export interface DryRunWcChange {
  action: string;
  path: string;
}

export interface DryRunWcSummary {
  total: number;
  revert: number;
  remove: number;
  restore: number;
}

export interface ResolveApplyData {
  schema: string;
  mode: string;
  dry_run: boolean;
  revision: string;
  is_working_copy: boolean;
  op_id?: string | null;
  resolved_revision: string;
  created_revisions: string[];
  hunk?: number | null;
  remaining_hunks?: number | null;
  conflict_open?: boolean;
  ready_to_mark_resolved?: boolean;
  resolved: ResolveAppliedEntry[];
  replayed_descendants?: number;
  replay_conflicts?: ResolveReplayConflict[];
  checkout?: CheckoutSummary | null;
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
}

export interface AgentRunSummary {
  run_id: string;
  workload?: string | null;
  status: string;
  started_at: string;
  ended_at?: string | null;
  operations: number;
  undone: boolean;
  duration_secs?: number | null;
  description?: string | null;
  exit_code?: number | null;
}

export interface AgentListData {
  runs: AgentRunSummary[];
}

export interface UndoFilePlan {
  path: string;
  action: string;
}

export interface UndoPlanData {
  schema: string;
  mode: string;
  dry_run: boolean;
  noop: boolean;
  op_id?: string | null;
  run_id?: string | null;
  working_copy?: string | null;
  plans: UndoFilePlan[];
}

export interface VerifiedSigner {
  key_id: string;
  kind: string;
  label?: string | null;
  trusted: boolean;
  run?: string | null;
}

export interface VerifyData {
  operations: number;
  signers: VerifiedSigner[];
  objects: number;
  unknown_kind_objects: number;
  warnings: string[];
}

export interface ProofShowData {
  diagnostic_only: boolean;
  schema?: string | null;
  ids?: {
    bundle_id?: string | null;
    proof_digest?: string | null;
    change_id?: string | null;
  };
}

export interface SaveSummary {
  added: number;
  modified: number;
  deleted: number;
}

export interface SaveData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  change_id: string;
  revision?: string | null;
  working_copy: string;
  description: string;
  summary: SaveSummary;
  added: string[];
  modified: string[];
  deleted: string[];
  proof_path?: string | null;
}

export interface RevisionConflict {
  revision?: string | null;
  is_working_copy?: boolean;
  paths: string[];
}

export interface DescribeData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  change_prefix: string;
  revision_prefix: string;
  description: string;
  replayed_descendants: number;
  conflicts: RevisionConflict[];
}

export interface BranchHead {
  state: string;
  branch?: string | null;
}

export interface BranchInfo {
  name: string;
  revision: string;
  change_id: string;
  active: boolean;
}

export interface BranchListData {
  head: BranchHead;
  branches: BranchInfo[];
}

export interface BranchCreateData {
  name: string;
  revision: string;
  change_id: string;
  created: boolean;
  previous_revision?: string | null;
  op_id?: string | null;
}

export interface BranchDeleteData {
  name: string;
  previous_revision: string;
  detached_head: boolean;
  op_id?: string | null;
}

export interface SwitchData {
  dry_run: boolean;
  head: BranchHead;
  created_branch: boolean;
  revision: string;
  change_id: string;
  op_id?: string | null;
  updated?: number;
  removed?: number;
  paths?: DryRunWcChange[];
  carried_edits: boolean;
  orphaned_change_id?: string | null;
  orphaned_revision?: string | null;
  conflicts: string[];
}

export interface SquashData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  source_change_prefix: string;
  dest_change_prefix: string;
  dest_revision_prefix: string;
  conflicts: RevisionConflict[];
}

export interface RebaseData {
  schema: string;
  dry_run: boolean;
  noop: boolean;
  op_id?: string | null;
  rebased_count: number;
  working_copy?: string | null;
  created_revisions?: string[];
  conflicts: RevisionConflict[];
  auto_resolved?: string[];
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
}

export interface RestoreData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  from: string;
  working_copy?: string | null;
  paths: string[];
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
  checkout?: CheckoutSummary;
}

export interface UndoOpData {
  schema: string;
  mode: string;
  dry_run: boolean;
  op_id?: string | null;
  target_op_id?: string | null;
  target_op_type: string;
  working_copy?: string | null;
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
  checkout?: CheckoutSummary;
}

export interface RedoData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  target_op_id: string;
  target_op_type: string;
  working_copy?: string | null;
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
  checkout?: CheckoutSummary;
}

export interface StashEntry {
  index?: number;
  name: string;
  label?: string;
  op_id?: string;
  revision?: string;
  change_id?: string;
  message: string;
  time: number;
  legacy: boolean;
}

export interface StashListData {
  stashes: StashEntry[];
}

export interface StashPushData {
  op_id?: string;
  revision?: string;
  change_id?: string;
  dry_run: boolean;
  name?: string;
  message?: string;
}

export interface StashApplyData {
  label: string;
  dry_run: boolean;
  dropped: boolean;
  conflicts: string[];
  name?: string;
}

export interface StashDropData {
  label: string;
  dry_run: boolean;
  dropped: boolean;
  name?: string;
}

export type AbandonConflict = RevisionConflict;

export interface AbandonData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  abandoned_count: number;
  replayed_descendants: number;
  conflicts: AbandonConflict[];
}

export interface ShowFileEntry {
  path: string;
  change: string;
  before_kind?: string | null;
  after_kind?: string | null;
  binary: boolean;
  insertions?: number | null;
  deletions?: number | null;
  old_path?: string;
  similarity?: number;
  patch?: string | null;
}

export interface ShowSummary {
  files: number;
  insertions: number;
  deletions: number;
}

export interface ShowData {
  change_id: string;
  revision: string;
  parents: string[];
  time: string;
  time_ms: number;
  signer: string;
  signer_key_id?: string | null;
  agent_run?: string | null;
  tag?: string | null;
  branches: string[];
  tags: string[];
  description: string;
  from?: string | null;
  to: string;
  files: ShowFileEntry[];
  summary: ShowSummary;
}

export interface DiffData {
  from?: string | null;
  to: string;
  to_tree?: string;
  files: ShowFileEntry[];
  summary: ShowSummary;
}

export interface OpGitSync {
  commits: number;
  refs_since_previous_sync: string[];
}

export interface OpEntry {
  op_id: string;
  position: number;
  time: number;
  timestamp: string;
  op_type: string;
  signer: string;
  signer_key_id: string;
  agent_run?: string | null;
  workload?: string | null;
  input_view?: string | null;
  output_view: string;
  second_input?: string | null;
  created: string[];
  undone: boolean;
  git_sync?: OpGitSync | null;
}

export interface OpLogData {
  operations: OpEntry[];
}

export interface OpCreatedRevision {
  change_id: string;
  revision: string;
  description: string;
}

export interface OpWorkingCopyDelta {
  before?: string | null;
  after: string;
  changed: boolean;
}

export interface BranchDelta {
  name: string;
  status: string;
  before?: string | null;
  after?: string | null;
}

export interface OpFileDiff {
  status: string;
  path: string;
  insertions?: number | null;
  deletions?: number | null;
  binary: boolean;
  patch?: string | null;
}

export interface OpShowData extends OpEntry {
  created_revisions: OpCreatedRevision[];
  working_copy: OpWorkingCopyDelta;
  branches: BranchDelta[];
  stat?: OpFileDiff[];
}

export interface OpRestoreData {
  dry_run: boolean;
  op_id?: string | null;
  target_op_id: string;
  target_op_type: string;
  working_copy: string;
  working_copy_changes: DryRunWcChange[];
  working_copy_summary: DryRunWcSummary;
  checkout?: CheckoutSummary;
  branches: BranchDelta[];
}

export type {
  GitFetchData,
  GitPushData,
  GitSyncData,
  GitSyncRefUpdate,
  PrCheckBuckets,
  PrCheckItem,
  PrCheckoutData,
  PrChecksData,
  PrCommentsData,
  PrCreateData,
  PrCreateOutcome,
  PrInlineComment,
  PrInlineThread,
  PrListData,
  PrReadinessBranch,
  PrReadinessData,
  PrReadinessVerification,
  PrReadyData,
  PrReviewEntry,
  PrStackEntry,
  PrStackPrInfo,
  PrStackStatusData,
  PrStatusData,
  PrSummary,
  PrSyncData,
  PrSyncRefresh,
  PrSyncRetarget,
  PrSyncStackBranch,
  PrTopLevelComment,
  PrViewData,
  PullData,
  CloneData,
  InitData,
} from "./remoteTypes";
import type { PullData } from "./remoteTypes";

export type GitPullData = PullData;

export interface GitColocateData {
  schema: string;
  already_colocated: boolean;
  colocated: boolean;
}

export interface MergeData {
  schema: string;
  dry_run: boolean;
  up_to_date: boolean;
  op_id?: string | null;
  working_copy?: string | null;
  summary?: string | null;
  created_revisions?: string[];
  conflicts: RevisionConflict[];
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
}

export interface SplitData {
  schema: string;
  dry_run: boolean;
  op_id?: string | null;
  target_change_prefix: string;
  first_change_prefix: string;
  first_revision_prefix: string;
  second_change_prefix: string;
  second_revision_prefix: string;
  conflicts: RevisionConflict[];
}

export interface RevertData {
  schema: string;
  dry_run: boolean;
  no_commit: boolean;
  op_id?: string | null;
  working_copy?: string | null;
  advanced_branch?: string | null;
  created_revisions?: string[];
  summary: string[];
  conflicts: RevisionConflict[];
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
}

export interface CleanCandidate {
  path: string;
  kind: string;
  reason: string;
  bytes: number;
}

export interface CleanData {
  dry_run: boolean;
  removed: number;
  paths: CleanCandidate[];
}

export interface AgentReviewFile {
  path: string;
  kind: string;
  hunks: number;
  summary?: string | null;
}

export interface AgentReviewDryRunData {
  dry_run: boolean;
  run_id: string;
  start_op: string;
  noop: boolean;
  file_count: number;
  change_count: number;
  files: AgentReviewFile[];
}

export interface AgentCheckpointEntry {
  name: string;
  message?: string | null;
  created_at: string;
  op_id: string;
  view_id: string;
}

export interface AgentCheckpointCreateData extends AgentCheckpointEntry {
  run_id: string;
  snapshot_recorded: boolean;
}

export interface AgentCheckpointListData {
  run_id: string;
  checkpoints: AgentCheckpointEntry[];
}

export interface AgentRollbackData {
  dry_run: boolean;
  run_id: string;
  to_start: boolean;
  checkpoint?: string | null;
  op_id?: string | null;
  target_op_id: string;
  view_id: string;
  working_copy_changes?: DryRunWcChange[];
  working_copy_summary?: DryRunWcSummary;
  checkout?: CheckoutSummary;
}
