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

export interface BlameLine {
  line_number: number;
  change_id: string;
  revision: string;
  time: number;
  timestamp: string;
  signer: string;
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

export interface ResolveConflict {
  path: string;
  kind: string;
  origin?: string | null;
  modified?: boolean;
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
