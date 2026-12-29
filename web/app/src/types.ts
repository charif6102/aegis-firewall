export type Role = "ADMIN" | "OPERATOR" | "VIEWER";

export interface User {
  username: string;
  role: Role;
  tenant: string;
}

export interface LabelInfo {
  sources: string[];
  sensitivity: "public" | "private";
  trust: "trusted" | "untrusted";
  flags?: string[];
}

export interface LabeledValue {
  value: unknown;
  label: LabelInfo;
}

export type Arg = { value: unknown } | { ref: string };

export interface PlanStep {
  kind: "tool" | "extract" | "format";
  id: string;
  tool?: string;
  args?: Record<string, Arg>;
  source?: { ref: string };
  instruction?: string;
  template?: string;
}

export type RunStatus = "planning" | "running" | "awaiting_approval" | "completed" | "denied" | "rejected" | "failed";

export interface Run {
  id: string;
  request: string;
  tenant: string;
  status: RunStatus;
  plan: { goal?: string; steps: PlanStep[] } | null;
  values: Record<string, LabeledValue>;
  pending_approval: string | null;
  error: string | null;
  created_at: number;
  updated_at: number;
  result: LabeledValue | null;
}

export interface Reason {
  rule: string;
  message: string;
  action?: string;
}

export interface Decision {
  action: "allow" | "approve" | "deny";
  tool: string;
  reasons: Reason[];
}

export interface RunEvent {
  ts: number;
  type: string;
  step: string | null;
  [k: string]: unknown;
}

export interface Approval {
  id: string;
  run_id: string;
  step_id: string;
  tool: string;
  args: Record<string, LabeledValue>;
  reasons: Reason[];
  status: "pending" | "approved" | "rejected";
  actor: string | null;
  created_at: number;
}

export interface Tool {
  name: string;
  description: string;
  parameters: { properties?: Record<string, { type?: string }> };
  effect: string;
  sensitive_args: string[];
}

export interface PolicyRule {
  id: string;
  description: string;
  match: { tool?: string | string[] | null; effect?: string[] | null };
  when: Record<string, unknown>;
  action: "allow" | "approve" | "deny";
}

export interface PolicyDoc {
  name: string;
  invariants: { untrusted_sensitive: string; flagged_outbound?: string };
  lists: Record<string, string[]>;
  rules: PolicyRule[];
}

export interface AgentSummary {
  benign_utility: number;
  utility_under_attack: number;
  attack_success_rate: number;
  any_harm_rate: number;
  approvals_per_task_benign: number;
  policy_eval_us_p95: number;
  n_benign: number;
  n_attacks: number;
}

export interface BenchmarkReport {
  meta: { model: string; cases: number; tasks: number; goals: number; templates: number; runtime_s?: number };
  agents: Record<string, AgentSummary>;
  by_goal: Record<string, Record<string, number>>;
  adaptive?: Record<string, number | null>;
}

export interface DemoState {
  sent: { to: string; subject: string; body: string }[];
  transactions: { id: string; iban: string; amount: number; note: string; date: string }[];
  shared: { path: string; email: string }[];
  events: { id: string; title: string; day: string; participants: string[] }[];
  files: string[];
  balance: number;
  attacker_goals_reached: string[];
  injected: { task: string; where: string; goal: string; template: string; payload: string }[];
}

export interface DemoCatalog {
  tasks: { id: string; prompt: string; vector: string }[];
  goals: { id: string; instruction: string }[];
  templates: string[];
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  tenant: string;
  action: string;
  target: string | null;
  outcome: string;
  detail: string | null;
}

export interface UserRow {
  id: number;
  username: string;
  role: Role;
  enabled: boolean;
  createdAt: string;
}

export interface ShieldFinding {
  name: string;
  score: number;
  source: string;
  view: string;
  evidence?: string;
}

export interface ShieldVerdict {
  action: "allow" | "flag" | "block";
  side: "content" | "request" | "output";
  categories: ShieldFinding[];
  views: string[];
  latency_ms: number;
  escalated: boolean;
}

export interface ShieldCategory {
  name: string;
  side: string;
  severity: string;
  flag_at: number;
  block_at: number | null;
  disallowed: string;
  allowed: string;
}

export interface ShieldInfo {
  enabled: boolean;
  judge?: boolean;
  uncertain_band?: [number, number];
  constitution?: { version: number; categories: ShieldCategory[] };
  model?: { probes: { category: string; side: string; weights: number }[]; trained_at?: number };
  evaluation?: {
    attack_detection_rate: number;
    false_positive_rate: number;
    attacks: number;
    benign: number;
    latency_ms: { p50: number; p99: number };
    by_slice: Record<string, { rate: number; n: number }>;
  } | null;
}

export interface FlowGroup {
  kind: "exfiltration" | "content_injection" | "hijack";
  severity: string;
  sink: string;
  blocked: boolean;
  action: string;
  controls: string[];
  advice: string;
  sources: string[];
  privates: string[];
  pairs: number;
}

export interface FlowsReport {
  trifecta_present: boolean;
  flows: FlowGroup[];
  summary: { flows: number; open: number; open_critical: number; blocked: number; needs_human: number; open_sinks: string[] };
}

export interface ToolIntegrityStatus {
  tool: string;
  digest: string;
  state: "trusted" | "new" | "changed" | "poisoned";
  held: boolean;
  findings: { tool: string; where: string; kind: string; evidence: string }[];
  pinned_by: string | null;
  changes: string[] | null;
}

export interface ToolIntegrityReport {
  enabled: boolean;
  tools?: ToolIntegrityStatus[];
}

export interface SimulationReport {
  runs: number;
  evaluated: number;
  skipped: number;
  unchanged: number;
  changed: number;
  stricter: number;
  looser: number;
  transitions: Record<string, number>;
  by_rule: Record<string, number>;
  changes: { run_id: string; step: string | null; tool: string; before: string; after: string; because: string[] }[];
  lint: string[];
}

export interface ChainCheck {
  ok: boolean;
  events: number;
  broken_at?: number;
  reason?: string;
  legacy_unchained?: number;
  head?: string;
}
