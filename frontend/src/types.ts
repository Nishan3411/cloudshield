export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type Role = 'viewer' | 'analyst' | 'admin'
export type Counts = Partial<Record<Severity, number>>

export interface Me { username: string; role: Role; version: string; demo: boolean; demo_label: string | null; live: boolean; policies: number }

export interface FieldChange { path: string; before?: unknown; after?: unknown }
export interface DriftFinding { event: 'opened' | 'reopened' | 'resolved'; reason: string | null; id: string; policy: string; severity: Severity; uid: string; name: string; type: string; title: string }
export interface DriftResource { account: number; uid: string; change: 'created' | 'modified' | 'deleted'; name: string; type: string; provider: string; fields: FieldChange[] }
export interface ScanRef { id: number; score: number | null; started_at: string }
export interface Drift { scan: ScanRef; previous: ScanRef | null; resources: DriftResource[]; findings: DriftFinding[] }

export interface AccountReport { account: number; name: string; provider: string; mode: string; status: string; resources: number; errors: { call: string; code: string; message: string }[]; error_count: number }
export interface Scan {
  id: number; started_at: string; finished_at: string | null; duration_ms: number | null; status: string; started_by: string; demo_timeline: boolean; score: number | null
  resources: number | null; open: Counts | null; attack_paths: number | null; error: string | null
  finding_changes: { opened: number; reopened: number; resolved: number } | null; resource_changes: { created: number; modified: number; deleted: number } | null
}
export interface ScanDetail { id: number; status: string; score: number | null; started_at: string; summary: { pass_rate?: number; worst_path?: number; coverage?: number | null; resources?: number; accounts?: AccountReport[]; counts?: Record<string, number>; error?: string } }

export interface Finding {
  id: string; account: number; uid: string; policy: string; severity: Severity; status: 'open' | 'suppressed' | 'resolved'; opened_at: string; resolved_at: string | null; reopened: number
  name: string; type: string; provider: string; region: string; account_id: string; title: string; category: string
  exception?: { id: number; reason: string; expires_at: string; created_by: string }
}
export interface PolicyInfo { id: string; title: string; provider: string; resource: string; severity: Severity; category: string; rationale: string; remediation: { summary: string; cli?: string; terraform?: string }; frameworks: Record<string, string[]> }
export interface PolicyResult extends PolicyInfo { passed: number; failed: number; suppressed: number; unknown: number; not_applicable: number; status: 'fail' | 'accepted' | 'unknown' | 'pass' | 'no_resources' }
export interface Step { src: string; src_label: string; dst: string; dst_label: string; dst_kind: string; kind: string; likelihood: number; attrs: Record<string, unknown> }
export interface AttackPath { id: string; score: number; level: Severity; entry: string; target: string; target_label: string; sensitivity: number; sensitivity_reason: string; nodes: string[]; steps: Step[] }
export interface ChokePoint { src: string; src_label: string; dst: string; dst_label: string; kind: string; paths: number; score: number }
export interface FindingDetail extends Finding { evidence: { path: string; expected: string; actual: unknown }[]; policy_detail: PolicyInfo | null; events: { scan: number; at: string; event: string; reason: string | null }[]; mode: string; attack_paths: AttackPath[]; can_simulate_fix: boolean }

export interface TrendPoint { scan: number; at: string; score: number | null; demo_timeline: boolean; open: Counts }
export interface Overview {
  scan: ScanDetail | null; trend: TrendPoint[]; open: Counts; suppressed: number; categories: Record<string, Counts>; providers: { provider: string; resources: number }[]
  top_findings: Finding[]; attack_paths: AttackPath[]; choke_points: ChokePoint[]; drift: Drift | null; exceptions_expiring: { id: number; policy: string; expires_at: string; resource_pattern: string }[]
}

export interface ResourceRow { account: number; uid: string; provider: string; type: string; name: string; account_id: string; region: string; tags: Record<string, string>; first_scan: number; last_scan: number; deleted_scan: number | null; open_findings: number; versions: number }
export interface ResourceDetail extends ResourceRow {
  config: Record<string, unknown>; derived: Record<string, unknown>; sensitivity?: { level: number; reason: string }
  checks: { policy: string; title: string; severity: Severity; outcome: string }[]; history: { scan: number; at: string; change: string; fields: FieldChange[] }[]; findings: Finding[]
}

export interface StorageRow {
  account: number; uid: string; name: string; provider: string; region: string; tags: Record<string, string>; sensitivity: number; sensitivity_reason: string
  exposure: { public?: unknown; public_read?: boolean; public_list?: boolean; public_write?: boolean; via?: string[]; blocked_grants?: string[]; containers?: string[]; roles?: string[] }
  encryption: string | null; versioning: boolean | null; logging: boolean | null; tls_only: unknown; guard: boolean | null
}

export interface EscalationStep { src: string; dst: string; technique: string; title: string; via: string; conditional: boolean }
export interface Iam {
  principals: { arn: string; name: string; kind: string; account: number; mfa: boolean | null; console: boolean | null; groups: string[]; boundary: string | null }[]
  resources: { uid: string; name: string; type: string }[]
  access: { principal: string; resource: string; access: Record<string, string>; public: string[]; notes: string[] }[]
  escalation: { principal: string; target: string; hops: number; conditional: boolean; steps: EscalationStep[] }[]
  admins: string[]; incomplete: string[]
}

export interface GraphNode { id: string; kind: string; label: string; layer: string; attrs: Record<string, unknown>; worst: Severity | null; account?: number }
export interface GraphEdge { src: string; dst: string; kind: string; likelihood: number; attrs: Record<string, unknown> }
export interface Graph { total: number; nodes: GraphNode[]; edges: GraphEdge[] }

export interface IacFinding { policy: string; title: string; severity: Severity; resource: string; location: { file: string; line: number; end_line: number }; evidence: string[]; rationale: string; remediation: Record<string, string>; suppressed: boolean; suppression_reason?: string; note?: string }
export interface IacReport { summary: { files: number; resources: number; checks: number; passed: number; failed: Record<Severity, number>; suppressed: number; undetermined: number }; findings: IacFinding[]; undetermined: { policy: string; resource: string }[]; resource_types_not_covered: Record<string, number>; warnings: string[] }

export interface ExceptionRow { id: number; policy: string; title: string; resource_pattern: string; reason: string; created_by: string; created_at: string; expires_at: string; status: 'active' | 'expired' | 'revoked' }
export interface Account { id: number; provider: string; name: string; mode: string; options: Record<string, unknown>; created_at: string; resources: number }
export interface User { id: number; username: string; role: Role; disabled: number; created_at: string }

export interface PlanState { score: number | null; pass_rate: number; worst_path: number; open: Counts; attack_paths: number; findings: number }
export interface Suggestion { finding: string; policy: string; title: string; name: string; severity: Severity; gain: number; paths: number }
export interface Preview { before: PlanState; after: PlanState; resolved: string[]; opened: string[]; paths_broken: AttackPath[]; paths_left: AttackPath[]; next: Suggestion[] }
export interface Fix { uid: string; policy: string; at: string; account: number; name: string; type: string; provider: string; title: string; finding: string; scanned: boolean }
export interface PlanInfo { available: Finding[]; in_place: Fix[] }
export type Rule = { all: Rule[] } | { any: Rule[] } | { not: Rule } | ({ path: string } & Record<string, unknown>)
export interface PolicyDetail extends PolicyInfo { check: Rule; when: Rule | null; examples: { pass: unknown; fail: unknown }; resources: { account: number; uid: string; name: string; region: string; outcome: 'pass' | 'fail' | 'unknown' | 'not_applicable' | 'suppressed'; finding: string | null }[] }
export interface Technique { id: string; title: string; actions: string[] }
