export interface Me {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  mfa_enabled: boolean;
  roles: string[];
  permissions: string[];
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  mfa_enabled: boolean;
  roles: string[];
  last_login_at: string | null;
  locked_until: string | null;
  created_at: string;
}

export interface Role {
  id: string;
  name: string;
  description: string;
  is_system: boolean;
  permissions: string[];
}

export interface Session {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface LoginAttempt {
  id: string;
  user_id: string | null;
  email: string;
  success: boolean;
  failure_reason: string | null;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
}

export interface AuditEntry {
  id: string;
  actor_user_id: string | null;
  action: string;
  target_type: string;
  target_id: string | null;
  details: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface LogSource {
  id: string;
  name: string;
  source_type: string;
  description: string;
  api_key_prefix: string;
  is_active: boolean;
  retention_days: number;
  last_seen_at: string | null;
  events_accepted_total: number;
  created_at: string;
}

export interface LogSourceWithKey extends LogSource {
  api_key: string;
}

export interface IngestionBatch {
  id: string;
  source_id: string;
  received_at: string;
  status: "stored" | "partial" | "rejected";
  received: number;
  accepted: number;
  duplicates: number;
  failed: number;
  first_event_at: string | null;
  last_event_at: string | null;
  processing_ms: number;
  chain_hash: string;
}

export interface IngestionFailure {
  id: string;
  source_id: string | null;
  batch_id: string | null;
  position: number | null;
  reason: string;
  detail: string;
  raw_excerpt: string;
  received_at: string;
}

export interface IntegrityReport {
  source_id: string;
  batches_checked: number;
  valid: boolean;
  first_broken_batch_id: string | null;
  message: string;
}

/** A stored security event document (ECS-aligned). Only commonly used fields are typed. */
export interface SecurityEvent {
  "@timestamp": string;
  message: string;
  event: {
    id: string;
    category?: string[];
    type?: string[];
    action?: string;
    outcome?: string;
    code?: string;
    dataset: string;
    ingested: string;
    dataset_origin: "real" | "synthetic";
  };
  host?: { name?: string; ip?: string; os?: { family?: string } };
  source?: { ip?: string; port?: number };
  destination?: { ip?: string; port?: number };
  user?: { name?: string; target?: { name?: string } };
  process?: { name?: string; pid?: number; command_line?: string };
  observer?: { source_id?: string; source_name?: string };
  log?: { original?: string; original_sha256?: string; level?: string };
  tags?: string[];
  [key: string]: unknown;
}

export interface EventPage {
  items: SecurityEvent[];
  total: number;
  total_is_exact: boolean;
  next_cursor: string | null;
}

export interface EventStats {
  total: number;
  interval: string;
  histogram: { timestamp: string; count: number }[];
  by_category: Record<string, number>;
  by_outcome: Record<string, number>;
  by_dataset: Record<string, number>;
  top_source_ips: Record<string, number>;
  top_users: Record<string, number>;
}

// ------------------------------------------------------------------ Phase 03: detection and alerts

export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "new" | "acknowledged" | "resolved" | "suppressed";

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  rule_type: "match" | "threshold" | "sequence" | "new_value" | "indicator_match";
  severity: Severity;
  risk_score: number;
  definition: Record<string, unknown>;
  is_enabled: boolean;
  current_version: number;
  builtin_key: string | null;
  attack_techniques: string[];
  last_run_at: string | null;
  last_run_status: "success" | "error" | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface RuleVersion {
  version: number;
  name: string;
  description: string;
  severity: Severity;
  risk_score: number;
  definition: Record<string, unknown>;
  change_note: string;
  created_by: string | null;
  created_at: string;
}

export interface RuleExecution {
  id: string;
  rule_version: number;
  started_at: string;
  finished_at: string;
  window_start: string | null;
  window_end: string;
  status: "success" | "error";
  events_scanned: number;
  matches: number;
  alerts_created: number;
  error: string | null;
}

export interface RuleMatch {
  group: Record<string, unknown>;
  count: number;
  first_seen: string;
  last_seen: string;
  event_ids: string[];
  summary: string;
}

export interface RuleTestResult {
  start: string;
  end: string;
  events_scanned: number;
  matches: RuleMatch[];
  truncated: boolean;
}

export interface Alert {
  id: string;
  rule_id: string;
  rule_version: number;
  title: string;
  severity: Severity;
  risk_score: number;
  status: AlertStatus;
  resolution: string | null;
  group_values: Record<string, unknown>;
  match_count: number;
  event_count: number;
  evidence_event_ids: string[];
  first_seen: string;
  last_seen: string;
  assignee_id: string | null;
  suppression_id: string | null;
  acknowledged_at: string | null;
  resolved_at: string | null;
  escalated_at: string | null;
  synthetic: boolean;
  attack_techniques: string[];
  created_at: string;
  updated_at: string;
}

export interface AlertHistoryEntry {
  id: string;
  actor_user_id: string | null;
  kind: string;
  from_status: string | null;
  to_status: string | null;
  comment: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AlertDetail extends Alert {
  rule_name: string;
  rule_description: string;
  rule_type: string;
  assignee_name: string | null;
  history: AlertHistoryEntry[];
  incidents: IncidentRef[];
}

export interface AlertStats {
  by_status: Record<AlertStatus, number>;
  open_by_severity: Record<Severity, number>;
  unassigned_open: number;
  escalated_open: number;
}

export interface Suppression {
  id: string;
  rule_id: string | null;
  conditions: Record<string, string>;
  reason: string;
  expires_at: string | null;
  is_active: boolean;
  created_by: string | null;
  created_at: string;
}

export interface AppNotification {
  id: string;
  kind: string;
  title: string;
  body: string;
  link: string;
  read_at: string | null;
  created_at: string;
}

// ---- Phase 04: Security Overview

export interface OverviewEvents {
  total: number;
  previous_total: number;
  failures: number;
  interval: string;
  histogram: { timestamp: string; count: number }[];
  by_dataset: Record<string, number>;
  top_source_ips: Record<string, number>;
  top_users: Record<string, number>;
  recent: SecurityEvent[];
}

export interface OverviewAlerts {
  open_by_severity: Record<Severity, number>;
  by_status: Record<AlertStatus, number>;
  unassigned_open: number;
  escalated_open: number;
  created: number;
  created_by_severity: Record<Severity, number>;
  histogram: ({ timestamp: string } & Record<Severity, number>)[];
  top_rules: { rule_id: string; name: string; count: number }[];
  mean_seconds_to_acknowledge: number | null;
  mean_seconds_to_resolve: number | null;
  oldest_open_at: string | null;
  recent: { id: string; title: string; severity: Severity; status: AlertStatus; last_seen: string; synthetic: boolean }[];
}

export interface Overview {
  range: "24h" | "7d" | "30d";
  start: string;
  end: string;
  interval: string;
  generated_at: string;
  events: OverviewEvents | null;
  alerts: OverviewAlerts | null;
  rules: {
    total: number;
    enabled: number;
    failing: number;
    never_run: number;
    failing_rules: { rule_id: string; name: string; error: string }[];
  } | null;
  collection: {
    sources_total: number;
    sources_active: number;
    sources_silent: number;
    accepted: number;
    failed: number;
    failure_records: number;
    silent_sources: { source_id: string; name: string; source_type: string; last_seen_at: string | null }[];
  } | null;
  system: { checks: Record<string, string>; worker_last_run_at: string | null };
  endpoints: { total: number; online: number; offline: number; revoked: number } | null;
  network: { events: number; bytes: number; ids_alerts: number; dns_failed: number; top_signatures: Record<string, number> } | null;
  incidents?: IncidentStats | null;
  intel?: { active: number; with_hits: number; unverified: number; feeds: number; feeds_failing: number } | null;
  mitre?: { loaded: boolean; version: string | null; techniques_covered: number; techniques_total: number;
            top_alert_techniques: { id: string; name: string | null; alerts: number }[] } | null;
  response?: { awaiting_approval: number; waiting_manual: number } | null;
  unavailable: string[];
}

export type EndpointState = "online" | "offline" | "revoked";

export interface EndpointMetrics {
  cpu_percent?: number;
  memory_total_bytes?: number;
  memory_used_bytes?: number;
  disk_total_bytes?: number;
  disk_used_bytes?: number;
  uptime_seconds?: number;
  process_count?: number;
  load_1m?: number;
}

export interface Endpoint {
  id: string;
  hostname: string;
  display_name: string | null;
  os_family: string;
  os_name: string | null;
  os_version: string | null;
  kernel_version: string | null;
  architecture: string | null;
  agent_version: string | null;
  ip_addresses: string[];
  last_remote_ip: string | null;
  boot_time: string | null;
  metrics: EndpointMetrics;
  tags: string[];
  state: EndpointState;
  enrolled_at: string;
  last_seen_at: string | null;
  went_offline_at: string | null;
  revoked_at: string | null;
  key_prefix: string;
  log_source_id: string;
  dropped_events: number;
}

export interface EndpointSummary {
  total: number;
  online: number;
  offline: number;
  revoked: number;
}

export interface EnrollmentToken {
  id: string;
  name: string;
  token_prefix: string;
  expires_at: string;
  max_uses: number;
  uses: number;
  revoked_at: string | null;
  created_at: string;
  state: "active" | "used" | "expired" | "revoked";
}

export interface EnrollmentTokenCreated extends EnrollmentToken {
  token: string;
}

export interface AgentLogFile {
  path: string;
  log_type: string;
}

export interface AgentPolicy {
  version: number;
  heartbeat_seconds: number;
  offline_after_seconds: number;
  log_files: AgentLogFile[];
  fim_paths: string[];
  fim_interval_seconds: number;
  process_interval_seconds: number;
  updated_at: string;
}

export interface NetworkOverview {
  range: "1h" | "24h" | "7d" | "30d";
  start: string;
  end: string;
  interval: string;
  events: number;
  bytes: number;
  blocked: number;
  dns_queries: number;
  dns_failed: number;
  ids_alerts: number;
  histogram: { timestamp: string; count: number }[];
  ids_histogram: { timestamp: string; count: number }[];
  by_dataset: Record<string, number>;
  protocols: Record<string, number>;
  transports: Record<string, number>;
  top_talkers_bytes: Record<string, number>;
  top_sources: Record<string, number>;
  top_destinations: Record<string, number>;
  top_ports: Record<string, number>;
  top_domains: Record<string, number>;
  ids_signatures: Record<string, number>;
  ids_by_severity: Record<string, number>;
  tls_server_names: Record<string, number>;
}

// ---- Phase 06: incidents and threat intelligence

export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";

export interface IncidentRef {
  id: string;
  ref: string;
  title: string;
  status: IncidentStatus;
}

export interface Incident {
  id: string;
  ref: string;
  number: number;
  title: string;
  description: string;
  classification: string;
  severity: Severity;
  status: IncidentStatus;
  assignee_id: string | null;
  assignee_name: string | null;
  created_by: string | null;
  opened_at: string;
  contained_at: string | null;
  resolved_at: string | null;
  closed_at: string | null;
  resolution_summary: string | null;
  alert_count: number;
  updated_at: string;
}

export interface Custody {
  action: "collected" | "downloaded" | "verified";
  actor_user_id: string | null;
  actor_name: string | null;
  sha256: string;
  hash_matches: boolean;
  ip_address: string | null;
  created_at: string;
}

export interface Evidence {
  id: string;
  kind: "file" | "event" | "alert";
  name: string;
  description: string;
  content_type: string;
  size: number;
  sha256: string;
  source_ref: string | null;
  collected_by: string | null;
  collected_by_name: string | null;
  collected_at: string;
  custody: Custody[];
}

export interface IncidentDetail extends Incident {
  alerts: { id: string; title: string; severity: Severity; status: AlertStatus; event_count: number; first_seen: string; last_seen: string; synthetic: boolean }[];
  notes: { id: string; author_id: string | null; author_name: string | null; body: string; created_at: string }[];
  evidence: Evidence[];
  techniques: IncidentTechnique[];
  allowed_transitions: IncidentStatus[];
}

export interface TimelineItem {
  at: string;
  kind: string;
  summary: string;
  actor: string | null;
  source: "analyst" | "system" | "event";
}

export interface IncidentStats {
  open: number;
  unassigned_open: number;
  open_by_severity: Record<Severity, number>;
  by_status: Record<IncidentStatus, number>;
  mean_seconds_to_resolve: number | null;
}

export type IndicatorType = "ipv4" | "ipv6" | "domain" | "url" | "sha256" | "sha1" | "md5";
export type IndicatorStatus = "unverified" | "confirmed" | "false_positive";

export interface Indicator {
  id: string;
  type: IndicatorType;
  value: string;
  source_key: string;
  feed_id: string | null;
  source_name: string;
  confidence: number;
  category: string;
  status: IndicatorStatus;
  description: string;
  tags: string[];
  first_seen: string;
  last_seen: string;
  expires_at: string | null;
  hit_count: number;
  last_hit_at: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_note: string | null;
  created_at: string;
}

export interface IntelStats {
  total: number;
  active: number;
  expired: number;
  with_hits: number;
  by_type: Record<string, number>;
  by_status: Record<IndicatorStatus, number>;
  feeds: number;
  feeds_failing: number;
}

export interface ThreatFeed {
  id: string;
  name: string;
  url: string;
  format: "text" | "csv";
  default_type: IndicatorType | null;
  default_confidence: number;
  default_category: string;
  interval_hours: number;
  ttl_days: number;
  is_enabled: boolean;
  last_fetch_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_count: number | null;
  indicator_count: number;
  created_at: string;
}

export type TechniqueConfidence = "suspected" | "likely" | "confirmed";

export interface IncidentTechnique {
  technique_id: string;
  name: string | null;
  url: string | null;
  confidence: TechniqueConfidence;
  note: string;
  mapped_by_name: string | null;
  created_at: string;
}

export interface AttackVersion {
  domain: string;
  version: string;
  source: string;
  stix_sha256: string;
  released_at: string | null;
  tactic_count: number;
  technique_count: number;
  is_current: boolean;
  created_at: string;
}

export interface AttackStatus {
  loaded: boolean;
  current: AttackVersion | null;
  history: AttackVersion[];
  platforms: string[];
  import_command: string;
}

export interface AttackTechnique {
  external_id: string;
  name: string;
  url: string;
  parent_id: string | null;
  is_subtechnique: boolean;
  tactics: string[];
  platforms: string[];
}

export interface AttackTechniqueDetail extends AttackTechnique {
  description: string;
  revoked: boolean;
  revoked_by: string | null;
  deprecated: boolean;
  modified: string | null;
  subtechniques: AttackTechnique[];
  rules: { id: string; name: string; is_enabled: boolean }[];
  alerts_30d: number;
}

export type CoverageState = "covered" | "partial" | "none";

export interface CoverageCell {
  id: string;
  name: string;
  state: CoverageState;
  rules_enabled: number;
  rules_total: number;
  alerts_30d: number;
  subtechniques: number;
  subtechniques_covered: string[];
}

export interface CoverageTactic {
  id: string;
  shortname: string;
  name: string;
  techniques: CoverageCell[];
  covered: number;
  total: number;
}

export interface Coverage {
  version: string;
  platform: string | null;
  tactics: CoverageTactic[];
  techniques_total: number;
  techniques_covered: number;
  note: string;
}

export interface CoverageGap {
  id: string;
  name: string;
  tactic: string;
  subtechniques: number;
  rules_disabled: number;
}

// ------------------------------------------------------------------ Phase 08: response

export type StepAction = "notify" | "add_comment" | "assign" | "create_incident" | "webhook" | "manual_task";

export interface StepDef {
  action: StepAction;
  name: string;
  params: Record<string, unknown>;
  continue_on_error?: boolean;
  require_approval?: boolean;
  /** Computed by the server: true when the step will pause for approval. */
  requires_approval?: boolean;
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  trigger: "manual" | "alert";
  trigger_min_severity: Severity | null;
  trigger_rule_id: string | null;
  steps: StepDef[];
  is_enabled: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface ActionInfo {
  action: StepAction;
  label: string;
  description: string;
  requires_approval: string;
  reversible: boolean;
  params: Record<string, string>;
}

export type ExecutionStatus =
  | "running" | "awaiting_approval" | "waiting_manual" | "completed" | "failed" | "rejected" | "cancelled" | "rolled_back";

export type StepStatus =
  | "pending" | "awaiting_approval" | "manual_pending" | "succeeded" | "failed" | "skipped" | "rejected" | "rolled_back";

export interface Execution {
  id: string;
  playbook_id: string | null;
  playbook_name: string;
  playbook_version: number;
  target_type: "alert" | "incident";
  target_id: string;
  target_label: string;
  mode: "manual" | "automatic";
  status: ExecutionStatus;
  reason: string;
  requested_by: string | null;
  requested_by_name: string | null;
  created_at: string;
  finished_at: string | null;
  waiting_step: string | null;
}

export interface StepRun {
  id: string;
  position: number;
  action: StepAction;
  name: string;
  params: Record<string, unknown>;
  requires_approval: boolean;
  continue_on_error: boolean;
  status: StepStatus;
  decided_by_name: string | null;
  decided_at: string | null;
  decision_reason: string;
  completed_by_name: string | null;
  output: Record<string, unknown>;
  reversible: boolean;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface ExecutionDetail extends Execution {
  steps: StepRun[];
  can_approve: boolean;
}

// ------------------------------------------------------------------ Phase 08: reports

export interface ReportType {
  type: string;
  label: string;
  description: string;
  uses_period: boolean;
  permissions: string[];
  allowed: boolean;
}

export interface Report {
  id: string;
  report_type: string;
  title: string;
  format: "pdf" | "csv";
  period_start: string;
  period_end: string;
  status: "completed" | "failed";
  error: string | null;
  size: number;
  sha256: string;
  row_count: number;
  requested_by: string | null;
  schedule_id: string | null;
  created_at: string;
}

export interface ReportSchedule {
  id: string;
  name: string;
  report_type: string;
  format: "pdf" | "csv";
  frequency: "daily" | "weekly" | "monthly";
  is_enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_error: string | null;
  created_at: string;
}
