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
