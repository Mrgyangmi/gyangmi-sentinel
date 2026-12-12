import type { IncidentStatus, IndicatorStatus } from "../lib/types";
import { Badge } from "./ui";

export const INCIDENT_STATUSES: IncidentStatus[] = ["open", "investigating", "contained", "resolved", "closed"];

const INCIDENT_TONE: Record<IncidentStatus, "sky" | "amber" | "slate" | "green" | "red"> = {
  open: "red",
  investigating: "amber",
  contained: "sky",
  resolved: "green",
  closed: "slate",
};

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return <Badge tone={INCIDENT_TONE[status]}>{status}</Badge>;
}

export const CLASSIFICATIONS = [
  "unauthorized_access",
  "brute_force",
  "malware",
  "phishing",
  "data_exfiltration",
  "reconnaissance",
  "denial_of_service",
  "policy_violation",
  "insider_threat",
  "other",
] as const;

export function label(value: string): string {
  return value.replace(/_/g, " ");
}

/** Button text for moving an incident to a status. */
export const TRANSITION_LABELS: Record<IncidentStatus, string> = {
  open: "Reopen",
  investigating: "Start investigating",
  contained: "Mark contained",
  resolved: "Resolve…",
  closed: "Close",
};

/** A resolution summary is required to resolve, and to close an incident that has none. */
export function needsSummary(target: IncidentStatus, current: { resolution_summary: string | null }): boolean {
  return target === "resolved" || (target === "closed" && !current.resolution_summary);
}

const INDICATOR_TONE: Record<IndicatorStatus, "slate" | "green" | "amber"> = {
  unverified: "amber",
  confirmed: "green",
  false_positive: "slate",
};

export function IndicatorStatusBadge({ status }: { status: IndicatorStatus }) {
  return <Badge tone={INDICATOR_TONE[status]}>{label(status)}</Badge>;
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Base64 of an ArrayBuffer, in chunks so large files do not overflow the call stack. */
export function toBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

/** SHA-256 hex computed in the browser; the server recomputes and compares it. */
export async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
