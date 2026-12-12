import type { AlertStatus, Severity } from "../lib/types";
import { Badge } from "./ui";

const SEVERITY_TONE: Record<Severity, "slate" | "sky" | "amber" | "red"> = {
  low: "slate",
  medium: "sky",
  high: "amber",
  critical: "red",
};

/** Severity is always shown as text, never by colour alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return <Badge tone={SEVERITY_TONE[severity]}>{severity}</Badge>;
}

const STATUS_TONE: Record<AlertStatus, "slate" | "sky" | "green" | "amber"> = {
  new: "sky",
  acknowledged: "amber",
  resolved: "green",
  suppressed: "slate",
};

export function StatusBadge({ status }: { status: AlertStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{status}</Badge>;
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const RESOLUTIONS = [
  { id: "true_positive", label: "True positive (real issue, handled)" },
  { id: "false_positive", label: "False positive (rule fired wrongly)" },
  { id: "benign", label: "Benign (real activity, expected)" },
  { id: "duplicate", label: "Duplicate of another alert" },
] as const;
