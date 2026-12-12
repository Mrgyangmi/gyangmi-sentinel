import {
  Activity,
  Bell,
  Crosshair,
  FileText,
  Globe,
  LayoutDashboard,
  ListTree,
  Monitor,
  Network,
  Search,
  Settings,
  ShieldAlert,
  Siren,
  Users,
  Workflow,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

export interface NavItem {
  path: string;
  label: string;
  icon: LucideIcon;
  /** Permission required to see the page. The backend enforces the same permission. */
  permission?: string;
  /** Phase in which the page becomes functional. Pages with `ready: true` work today. */
  phase: string;
  ready: boolean;
  summary: string;
}

export const NAV_ITEMS: NavItem[] = [
  // No page permission: every signed-in user sees it; the API includes only the sections
  // whose data the user may read.
  { path: "/overview", label: "Security Overview", icon: LayoutDashboard, phase: "04", ready: true,
    summary: "Event totals, alert severities, endpoint status, trends and system health." },
  { path: "/events", label: "Security Events", icon: Activity, phase: "02", ready: true,
    permission: "events:read",
    summary: "Normalized security events from all authorized sources." },
  { path: "/logs", label: "Log Explorer", icon: Search, phase: "02", ready: true,
    permission: "events:read",
    summary: "Search and filter Linux, Windows, firewall, application and database logs." },
  { path: "/rules", label: "Detection Rules", icon: Crosshair, phase: "03", ready: true,
    permission: "rules:read",
    summary: "Versioned detection rules with testing and execution history." },
  { path: "/alerts", label: "Alerts Center", icon: Bell, phase: "03", ready: true,
    permission: "alerts:read",
    summary: "Alert triage: assignment, acknowledgement, grouping, suppression, escalation." },
  { path: "/network", label: "Network Monitoring", icon: Network, phase: "05", ready: false,
    permission: "network:read",
    summary: "Zeek and Suricata telemetry from authorized lab networks." },
  { path: "/endpoints", label: "Endpoint Inventory", icon: Monitor, phase: "05", ready: false,
    permission: "endpoints:read",
    summary: "Enrolled agents, health, versions and endpoint activity." },
  { path: "/incidents", label: "Incident Center", icon: Siren, phase: "06", ready: false,
    permission: "incidents:read",
    summary: "Incidents with timeline, notes, evidence and linked alerts." },
  { path: "/threat-intel", label: "Threat Intelligence", icon: Globe, phase: "06", ready: false,
    permission: "intel:read",
    summary: "Indicators with source, confidence and expiry; feed management." },
  { path: "/mitre", label: "MITRE ATT&CK", icon: ListTree, phase: "07", ready: false,
    permission: "mitre:read",
    summary: "Technique mapping, coverage and detection gap analysis." },
  { path: "/response", label: "Response Workflows", icon: Workflow, phase: "08", ready: false,
    permission: "response:read",
    summary: "Analyst-approved playbooks with execution logs and rollback." },
  { path: "/reports", label: "Reports", icon: FileText, phase: "08", ready: false,
    permission: "reports:read",
    summary: "Daily, weekly, monthly and compliance evidence reports (PDF/CSV)." },
  { path: "/users", label: "User Management", icon: Users, phase: "01", ready: true,
    permission: "users:read",
    summary: "Users, roles, sessions, login history and audit trail." },
  { path: "/settings", label: "System Settings", icon: Settings, phase: "01", ready: true,
    summary: "Your account security: password and multi-factor authentication." },
];

export const LOGIN_ICON = ShieldAlert;

export function visibleNavItems(permissions: string[]): NavItem[] {
  return NAV_ITEMS.filter((item) => !item.permission || permissions.includes(item.permission));
}
