import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Plus, X } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { SEVERITIES, SeverityBadge } from "../components/alerts";
import { RuleAttackSection } from "../components/attack";
import { Badge, Button, EmptyState, ErrorState, Field, Modal, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime, formatGroup } from "../lib/format";
import { rangeToIso } from "../lib/timeRange";
import type { TimeRangeId } from "../lib/timeRange";
import type { DetectionRule, RuleExecution, RuleTestResult, RuleVersion, Severity, Suppression } from "../lib/types";

const TYPE_LABEL: Record<DetectionRule["rule_type"], string> = {
  match: "Match",
  threshold: "Threshold",
  sequence: "Sequence",
  new_value: "New value",
  indicator_match: "Threat indicator",
};

const TEMPLATE = {
  type: "threshold",
  selection: { datasets: ["linux_auth"], all: [{ field: "event.outcome", op: "eq", value: "failure" }] },
  group_by: ["source.ip"],
  threshold: 5,
  window_minutes: 5,
};

function TestPanel({ definition }: { definition: unknown }) {
  const [range, setRange] = useState<TimeRangeId>("24h");
  const test = useMutation({
    mutationFn: () => {
      const { start, end } = rangeToIso(range);
      return apiRequest<RuleTestResult>("/rules/test", { method: "POST", body: { definition, start, end } });
    },
  });
  return (
    <div className="space-y-3 rounded-md border border-slate-800 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <select className={`${inputClass} w-44`} aria-label="Test range" value={range} onChange={(e) => setRange(e.target.value as TimeRangeId)}>
          <option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
        </select>
        <Button variant="secondary" onClick={() => test.mutate()} loading={test.isPending}><FlaskConical className="h-4 w-4" /> Test on past events</Button>
        <span className="text-xs text-slate-500">Dry run: no alerts are created.</span>
      </div>
      {test.error && <ErrorState message={errorMessage(test.error)} />}
      {test.data && (
        <div className="text-sm">
          <p className="mb-2 text-slate-400">
            {test.data.events_scanned} events scanned · {test.data.matches.length} match{test.data.matches.length === 1 ? "" : "es"}
            {test.data.truncated && " (truncated)"}
          </p>
          <ul className="space-y-1">
            {test.data.matches.map((m, i) => (
              <li key={i} className="rounded bg-slate-950 p-2 text-xs">
                <span className="font-mono text-sky-300">{formatGroup(m.group)}</span>
                <span className="text-slate-400"> — {m.summary}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function RuleEditor({ rule, onClose }: { rule: DetectionRule | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({
    name: rule?.name ?? "",
    description: rule?.description ?? "",
    severity: (rule?.severity ?? "medium") as Severity,
    risk_score: rule?.risk_score ?? 50,
    change_note: "",
  });
  const [text, setText] = useState(JSON.stringify(rule?.definition ?? TEMPLATE, null, 2));
  const [parseError, setParseError] = useState<string | null>(null);
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }

  const save = useMutation({
    mutationFn: () => {
      const body = { ...form, definition: parsed, change_note: form.change_note || (rule ? "Updated" : "Initial version") };
      return rule
        ? apiRequest<DetectionRule>(`/rules/${rule.id}`, { method: "PATCH", body })
        : apiRequest<DetectionRule>("/rules", { method: "POST", body });
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["rules"] }); onClose(); },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (parsed === null) {
      setParseError("The definition is not valid JSON.");
      return;
    }
    setParseError(null);
    save.mutate();
  };

  return (
    <Modal title={rule ? `Edit rule (now v${rule.current_version})` : "New detection rule"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <Field label="Name"><input className={inputClass} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required minLength={3} /></Field>
        <Field label="Description"><textarea className={inputClass} rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Severity">
            <select className={inputClass} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value as Severity })}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Risk score (0–100)"><input className={inputClass} type="number" min={0} max={100} value={form.risk_score} onChange={(e) => setForm({ ...form, risk_score: Number(e.target.value) })} /></Field>
        </div>
        <Field label="Definition (JSON)" hint="Types: match, threshold, sequence, new_value, indicator_match (threat intelligence: indicator_types, min_confidence, include_unverified). Fields are event fields such as source.ip, user.name, event.action.">
          <textarea className={`${inputClass} font-mono text-xs`} rows={14} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} aria-label="Rule definition" />
        </Field>
        {parsed !== null && <TestPanel definition={parsed} />}
        {rule && <Field label="Change note"><input className={inputClass} value={form.change_note} onChange={(e) => setForm({ ...form, change_note: e.target.value })} placeholder="Why this change?" /></Field>}
        {(parseError || save.error) && <ErrorState message={parseError ?? errorMessage(save.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{rule ? "Save new version" : "Create rule"}</Button>
        </div>
      </form>
    </Modal>
  );
}

function RuleDrawer({ rule, onClose, onEdit }: { rule: DetectionRule; onClose: () => void; onEdit: () => void }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const versions = useQuery({ queryKey: ["rule-versions", rule.id], queryFn: () => apiRequest<RuleVersion[]>(`/rules/${rule.id}/versions`) });
  const executions = useQuery({ queryKey: ["rule-executions", rule.id], queryFn: () => apiRequest<RuleExecution[]>(`/rules/${rule.id}/executions`) });
  const restore = useMutation({
    mutationFn: (v: number) => apiRequest<DetectionRule>(`/rules/${rule.id}/versions/${v}/restore`, { method: "POST" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rules"] });
      void qc.invalidateQueries({ queryKey: ["rule-versions", rule.id] });
    },
  });
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" role="dialog" aria-modal="true" aria-label="Rule details" onClick={onClose}>
      <aside className="h-full w-full max-w-3xl overflow-y-auto border-l border-slate-800 bg-slate-900 p-6" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <h2 className="font-semibold text-slate-100">{rule.name}</h2>
            <div className="mt-1 flex gap-2"><SeverityBadge severity={rule.severity} /><Badge>{TYPE_LABEL[rule.rule_type]}</Badge><Badge>v{rule.current_version}</Badge>{rule.builtin_key && <Badge tone="sky">built-in</Badge>}</div>
          </div>
          <div className="flex gap-2">
            {can("rules:write") && <Button variant="secondary" onClick={onEdit}>Edit</Button>}
            <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800" aria-label="Close"><X className="h-4 w-4" /></button>
          </div>
        </div>
        <div className="space-y-5 text-sm">
          {rule.description && <p className="text-slate-300">{rule.description}</p>}
          {rule.last_error && <ErrorState message={`Last run failed: ${rule.last_error}`} />}
          <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-xs text-slate-300">{JSON.stringify(rule.definition, null, 2)}</pre>
          <TestPanel definition={rule.definition} />
          {can("mitre:read") && <RuleAttackSection ruleId={rule.id} canEdit={can("mitre:write")} />}
          <section>
            <h3 className="mb-2 font-medium text-slate-200">Versions</h3>
            <ul className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {(versions.data ?? []).map((v) => (
                <li key={v.version} className="flex items-center justify-between gap-2 px-3 py-2">
                  <div><span className="font-mono text-xs text-slate-400">v{v.version}</span> {v.change_note} <span className="text-xs text-slate-500">· {formatDateTime(v.created_at)}</span></div>
                  {can("rules:write") && v.version !== rule.current_version && (
                    <Button variant="ghost" onClick={() => restore.mutate(v.version)} loading={restore.isPending}>Restore</Button>
                  )}
                </li>
              ))}
            </ul>
            {restore.error && <ErrorState message={errorMessage(restore.error)} />}
          </section>
          <section>
            <h3 className="mb-2 font-medium text-slate-200">Recent runs</h3>
            {!executions.data?.length ? <p className="text-slate-500">Not run yet. The worker runs enabled rules every 30 seconds.</p> : (
              <table className="w-full text-left text-xs">
                <thead className="text-slate-500"><tr><th className="py-1">Started</th><th>Status</th><th>New events</th><th>Matches</th><th>Alerts</th></tr></thead>
                <tbody className="divide-y divide-slate-800">
                  {executions.data.slice(0, 20).map((x) => (
                    <tr key={x.id}>
                      <td className="py-1 text-slate-400">{formatDateTime(x.started_at)}</td>
                      <td>{x.status === "success" ? <Badge tone="green">ok</Badge> : <Badge tone="red">error</Badge>}</td>
                      <td className="font-mono">{x.events_scanned}</td><td className="font-mono">{x.matches}</td><td className="font-mono">{x.alerts_created}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </div>
      </aside>
    </div>
  );
}

function RulesTab() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [open, setOpen] = useState<DetectionRule | null>(null);
  const [editing, setEditing] = useState<DetectionRule | "new" | null>(null);
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => apiRequest<DetectionRule[]>("/rules"), refetchInterval: 30_000 });
  const toggle = useMutation({
    mutationFn: (r: DetectionRule) => apiRequest<DetectionRule>(`/rules/${r.id}`, { method: "PATCH", body: { is_enabled: !r.is_enabled } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["rules"] }),
  });
  const seed = useMutation({
    mutationFn: () => apiRequest<{ added: number }>("/rules/seed-defaults", { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["rules"] }),
  });
  const current = open ? rules.data?.find((r) => r.id === open.id) ?? open : null;

  return (
    <div className="space-y-4">
      {can("rules:write") && (
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => seed.mutate()} loading={seed.isPending}>Add missing built-in rules</Button>
          <Button onClick={() => setEditing("new")}><Plus className="h-4 w-4" /> New rule</Button>
        </div>
      )}
      {seed.data && <p className="text-right text-xs text-slate-400">{seed.data.added} built-in rule(s) added.</p>}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {rules.isLoading ? <Spinner /> : rules.error ? <div className="p-4"><ErrorState message={errorMessage(rules.error)} /></div> : !rules.data?.length ? (
          <EmptyState title="No detection rules" description="Add the built-in rules or create your own." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
                <tr><th className="px-4 py-3">Rule</th><th className="px-4 py-3">Type</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Last run</th><th className="px-4 py-3">Enabled</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {rules.data.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-800/50">
                    <td className="px-4 py-3">
                      <button className="text-left text-slate-100 hover:underline" onClick={() => setOpen(r)}>{r.name}</button>
                      <div className="text-xs text-slate-500">v{r.current_version}{r.builtin_key ? " · built-in" : ""} · risk {r.risk_score}</div>
                      {r.attack_techniques.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1" aria-label="ATT&CK techniques">
                          {r.attack_techniques.map((t) => <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">{t}</span>)}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-400">{TYPE_LABEL[r.rule_type]}</td>
                    <td className="px-4 py-3"><SeverityBadge severity={r.severity} /></td>
                    <td className="px-4 py-3 text-xs">
                      {r.last_run_status === "error" ? <Badge tone="red">error</Badge> : r.last_run_status === "success" ? <Badge tone="green">ok</Badge> : <Badge>not run</Badge>}
                      <div className="mt-1 text-slate-500">{formatDateTime(r.last_run_at)}</div>
                    </td>
                    <td className="px-4 py-3">
                      <label className="inline-flex items-center gap-2 text-xs">
                        <input type="checkbox" checked={r.is_enabled} disabled={!can("rules:write")} onChange={() => toggle.mutate(r)} aria-label={`Enable ${r.name}`} />
                        {r.is_enabled ? "on" : "off"}
                      </label>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {current && <RuleDrawer rule={current} onClose={() => setOpen(null)} onEdit={() => setEditing(current)} />}
      {editing && <RuleEditor rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

function SuppressionsTab() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const sups = useQuery({ queryKey: ["suppressions"], queryFn: () => apiRequest<Suppression[]>("/suppressions") });
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => apiRequest<DetectionRule[]>("/rules") });
  const off = useMutation({
    mutationFn: (id: string) => apiRequest<Suppression>(`/suppressions/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["suppressions"] }),
  });
  const names = Object.fromEntries((rules.data ?? []).map((r) => [r.id, r.name]));
  if (sups.isLoading) return <Spinner />;
  if (!sups.data?.length) return <EmptyState title="No suppressions" description="Suppress known-benign activity from an alert's details." />;
  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
      <table className="w-full text-left text-sm">
        <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
          <tr><th className="px-4 py-3">Conditions</th><th className="px-4 py-3">Rule</th><th className="px-4 py-3">Reason</th><th className="px-4 py-3">Expires</th><th className="px-4 py-3">Status</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {sups.data.map((s) => {
            const expired = s.expires_at && new Date(s.expires_at) < new Date();
            return (
              <tr key={s.id}>
                <td className="px-4 py-3 font-mono text-xs">{formatGroup(s.conditions)}</td>
                <td className="px-4 py-3">{s.rule_id ? (names[s.rule_id] ?? "—") : "All rules"}</td>
                <td className="px-4 py-3 text-slate-400">{s.reason}</td>
                <td className="px-4 py-3 text-slate-400">{s.expires_at ? formatDateTime(s.expires_at) : "Never"}</td>
                <td className="px-4 py-3">
                  {!s.is_active ? <Badge>inactive</Badge> : expired ? <Badge>expired</Badge> : (
                    <span className="flex items-center gap-2"><Badge tone="green">active</Badge>
                      {can("alerts:write") && <Button variant="ghost" onClick={() => off.mutate(s.id)}>Deactivate</Button>}
                    </span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function RulesPage() {
  const [tab, setTab] = useState<"rules" | "suppressions">("rules");
  return (
    <div>
      <PageHeader title="Detection Rules" description="Versioned rules evaluated every 30 seconds on new events. A match raises an alert for review." />
      <div className="mb-5 flex gap-1 border-b border-slate-800" role="tablist">
        {(["rules", "suppressions"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm capitalize ${tab === t ? "border-sky-500 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"}`}>
            {t}
          </button>
        ))}
      </div>
      {tab === "rules" ? <RulesTab /> : <SuppressionsTab />}
    </div>
  );
}
