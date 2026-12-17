import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, X } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { RESOLUTIONS, SEVERITIES, SeverityBadge, StatusBadge } from "../components/alerts";
import { OutcomeBadge } from "../components/events";
import { TechniqueList } from "../components/attack";
import { TargetResponsePanel } from "../components/response";
import { Badge, Button, EmptyState, ErrorState, Field, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime, formatGroup } from "../lib/format";
import type { Alert, AlertDetail, AlertStats, Incident, Page, SecurityEvent } from "../lib/types";
import { NewIncidentModal } from "./IncidentsPage";

const STATUS_FILTERS = [
  { id: "open", label: "Open (new + acknowledged)", value: ["new", "acknowledged"] },
  { id: "new", label: "New", value: ["new"] },
  { id: "acknowledged", label: "Acknowledged", value: ["acknowledged"] },
  { id: "resolved", label: "Resolved", value: ["resolved"] },
  { id: "suppressed", label: "Suppressed", value: ["suppressed"] },
  { id: "all", label: "All", value: [] },
] as const;

interface Assignee {
  id: string;
  full_name: string;
}

function StatsBar({ stats }: { stats?: AlertStats }) {
  if (!stats) return null;
  return (
    <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
      {SEVERITIES.map((s) => (
        <div key={s} className="rounded-lg border border-slate-800 bg-slate-900 p-3">
          <div className="text-xs text-slate-400">Open {s}</div>
          <div className="mt-1 text-2xl font-semibold text-slate-100">{stats.open_by_severity[s]}</div>
        </div>
      ))}
      <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
        <div className="text-xs text-slate-400">Unassigned</div>
        <div className="mt-1 text-2xl font-semibold text-slate-100">{stats.unassigned_open}</div>
      </div>
      <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
        <div className="text-xs text-slate-400">Escalated</div>
        <div className="mt-1 text-2xl font-semibold text-slate-100">{stats.escalated_open}</div>
      </div>
    </div>
  );
}

function EvidenceTable({ alertId }: { alertId: string }) {
  const events = useQuery({
    queryKey: ["alert-events", alertId],
    queryFn: () => apiRequest<{ items: SecurityEvent[] }>(`/alerts/${alertId}/events`),
  });
  if (events.isLoading) return <Spinner label="Loading evidence…" />;
  if (events.error) return <ErrorState message={errorMessage(events.error)} />;
  if (!events.data?.items.length) return <p className="text-sm text-slate-500">Evidence events are no longer available (retention).</p>;
  return (
    <div className="overflow-x-auto rounded-md border border-slate-800">
      <table className="w-full text-left text-xs">
        <thead className="bg-slate-950/50 text-slate-500">
          <tr><th className="px-3 py-2">Time</th><th className="px-3 py-2">Outcome</th><th className="px-3 py-2">Message</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {events.data.items.map((e) => (
            <tr key={e.event.id}>
              <td className="px-3 py-2 whitespace-nowrap text-slate-400">{formatDateTime(e["@timestamp"])}</td>
              <td className="px-3 py-2"><OutcomeBadge outcome={e.event.outcome} /></td>
              <td className="px-3 py-2 font-mono break-all text-slate-300">{e.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function logLink(group: Record<string, unknown>): string {
  const map: Record<string, string> = { "source.ip": "source_ip", "host.name": "host", "user.name": "user" };
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(group)) if (map[k]) params.set(map[k], String(v));
  return `/logs?${params}`;
}

function IncidentLinks({ alert }: { alert: AlertDetail }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [target, setTarget] = useState("");
  const canWrite = can("incidents:write");
  const open = useQuery({
    queryKey: ["incidents", "pick"],
    queryFn: () => apiRequest<Page<Incident>>("/incidents", { query: { status: ["open", "investigating", "contained"], page_size: 100 } }),
    enabled: canWrite,
  });
  const link = useMutation({
    mutationFn: () => apiRequest(`/incidents/${target}/alerts`, { method: "POST", body: { alert_ids: [alert.id] } }),
    onSuccess: () => { setTarget(""); void qc.invalidateQueries({ queryKey: ["alert", alert.id] }); void qc.invalidateQueries({ queryKey: ["incidents"] }); },
  });
  if (!can("incidents:read")) return null;
  const linked = new Set(alert.incidents.map((i) => i.id));
  const choices = (open.data?.items ?? []).filter((i) => !linked.has(i.id));
  return (
    <section>
      <h3 className="mb-2 font-medium text-slate-200">Incidents</h3>
      {alert.incidents.length === 0 ? <p className="text-slate-500">Not part of an incident.</p> : (
        <ul className="space-y-1">
          {alert.incidents.map((i) => (
            <li key={i.id}><Link className="text-sky-400 hover:underline" to={`/incidents/${i.id}`}>{i.ref}: {i.title}</Link> <span className="text-xs text-slate-500">({i.status})</span></li>
          ))}
        </ul>
      )}
      {canWrite && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={() => setCreating(true)}>Create incident from alert</Button>
          {choices.length > 0 && (
            <>
              <div className="w-72">
                <select className={inputClass} aria-label="Existing incident" value={target} onChange={(e) => setTarget(e.target.value)}>
                  <option value="">Add to existing incident…</option>
                  {choices.map((i) => <option key={i.id} value={i.id}>{i.ref}: {i.title}</option>)}
                </select>
              </div>
              <Button variant="ghost" disabled={!target} loading={link.isPending} onClick={() => link.mutate()}>Add to incident</Button>
            </>
          )}
        </div>
      )}
      {link.error && <ErrorState message={errorMessage(link.error)} />}
      {creating && <NewIncidentModal onClose={() => setCreating(false)} alertIds={[alert.id]} defaults={{ title: alert.title, severity: alert.severity }} />}
    </section>
  );
}

function AlertDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const canWrite = can("alerts:write");
  const [comment, setComment] = useState("");
  const [resolution, setResolution] = useState<string>("true_positive");
  const [suppressReason, setSuppressReason] = useState("");
  const [suppressHours, setSuppressHours] = useState("168");
  const [panel, setPanel] = useState<"none" | "resolve" | "suppress">("none");

  const detail = useQuery({ queryKey: ["alert", id], queryFn: () => apiRequest<AlertDetail>(`/alerts/${id}`) });
  const assignees = useQuery({
    queryKey: ["alert-assignees"],
    queryFn: () => apiRequest<Assignee[]>("/alerts/assignees"),
    enabled: canWrite,
  });
  const act = useMutation({
    mutationFn: ({ path, body }: { path: string; body: unknown }) =>
      apiRequest<AlertDetail>(`/alerts/${id}/${path}`, { method: "POST", body }),
    onSuccess: (a) => {
      qc.setQueryData(["alert", id], a);
      void qc.invalidateQueries({ queryKey: ["alerts"] });
      void qc.invalidateQueries({ queryKey: ["alert-stats"] });
      setComment("");
      setPanel("none");
    },
  });

  const a = detail.data;
  const names = Object.fromEntries((assignees.data ?? []).map((u) => [u.id, u.full_name]));
  const open = a && (a.status === "new" || a.status === "acknowledged");

  const submitComment = (e: FormEvent) => {
    e.preventDefault();
    act.mutate({ path: "comments", body: { comment } });
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" role="dialog" aria-modal="true" aria-label="Alert details" onClick={onClose}>
      <aside className="h-full w-full max-w-3xl overflow-y-auto border-l border-slate-800 bg-slate-900 p-6" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between gap-4">
          <h2 className="font-semibold text-slate-100">{a?.title ?? "Alert"}</h2>
          <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800" aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        {detail.isLoading && <Spinner />}
        {detail.error && <ErrorState message={errorMessage(detail.error)} />}
        {a && (
          <div className="space-y-5 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={a.severity} />
              <StatusBadge status={a.status} />
              {a.resolution && <Badge>{a.resolution.replace("_", " ")}</Badge>}
              <Badge>risk {a.risk_score}</Badge>
              {a.escalated_at && <Badge tone="red">escalated</Badge>}
              {a.synthetic && <Badge tone="amber">synthetic test data</Badge>}
            </div>
            <p className="rounded-md border border-slate-800 bg-slate-950 p-3 text-xs text-slate-400">
              A detection is an indicator that needs review, not proof that an attack happened. Check the evidence below before deciding.
            </p>
            <dl className="grid grid-cols-[10rem_1fr] gap-x-4 gap-y-1">
              <dt className="text-slate-500">Rule</dt><dd>{a.rule_name} <span className="text-slate-500">(v{a.rule_version}, {a.rule_type})</span></dd>
              <dt className="text-slate-500">Group</dt><dd className="font-mono text-xs">{formatGroup(a.group_values)}</dd>
              <dt className="text-slate-500">First / last seen</dt><dd>{formatDateTime(a.first_seen)} → {formatDateTime(a.last_seen)}</dd>
              <dt className="text-slate-500">Events / repeats</dt><dd>{a.event_count} events, matched {a.match_count}×</dd>
              <dt className="text-slate-500">Assignee</dt><dd>{a.assignee_name ?? "Unassigned"}</dd>
            </dl>
            {a.rule_description && <p className="text-slate-400">{a.rule_description}</p>}
            <Link to={logLink(a.group_values)} className="inline-flex items-center gap-1 text-sky-400 hover:underline">
              <ExternalLink className="h-3.5 w-3.5" /> Investigate related logs in Log Explorer
            </Link>

            {canWrite && (
              <div className="space-y-3 rounded-md border border-slate-800 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  {a.status === "new" && (
                    <Button onClick={() => act.mutate({ path: "acknowledge", body: { comment: "" } })} loading={act.isPending}>Acknowledge</Button>
                  )}
                  {open && <Button variant="ghost" onClick={() => setPanel(panel === "resolve" ? "none" : "resolve")}>Resolve…</Button>}
                  {open && <Button variant="ghost" onClick={() => setPanel(panel === "suppress" ? "none" : "suppress")}>Suppress similar…</Button>}
                  {!open && <Button variant="ghost" onClick={() => act.mutate({ path: "reopen", body: { comment: "" } })}>Reopen</Button>}
                  <label className="ml-auto flex items-center gap-2 text-xs text-slate-400">
                    Assign to
                    <select
                      className={`${inputClass} w-48`}
                      aria-label="Assignee"
                      value={a.assignee_id ?? ""}
                      onChange={(e) => act.mutate({ path: "assign", body: { assignee_id: e.target.value || null } })}
                    >
                      <option value="">Unassigned</option>
                      {(assignees.data ?? []).map((u) => <option key={u.id} value={u.id}>{u.full_name}</option>)}
                    </select>
                  </label>
                </div>
                {panel === "resolve" && (
                  <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); act.mutate({ path: "resolve", body: { resolution, comment } }); }}>
                    <Field label="Resolution">
                      <select className={inputClass} value={resolution} onChange={(e) => setResolution(e.target.value)}>
                        {RESOLUTIONS.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
                      </select>
                    </Field>
                    <Field label="Reason" hint="Required for false positive and benign, so the team learns from it.">
                      <textarea className={inputClass} rows={2} value={comment} onChange={(e) => setComment(e.target.value)} />
                    </Field>
                    <Button type="submit" loading={act.isPending}>Resolve alert</Button>
                  </form>
                )}
                {panel === "suppress" && (
                  <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); act.mutate({ path: "suppress", body: { reason: suppressReason, expires_in_hours: suppressHours ? Number(suppressHours) : null } }); }}>
                    <p className="text-xs text-slate-400">Future matches of this rule with <span className="font-mono">{formatGroup(a.group_values)}</span> are kept but marked suppressed (no notifications).</p>
                    <Field label="Reason"><input className={inputClass} value={suppressReason} onChange={(e) => setSuppressReason(e.target.value)} required minLength={3} /></Field>
                    <Field label="Expires">
                      <select className={inputClass} value={suppressHours} onChange={(e) => setSuppressHours(e.target.value)}>
                        <option value="24">After 1 day</option><option value="168">After 7 days</option><option value="720">After 30 days</option><option value="">Never</option>
                      </select>
                    </Field>
                    <Button type="submit" loading={act.isPending}>Suppress</Button>
                  </form>
                )}
                {act.error && <ErrorState message={errorMessage(act.error)} />}
              </div>
            )}

            {a.attack_techniques.length > 0 && (
              <section>
                <h3 className="mb-2 font-medium text-slate-200">MITRE ATT&CK</h3>
                <TechniqueList ids={a.attack_techniques} />
                <p className="mt-2 text-xs text-slate-500">The rule that raised this alert is designed to detect these techniques. This is a lead for the investigation, not proof that the technique was used.</p>
              </section>
            )}

            <IncidentLinks alert={a} />

            {can("response:read") && (
              <section>
                <h3 className="mb-2 font-medium text-slate-200">Response</h3>
                <TargetResponsePanel targetType="alert" targetId={a.id} />
              </section>
            )}

            <section>
              <h3 className="mb-2 font-medium text-slate-200">Evidence ({a.evidence_event_ids.length} stored)</h3>
              <EvidenceTable alertId={a.id} />
            </section>

            <section>
              <h3 className="mb-2 font-medium text-slate-200">Timeline</h3>
              <ol className="space-y-2 border-l border-slate-800 pl-4">
                {a.history.map((h) => (
                  <li key={h.id}>
                    <div className="text-xs text-slate-500">
                      {formatDateTime(h.created_at)} · {h.actor_user_id ? (names[h.actor_user_id] ?? "user") : "system"} · {h.kind}
                      {h.to_status && ` → ${h.to_status}`}
                      {h.kind === "assigned" && ` → ${String(h.details.name ?? "unassigned")}`}
                    </div>
                    {h.comment && <div className="text-slate-300">{h.comment}</div>}
                  </li>
                ))}
              </ol>
              {canWrite && (
                <form onSubmit={submitComment} className="mt-3 flex gap-2">
                  <input className={inputClass} placeholder="Add a comment" aria-label="Comment" value={comment} onChange={(e) => setComment(e.target.value)} />
                  <Button type="submit" disabled={!comment.trim()}>Add</Button>
                </form>
              )}
            </section>
          </div>
        )}
      </aside>
    </div>
  );
}

export function AlertsPage() {
  const [params, setParams] = useSearchParams();
  const [statusId, setStatusId] = useState<(typeof STATUS_FILTERS)[number]["id"]>("open");
  const [severity, setSeverity] = useState(() => params.get("severity") ?? "");
  const [assignee, setAssignee] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const openId = params.get("id");
  const status = STATUS_FILTERS.find((s) => s.id === statusId)!.value;

  const stats = useQuery({ queryKey: ["alert-stats"], queryFn: () => apiRequest<AlertStats>("/alerts/stats"), refetchInterval: 30_000 });
  const alerts = useQuery({
    queryKey: ["alerts", statusId, severity, assignee, q, page],
    queryFn: () =>
      apiRequest<Page<Alert>>("/alerts", {
        query: { status, severity: severity || undefined, assignee: assignee || undefined, q: q || undefined, page, page_size: 25 },
      }),
    refetchInterval: 30_000,
  });

  const openAlert = (id: string | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set("id", id);
    else next.delete("id");
    setParams(next);
  };
  const pages = alerts.data ? Math.max(1, Math.ceil(alerts.data.total / alerts.data.page_size)) : 1;

  return (
    <div>
      <PageHeader title="Alerts Center" description="Alerts raised by detection rules. Refreshes every 30 seconds." />
      <StatsBar stats={stats.data} />
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <select className={inputClass} aria-label="Status" value={statusId} onChange={(e) => { setStatusId(e.target.value as typeof statusId); setPage(1); }}>
          {STATUS_FILTERS.map((s) => <option key={s.id} value={s.id}>{s.label}</option>)}
        </select>
        <select className={inputClass} aria-label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className={inputClass} aria-label="Assignee filter" value={assignee} onChange={(e) => { setAssignee(e.target.value); setPage(1); }}>
          <option value="">Anyone</option><option value="me">Assigned to me</option><option value="none">Unassigned</option>
        </select>
        <input className={inputClass} placeholder="Search titles" aria-label="Search alerts" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {alerts.isLoading ? <Spinner /> : alerts.error ? (
          <div className="p-4"><ErrorState message={errorMessage(alerts.error)} /></div>
        ) : !alerts.data?.items.length ? (
          <EmptyState title="No alerts match" description="Rules run every 30 seconds on new events. Built-in rules are listed under Detection Rules." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3">Severity</th><th className="px-4 py-3">Alert</th><th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Risk</th><th className="px-4 py-3">Events</th><th className="px-4 py-3">Last seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {alerts.data.items.map((a) => (
                  <tr key={a.id} className="cursor-pointer hover:bg-slate-800/50" onClick={() => openAlert(a.id)}>
                    <td className="px-4 py-3"><SeverityBadge severity={a.severity} /></td>
                    <td className="px-4 py-3">
                      <button className="text-left text-slate-100 hover:underline" onClick={(e) => { e.stopPropagation(); openAlert(a.id); }}>{a.title}</button>
                      <div className="mt-0.5 flex gap-1">
                        {a.escalated_at && <Badge tone="red">escalated</Badge>}
                        {a.synthetic && <Badge tone="amber">synthetic</Badge>}
                        {!a.assignee_id && (a.status === "new" || a.status === "acknowledged") && <Badge>unassigned</Badge>}
                      </div>
                    </td>
                    <td className="px-4 py-3"><StatusBadge status={a.status} /></td>
                    <td className="px-4 py-3 font-mono text-xs">{a.risk_score}</td>
                    <td className="px-4 py-3 font-mono text-xs">{a.event_count}</td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-400">{formatDateTime(a.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {alerts.data && alerts.data.total > alerts.data.page_size && (
        <div className="mt-3 flex items-center justify-end gap-2 text-sm text-slate-400">
          <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page} of {pages}
          <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      )}
      {openId && <AlertDrawer id={openId} onClose={() => openAlert(null)} />}
    </div>
  );
}
