import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, FileDown, ShieldCheck, Upload } from "lucide-react";
import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { Link, useParams } from "react-router";
import { SEVERITIES, SeverityBadge, StatusBadge } from "../components/alerts";
import { IncidentTechniquesPanel } from "../components/attack";
import { TargetResponsePanel } from "../components/response";
import {
  CLASSIFICATIONS,
  IncidentStatusBadge,
  TRANSITION_LABELS,
  formatSize,
  label,
  needsSummary,
  sha256Hex,
  toBase64,
} from "../components/incidents";
import { Panel } from "../components/panels";
import { Badge, Button, ErrorState, Field, Spinner, inputClass } from "../components/ui";
import { apiDownload, apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Evidence, IncidentDetail, IncidentStatus, TimelineItem } from "../lib/types";

const MAX_EVIDENCE_BYTES = 4 * 1024 * 1024;

function EvidenceRow({ incidentId, ev, canVerify }: { incidentId: string; ev: Evidence; canVerify: boolean }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const verify = useMutation({
    mutationFn: () => apiRequest<{ hash_matches: boolean }>(`/incidents/${incidentId}/evidence/${ev.id}/verify`, { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["incident", incidentId] }),
  });
  const download = useMutation({
    mutationFn: () => apiDownload(`/incidents/${incidentId}/evidence/${ev.id}/download`, ev.name),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["incident", incidentId] }),
  });
  const last = ev.custody.at(-1);
  return (
    <li className="py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge>{ev.kind}</Badge>
        <span className="font-medium text-slate-100">{ev.name}</span>
        <span className="text-xs text-slate-500">{formatSize(ev.size)} · {ev.collected_by_name ?? "unknown"} · {formatDateTime(ev.collected_at)}</span>
        {last && !last.hash_matches && <Badge tone="red">hash mismatch</Badge>}
        <div className="ml-auto flex gap-1">
          {canVerify && <Button variant="ghost" onClick={() => verify.mutate()} loading={verify.isPending}><ShieldCheck className="h-4 w-4" /> Verify</Button>}
          <Button variant="ghost" onClick={() => download.mutate()} loading={download.isPending}><Download className="h-4 w-4" /> Download</Button>
          <Button variant="ghost" onClick={() => setOpen(!open)} aria-expanded={open}>Custody ({ev.custody.length})</Button>
        </div>
      </div>
      {ev.description && <p className="mt-1 text-sm text-slate-400">{ev.description}</p>}
      <p className="mt-1 font-mono text-xs break-all text-slate-500">SHA-256 {ev.sha256}</p>
      {verify.data && (
        <p className={`mt-1 text-xs ${verify.data.hash_matches ? "text-emerald-300" : "text-rose-300"}`}>
          {verify.data.hash_matches ? "Verified: the stored content matches its SHA-256." : "Verification failed: the stored content no longer matches its SHA-256."}
        </p>
      )}
      {(verify.error || download.error) && <ErrorState message={errorMessage(verify.error ?? download.error)} />}
      {open && (
        <table className="mt-2 w-full text-left text-xs">
          <thead className="text-slate-500"><tr><th className="py-1">Time</th><th>Action</th><th>By</th><th>From</th><th>Hash</th></tr></thead>
          <tbody className="divide-y divide-slate-800">
            {ev.custody.map((c, i) => (
              <tr key={i}>
                <td className="py-1 text-slate-400">{formatDateTime(c.created_at)}</td>
                <td>{c.action}</td>
                <td>{c.actor_name ?? "—"}</td>
                <td className="font-mono">{c.ip_address ?? "—"}</td>
                <td>{c.hash_matches ? <Badge tone="green">matches</Badge> : <Badge tone="red">mismatch</Badge>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </li>
  );
}

function EvidencePanel({ inc, canWrite }: { inc: IncidentDetail; canWrite: boolean }) {
  const qc = useQueryClient();
  const [description, setDescription] = useState("");
  const [eventId, setEventId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["incident", inc.id] });
  const upload = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > MAX_EVIDENCE_BYTES) throw new Error("Evidence files can be at most 4 MB.");
      const buffer = await file.arrayBuffer();
      return apiRequest<Evidence>(`/incidents/${inc.id}/evidence/file`, {
        method: "POST",
        body: {
          name: file.name.replace(/[/\\]/g, "_"),
          description,
          content_type: file.type || null,
          content_base64: toBase64(buffer),
          sha256: await sha256Hex(buffer),
        },
      });
    },
    onSuccess: () => { setDescription(""); setError(null); refresh(); },
    onError: (e) => setError(errorMessage(e)),
  });
  const addEvent = useMutation({
    mutationFn: () => apiRequest<Evidence>(`/incidents/${inc.id}/evidence/event`, { method: "POST", body: { event_id: eventId.trim(), description } }),
    onSuccess: () => { setEventId(""); setDescription(""); setError(null); refresh(); },
    onError: (e) => setError(errorMessage(e)),
  });
  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) upload.mutate(file);
    e.target.value = "";
  };
  return (
    <Panel title={`Evidence (${inc.evidence.length})`}>
      <p className="mb-2 text-xs text-slate-500">
        Every item is hashed with SHA-256 when collected. Downloads and verifications are recorded in its chain-of-custody log.
      </p>
      {inc.evidence.length === 0 ? <p className="text-sm text-slate-500">No evidence collected yet.</p> : (
        <ul className="divide-y divide-slate-800">
          {inc.evidence.map((ev) => <EvidenceRow key={ev.id} incidentId={inc.id} ev={ev} canVerify />)}
        </ul>
      )}
      {canWrite && (
        <div className="mt-3 space-y-2 border-t border-slate-800 pt-3">
          <Field label="Description for the next item"><input className={inputClass} value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} /></Field>
          <div className="flex flex-wrap items-end gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-md bg-slate-800 px-3 py-2 text-sm text-slate-100 ring-1 ring-slate-700 hover:bg-slate-700">
              <Upload className="h-4 w-4" /> {upload.isPending ? "Uploading…" : "Upload file (max 4 MB)"}
              <input type="file" className="sr-only" onChange={onFile} disabled={upload.isPending} aria-label="Upload evidence file" />
            </label>
            <form className="flex flex-1 gap-2" onSubmit={(e: FormEvent) => { e.preventDefault(); addEvent.mutate(); }}>
              <input className={inputClass} placeholder="Event ID (from Security Events)" aria-label="Event ID" value={eventId} onChange={(e) => setEventId(e.target.value)} />
              <Button type="submit" variant="secondary" disabled={!eventId.trim()} loading={addEvent.isPending}>Snapshot event</Button>
            </form>
          </div>
          {error && <ErrorState message={error} />}
        </div>
      )}
    </Panel>
  );
}

export function IncidentDetailPage() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const { can } = useAuth();
  const canWrite = can("incidents:write");
  const [target, setTarget] = useState<IncidentStatus | null>(null);
  const [summary, setSummary] = useState("");
  const [note, setNote] = useState("");
  const [unlinking, setUnlinking] = useState<string | null>(null);
  const [reason, setReason] = useState("");

  const detail = useQuery({ queryKey: ["incident", id], queryFn: () => apiRequest<IncidentDetail>(`/incidents/${id}`) });
  const timeline = useQuery({ queryKey: ["incident-timeline", id], queryFn: () => apiRequest<TimelineItem[]>(`/incidents/${id}/timeline`) });
  const assignees = useQuery({
    queryKey: ["incident-assignees"],
    queryFn: () => apiRequest<{ id: string; full_name: string }[]>("/incidents/assignees"),
    enabled: canWrite,
  });
  const done = (data?: IncidentDetail) => {
    if (data) qc.setQueryData(["incident", id], data);
    else void qc.invalidateQueries({ queryKey: ["incident", id] });
    void qc.invalidateQueries({ queryKey: ["incident-timeline", id] });
    void qc.invalidateQueries({ queryKey: ["incidents"] });
    void qc.invalidateQueries({ queryKey: ["incident-stats"] });
  };
  const patch = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiRequest<IncidentDetail>(`/incidents/${id}`, { method: "PATCH", body }),
    onSuccess: done,
  });
  const move = useMutation({
    mutationFn: (status: IncidentStatus) => apiRequest<IncidentDetail>(`/incidents/${id}/status`, { method: "POST", body: { status, summary } }),
    onSuccess: (d) => { setTarget(null); setSummary(""); done(d); },
  });
  const addNote = useMutation({
    mutationFn: () => apiRequest(`/incidents/${id}/notes`, { method: "POST", body: { body: note } }),
    onSuccess: () => { setNote(""); done(); },
  });
  const unlink = useMutation({
    mutationFn: (alertId: string) => apiRequest(`/incidents/${id}/alerts/${alertId}`, { method: "DELETE", body: { reason } }),
    onSuccess: () => { setUnlinking(null); setReason(""); done(); },
  });
  const report = useMutation({ mutationFn: () => apiDownload(`/incidents/${id}/report.md`, "incident.md") });

  if (detail.isLoading) return <Spinner />;
  if (detail.error) return <ErrorState message={errorMessage(detail.error)} onRetry={() => detail.refetch()} />;
  const inc = detail.data!;

  const clickTransition = (s: IncidentStatus) => {
    if (needsSummary(s, inc)) setTarget(s);
    else move.mutate(s);
  };

  return (
    <div className="space-y-4">
      <Link to="/incidents" className="inline-flex items-center gap-1 text-sm text-sky-400 hover:underline"><ArrowLeft className="h-4 w-4" /> Incident Center</Link>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="font-mono text-sm text-slate-500">{inc.ref}</div>
          <h1 className="text-xl font-semibold text-slate-100">{inc.title}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={inc.severity} />
            <IncidentStatusBadge status={inc.status} />
            <Badge>{label(inc.classification)}</Badge>
            <span className="text-xs text-slate-500">Opened {formatDateTime(inc.opened_at)}</span>
          </div>
        </div>
        <Button variant="secondary" onClick={() => report.mutate()} loading={report.isPending}><FileDown className="h-4 w-4" /> Download report (Markdown)</Button>
      </div>
      {report.error && <ErrorState message={errorMessage(report.error)} />}

      {canWrite && (
        <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="flex flex-wrap items-center gap-2">
            {inc.allowed_transitions.map((s) => (
              <Button key={s} variant={s === "resolved" ? "primary" : "secondary"} onClick={() => clickTransition(s)} loading={move.isPending && move.variables === s}>
                {s === "investigating" && (inc.status === "resolved" || inc.status === "closed") ? "Reopen" : TRANSITION_LABELS[s]}
              </Button>
            ))}
          </div>
          {target && (
            <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); move.mutate(target); }}>
              <Field label="Resolution summary" hint="Required: what happened, what was done, and why it is resolved (at least 10 characters).">
                <textarea className={inputClass} rows={3} value={summary} onChange={(e) => setSummary(e.target.value)} required minLength={10} />
              </Field>
              <div className="flex gap-2">
                <Button type="submit" loading={move.isPending}>{target === "resolved" ? "Resolve incident" : "Close incident"}</Button>
                <Button type="button" variant="ghost" onClick={() => setTarget(null)}>Cancel</Button>
              </div>
            </form>
          )}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Assignee">
              <select className={inputClass} value={inc.assignee_id ?? ""} onChange={(e) => patch.mutate({ assignee_id: e.target.value || null })}>
                <option value="">Unassigned</option>
                {(assignees.data ?? []).map((u) => <option key={u.id} value={u.id}>{u.full_name}</option>)}
              </select>
            </Field>
            <Field label="Severity">
              <select className={inputClass} value={inc.severity} onChange={(e) => patch.mutate({ severity: e.target.value })}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </Field>
            <Field label="Classification">
              <select className={inputClass} value={inc.classification} onChange={(e) => patch.mutate({ classification: e.target.value })}>
                {CLASSIFICATIONS.map((c) => <option key={c} value={c}>{label(c)}</option>)}
              </select>
            </Field>
          </div>
          {(move.error || patch.error) && <ErrorState message={errorMessage(move.error ?? patch.error)} />}
        </div>
      )}
      {!canWrite && <p className="text-sm text-slate-400">Assignee: {inc.assignee_name ?? "Unassigned"}</p>}

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Description">
          <p className="text-sm whitespace-pre-wrap text-slate-300">{inc.description || "No description."}</p>
          {inc.resolution_summary && (
            <>
              <h3 className="mt-3 text-xs font-medium text-slate-400">Resolution summary</h3>
              <p className="text-sm whitespace-pre-wrap text-slate-300">{inc.resolution_summary}</p>
            </>
          )}
        </Panel>
        <Panel title={`Linked alerts (${inc.alerts.length})`}>
          {inc.alerts.length === 0 ? <p className="text-sm text-slate-500">No alerts linked. Add alerts from the Alerts Center.</p> : (
            <ul className="divide-y divide-slate-800 text-sm">
              {inc.alerts.map((a) => (
                <li key={a.id} className="py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    <Link className="text-slate-100 hover:underline" to={`/alerts?id=${a.id}`}>{a.title}</Link>
                    <StatusBadge status={a.status} />
                    {a.synthetic && <Badge tone="amber">synthetic</Badge>}
                    {canWrite && <Button variant="ghost" className="ml-auto" onClick={() => setUnlinking(unlinking === a.id ? null : a.id)}>Unlink</Button>}
                  </div>
                  <div className="text-xs text-slate-500">{a.event_count} events · {formatDateTime(a.first_seen)} → {formatDateTime(a.last_seen)}</div>
                  {unlinking === a.id && (
                    <form className="mt-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); unlink.mutate(a.id); }}>
                      <input className={inputClass} placeholder="Reason for unlinking" aria-label="Unlink reason" value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} />
                      <Button type="submit" variant="danger" loading={unlink.isPending}>Unlink</Button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}
          {unlink.error && <ErrorState message={errorMessage(unlink.error)} />}
        </Panel>
      </div>

      {can("mitre:read") && (
        <Panel title={`MITRE ATT&CK techniques (${inc.techniques.length})`}>
          <IncidentTechniquesPanel inc={inc} canWrite={canWrite} onChange={(d) => done(d as IncidentDetail)} />
        </Panel>
      )}

      {can("response:read") && (
        <Panel title="Response playbooks">
          <TargetResponsePanel targetType="incident" targetId={inc.id} />
        </Panel>
      )}

      <EvidencePanel inc={inc} canWrite={canWrite} />

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title={`Notes (${inc.notes.length})`}>
          {inc.notes.length === 0 && <p className="text-sm text-slate-500">No notes yet.</p>}
          <ul className="space-y-3">
            {inc.notes.map((n) => (
              <li key={n.id}>
                <div className="text-xs text-slate-500">{n.author_name ?? "unknown"} · {formatDateTime(n.created_at)}</div>
                <p className="text-sm whitespace-pre-wrap text-slate-300">{n.body}</p>
              </li>
            ))}
          </ul>
          {canWrite && (
            <form className="mt-3 space-y-2" onSubmit={(e) => { e.preventDefault(); addNote.mutate(); }}>
              <textarea className={inputClass} rows={2} placeholder="Add an investigation note (notes cannot be edited later)" aria-label="Note" value={note} onChange={(e) => setNote(e.target.value)} />
              <Button type="submit" disabled={!note.trim()} loading={addNote.isPending}>Add note</Button>
              {addNote.error && <ErrorState message={errorMessage(addNote.error)} />}
            </form>
          )}
        </Panel>
        <Panel title="Timeline">
          {timeline.isLoading && <Spinner />}
          <ol className="space-y-2 border-l border-slate-800 pl-4">
            {(timeline.data ?? []).map((t, i) => (
              <li key={i}>
                <div className="text-xs text-slate-500">
                  {formatDateTime(t.at)} · {t.source === "event" ? "observed activity" : (t.actor ?? "system")}
                </div>
                <div className={`text-sm ${t.source === "event" ? "text-amber-200" : "text-slate-300"}`}>{t.summary}</div>
              </li>
            ))}
          </ol>
        </Panel>
      </div>
    </div>
  );
}
