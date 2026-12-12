import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { useNavigate } from "react-router";
import { SEVERITIES, SeverityBadge } from "../components/alerts";
import { CLASSIFICATIONS, INCIDENT_STATUSES, IncidentStatusBadge, label } from "../components/incidents";
import { Button, EmptyState, ErrorState, Field, Modal, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Incident, IncidentDetail, IncidentStats, Page, Severity } from "../lib/types";
import { formatDuration } from "./OverviewPage";

const STATUS_FILTERS = [
  { id: "active", label: "Active (open, investigating, contained)", value: ["open", "investigating", "contained"] },
  ...INCIDENT_STATUSES.map((s) => ({ id: s, label: s.charAt(0).toUpperCase() + s.slice(1), value: [s] })),
  { id: "all", label: "All", value: [] as string[] },
];

export function NewIncidentModal({
  onClose,
  alertIds = [],
  defaults,
}: {
  onClose: () => void;
  alertIds?: string[];
  defaults?: { title?: string; severity?: Severity };
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [title, setTitle] = useState(defaults?.title ?? "");
  const [description, setDescription] = useState("");
  const [classification, setClassification] = useState<string>("other");
  const [severity, setSeverity] = useState<string>(defaults?.severity ?? "");
  const create = useMutation({
    mutationFn: () =>
      apiRequest<IncidentDetail>("/incidents", {
        method: "POST",
        body: { title, description, classification, severity: severity || null, alert_ids: alertIds },
      }),
    onSuccess: (inc) => {
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["alert"] });
      navigate(`/incidents/${inc.id}`);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <Modal title="New incident" onClose={onClose}>
      <form className="space-y-3" onSubmit={submit}>
        <Field label="Title"><input className={inputClass} value={title} onChange={(e) => setTitle(e.target.value)} required minLength={3} maxLength={255} /></Field>
        <Field label="Description" hint="What was observed and why it needs an investigation.">
          <textarea className={inputClass} rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Classification">
            <select className={inputClass} value={classification} onChange={(e) => setClassification(e.target.value)}>
              {CLASSIFICATIONS.map((c) => <option key={c} value={c}>{label(c)}</option>)}
            </select>
          </Field>
          <Field label="Severity" hint={alertIds.length ? "Default: highest linked alert" : undefined}>
            <select className={inputClass} value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">{alertIds.length ? "From linked alerts" : "Medium"}</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
        </div>
        {alertIds.length > 0 && <p className="text-xs text-slate-400">{alertIds.length} alert(s) will be linked.</p>}
        {create.error && <ErrorState message={errorMessage(create.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={create.isPending}>Create incident</Button>
        </div>
      </form>
    </Modal>
  );
}

export function IncidentsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [statusId, setStatusId] = useState("active");
  const [severity, setSeverity] = useState("");
  const [assignee, setAssignee] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const status = STATUS_FILTERS.find((s) => s.id === statusId)!.value;

  const stats = useQuery({ queryKey: ["incident-stats"], queryFn: () => apiRequest<IncidentStats>("/incidents/stats"), refetchInterval: 30_000 });
  const incidents = useQuery({
    queryKey: ["incidents", statusId, severity, assignee, q, page],
    queryFn: () =>
      apiRequest<Page<Incident>>("/incidents", {
        query: { status, severity: severity || undefined, assignee: assignee || undefined, q: q || undefined, page, page_size: 25 },
      }),
    refetchInterval: 30_000,
  });
  const pages = incidents.data ? Math.max(1, Math.ceil(incidents.data.total / incidents.data.page_size)) : 1;
  const s = stats.data;

  return (
    <div>
      <PageHeader
        title="Incident Center"
        description="Investigations that group related alerts, with notes, hashed evidence and a timeline."
        actions={can("incidents:write") && <Button onClick={() => setCreating(true)}><Plus className="h-4 w-4" /> New incident</Button>}
      />
      {s && (
        <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-7">
          {SEVERITIES.map((sev) => (
            <div key={sev} className="rounded-lg border border-slate-800 bg-slate-900 p-3">
              <div className="text-xs text-slate-400">Active {sev}</div>
              <div className="mt-1 text-2xl font-semibold text-slate-100">{s.open_by_severity[sev]}</div>
            </div>
          ))}
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
            <div className="text-xs text-slate-400">Unassigned</div>
            <div className="mt-1 text-2xl font-semibold text-slate-100">{s.unassigned_open}</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
            <div className="text-xs text-slate-400">Resolved / closed</div>
            <div className="mt-1 text-2xl font-semibold text-slate-100">{s.by_status.resolved + s.by_status.closed}</div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
            <div className="text-xs text-slate-400">Mean time to resolve</div>
            <div className="mt-1 text-2xl font-semibold text-slate-100">{formatDuration(s.mean_seconds_to_resolve)}</div>
          </div>
        </div>
      )}
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <select className={inputClass} aria-label="Status" value={statusId} onChange={(e) => { setStatusId(e.target.value); setPage(1); }}>
          {STATUS_FILTERS.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
        </select>
        <select className={inputClass} aria-label="Severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
          <option value="">Any severity</option>
          {SEVERITIES.map((sev) => <option key={sev} value={sev}>{sev}</option>)}
        </select>
        <select className={inputClass} aria-label="Assignee filter" value={assignee} onChange={(e) => { setAssignee(e.target.value); setPage(1); }}>
          <option value="">Anyone</option><option value="me">Assigned to me</option><option value="none">Unassigned</option>
        </select>
        <input className={inputClass} placeholder="Search title or INC-number" aria-label="Search incidents" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {incidents.isLoading ? <Spinner /> : incidents.error ? (
          <div className="p-4"><ErrorState message={errorMessage(incidents.error)} /></div>
        ) : !incidents.data?.items.length ? (
          <EmptyState title="No incidents match" description="Create an incident from an alert in the Alerts Center, or with New incident." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3">Incident</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Classification</th><th className="px-4 py-3">Alerts</th><th className="px-4 py-3">Assignee</th><th className="px-4 py-3">Opened</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {incidents.data.items.map((i) => (
                  <tr key={i.id} className="cursor-pointer hover:bg-slate-800/50" onClick={() => navigate(`/incidents/${i.id}`)}>
                    <td className="px-4 py-3">
                      <span className="mr-2 font-mono text-xs text-slate-500">{i.ref}</span>
                      <button className="text-left text-slate-100 hover:underline" onClick={(e) => { e.stopPropagation(); navigate(`/incidents/${i.id}`); }}>{i.title}</button>
                    </td>
                    <td className="px-4 py-3"><SeverityBadge severity={i.severity} /></td>
                    <td className="px-4 py-3"><IncidentStatusBadge status={i.status} /></td>
                    <td className="px-4 py-3 text-slate-300">{label(i.classification)}</td>
                    <td className="px-4 py-3 font-mono text-xs">{i.alert_count}</td>
                    <td className="px-4 py-3 text-slate-300">{i.assignee_name ?? <span className="text-slate-500">Unassigned</span>}</td>
                    <td className="px-4 py-3 whitespace-nowrap text-slate-400">{formatDateTime(i.opened_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {incidents.data && incidents.data.total > incidents.data.page_size && (
        <div className="mt-3 flex items-center justify-end gap-2 text-sm text-slate-400">
          <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page} of {pages}
          <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      )}
      {creating && <NewIncidentModal onClose={() => setCreating(false)} />}
    </div>
  );
}
