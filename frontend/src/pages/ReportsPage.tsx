import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileText, Trash2 } from "lucide-react";
import { useState } from "react";
import { formatBytes } from "../components/panels";
import { Badge, Button, EmptyState, ErrorState, Field, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiDownload, apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Page, Report, ReportSchedule, ReportType } from "../lib/types";

export const PERIODS = { "24h": 1, "7d": 7, "30d": 30, "90d": 90 } as const;

/** Start and end (ISO, UTC) of a preset period that ends now, or of a custom date range (whole days, UTC). */
export function periodRange(preset: string, from: string, to: string, now: Date = new Date()): { start: string; end: string } {
  if (preset === "custom") {
    const end = new Date(`${to}T00:00:00Z`);
    end.setUTCDate(end.getUTCDate() + 1);
    return { start: new Date(`${from}T00:00:00Z`).toISOString(), end: end.toISOString() };
  }
  const days = PERIODS[preset as keyof typeof PERIODS] ?? 7;
  return { start: new Date(now.getTime() - days * 86_400_000).toISOString(), end: now.toISOString() };
}

function GenerateForm({ types }: { types: ReportType[] }) {
  const qc = useQueryClient();
  const allowed = types.filter((t) => t.allowed);
  const [type, setType] = useState(allowed[0]?.type ?? "");
  const [format, setFormat] = useState<"pdf" | "csv">("pdf");
  const [preset, setPreset] = useState("7d");
  const today = new Date().toISOString().slice(0, 10);
  const [from, setFrom] = useState(today);
  const [to, setTo] = useState(today);
  const selected = types.find((t) => t.type === type);
  const generate = useMutation({
    mutationFn: () => apiRequest<Report>("/reports", {
      method: "POST",
      body: { report_type: type, format, ...(selected?.uses_period ? (() => { const r = periodRange(preset, from, to); return { period_start: r.start, period_end: r.end }; })() : {}) },
    }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["reports"] }),
  });
  return (
    <form className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4" onSubmit={(e) => { e.preventDefault(); generate.mutate(); }}>
      <h2 className="font-medium text-slate-100">Generate a report</h2>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Report">
          <select className={inputClass} value={type} onChange={(e) => setType(e.target.value)}>
            {allowed.map((t) => <option key={t.type} value={t.type}>{t.label}</option>)}
          </select>
        </Field>
        <Field label="Format">
          <select className={inputClass} value={format} onChange={(e) => setFormat(e.target.value as "pdf" | "csv")}>
            <option value="pdf">PDF</option><option value="csv">CSV</option>
          </select>
        </Field>
        {selected?.uses_period ? (
          <Field label="Period">
            <select className={inputClass} value={preset} onChange={(e) => setPreset(e.target.value)}>
              <option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option>
              <option value="90d">Last 90 days</option><option value="custom">Custom dates (UTC)</option>
            </select>
          </Field>
        ) : <div className="self-end pb-2 text-xs text-slate-500">This report is a snapshot of the current state.</div>}
        {selected?.uses_period && preset === "custom" && (
          <div className="grid grid-cols-2 gap-2">
            <Field label="From"><input type="date" className={inputClass} value={from} max={to} onChange={(e) => setFrom(e.target.value)} /></Field>
            <Field label="To"><input type="date" className={inputClass} value={to} min={from} onChange={(e) => setTo(e.target.value)} /></Field>
          </div>
        )}
      </div>
      {selected && <p className="text-xs text-slate-400">{selected.description}</p>}
      {type === "compliance" && (
        <p className="rounded-md border border-amber-800/60 bg-amber-950/20 p-2 text-xs text-amber-200">
          Compliance evidence only: it maps Sentinel data to ISO/IEC 27001:2022 Annex A controls for orientation. It is not an audit result and not a certification.
        </p>
      )}
      {generate.error && <ErrorState message={errorMessage(generate.error)} />}
      {generate.data?.status === "failed" && <ErrorState message={`The report failed: ${generate.data.error}`} />}
      <Button type="submit" loading={generate.isPending} disabled={!type}><FileText className="h-4 w-4" /> Generate</Button>
    </form>
  );
}

function ReportsTab({ types }: { types: ReportType[] }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canWrite = can("reports:write");
  const [page, setPage] = useState(1);
  const list = useQuery({ queryKey: ["reports", page], queryFn: () => apiRequest<Page<Report>>("/reports", { query: { page, page_size: 25 } }) });
  const download = useMutation({ mutationFn: (r: Report) => apiDownload(`/reports/${r.id}/download`, `report.${r.format}`) });
  const remove = useMutation({ mutationFn: (id: string) => apiRequest(`/reports/${id}`, { method: "DELETE" }), onSuccess: () => void qc.invalidateQueries({ queryKey: ["reports"] }) });
  const label = (t: string) => types.find((x) => x.type === t)?.label ?? t;
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / list.data.page_size)) : 1;
  return (
    <div className="space-y-4">
      {canWrite && types.some((t) => t.allowed) && <GenerateForm types={types} />}
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {list.isLoading ? <Spinner /> : list.error ? <div className="p-4"><ErrorState message={errorMessage(list.error)} /></div> : !list.data?.items.length ? (
          <EmptyState title="No reports yet" description={canWrite ? "Generate a report above or add a schedule." : "Reports appear here once someone generates them."} />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Report</th><th className="px-4 py-3">Period</th><th className="px-4 py-3">Result</th><th className="px-4 py-3">Created</th><th className="px-4 py-3" /></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {list.data.items.map((r) => (
                <tr key={r.id}>
                  <td className="px-4 py-3">
                    <div className="text-slate-100">{label(r.report_type)}</div>
                    <div className="mt-0.5 flex gap-1"><Badge>{r.format.toUpperCase()}</Badge>{r.schedule_id && <Badge tone="sky">scheduled</Badge>}</div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{formatDateTime(r.period_start)}<br />to {formatDateTime(r.period_end)}</td>
                  <td className="px-4 py-3 text-xs">
                    {r.status === "failed" ? <><Badge tone="red">failed</Badge><div className="mt-1 max-w-xs text-rose-300">{r.error}</div></> : (
                      <span className="text-slate-300">{r.row_count} rows · {formatBytes(r.size)}<div className="font-mono text-slate-500" title={r.sha256}>SHA-256 {r.sha256.slice(0, 12)}…</div></span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{formatDateTime(r.created_at)}</td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {r.status === "completed" && (
                      <Button variant="ghost" aria-label={`Download ${label(r.report_type)}`} loading={download.isPending && download.variables?.id === r.id} onClick={() => download.mutate(r)}>
                        <Download className="h-4 w-4" /> Download
                      </Button>
                    )}
                    {canWrite && <Button variant="ghost" aria-label={`Delete report ${label(r.report_type)}`} onClick={() => remove.mutate(r.id)}><Trash2 className="h-4 w-4" /></Button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {(download.error || remove.error) && <ErrorState message={errorMessage(download.error ?? remove.error)} />}
      {list.data && list.data.total > list.data.page_size && (
        <div className="flex items-center justify-end gap-2 text-sm text-slate-400">
          <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page} of {pages}
          <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      )}
    </div>
  );
}

function SchedulesTab({ types }: { types: ReportType[] }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canWrite = can("reports:write");
  const allowed = types.filter((t) => t.allowed);
  const [form, setForm] = useState({ name: "", report_type: allowed[0]?.type ?? "", format: "pdf", frequency: "weekly" });
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const schedules = useQuery({ queryKey: ["report-schedules"], queryFn: () => apiRequest<ReportSchedule[]>("/reports/schedules") });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["report-schedules"] });
  const create = useMutation({ mutationFn: () => apiRequest("/reports/schedules", { method: "POST", body: form }), onSuccess: () => { setForm({ ...form, name: "" }); refresh(); } });
  const toggle = useMutation({ mutationFn: (s: ReportSchedule) => apiRequest(`/reports/schedules/${s.id}`, { method: "PATCH", body: { is_enabled: !s.is_enabled } }), onSuccess: refresh });
  const remove = useMutation({ mutationFn: (id: string) => apiRequest(`/reports/schedules/${id}`, { method: "DELETE" }), onSuccess: refresh });
  const label = (t: string) => types.find((x) => x.type === t)?.label ?? t;
  return (
    <div className="space-y-4">
      <p className="text-xs text-slate-400">The worker generates scheduled reports for the previous full period (UTC): daily at midnight, weekly on Mondays, monthly on the 1st. Generated reports appear in the Reports tab.</p>
      {schedules.isLoading ? <Spinner /> : schedules.error ? <ErrorState message={errorMessage(schedules.error)} /> : !schedules.data?.length ? (
        <EmptyState title="No schedules" />
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Schedule</th><th className="px-4 py-3">Frequency</th><th className="px-4 py-3">Next run</th><th className="px-4 py-3">Last run</th><th className="px-4 py-3" /></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {schedules.data.map((s) => (
                <tr key={s.id}>
                  <td className="px-4 py-3"><div className="text-slate-100">{s.name}</div><div className="text-xs text-slate-500">{label(s.report_type)} · {s.format.toUpperCase()}</div></td>
                  <td className="px-4 py-3 text-slate-300">{s.frequency} {!s.is_enabled && <Badge>disabled</Badge>}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{s.is_enabled ? formatDateTime(s.next_run_at) : "—"}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{formatDateTime(s.last_run_at)}{s.last_error && <div className="text-rose-300">{s.last_error}</div>}</td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {canWrite && (
                      <>
                        <Button variant="ghost" onClick={() => toggle.mutate(s)}>{s.is_enabled ? "Disable" : "Enable"}</Button>
                        <Button variant="ghost" aria-label={`Delete schedule ${s.name}`} onClick={() => remove.mutate(s.id)}><Trash2 className="h-4 w-4" /></Button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {(toggle.error || remove.error) && <ErrorState message={errorMessage(toggle.error ?? remove.error)} />}
      {canWrite && allowed.length > 0 && (
        <form className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <h2 className="font-medium text-slate-100">Add a schedule</h2>
          <div className="grid gap-3 sm:grid-cols-4">
            <Field label="Name"><input className={inputClass} value={form.name} onChange={set("name")} required minLength={3} maxLength={200} /></Field>
            <Field label="Report"><select className={inputClass} value={form.report_type} onChange={set("report_type")}>{allowed.map((t) => <option key={t.type} value={t.type}>{t.label}</option>)}</select></Field>
            <Field label="Format"><select className={inputClass} value={form.format} onChange={set("format")}><option value="pdf">PDF</option><option value="csv">CSV</option></select></Field>
            <Field label="Frequency"><select className={inputClass} value={form.frequency} onChange={set("frequency")}><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select></Field>
          </div>
          {create.error && <ErrorState message={errorMessage(create.error)} />}
          <Button type="submit" loading={create.isPending}>Add schedule</Button>
        </form>
      )}
    </div>
  );
}

export function ReportsPage() {
  const [tab, setTab] = useState<"reports" | "schedules">("reports");
  const types = useQuery({ queryKey: ["report-types"], queryFn: () => apiRequest<ReportType[]>("/reports/types"), staleTime: Infinity });
  return (
    <div>
      <PageHeader title="Reports" description="PDF and CSV reports from live Sentinel data, with a SHA-256 hash for each file. Each report type needs the permissions for the data it contains." />
      <div className="mb-4 flex gap-1 border-b border-slate-800" role="tablist">
        {(["reports", "schedules"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm capitalize ${tab === t ? "border-b-2 border-sky-500 text-slate-100" : "text-slate-400 hover:text-slate-200"}`}>
            {t}
          </button>
        ))}
      </div>
      {types.isLoading ? <Spinner /> : types.error ? <ErrorState message={errorMessage(types.error)} /> : tab === "reports" ? <ReportsTab types={types.data ?? []} /> : <SchedulesTab types={types.data ?? []} />}
    </div>
  );
}
