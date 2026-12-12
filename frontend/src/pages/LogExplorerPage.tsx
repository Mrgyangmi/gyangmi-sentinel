import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, KeyRound, Plus, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { useSearchParams } from "react-router";
import { EventDrawer, EventTable } from "../components/events";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Field,
  Modal,
  PageHeader,
  Spinner,
  inputClass,
} from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import { TIME_RANGES, rangeToIso } from "../lib/timeRange";
import type { TimeRangeId } from "../lib/timeRange";
import type {
  EventPage,
  IngestionBatch,
  IngestionFailure,
  IntegrityReport,
  LogSource,
  LogSourceWithKey,
  Page,
  SecurityEvent,
} from "../lib/types";

export const SOURCE_TYPES = [
  { id: "linux_auth", label: "Linux authentication (auth.log / secure)" },
  { id: "linux_syslog", label: "Linux syslog" },
  { id: "windows_security", label: "Windows Security event log" },
  { id: "json_app", label: "Application JSON logs" },
  { id: "firewall", label: "Firewall (iptables / nftables / UFW)" },
  { id: "postgresql", label: "PostgreSQL server log" },
  { id: "zeek", label: "Zeek network logs (JSON)" },
  { id: "suricata", label: "Suricata eve.json" },
];

// ------------------------------------------------------------------ Search

const EMPTY_FILTERS = { q: "", dataset: "", outcome: "", host: "", user: "", source_ip: "", origin: "" };

function initialFilters(params: URLSearchParams) {
  const out = { ...EMPTY_FILTERS };
  for (const key of Object.keys(out) as (keyof typeof EMPTY_FILTERS)[]) {
    const value = params.get(key);
    if (value) out[key] = value;
  }
  return out;
}

function SearchTab() {
  const [params] = useSearchParams();
  const fromLink = useMemo(() => initialFilters(params), [params]);
  const linked = Object.values(fromLink).some(Boolean);
  const [draft, setDraft] = useState(fromLink);
  const [applied, setApplied] = useState(fromLink);
  // Links from alerts may point at older activity, so they open with a wider range.
  const [range, setRange] = useState<TimeRangeId>(linked ? "7d" : "24h");
  const [open, setOpen] = useState<SecurityEvent | null>(null);
  const { start, end } = useMemo(() => rangeToIso(range), [range]);

  const query = useInfiniteQuery({
    queryKey: ["log-search", applied, start, end],
    queryFn: ({ pageParam }) =>
      apiRequest<EventPage>("/events", {
        query: { ...applied, start, end, size: 50, cursor: pageParam ?? undefined },
      }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
  });
  const events = query.data?.pages.flatMap((p) => p.items) ?? [];
  const first = query.data?.pages[0];

  function submit(e: FormEvent) {
    e.preventDefault();
    setApplied(draft);
  }
  const set = (key: keyof typeof EMPTY_FILTERS) => (e: { target: { value: string } }) =>
    setDraft({ ...draft, [key]: e.target.value });

  return (
    <>
      <form onSubmit={submit} className="mb-4 space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex flex-wrap gap-3">
          <div className="min-w-64 flex-1">
            <input className={inputClass} placeholder='Search text, e.g. "Failed password" or sudo -alice' value={draft.q} onChange={set("q")} aria-label="Search text" />
          </div>
          <div className="w-44">
            <select className={inputClass} value={range} onChange={(e) => setRange(e.target.value as TimeRangeId)} aria-label="Time range">
              {TIME_RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
            </select>
          </div>
          <Button type="submit">Search</Button>
        </div>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-6">
          <select className={inputClass} value={draft.dataset} onChange={set("dataset")} aria-label="Dataset">
            <option value="">All datasets</option>
            {SOURCE_TYPES.map((t) => <option key={t.id} value={t.id}>{t.id}</option>)}
          </select>
          <select className={inputClass} value={draft.outcome} onChange={set("outcome")} aria-label="Outcome">
            <option value="">Any outcome</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
          </select>
          <input className={inputClass} placeholder="Host" value={draft.host} onChange={set("host")} aria-label="Host" />
          <input className={inputClass} placeholder="User" value={draft.user} onChange={set("user")} aria-label="User" />
          <input className={inputClass} placeholder="Source IP" value={draft.source_ip} onChange={set("source_ip")} aria-label="Source IP" />
          <select className={inputClass} value={draft.origin} onChange={set("origin")} aria-label="Origin">
            <option value="">Real and synthetic</option>
            <option value="real">Real only</option>
            <option value="synthetic">Synthetic only</option>
          </select>
        </div>
      </form>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {query.isLoading ? <Spinner /> : query.error ? (
          <div className="p-4"><ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} /></div>
        ) : events.length === 0 ? (
          <EmptyState title="No matching events" description="Change the filters or the time range." />
        ) : (
          <>
            <div className="border-b border-slate-800 px-4 py-2 text-xs text-slate-400">
              {first?.total_is_exact ? "" : "More than "}{first?.total.toLocaleString()} matching events · showing {events.length}
            </div>
            <EventTable events={events} onOpen={setOpen} />
            {query.hasNextPage && (
              <div className="border-t border-slate-800 p-3 text-center">
                <Button variant="secondary" loading={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Load more</Button>
              </div>
            )}
          </>
        )}
      </div>
      {open && <EventDrawer event={open} onClose={() => setOpen(null)} />}
    </>
  );
}

// ------------------------------------------------------------------ Sources

const SAMPLE_FILES: Record<string, string> = {
  linux_auth: "linux_auth.log",
  linux_syslog: "linux_syslog.log",
  windows_security: "windows_security.ndjson",
  json_app: "app.ndjson",
  firewall: "firewall.log",
  postgresql: "postgresql.log",
  zeek: "zeek.log",
  suricata: "suricata_eve.log",
};

function KeyReveal({ source, onClose }: { source: LogSourceWithKey; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Modal title="Source key created" onClose={onClose}>
      <div className="space-y-4 text-sm">
        <p className="text-amber-300">Copy this key now. It is shown only once and cannot be recovered.</p>
        <div className="flex items-center gap-2 rounded-md bg-slate-950 p-3">
          <code className="flex-1 break-all text-sky-300" data-testid="source-key">{source.api_key}</code>
          <Button variant="ghost" aria-label="Copy key" onClick={() => void navigator.clipboard.writeText(source.api_key).then(() => setCopied(true))}>
            <Copy className="h-4 w-4" /> {copied ? "Copied" : "Copy"}
          </Button>
        </div>
        <p className="text-slate-400">Send events with the header <code>X-Sentinel-Source-Key</code>. Lab example with the synthetic samples (Docker); paste the key when asked:</p>
        <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-xs text-slate-300">{`docker compose exec backend python -m app.cli ship --synthetic samples/${SAMPLE_FILES[source.source_type] ?? "<file>"}`}</pre>
        <div className="flex justify-end"><Button onClick={onClose}>Done</Button></div>
      </div>
    </Modal>
  );
}

function CreateSourceModal({ onClose, onCreated }: { onClose: () => void; onCreated: (s: LogSourceWithKey) => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({ name: "", source_type: "linux_auth", description: "", retention_days: 90 });
  const create = useMutation({
    mutationFn: () => apiRequest<LogSourceWithKey>("/logs/sources", { method: "POST", body: form }),
    onSuccess: (s) => { void qc.invalidateQueries({ queryKey: ["log-sources"] }); onCreated(s); },
  });
  return (
    <Modal title="Add log source" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
        <Field label="Name" hint="Letters, digits, spaces, dot, dash and underscore.">
          <input className={inputClass} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="lab-web-01 auth" required />
        </Field>
        <Field label="Source type">
          <select className={inputClass} value={form.source_type} onChange={(e) => setForm({ ...form, source_type: e.target.value })}>
            {SOURCE_TYPES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
        </Field>
        <Field label="Description">
          <input className={inputClass} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
        <Field label="Retention (days)">
          <input className={inputClass} type="number" min={1} max={3650} value={form.retention_days} onChange={(e) => setForm({ ...form, retention_days: Number(e.target.value) })} />
        </Field>
        <p className="text-xs text-slate-500">Only add systems you own or are authorized to monitor.</p>
        {create.error && <ErrorState message={errorMessage(create.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={create.isPending}>Create source</Button>
        </div>
      </form>
    </Modal>
  );
}

function SourceActions({ source }: { source: LogSource }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [revealed, setRevealed] = useState<LogSourceWithKey | null>(null);
  const [report, setReport] = useState<IntegrityReport | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["log-sources"] });
  const verify = useMutation({
    mutationFn: () => apiRequest<IntegrityReport>(`/logs/sources/${source.id}/integrity`),
    onSuccess: setReport,
  });
  const rotate = useMutation({
    mutationFn: () => apiRequest<LogSourceWithKey>(`/logs/sources/${source.id}/rotate-key`, { method: "POST" }),
    onSuccess: (s) => { refresh(); setRevealed(s); },
  });
  const toggle = useMutation({
    mutationFn: () => apiRequest<LogSource>(`/logs/sources/${source.id}`, { method: "PATCH", body: { is_active: !source.is_active } }),
    onSuccess: refresh,
  });
  const retention = useMutation({
    mutationFn: () => apiRequest<{ deleted: number }>(`/logs/sources/${source.id}/retention`, { method: "POST" }),
    onSuccess: (r) => setMessage(`Retention applied: ${r.deleted} old events deleted.`),
  });
  const error = verify.error ?? rotate.error ?? toggle.error ?? retention.error;
  return (
    <div className="flex flex-col items-end gap-1">
      <div className="flex flex-wrap justify-end gap-1">
        <Button variant="ghost" loading={verify.isPending} onClick={() => verify.mutate()}><ShieldCheck className="h-4 w-4" /> Verify</Button>
        {can("sources:write") && (
          <>
            {source.source_type !== "agent" && (
              <Button variant="ghost" loading={rotate.isPending} onClick={() => rotate.mutate()}><KeyRound className="h-4 w-4" /> Rotate key</Button>
            )}
            <Button variant="ghost" loading={retention.isPending} onClick={() => retention.mutate()}>Apply retention</Button>
            <Button variant="ghost" loading={toggle.isPending} onClick={() => toggle.mutate()}>{source.is_active ? "Disable" : "Enable"}</Button>
          </>
        )}
      </div>
      {report && <span className={`text-xs ${report.valid ? "text-emerald-400" : "text-rose-400"}`}>{report.message} ({report.batches_checked} batches)</span>}
      {message && <span className="text-xs text-slate-400">{message}</span>}
      {error && <span className="text-xs text-rose-400">{errorMessage(error)}</span>}
      {revealed && <KeyReveal source={revealed} onClose={() => setRevealed(null)} />}
    </div>
  );
}

function SourcesTab() {
  const { can } = useAuth();
  const [creating, setCreating] = useState(false);
  const [revealed, setRevealed] = useState<LogSourceWithKey | null>(null);
  const sources = useQuery({
    queryKey: ["log-sources"],
    queryFn: () => apiRequest<LogSource[]>("/logs/sources"),
    refetchOnMount: "always",
    refetchInterval: 15_000,
  });
  const batches = useQuery({
    queryKey: ["log-batches"],
    queryFn: () => apiRequest<Page<IngestionBatch>>("/logs/batches", { query: { page_size: 20 } }),
    refetchOnMount: "always",
    refetchInterval: 15_000,
  });
  const names = Object.fromEntries((sources.data ?? []).map((s) => [s.id, s.name]));
  const statusTone = { stored: "green", partial: "amber", rejected: "red" } as const;

  return (
    <div className="space-y-6">
      <div className="flex justify-end">
        {can("sources:write") && <Button onClick={() => setCreating(true)}><Plus className="h-4 w-4" /> Add log source</Button>}
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {sources.isLoading ? <Spinner /> : sources.error ? (
          <div className="p-4"><ErrorState message={errorMessage(sources.error)} /></div>
        ) : !sources.data?.length ? (
          <EmptyState title="No log sources yet" description="Add a source to get an ingest key for your collector." />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Source</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Events</th><th className="px-4 py-3">Last seen</th><th className="px-4 py-3">Retention</th><th className="px-4 py-3"><span className="sr-only">Actions</span></th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {sources.data.map((s) => (
                <tr key={s.id}>
                  <td className="px-4 py-3">
                    <div className="font-medium text-slate-100">{s.name}</div>
                    <div className="font-mono text-xs text-slate-500">{s.source_type} · key {s.api_key_prefix}…</div>
                  </td>
                  <td className="px-4 py-3">{s.is_active ? <Badge tone="green">Active</Badge> : <Badge>Disabled</Badge>}</td>
                  <td className="px-4 py-3 font-mono text-xs">{s.events_accepted_total.toLocaleString()}</td>
                  <td className="px-4 py-3 text-slate-400">{formatDateTime(s.last_seen_at)}</td>
                  <td className="px-4 py-3 text-slate-400">{s.retention_days} days</td>
                  <td className="px-4 py-3"><SourceActions source={s} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <section className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        <h2 className="border-b border-slate-800 px-4 py-3 text-sm font-medium text-slate-300">Recent ingestion batches</h2>
        {batches.isLoading ? <Spinner /> : !batches.data?.items.length ? (
          <EmptyState title="Nothing received yet" />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Received</th><th className="px-4 py-3">Source</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Accepted</th><th className="px-4 py-3">Duplicates</th><th className="px-4 py-3">Failed</th><th className="px-4 py-3">Time</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {batches.data.items.map((b) => (
                <tr key={b.id}>
                  <td className="px-4 py-2 text-slate-400">{formatDateTime(b.received_at)}</td>
                  <td className="px-4 py-2">{names[b.source_id] ?? "—"}</td>
                  <td className="px-4 py-2"><Badge tone={statusTone[b.status]}>{b.status}</Badge></td>
                  <td className="px-4 py-2 font-mono text-xs">{b.accepted}</td>
                  <td className="px-4 py-2 font-mono text-xs">{b.duplicates}</td>
                  <td className="px-4 py-2 font-mono text-xs">{b.failed}</td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-400">{b.processing_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {creating && <CreateSourceModal onClose={() => setCreating(false)} onCreated={(s) => { setCreating(false); setRevealed(s); }} />}
      {revealed && <KeyReveal source={revealed} onClose={() => setRevealed(null)} />}
    </div>
  );
}

// ------------------------------------------------------------------ Failures

function FailuresTab() {
  const failures = useQuery({
    queryKey: ["log-failures"],
    queryFn: () => apiRequest<Page<IngestionFailure>>("/logs/failures", { query: { page_size: 50 } }),
    refetchOnMount: "always",
  });
  if (failures.isLoading) return <Spinner />;
  if (failures.error) return <ErrorState message={errorMessage(failures.error)} />;
  if (!failures.data?.items.length) return <EmptyState title="No ingestion failures" description="Events that fail validation or parsing are listed here instead of being dropped." />;
  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
      <div className="border-b border-slate-800 px-4 py-2 text-xs text-slate-400">{failures.data.total} failures recorded (excerpts are redacted)</div>
      <table className="w-full text-left text-sm">
        <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
          <tr><th className="px-4 py-3">Received</th><th className="px-4 py-3">Reason</th><th className="px-4 py-3">Detail</th><th className="px-4 py-3">Raw excerpt</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {failures.data.items.map((f) => (
            <tr key={f.id}>
              <td className="px-4 py-2 whitespace-nowrap text-slate-400">{formatDateTime(f.received_at)}</td>
              <td className="px-4 py-2"><Badge tone="red">{f.reason}</Badge></td>
              <td className="px-4 py-2 text-slate-300">{f.detail}</td>
              <td className="max-w-md truncate px-4 py-2 font-mono text-xs text-slate-500" title={f.raw_excerpt}>{f.raw_excerpt}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function LogExplorerPage() {
  const { can } = useAuth();
  const tabs = [
    { id: "search", label: "Search", show: true },
    { id: "sources", label: "Sources", show: can("sources:read") },
    { id: "failures", label: "Ingestion failures", show: can("sources:read") },
  ].filter((t) => t.show);
  const [tab, setTab] = useState("search");
  return (
    <div>
      <PageHeader title="Log Explorer" description="Search raw and normalized logs, manage log sources and review ingestion problems." />
      <div className="mb-5 flex gap-1 border-b border-slate-800" role="tablist">
        {tabs.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === t.id ? "border-sky-500 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"}`}>
            {t.label}
          </button>
        ))}
      </div>
      {tab === "search" && <SearchTab />}
      {tab === "sources" && <SourcesTab />}
      {tab === "failures" && <FailuresTab />}
    </div>
  );
}
