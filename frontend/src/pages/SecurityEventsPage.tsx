import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { BarList, Histogram } from "../components/charts";
import { EventDrawer, EventTable } from "../components/events";
import { EmptyState, ErrorState, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { errorMessage } from "../lib/format";
import { TIME_RANGES, rangeToIso } from "../lib/timeRange";
import type { TimeRangeId } from "../lib/timeRange";
import type { EventPage, EventStats, SecurityEvent } from "../lib/types";

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="mb-3 text-sm font-medium text-slate-300">{title}</h2>
      {children}
    </section>
  );
}

export function SecurityEventsPage() {
  const [range, setRange] = useState<TimeRangeId>("24h");
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [open, setOpen] = useState<SecurityEvent | null>(null);
  const { start, end } = useMemo(() => rangeToIso(range), [range]);
  const query = { start, end, ...filters };

  const stats = useQuery({
    queryKey: ["event-stats", query],
    queryFn: () => apiRequest<EventStats>("/events/stats", { query }),
    refetchInterval: 30_000,
  });
  const recent = useQuery({
    queryKey: ["events-recent", query],
    queryFn: () => apiRequest<EventPage>("/events", { query: { ...query, size: 25 } }),
    refetchInterval: 30_000,
  });
  const addFilter = (key: string) => (value: string) => setFilters((f) => ({ ...f, [key]: value }));

  return (
    <div>
      <PageHeader
        title="Security Events"
        description="Normalized events from your log sources. Refreshes every 30 seconds."
        actions={
          <select className={inputClass} value={range} onChange={(e) => setRange(e.target.value as TimeRangeId)} aria-label="Time range">
            {TIME_RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        }
      />
      {Object.keys(filters).length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-2 text-sm">
          {Object.entries(filters).map(([k, v]) => (
            <button key={k} onClick={() => setFilters((f) => { const next = { ...f }; delete next[k as keyof typeof next]; return next; })} className="rounded-full bg-sky-950 px-3 py-1 text-sky-200 ring-1 ring-sky-800 hover:bg-sky-900">
              {k}: {v} ✕
            </button>
          ))}
          <button className="text-slate-400 hover:text-slate-200" onClick={() => setFilters({})}>Clear all</button>
        </div>
      )}
      {stats.error ? (
        <ErrorState message={errorMessage(stats.error)} onRetry={() => void stats.refetch()} />
      ) : stats.isLoading || !stats.data ? (
        <Spinner />
      ) : stats.data.total === 0 ? (
        <EmptyState title="No events in this time range" description="Create a log source in Log Explorer → Sources and send events to it, or choose a longer time range." />
      ) : (
        <div className="grid gap-4 lg:grid-cols-3">
          <section className="rounded-lg border border-slate-800 bg-slate-900 p-4 lg:col-span-3">
            <div className="mb-3 flex items-baseline justify-between">
              <h2 className="text-sm font-medium text-slate-300">Events over time</h2>
              <span className="text-2xl font-semibold text-slate-100">{stats.data.total.toLocaleString()}</span>
            </div>
            <Histogram buckets={stats.data.histogram} interval={stats.data.interval} />
          </section>
          <Panel title="By category"><BarList data={stats.data.by_category} onSelect={addFilter("category")} /></Panel>
          <Panel title="By outcome"><BarList data={stats.data.by_outcome} onSelect={addFilter("outcome")} /></Panel>
          <Panel title="By dataset"><BarList data={stats.data.by_dataset} onSelect={addFilter("dataset")} /></Panel>
          <Panel title="Top source IPs"><BarList data={stats.data.top_source_ips} onSelect={addFilter("source_ip")} /></Panel>
          <Panel title="Top users"><BarList data={stats.data.top_users} onSelect={addFilter("user")} /></Panel>
        </div>
      )}
      <section className="mt-6 overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        <h2 className="border-b border-slate-800 px-4 py-3 text-sm font-medium text-slate-300">Recent events</h2>
        {recent.isLoading ? <Spinner /> : recent.error ? (
          <div className="p-4"><ErrorState message={errorMessage(recent.error)} /></div>
        ) : recent.data && recent.data.items.length > 0 ? (
          <EventTable events={recent.data.items} onOpen={setOpen} />
        ) : (
          <EmptyState title="No recent events" />
        )}
      </section>
      {open && <EventDrawer event={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
