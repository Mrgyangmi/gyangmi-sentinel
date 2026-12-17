import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { SEVERITIES, SeverityBadge, StatusBadge } from "../components/alerts";
import { BarList, Histogram } from "../components/charts";
import { Panel, Tile, formatBytes } from "../components/panels";
import { Badge, ErrorState, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Overview } from "../lib/types";

const RANGES = [
  { id: "24h", label: "Last 24 hours" },
  { id: "7d", label: "Last 7 days" },
  { id: "30d", label: "Last 30 days" },
] as const;

const CHECK_LABELS: Record<string, string> = {
  database: "PostgreSQL",
  elasticsearch: "Elasticsearch",
  redis: "Redis",
  detection_worker: "Detection worker",
};

/** "2 h 5 min" style durations for mean time to acknowledge / resolve. */
export function formatDuration(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours} h ${minutes % 60} min`;
  return `${Math.round(hours / 24)} days`;
}

/** Change against the previous period of the same length, as text (never colour alone). */
export function formatChange(current: number, previous: number): string {
  if (previous === 0) return current === 0 ? "no change" : "none in previous period";
  const pct = Math.round(((current - previous) / previous) * 100);
  if (pct === 0) return "same as previous period";
  return `${pct > 0 ? "+" : ""}${pct}% vs previous period`;
}

function HealthRow({ name, state }: { name: string; state: string }) {
  const tone = state === "ok" ? "green" : state === "never_run" ? "slate" : "red";
  const text = { ok: "ok", unavailable: "unavailable", stale: "not running", never_run: "no runs yet" }[state] ?? state;
  return (
    <li className="flex items-center justify-between py-1.5 text-sm">
      <span className="text-slate-300">{CHECK_LABELS[name] ?? name}</span>
      <Badge tone={tone}>{text}</Badge>
    </li>
  );
}

export function OverviewPage() {
  const [range, setRange] = useState<Overview["range"]>("24h");
  const navigate = useNavigate();
  const overview = useQuery({
    queryKey: ["overview", range],
    queryFn: () => apiRequest<Overview>("/dashboard/overview", { query: { range } }),
    refetchInterval: 30_000,
  });
  const data = overview.data;
  const ev = data?.events;
  const al = data?.alerts;

  return (
    <div>
      <PageHeader
        title="Security Overview"
        description="Current state of your organization from real events, alerts, rules and sources. Refreshes every 30 seconds."
        actions={
          <select className={inputClass} aria-label="Time range" value={range} onChange={(e) => setRange(e.target.value as Overview["range"])}>
            {RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        }
      />
      {overview.isLoading && <Spinner />}
      {overview.isError && <ErrorState message={errorMessage(overview.error)} onRetry={() => overview.refetch()} />}
      {data && (
        <div className="space-y-4">
          {data.unavailable.includes("events") && (
            <p role="status" className="rounded-md border border-amber-800 bg-amber-950/40 px-3 py-2 text-sm text-amber-200">
              Event statistics are unavailable right now (Elasticsearch did not answer). Other sections are current.
            </p>
          )}

          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
            {ev && <Tile label="Events" value={ev.total.toLocaleString()} note={formatChange(ev.total, ev.previous_total)} to="/events" />}
            {ev && <Tile label="Failed outcomes" value={ev.failures.toLocaleString()} note={ev.total ? `${Math.round((ev.failures / ev.total) * 100)}% of events` : undefined} to="/logs?outcome=failure" />}
            {al && <Tile label="Open critical + high" value={(al.open_by_severity.critical + al.open_by_severity.high).toLocaleString()} note={`${al.unassigned_open} open alerts unassigned`} to="/alerts" />}
            {al && <Tile label="Alerts raised" value={al.created.toLocaleString()} note={`${al.escalated_open} escalated, still open`} to="/alerts" />}
            {al && <Tile label="Mean time to acknowledge" value={formatDuration(al.mean_seconds_to_acknowledge)} note={`Resolve: ${formatDuration(al.mean_seconds_to_resolve)}`} />}
            {data.collection && <Tile label="Silent log sources" value={data.collection.sources_silent} note={`of ${data.collection.sources_active} active, no events in 24 h`} to="/logs" />}
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            {ev && (
              <Panel title="Events over time">
                <Histogram buckets={ev.histogram} interval={ev.interval} />
              </Panel>
            )}
            {al && (
              <Panel title="Alerts raised over time">
                <Histogram
                  buckets={al.histogram.map((b) => ({ timestamp: b.timestamp, count: SEVERITIES.reduce((n, s) => n + b[s], 0) }))}
                  interval={data.interval}
                  unit="alerts"
                  detail={(i) => {
                    const b = al.histogram[i];
                    return b ? SEVERITIES.filter((s) => b[s] > 0).map((s) => `${s}: ${b[s]}`) : [];
                  }}
                />
              </Panel>
            )}
          </div>

          <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-3">
            {al && (
              <Panel title="Open alerts by severity">
                <ul className="space-y-1.5">
                  {SEVERITIES.map((s) => (
                    <li key={s}>
                      <Link to={`/alerts?severity=${s}`} className="flex items-center justify-between rounded px-2 py-1 hover:bg-slate-800">
                        <SeverityBadge severity={s} />
                        <span className="font-mono text-sm text-slate-200">{al.open_by_severity[s]}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
                <p className="mt-3 text-xs text-slate-500">
                  Oldest open alert: {al.oldest_open_at ? formatDateTime(al.oldest_open_at) : "none"}
                </p>
              </Panel>
            )}
            {al && (
              <Panel title="Rules that raised most alerts">
                <BarList data={Object.fromEntries(al.top_rules.map((r) => [r.name, r.count]))} onSelect={() => navigate("/rules")} />
              </Panel>
            )}
            {ev && (
              <Panel title="Top source IPs">
                <BarList data={ev.top_source_ips} onSelect={(ip) => navigate(`/logs?source_ip=${encodeURIComponent(ip)}`)} />
              </Panel>
            )}
            {ev && (
              <Panel title="Events by log type">
                <BarList data={ev.by_dataset} onSelect={(d) => navigate(`/logs?dataset=${encodeURIComponent(d)}`)} />
              </Panel>
            )}
            {ev && (
              <Panel title="Top users">
                <BarList data={ev.top_users} onSelect={(u) => navigate(`/logs?user=${encodeURIComponent(u)}`)} />
              </Panel>
            )}
            <Panel title="System health">
              <ul className="divide-y divide-slate-800">
                {Object.entries(data.system.checks).map(([name, state]) => <HealthRow key={name} name={name} state={state} />)}
              </ul>
              <p className="mt-2 text-xs text-slate-500">Last detection run: {formatDateTime(data.system.worker_last_run_at)}</p>
            </Panel>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            {al && (
              <Panel title="Recent open alerts" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/alerts">All alerts</Link>}>
                {al.recent.length === 0 ? (
                  <p className="text-sm text-slate-500">No open alerts.</p>
                ) : (
                  <ul className="divide-y divide-slate-800">
                    {al.recent.map((a) => (
                      <li key={a.id} className="flex items-center gap-3 py-2 text-sm">
                        <SeverityBadge severity={a.severity} />
                        <Link to={`/alerts?id=${a.id}`} className="min-w-0 flex-1 truncate text-slate-200 hover:text-sky-300">{a.title}</Link>
                        {a.synthetic && <Badge tone="amber">synthetic</Badge>}
                        <StatusBadge status={a.status} />
                        <span className="hidden text-xs text-slate-500 sm:inline">{formatDateTime(a.last_seen)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            )}
            {ev && (
              <Panel title="Latest events" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/logs">Log Explorer</Link>}>
                {ev.recent.length === 0 ? (
                  <p className="text-sm text-slate-500">No events in this range.</p>
                ) : (
                  <ul className="divide-y divide-slate-800">
                    {ev.recent.map((e) => (
                      <li key={e.event.id} className="py-2 text-sm">
                        <div className="flex gap-2 text-xs text-slate-500">
                          <span>{formatDateTime(e["@timestamp"])}</span>
                          <span>{e.host?.name}</span>
                          <span>{e.event.dataset}</span>
                        </div>
                        <div className="truncate font-mono text-xs text-slate-300">{e.message}</div>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            )}
          </div>

          {(data.endpoints || data.network) && (
            <div className="grid gap-4 lg:grid-cols-2">
              {data.endpoints && (
                <Panel title="Endpoints" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/endpoints">Endpoint Inventory</Link>}>
                  {data.endpoints.total === 0 ? (
                    <p className="text-sm text-slate-500">No endpoints enrolled yet.</p>
                  ) : (
                    <dl className="grid grid-cols-4 gap-2 text-sm">
                      <div><dt className="text-xs text-slate-500">Enrolled</dt><dd className="text-slate-200">{data.endpoints.total}</dd></div>
                      <div><dt className="text-xs text-slate-500">Online</dt><dd className="text-slate-200">{data.endpoints.online}</dd></div>
                      <div><dt className="text-xs text-slate-500">Offline</dt><dd className={data.endpoints.offline ? "text-amber-300" : "text-slate-200"}>{data.endpoints.offline}</dd></div>
                      <div><dt className="text-xs text-slate-500">Revoked</dt><dd className="text-slate-200">{data.endpoints.revoked}</dd></div>
                    </dl>
                  )}
                </Panel>
              )}
              {data.network && (
                <Panel title="Network" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/network">Network Monitoring</Link>}>
                  <dl className="grid grid-cols-4 gap-2 text-sm">
                    <div><dt className="text-xs text-slate-500">Events</dt><dd className="text-slate-200">{data.network.events.toLocaleString()}</dd></div>
                    <div><dt className="text-xs text-slate-500">Traffic</dt><dd className="text-slate-200">{formatBytes(data.network.bytes)}</dd></div>
                    <div><dt className="text-xs text-slate-500">IDS alerts</dt><dd className="text-slate-200">{data.network.ids_alerts.toLocaleString()}</dd></div>
                    <div><dt className="text-xs text-slate-500">Failed DNS</dt><dd className="text-slate-200">{data.network.dns_failed.toLocaleString()}</dd></div>
                  </dl>
                  {Object.keys(data.network.top_signatures).length > 0 && (
                    <>
                      <h3 className="mt-3 mb-1 text-xs font-medium text-slate-400">Top IDS signatures</h3>
                      <BarList data={data.network.top_signatures} />
                    </>
                  )}
                </Panel>
              )}
            </div>
          )}

          {data.mitre && (
            <Panel title="MITRE ATT&CK coverage" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/mitre">MITRE ATT&CK</Link>}>
              {!data.mitre.loaded ? (
                <p className="text-sm text-slate-400">ATT&CK data is not loaded yet. Open the MITRE ATT&CK page for the one-time import command.</p>
              ) : (
                <div className="grid gap-4 text-sm sm:grid-cols-3">
                  <dl>
                    <dt className="text-xs text-slate-500">Techniques with an enabled rule (v{data.mitre.version})</dt>
                    <dd className="text-slate-200">{data.mitre.techniques_covered} / {data.mitre.techniques_total}</dd>
                  </dl>
                  <div className="sm:col-span-2">
                    <div className="text-xs text-slate-500">Most frequent techniques in alerts (30 days, mapped from rules, not proof)</div>
                    {data.mitre.top_alert_techniques.length === 0 ? <p className="text-slate-400">No mapped alerts.</p> : (
                      <ul className="mt-1 space-y-0.5">
                        {data.mitre.top_alert_techniques.map((t) => (
                          <li key={t.id} className="flex justify-between gap-2 text-slate-300"><span><span className="font-mono text-xs text-slate-500">{t.id}</span> {t.name ?? ""}</span><span>{t.alerts}</span></li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}
            </Panel>
          )}

          {data.response && (
            <Panel title="Response workflows" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/response">Response Workflows</Link>}>
              <dl className="grid grid-cols-2 gap-4 text-sm sm:grid-cols-4">
                <div><dt className="text-xs text-slate-500">Steps awaiting approval</dt><dd className={`text-2xl font-semibold ${data.response.awaiting_approval ? "text-amber-300" : "text-slate-200"}`}>{data.response.awaiting_approval}</dd></div>
                <div><dt className="text-xs text-slate-500">Manual tasks open</dt><dd className={`text-2xl font-semibold ${data.response.waiting_manual ? "text-amber-300" : "text-slate-200"}`}>{data.response.waiting_manual}</dd></div>
              </dl>
            </Panel>
          )}

          {(data.incidents || data.intel) && (
            <div className="grid gap-4 lg:grid-cols-2">
              {data.incidents && (
                <Panel title="Incidents" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/incidents">Incident Center</Link>}>
                  <dl className="grid grid-cols-4 gap-2 text-sm">
                    <div><dt className="text-xs text-slate-500">Active</dt><dd className="text-slate-200">{data.incidents.open}</dd></div>
                    <div><dt className="text-xs text-slate-500">Critical / high</dt><dd className={data.incidents.open_by_severity.critical + data.incidents.open_by_severity.high ? "text-rose-300" : "text-slate-200"}>{data.incidents.open_by_severity.critical + data.incidents.open_by_severity.high}</dd></div>
                    <div><dt className="text-xs text-slate-500">Unassigned</dt><dd className="text-slate-200">{data.incidents.unassigned_open}</dd></div>
                    <div><dt className="text-xs text-slate-500">Mean time to resolve</dt><dd className="text-slate-200">{formatDuration(data.incidents.mean_seconds_to_resolve)}</dd></div>
                  </dl>
                </Panel>
              )}
              {data.intel && (
                <Panel title="Threat intelligence" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/threat-intel">Threat Intelligence</Link>}>
                  <dl className="grid grid-cols-4 gap-2 text-sm">
                    <div><dt className="text-xs text-slate-500">Active indicators</dt><dd className="text-slate-200">{data.intel.active}</dd></div>
                    <div><dt className="text-xs text-slate-500">Seen in events</dt><dd className={data.intel.with_hits ? "text-amber-300" : "text-slate-200"}>{data.intel.with_hits}</dd></div>
                    <div><dt className="text-xs text-slate-500">Awaiting review</dt><dd className="text-slate-200">{data.intel.unverified}</dd></div>
                    <div><dt className="text-xs text-slate-500">Feeds failing</dt><dd className={data.intel.feeds_failing ? "text-rose-300" : "text-slate-200"}>{data.intel.feeds_failing} / {data.intel.feeds}</dd></div>
                  </dl>
                </Panel>
              )}
            </div>
          )}

          <div className="grid gap-4 lg:grid-cols-2">
            {data.collection && (
              <Panel title="Collection status">
                <dl className="grid grid-cols-3 gap-2 text-sm">
                  <div><dt className="text-xs text-slate-500">Active sources</dt><dd className="text-slate-200">{data.collection.sources_active} / {data.collection.sources_total}</dd></div>
                  <div><dt className="text-xs text-slate-500">Accepted</dt><dd className="text-slate-200">{data.collection.accepted.toLocaleString()}</dd></div>
                  <div><dt className="text-xs text-slate-500">Rejected lines</dt><dd className="text-slate-200">{data.collection.failure_records.toLocaleString()}</dd></div>
                </dl>
                {data.collection.silent_sources.length > 0 && (
                  <>
                    <h3 className="mt-3 text-xs font-medium text-slate-400">Silent for more than 24 hours</h3>
                    <ul className="mt-1 space-y-1 text-sm">
                      {data.collection.silent_sources.map((s) => (
                        <li key={s.source_id} className="flex justify-between">
                          <span className="text-slate-300">{s.name} <span className="text-xs text-slate-500">({s.source_type})</span></span>
                          <span className="text-xs text-slate-500">{s.last_seen_at ? `last seen ${formatDateTime(s.last_seen_at)}` : "never sent"}</span>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </Panel>
            )}
            {data.rules && (
              <Panel title="Detection rule health" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/rules">Rules</Link>}>
                <dl className="grid grid-cols-3 gap-2 text-sm">
                  <div><dt className="text-xs text-slate-500">Enabled</dt><dd className="text-slate-200">{data.rules.enabled} / {data.rules.total}</dd></div>
                  <div><dt className="text-xs text-slate-500">Failing</dt><dd className="text-slate-200">{data.rules.failing}</dd></div>
                  <div><dt className="text-xs text-slate-500">Not run yet</dt><dd className="text-slate-200">{data.rules.never_run}</dd></div>
                </dl>
                {data.rules.failing_rules.length > 0 && (
                  <ul className="mt-3 space-y-1 text-sm">
                    {data.rules.failing_rules.map((r) => (
                      <li key={r.rule_id}>
                        <span className="text-rose-300">{r.name}</span>
                        <span className="block truncate text-xs text-slate-500">{r.error}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
