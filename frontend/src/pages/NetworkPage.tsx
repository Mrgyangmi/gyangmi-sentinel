import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { BarList, Histogram } from "../components/charts";
import { Panel, Tile, formatBytes } from "../components/panels";
import { EmptyState, ErrorState, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { errorMessage } from "../lib/format";
import type { NetworkOverview } from "../lib/types";

const RANGES = [
  { id: "1h", label: "Last hour" },
  { id: "24h", label: "Last 24 hours" },
  { id: "7d", label: "Last 7 days" },
  { id: "30d", label: "Last 30 days" },
] as const;

/** Suricata severity 1 is the most severe. Labels in words, never colour alone. */
export const IDS_SEVERITY_LABEL: Record<string, string> = { "1": "1 (high)", "2": "2 (medium)", "3": "3 (low)", "4": "4 (informational)" };

function relabel(data: Record<string, number>, labels: Record<string, string>): Record<string, number> {
  return Object.fromEntries(Object.entries(data).map(([k, v]) => [labels[k] ?? k, v]));
}

export function NetworkPage() {
  const [range, setRange] = useState<NetworkOverview["range"]>("24h");
  const navigate = useNavigate();
  const overview = useQuery({
    queryKey: ["network", range],
    queryFn: () => apiRequest<NetworkOverview>("/network/overview", { query: { range } }),
    refetchInterval: 60_000,
  });
  const d = overview.data;
  const logs = (filter: Record<string, string>) => navigate(`/logs?${new URLSearchParams(filter)}`);

  return (
    <div>
      <PageHeader
        title="Network Monitoring"
        description="Connections, DNS, HTTP, TLS and IDS alerts from Zeek and Suricata. Monitor only networks you own or are authorized to monitor."
        actions={
          <select className={inputClass} aria-label="Time range" value={range} onChange={(e) => setRange(e.target.value as NetworkOverview["range"])}>
            {RANGES.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
          </select>
        }
      />
      {overview.isLoading && <Spinner />}
      {overview.isError && <ErrorState message={errorMessage(overview.error)} onRetry={() => overview.refetch()} />}
      {d && d.events === 0 && (
        <EmptyState
          title="No network telemetry in this range"
          description="Create a log source of type zeek or suricata in Log Explorer and send Zeek JSON logs or Suricata eve.json to it, or let an enrolled agent tail them (log types zeek and suricata in the agent policy). The samples folder has synthetic examples."
        />
      )}
      {d && d.events > 0 && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
            <Tile label="Network events" value={d.events.toLocaleString()} />
            <Tile label="Traffic observed" value={formatBytes(d.bytes)} note="Bytes in both directions (flows)" />
            <Tile label="IDS alerts" value={d.ids_alerts.toLocaleString()} note="Suricata alerts and Zeek notices" />
            <Tile label="Blocked or dropped" value={d.blocked.toLocaleString()} />
            <Tile label="DNS queries" value={d.dns_queries.toLocaleString()} />
            <Tile label="Failed DNS lookups" value={d.dns_failed.toLocaleString()} note={d.dns_queries ? `${Math.round((d.dns_failed / d.dns_queries) * 100)}% of queries` : undefined} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Network events over time">
              <Histogram buckets={d.histogram} interval={d.interval} unit="network events" />
            </Panel>
            <Panel title="IDS alerts over time">
              <Histogram buckets={d.ids_histogram} interval={d.interval} unit="IDS alerts" />
            </Panel>
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <Panel title="IDS signatures" action={<Link className="text-xs text-sky-400 hover:text-sky-300" to="/logs?dataset=suricata">Suricata events</Link>}>
              <BarList data={d.ids_signatures} onSelect={(sig) => logs({ q: `"${sig}"` })} />
            </Panel>
            <Panel title="IDS alerts by Suricata severity">
              <BarList data={relabel(d.ids_by_severity, IDS_SEVERITY_LABEL)} />
            </Panel>
            <Panel title="Events by sensor log">
              <BarList data={d.by_dataset} onSelect={(ds) => logs({ dataset: ds })} />
            </Panel>
            <Panel title="Top talkers by bytes">
              <BarList data={d.top_talkers_bytes} onSelect={(ip) => logs({ source_ip: ip })} />
              <p className="mt-2 text-xs text-slate-500">Values are bytes.</p>
            </Panel>
            <Panel title="Top source IPs">
              <BarList data={d.top_sources} onSelect={(ip) => logs({ source_ip: ip })} />
            </Panel>
            <Panel title="Top destination IPs">
              <BarList data={d.top_destinations} onSelect={(ip) => logs({ q: `"${ip}"` })} />
            </Panel>
            <Panel title="Top destination ports">
              <BarList data={d.top_ports} />
            </Panel>
            <Panel title="Application protocols">
              <BarList data={d.protocols} />
            </Panel>
            <Panel title="Transport protocols">
              <BarList data={d.transports} />
            </Panel>
            <Panel title="Top DNS names queried">
              <BarList data={d.top_domains} onSelect={(name) => logs({ q: `"${name}"` })} />
            </Panel>
            <Panel title="TLS server names">
              <BarList data={d.tls_server_names} />
            </Panel>
          </div>
          <p className="text-xs text-slate-500">
            Counts come from metadata Zeek and Suricata log (no packet contents are stored). An IDS alert is a signature match to investigate, not proof of compromise.
          </p>
        </div>
      )}
    </div>
  );
}
