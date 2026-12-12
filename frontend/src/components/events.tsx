import { X } from "lucide-react";
import type { SecurityEvent } from "../lib/types";
import { formatDateTime } from "../lib/format";
import { Badge } from "./ui";

export function OutcomeBadge({ outcome }: { outcome?: string }) {
  if (outcome === "failure") return <Badge tone="red">failure</Badge>;
  if (outcome === "success") return <Badge tone="green">success</Badge>;
  return <Badge>{outcome ?? "n/a"}</Badge>;
}

export function OriginBadge({ origin }: { origin: string }) {
  return origin === "synthetic" ? <Badge tone="amber">synthetic</Badge> : null;
}

export function EventTable({ events, onOpen }: { events: SecurityEvent[]; onOpen: (e: SecurityEvent) => void }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-4 py-3">Time (local)</th>
            <th className="px-4 py-3">Dataset</th>
            <th className="px-4 py-3">Action</th>
            <th className="px-4 py-3">Outcome</th>
            <th className="px-4 py-3">Host</th>
            <th className="px-4 py-3">User</th>
            <th className="px-4 py-3">Source IP</th>
            <th className="px-4 py-3">Message</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800">
          {events.map((e) => (
            <tr key={e.event.id} className="cursor-pointer hover:bg-slate-800/40" onClick={() => onOpen(e)}>
              <td className="px-4 py-2 whitespace-nowrap text-slate-400">{formatDateTime(e["@timestamp"])}</td>
              <td className="px-4 py-2 font-mono text-xs">{e.event.dataset}</td>
              <td className="px-4 py-2 font-mono text-xs">{e.event.action ?? "—"}</td>
              <td className="px-4 py-2"><OutcomeBadge outcome={e.event.outcome} /></td>
              <td className="px-4 py-2">{e.host?.name ?? "—"}</td>
              <td className="px-4 py-2">{e.user?.name ?? "—"}</td>
              <td className="px-4 py-2 font-mono text-xs">{e.source?.ip ?? "—"}</td>
              <td className="max-w-md truncate px-4 py-2 text-slate-400">
                <span className="mr-2"><OriginBadge origin={e.event.dataset_origin} /></span>
                {e.message}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Row({ label, value }: { label: string; value: unknown }) {
  if (value === undefined || value === null || value === "") return null;
  return (
    <div className="grid grid-cols-3 gap-2 border-b border-slate-800 py-1.5 text-sm">
      <dt className="text-slate-500">{label}</dt>
      <dd className="col-span-2 font-mono text-xs break-all text-slate-200">
        {Array.isArray(value) ? value.join(", ") : String(value)}
      </dd>
    </div>
  );
}

export function EventDrawer({ event, onClose }: { event: SecurityEvent; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" role="dialog" aria-modal="true" aria-label="Event details" onClick={onClose}>
      <aside className="h-full w-full max-w-2xl overflow-y-auto border-l border-slate-800 bg-slate-900 p-6" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <h2 className="font-semibold text-slate-100">Event details</h2>
            <p className="mt-1 text-xs text-slate-500">Stored times are UTC; shown in your local time.</p>
          </div>
          <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        {event.event.dataset_origin === "synthetic" && (
          <p className="mb-4 rounded-md border border-amber-800 bg-amber-950/40 p-2 text-xs text-amber-200">
            Synthetic test event — not from a real system.
          </p>
        )}
        <p className="mb-4 rounded-md bg-slate-950 p-3 font-mono text-xs break-all text-slate-200">{event.message}</p>
        <dl>
          <Row label="Timestamp (UTC)" value={event["@timestamp"]} />
          <Row label="Ingested (UTC)" value={event.event.ingested} />
          <Row label="Event ID" value={event.event.id} />
          <Row label="Dataset" value={event.event.dataset} />
          <Row label="Category" value={event.event.category} />
          <Row label="Type" value={event.event.type} />
          <Row label="Action" value={event.event.action} />
          <Row label="Outcome" value={event.event.outcome} />
          <Row label="Event code" value={event.event.code} />
          <Row label="Host" value={event.host?.name} />
          <Row label="Host OS" value={event.host?.os?.family} />
          <Row label="User" value={event.user?.name} />
          <Row label="Target user" value={event.user?.target?.name} />
          <Row label="Source" value={event.source?.ip && `${event.source.ip}${event.source.port ? `:${event.source.port}` : ""}`} />
          <Row label="Destination" value={event.destination?.ip && `${event.destination.ip}${event.destination.port ? `:${event.destination.port}` : ""}`} />
          <Row label="Process" value={event.process?.name && `${event.process.name}${event.process.pid ? ` (${event.process.pid})` : ""}`} />
          <Row label="Command line" value={event.process?.command_line} />
          <Row label="Tags" value={event.tags} />
          <Row label="Log source" value={event.observer?.source_name} />
          <Row label="Raw SHA-256" value={event.log?.original_sha256} />
        </dl>
        <details className="mt-4 text-xs">
          <summary className="cursor-pointer text-slate-400">Full JSON document</summary>
          <pre className="mt-2 overflow-x-auto rounded-md bg-slate-950 p-3 text-slate-300">{JSON.stringify(event, null, 2)}</pre>
        </details>
      </aside>
    </div>
  );
}
