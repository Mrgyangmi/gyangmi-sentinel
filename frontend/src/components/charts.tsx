import { useState } from "react";

/**
 * Single-series column chart for event counts over time. One series, so no legend;
 * one sequential hue; values shown in the hover tooltip and the accessible table.
 */
export function Histogram({
  buckets,
  interval,
  unit = "events",
  detail,
}: {
  buckets: { timestamp: string; count: number }[];
  interval: string;
  /** Plural noun for the measure, used in the tooltip and accessible labels. */
  unit?: string;
  /** Extra tooltip lines for a bucket (for example a breakdown by severity). */
  detail?: (index: number) => string[];
}) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const height = 160;
  const fmt = (iso: string) =>
    new Date(iso).toLocaleString(undefined, interval === "1d"
      ? { month: "short", day: "numeric" }
      : { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const first = buckets[0];
  const last = buckets[buckets.length - 1];

  return (
    <figure className="relative">
      <div className="flex h-40 items-end gap-[2px]" role="img" aria-label={`${unit.charAt(0).toUpperCase()}${unit.slice(1)} per ${interval}`}
        onMouseLeave={() => setHover(null)}>
        {buckets.map((b, i) => (
          <div key={b.timestamp} className="flex h-full flex-1 items-end" onMouseEnter={() => setHover(i)}>
            <div
              className={`w-full rounded-t-[4px] ${hover === i ? "bg-sky-300" : "bg-sky-500"}`}
              style={{ height: b.count === 0 ? 0 : Math.max(2, (b.count / max) * height) }}
            />
          </div>
        ))}
      </div>
      <div className="mt-1 h-px bg-slate-700" />
      <div className="mt-1 flex justify-between text-xs text-slate-500">
        <span>{first ? fmt(first.timestamp) : ""}</span>
        <span>{last ? fmt(last.timestamp) : ""}</span>
      </div>
      {hover !== null && buckets[hover] && (
        <div
          role="tooltip"
          className="pointer-events-none absolute -top-2 z-10 -translate-x-1/2 -translate-y-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs whitespace-nowrap text-slate-200 shadow"
          style={{ left: `${((hover + 0.5) / buckets.length) * 100}%` }}
        >
          <div className="text-slate-400">{fmt(buckets[hover].timestamp)}</div>
          <div className="font-semibold">{buckets[hover].count.toLocaleString()} {unit}</div>
          {detail?.(hover).map((line) => <div key={line} className="text-slate-300">{line}</div>)}
        </div>
      )}
      <figcaption className="sr-only">{unit} per {interval} interval</figcaption>
      <details className="mt-2 text-xs text-slate-500">
        <summary className="cursor-pointer">Show as table</summary>
        <table className="mt-1">
          <tbody>
            {buckets.filter((b) => b.count > 0).map((b) => (
              <tr key={b.timestamp}><td className="pr-4">{fmt(b.timestamp)}</td><td>{b.count}</td></tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}

/** Horizontal bars with direct labels: a ranked breakdown of one measure. */
export function BarList({ data, onSelect }: { data: Record<string, number>; onSelect?: (key: string) => void }) {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map(([, v]) => v));
  if (entries.length === 0) return <p className="text-sm text-slate-500">No data in this range.</p>;
  return (
    <ul className="space-y-1.5">
      {entries.map(([key, value]) => (
        <li key={key}>
          <button
            type="button"
            onClick={() => onSelect?.(key)}
            disabled={!onSelect}
            className="group relative flex w-full items-center justify-between overflow-hidden rounded px-2 py-1 text-left text-sm disabled:cursor-default"
            title={`${key}: ${value.toLocaleString()}`}
          >
            <span className="absolute inset-y-0 left-0 rounded-r-[4px] bg-sky-500/25 group-hover:bg-sky-500/40" style={{ width: `${(value / max) * 100}%` }} />
            <span className="relative truncate text-slate-200">{key}</span>
            <span className="relative ml-2 font-mono text-xs text-slate-300">{value.toLocaleString()}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}
