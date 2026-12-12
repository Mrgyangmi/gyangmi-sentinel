import type { ReactNode } from "react";
import { Link } from "react-router";

export function Panel({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4" aria-label={title}>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-medium text-slate-300">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

export function Tile({ label, value, note, to }: { label: string; value: ReactNode; note?: string; to?: string }) {
  const body = (
    <>
      <div className="text-xs text-slate-400">{label}</div>
      <div className="mt-1 text-2xl font-semibold text-slate-100">{value}</div>
      {note && <div className="mt-1 text-xs text-slate-500">{note}</div>}
    </>
  );
  const cls = "block rounded-lg border border-slate-800 bg-slate-900 p-4";
  return to ? (
    <Link to={to} className={`${cls} hover:border-slate-600`}>{body}</Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

/** 1536 → "1.5 KB". Binary units, one decimal. */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "—";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${units[unit]}`;
}
