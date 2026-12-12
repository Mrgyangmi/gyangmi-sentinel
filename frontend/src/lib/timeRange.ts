export const TIME_RANGES = [
  { id: "1h", label: "Last hour", ms: 3_600_000 },
  { id: "24h", label: "Last 24 hours", ms: 86_400_000 },
  { id: "7d", label: "Last 7 days", ms: 7 * 86_400_000 },
  { id: "30d", label: "Last 30 days", ms: 30 * 86_400_000 },
  { id: "365d", label: "Last 365 days", ms: 365 * 86_400_000 },
] as const;

export type TimeRangeId = (typeof TIME_RANGES)[number]["id"];

/** Returns ISO start/end for a relative range, rounded to the minute so queries cache well. */
export function rangeToIso(id: TimeRangeId, now: Date = new Date()): { start: string; end: string } {
  const range = TIME_RANGES.find((r) => r.id === id) ?? TIME_RANGES[1];
  const end = new Date(Math.ceil(now.getTime() / 60_000) * 60_000);
  return { start: new Date(end.getTime() - range.ms).toISOString(), end: end.toISOString() };
}
