import { ApiError } from "./api";

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Human-readable error text. Validation errors list the first problems with their location. */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError && error.details?.length) {
    const parts = error.details.slice(0, 3).map((d) => {
      const loc = d.loc.filter((p) => p !== "body").join(".");
      return loc ? `${loc}: ${d.msg}` : d.msg;
    });
    return `${error.message} — ${parts.join("; ")}`;
  }
  if (error instanceof Error) return error.message;
  return "Something went wrong";
}

export function formatGroup(group: Record<string, unknown>): string {
  const entries = Object.entries(group);
  return entries.length ? entries.map(([k, v]) => `${k}=${String(v)}`).join(", ") : "—";
}
