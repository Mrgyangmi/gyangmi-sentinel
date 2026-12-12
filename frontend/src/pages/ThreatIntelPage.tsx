import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RefreshCw, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { IndicatorStatusBadge, label } from "../components/incidents";
import { Badge, Button, EmptyState, ErrorState, Field, Modal, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Indicator, IndicatorStatus, IntelStats, Page, ThreatFeed } from "../lib/types";

export const INDICATOR_TYPES = ["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"] as const;
export const CATEGORIES = ["malware", "c2", "phishing", "scanner", "botnet", "spam", "exploit", "suspicious", "other"] as const;

/** Human text for an indicator's expiry. */
export function expiryText(expiresAt: string | null, now: Date = new Date()): string {
  if (!expiresAt) return "never";
  const ms = new Date(expiresAt).getTime() - now.getTime();
  if (ms <= 0) return "expired";
  const days = Math.floor(ms / 86_400_000);
  if (days >= 1) return `in ${days} day${days === 1 ? "" : "s"}`;
  return `in ${Math.max(1, Math.round(ms / 3_600_000))} h`;
}

function AddIndicatorModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({ type: "ipv4", value: "", confidence: "50", category: "suspicious", status: "unverified", description: "", expires: "90" });
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const save = useMutation({
    mutationFn: () =>
      apiRequest<Indicator>("/intel/indicators", {
        method: "POST",
        body: { type: form.type, value: form.value, confidence: Number(form.confidence), category: form.category,
                status: form.status, description: form.description, expires_in_days: form.expires ? Number(form.expires) : null },
      }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["indicators"] }); void qc.invalidateQueries({ queryKey: ["intel-stats"] }); onClose(); },
  });
  return (
    <Modal title="Add indicator" onClose={onClose}>
      <form className="space-y-3" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }}>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Type">
            <select className={inputClass} value={form.type} onChange={set("type")}>{INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}</select>
          </Field>
          <div className="col-span-2">
            <Field label="Value" hint="Defanged values like evil[.]example are accepted."><input className={inputClass} value={form.value} onChange={set("value")} required /></Field>
          </div>
        </div>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Confidence (0-100)"><input type="number" min={0} max={100} className={inputClass} value={form.confidence} onChange={set("confidence")} /></Field>
          <Field label="Category">
            <select className={inputClass} value={form.category} onChange={set("category")}>{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select>
          </Field>
          <Field label="Expires">
            <select className={inputClass} value={form.expires} onChange={set("expires")}>
              <option value="7">After 7 days</option><option value="30">After 30 days</option><option value="90">After 90 days</option><option value="365">After 1 year</option><option value="">Never</option>
            </select>
          </Field>
        </div>
        <Field label="Status" hint="Choose confirmed only if an analyst has verified this indicator.">
          <select className={inputClass} value={form.status} onChange={set("status")}>
            <option value="unverified">Unverified</option><option value="confirmed">Confirmed by an analyst</option>
          </select>
        </Field>
        <Field label="Description"><input className={inputClass} value={form.description} onChange={set("description")} maxLength={2000} /></Field>
        {save.error && <ErrorState message={errorMessage(save.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>Add indicator</Button>
        </div>
      </form>
    </Modal>
  );
}

function ImportModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [text, setText] = useState("");
  const [format, setFormat] = useState("text");
  const [source, setSource] = useState("");
  const [confidence, setConfidence] = useState("50");
  const [category, setCategory] = useState("suspicious");
  const run = useMutation({
    mutationFn: () =>
      apiRequest<{ added: number; refreshed: number; skipped: number; errors: string[] }>("/intel/indicators/import", {
        method: "POST",
        body: { text, format, source_name: source, confidence: Number(confidence), category, expires_in_days: 90 },
      }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["indicators"] }); void qc.invalidateQueries({ queryKey: ["intel-stats"] }); },
  });
  return (
    <Modal title="Import indicators" onClose={onClose}>
      <form className="space-y-3" onSubmit={(e: FormEvent) => { e.preventDefault(); run.mutate(); }}>
        <p className="text-xs text-slate-400">Imported indicators start as unverified. Review them before relying on them; a match is a lead, not proof of compromise.</p>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Source name"><input className={inputClass} value={source} onChange={(e) => setSource(e.target.value)} required placeholder="e.g. Partner CERT advisory" /></Field>
          <Field label="Format">
            <select className={inputClass} value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="text">One value per line</option><option value="csv">CSV with a value column</option>
            </select>
          </Field>
          <Field label="Confidence"><input type="number" min={0} max={100} className={inputClass} value={confidence} onChange={(e) => setConfidence(e.target.value)} /></Field>
          <Field label="Category">
            <select className={inputClass} value={category} onChange={(e) => setCategory(e.target.value)}>{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select>
          </Field>
        </div>
        <Field label="Indicators"><textarea className={`${inputClass} font-mono`} rows={8} value={text} onChange={(e) => setText(e.target.value)} required placeholder={"198.51.100.23\nbad[.]example.net\nhxxps://phish.example.org/login"} /></Field>
        {run.data && (
          <div className="rounded-md border border-slate-800 bg-slate-950 p-3 text-sm text-slate-300">
            Added {run.data.added}, refreshed {run.data.refreshed}, skipped {run.data.skipped}.
            {run.data.errors.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-slate-400">{run.data.errors.map((e) => <li key={e}>{e}</li>)}</ul>}
          </div>
        )}
        {run.error && <ErrorState message={errorMessage(run.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>Close</Button>
          <Button type="submit" loading={run.isPending}>Import</Button>
        </div>
      </form>
    </Modal>
  );
}

function ReviewForm({ ind, onDone }: { ind: Indicator; onDone: () => void }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState<IndicatorStatus>(ind.status === "confirmed" ? "false_positive" : "confirmed");
  const [note, setNote] = useState("");
  const review = useMutation({
    mutationFn: () => apiRequest<Indicator>(`/intel/indicators/${ind.id}/review`, { method: "POST", body: { status, note } }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["indicators"] }); void qc.invalidateQueries({ queryKey: ["intel-stats"] }); onDone(); },
  });
  return (
    <form className="flex flex-wrap items-end gap-2 bg-slate-950/50 px-4 py-3" onSubmit={(e) => { e.preventDefault(); review.mutate(); }}>
      <Field label="Review as">
        <select className={inputClass} value={status} onChange={(e) => setStatus(e.target.value as IndicatorStatus)}>
          <option value="confirmed">Confirmed (verified by an analyst)</option>
          <option value="false_positive">False positive (stop matching)</option>
          <option value="unverified">Unverified</option>
        </select>
      </Field>
      <div className="min-w-64 flex-1">
        <Field label="Note"><input className={inputClass} value={note} onChange={(e) => setNote(e.target.value)} required={status === "false_positive"} minLength={status === "false_positive" ? 3 : 0} /></Field>
      </div>
      <Button type="submit" loading={review.isPending}>Save review</Button>
      <Button type="button" variant="ghost" onClick={onDone}>Cancel</Button>
      {review.error && <ErrorState message={errorMessage(review.error)} />}
    </form>
  );
}

function IndicatorsTab() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canWrite = can("intel:write");
  const [type, setType] = useState("");
  const [status, setStatus] = useState("");
  const [state, setState] = useState("active");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const [modal, setModal] = useState<"add" | "import" | null>(null);
  const [reviewing, setReviewing] = useState<string | null>(null);
  const stats = useQuery({ queryKey: ["intel-stats"], queryFn: () => apiRequest<IntelStats>("/intel/stats") });
  const list = useQuery({
    queryKey: ["indicators", type, status, state, q, page],
    queryFn: () => apiRequest<Page<Indicator>>("/intel/indicators", { query: { type: type || undefined, status: status || undefined, state: state || undefined, q: q || undefined, page, page_size: 50 } }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => apiRequest(`/intel/indicators/${id}`, { method: "DELETE" }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["indicators"] }); void qc.invalidateQueries({ queryKey: ["intel-stats"] }); },
  });
  const s = stats.data;
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / list.data.page_size)) : 1;
  return (
    <div>
      {s && (
        <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          {[["Active", s.active], ["Seen in events", s.with_hits], ["Unverified", s.by_status.unverified], ["Confirmed", s.by_status.confirmed],
            ["False positives", s.by_status.false_positive], ["Expired", s.expired]].map(([k, v]) => (
            <div key={k} className="rounded-lg border border-slate-800 bg-slate-900 p-3">
              <div className="text-xs text-slate-400">{k}</div>
              <div className="mt-1 text-2xl font-semibold text-slate-100">{v}</div>
            </div>
          ))}
        </div>
      )}
      {canWrite && (
        <div className="mb-3 flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setModal("import")}><Upload className="h-4 w-4" /> Import</Button>
          <Button onClick={() => setModal("add")}><Plus className="h-4 w-4" /> Add indicator</Button>
        </div>
      )}
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <select className={inputClass} aria-label="Type" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}>
          <option value="">Any type</option>{INDICATOR_TYPES.map((t) => <option key={t}>{t}</option>)}
        </select>
        <select className={inputClass} aria-label="Review status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">Any review status</option><option value="unverified">Unverified</option><option value="confirmed">Confirmed</option><option value="false_positive">False positive</option>
        </select>
        <select className={inputClass} aria-label="State" value={state} onChange={(e) => { setState(e.target.value); setPage(1); }}>
          <option value="active">Active (used for matching)</option><option value="hit">Seen in events</option><option value="expired">Expired</option><option value="">All</option>
        </select>
        <input className={inputClass} placeholder="Search value" aria-label="Search indicators" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {list.isLoading ? <Spinner /> : list.error ? <div className="p-4"><ErrorState message={errorMessage(list.error)} /></div> : !list.data?.items.length ? (
          <EmptyState title="No indicators" description="Add indicators by hand, import a list, or register a feed you are licensed to use." />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Indicator</th><th className="px-4 py-3">Review</th><th className="px-4 py-3">Confidence</th><th className="px-4 py-3">Source</th><th className="px-4 py-3">Seen in events</th><th className="px-4 py-3">Expires</th><th className="px-4 py-3" /></tr>
            </thead>
            {list.data.items.map((i) => (
              <tbody key={i.id} className="border-t border-slate-800">
                <tr>
                  <td className="px-4 py-3">
                    <div className="font-mono text-xs break-all text-slate-100">{i.value}</div>
                    <div className="mt-0.5 flex flex-wrap gap-1"><Badge>{i.type}</Badge><Badge>{label(i.category)}</Badge>{i.tags.map((t) => <Badge key={t} tone="sky">{t}</Badge>)}</div>
                  </td>
                  <td className="px-4 py-3"><IndicatorStatusBadge status={i.status} />{i.review_note && <div className="mt-1 text-xs text-slate-500">{i.review_note}</div>}</td>
                  <td className="px-4 py-3 font-mono text-xs">{i.confidence}</td>
                  <td className="px-4 py-3 text-slate-300">{i.source_name}</td>
                  <td className="px-4 py-3 text-xs">{i.hit_count ? <span className="text-amber-300">{i.hit_count}× · {formatDateTime(i.last_hit_at)}</span> : <span className="text-slate-500">no</span>}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{expiryText(i.expires_at)}</td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {canWrite && <Button variant="ghost" onClick={() => setReviewing(reviewing === i.id ? null : i.id)}>Review</Button>}
                    {canWrite && i.source_key === "manual" && (
                      <Button variant="ghost" aria-label={`Delete ${i.value}`} onClick={() => remove.mutate(i.id)}><Trash2 className="h-4 w-4" /></Button>
                    )}
                  </td>
                </tr>
                {reviewing === i.id && <tr><td colSpan={7}><ReviewForm ind={i} onDone={() => setReviewing(null)} /></td></tr>}
              </tbody>
            ))}
          </table>
        )}
      </div>
      {remove.error && <ErrorState message={errorMessage(remove.error)} />}
      {list.data && list.data.total > list.data.page_size && (
        <div className="mt-3 flex items-center justify-end gap-2 text-sm text-slate-400">
          <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page} of {pages}
          <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      )}
      {modal === "add" && <AddIndicatorModal onClose={() => setModal(null)} />}
      {modal === "import" && <ImportModal onClose={() => setModal(null)} />}
    </div>
  );
}

function FeedsTab() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canWrite = can("intel:write");
  const [form, setForm] = useState({ name: "", url: "", format: "text", confidence: "40", category: "suspicious", interval: "24", ttl: "30" });
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const feeds = useQuery({ queryKey: ["feeds"], queryFn: () => apiRequest<ThreatFeed[]>("/intel/feeds"), staleTime: 0 });
  const refresh = () => { void qc.invalidateQueries({ queryKey: ["feeds"] }); void qc.invalidateQueries({ queryKey: ["indicators"] }); void qc.invalidateQueries({ queryKey: ["intel-stats"] }); };
  const create = useMutation({
    mutationFn: () => apiRequest<ThreatFeed>("/intel/feeds", { method: "POST", body: {
      name: form.name, url: form.url, format: form.format, default_confidence: Number(form.confidence),
      default_category: form.category, interval_hours: Number(form.interval), ttl_days: Number(form.ttl) } }),
    onSuccess: () => { setForm({ ...form, name: "", url: "" }); refresh(); },
  });
  const fetchNow = useMutation({
    mutationFn: (id: string) => apiRequest<{ ok: boolean; added: number; refreshed: number; error: string | null }>(`/intel/feeds/${id}/refresh`, { method: "POST" }),
    onSettled: refresh,
  });
  const toggle = useMutation({
    mutationFn: (f: ThreatFeed) => apiRequest(`/intel/feeds/${f.id}`, { method: "PATCH", body: { is_enabled: !f.is_enabled } }),
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: (id: string) => apiRequest(`/intel/feeds/${id}`, { method: "DELETE" }), onSuccess: refresh });
  return (
    <div className="space-y-4">
      <p className="rounded-md border border-slate-800 bg-slate-900 p-3 text-xs text-slate-400">
        Only add feeds you are licensed to use. Feed URLs must be https and publicly reachable (internal addresses are refused).
        The worker downloads each enabled feed on its interval. Feed indicators start as unverified and expire after the feed's time to live unless the feed lists them again.
      </p>
      {feeds.isLoading ? <Spinner /> : feeds.error ? <ErrorState message={errorMessage(feeds.error)} /> : !feeds.data?.length ? (
        <EmptyState title="No feeds" description="Register a feed below." />
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Feed</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Indicators</th><th className="px-4 py-3">Last fetch</th><th className="px-4 py-3">Schedule</th><th className="px-4 py-3" /></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {feeds.data.map((f) => (
                <tr key={f.id}>
                  <td className="px-4 py-3"><div className="text-slate-100">{f.name}</div><div className="font-mono text-xs break-all text-slate-500">{f.url}</div></td>
                  <td className="px-4 py-3">
                    {!f.is_enabled ? <Badge>disabled</Badge> : f.last_error ? <Badge tone="red">failing</Badge> : f.last_success_at ? <Badge tone="green">ok</Badge> : <Badge tone="amber">not fetched yet</Badge>}
                    {f.last_error && <div className="mt-1 max-w-xs text-xs text-rose-300">{f.last_error}</div>}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs">{f.indicator_count}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{formatDateTime(f.last_fetch_at)}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">every {f.interval_hours} h · keep {f.ttl_days} days</td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    {canWrite && (
                      <>
                        <Button variant="ghost" onClick={() => fetchNow.mutate(f.id)} loading={fetchNow.isPending && fetchNow.variables === f.id}><RefreshCw className="h-4 w-4" /> Fetch now</Button>
                        <Button variant="ghost" onClick={() => toggle.mutate(f)}>{f.is_enabled ? "Disable" : "Enable"}</Button>
                        <Button variant="ghost" aria-label={`Delete feed ${f.name}`} onClick={() => remove.mutate(f.id)}><Trash2 className="h-4 w-4" /></Button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {fetchNow.data && (
        <p className="text-sm text-slate-300">{fetchNow.data.ok ? `Fetched: ${fetchNow.data.added} new, ${fetchNow.data.refreshed} refreshed.` : `Fetch failed: ${fetchNow.data.error}`}</p>
      )}
      {(fetchNow.error || toggle.error || remove.error) && <ErrorState message={errorMessage(fetchNow.error ?? toggle.error ?? remove.error)} />}
      {canWrite && (
        <form className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <h2 className="font-medium text-slate-100">Register a feed</h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Name"><input className={inputClass} value={form.name} onChange={set("name")} required minLength={2} /></Field>
            <Field label="URL (https)"><input className={inputClass} value={form.url} onChange={set("url")} required placeholder="https://feeds.example.org/blocklist.txt" /></Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-5">
            <Field label="Format"><select className={inputClass} value={form.format} onChange={set("format")}><option value="text">Text list</option><option value="csv">CSV</option></select></Field>
            <Field label="Confidence"><input type="number" min={0} max={100} className={inputClass} value={form.confidence} onChange={set("confidence")} /></Field>
            <Field label="Category"><select className={inputClass} value={form.category} onChange={set("category")}>{CATEGORIES.map((c) => <option key={c}>{c}</option>)}</select></Field>
            <Field label="Fetch every (hours)"><input type="number" min={1} max={720} className={inputClass} value={form.interval} onChange={set("interval")} /></Field>
            <Field label="Keep (days)"><input type="number" min={1} max={365} className={inputClass} value={form.ttl} onChange={set("ttl")} /></Field>
          </div>
          {create.error && <ErrorState message={errorMessage(create.error)} />}
          <Button type="submit" loading={create.isPending}>Add feed</Button>
        </form>
      )}
    </div>
  );
}

export function ThreatIntelPage() {
  const [tab, setTab] = useState<"indicators" | "feeds">("indicators");
  return (
    <div>
      <PageHeader title="Threat Intelligence" description="Indicators with source, confidence, review status and expiry. Matches in your events raise alerts through the indicator rule." />
      <div className="mb-4 flex gap-1 border-b border-slate-800" role="tablist">
        {(["indicators", "feeds"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm capitalize ${tab === t ? "border-b-2 border-sky-500 text-slate-100" : "text-slate-400 hover:text-slate-200"}`}>
            {t}
          </button>
        ))}
      </div>
      {tab === "indicators" ? <IndicatorsTab /> : <FeedsTab />}
    </div>
  );
}
