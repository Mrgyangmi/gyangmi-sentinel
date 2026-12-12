import { useQuery } from "@tanstack/react-query";
import { Download, ExternalLink, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import {
  COVERAGE_CLASS,
  COVERAGE_LABEL,
  COVERAGE_MARK,
  MAPPING_DISCLAIMER,
  techniqueUrl,
} from "../components/attack";
import { Tile } from "../components/panels";
import { Badge, Button, EmptyState, ErrorState, Field, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiDownload, apiRequest } from "../lib/api";
import { errorMessage, formatDateTime } from "../lib/format";
import type {
  AttackStatus,
  AttackTechnique,
  AttackTechniqueDetail,
  Coverage,
  CoverageCell,
  CoverageGap,
  CoverageState,
  Page,
} from "../lib/types";

/** MITRE descriptions contain "(Citation: …)" markers and markdown links; show plain text. */
export function plainDescription(text: string): string {
  return text
    .replace(/\(Citation:[^)]*\)/g, "")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/<code>(.*?)<\/code>/g, "$1")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/ {2,}/g, " ")
    .trim();
}

export function percent(part: number, total: number): string {
  if (!total) return "0%";
  return `${Math.round((part / total) * 100)}%`;
}

function NotLoaded({ status }: { status: AttackStatus }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-6 text-sm">
      <h2 className="font-semibold text-slate-100">MITRE ATT&CK is not loaded yet</h2>
      <p className="mt-2 text-slate-400">
        An administrator loads the official Enterprise ATT&CK data once (and again when MITRE publishes a new release). It is
        downloaded from MITRE's own repository on GitHub and stored with its SHA-256 hash.
      </p>
      <p className="mt-3 text-xs text-slate-500">With Docker Compose:</p>
      <pre className="mt-1 overflow-x-auto rounded-md bg-slate-950 p-3 text-xs text-slate-200">docker compose exec backend {status.import_command}</pre>
      <p className="mt-3 text-xs text-slate-500">Without internet access on the server, download enterprise-attack.json elsewhere and pass it in:</p>
      <pre className="mt-1 overflow-x-auto rounded-md bg-slate-950 p-3 text-xs text-slate-200">docker compose exec -T backend {status.import_command} --file - &lt; enterprise-attack.json</pre>
    </div>
  );
}

function TechniqueModal({ id, onClose, onOpen }: { id: string; onClose: () => void; onOpen: (id: string) => void }) {
  const detail = useQuery({ queryKey: ["attack-technique", id], queryFn: () => apiRequest<AttackTechniqueDetail>(`/mitre/techniques/${id}`) });
  const t = detail.data;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50" role="dialog" aria-modal="true" aria-label={`Technique ${id}`} onClick={onClose}>
      <aside className="h-full w-full max-w-2xl overflow-y-auto border-l border-slate-800 bg-slate-900 p-6" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <div className="font-mono text-xs text-slate-400">{id}</div>
            <h2 className="font-semibold text-slate-100">{t?.name ?? "Loading…"}</h2>
          </div>
          <button onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800" aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        {detail.isLoading ? <Spinner /> : detail.error ? <ErrorState message={errorMessage(detail.error)} /> : t && (
          <div className="space-y-5 text-sm">
            {t.parent_id && (
              <p className="text-slate-400">Sub-technique of <button className="font-mono text-sky-300 hover:underline" onClick={() => onOpen(t.parent_id ?? "")}>{t.parent_id}</button></p>
            )}
            <div className="flex flex-wrap gap-1">
              {t.tactics.map((x) => <Badge key={x}>{x.replace(/-/g, " ")}</Badge>)}
            </div>
            <dl className="grid grid-cols-2 gap-3">
              <div><dt className="text-xs text-slate-500">Platforms</dt><dd className="text-slate-300">{t.platforms.join(", ") || "—"}</dd></div>
              <div><dt className="text-xs text-slate-500">Alerts in the last 30 days</dt><dd className="text-slate-300">{t.alerts_30d}</dd></div>
            </dl>
            <section>
              <h3 className="mb-2 font-medium text-slate-200">Your detection rules</h3>
              {t.rules.length === 0 ? <p className="text-slate-500">No rule in your organization is mapped to this technique.</p> : (
                <ul className="divide-y divide-slate-800 rounded-md border border-slate-800">
                  {t.rules.map((r) => (
                    <li key={r.id} className="flex items-center justify-between px-3 py-2">
                      <span className="text-slate-200">{r.name}</span>
                      {r.is_enabled ? <Badge tone="green">enabled</Badge> : <Badge>disabled (does not count)</Badge>}
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-2 text-xs text-slate-500">{MAPPING_DISCLAIMER}</p>
            </section>
            {t.subtechniques.length > 0 && (
              <section>
                <h3 className="mb-2 font-medium text-slate-200">Sub-techniques ({t.subtechniques.length})</h3>
                <ul className="grid gap-1 sm:grid-cols-2">
                  {t.subtechniques.map((s) => (
                    <li key={s.external_id}>
                      <button className="text-left text-slate-300 hover:text-sky-300" onClick={() => onOpen(s.external_id)}>
                        <span className="font-mono text-xs text-slate-500">{s.external_id}</span> {s.name}
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <section>
              <h3 className="mb-2 font-medium text-slate-200">Description (from MITRE)</h3>
              <p className="whitespace-pre-line text-slate-300">{plainDescription(t.description)}</p>
            </section>
            <a className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300" href={techniqueUrl(t.external_id)} target="_blank" rel="noreferrer noopener">
              Read the full entry on attack.mitre.org <ExternalLink className="h-3 w-3" aria-hidden />
            </a>
          </div>
        )}
      </aside>
    </div>
  );
}

function Cell({ cell, onOpen }: { cell: CoverageCell; onOpen: (id: string) => void }) {
  const detail = cell.state === "partial"
    ? `${cell.subtechniques_covered.length} of ${cell.subtechniques} sub-techniques`
    : cell.state === "covered" ? `${cell.rules_enabled} rule${cell.rules_enabled === 1 ? "" : "s"}` : null;
  return (
    <button
      onClick={() => onOpen(cell.id)}
      className={`w-full rounded border px-2 py-1.5 text-left text-xs hover:border-sky-300 ${COVERAGE_CLASS[cell.state]}`}
      title={`${cell.id} ${cell.name}: ${COVERAGE_LABEL[cell.state]}`}
    >
      <div className="flex items-start gap-1">
        <span aria-hidden className="w-3 shrink-0">{COVERAGE_MARK[cell.state]}</span>
        <span className="leading-tight">{cell.name}</span>
      </div>
      <div className="mt-0.5 flex justify-between gap-1 pl-4 text-[10px] text-slate-400">
        <span className="font-mono">{cell.id}</span>
        <span>
          <span className="sr-only">{COVERAGE_LABEL[cell.state]}. </span>
          {detail}{cell.alerts_30d > 0 ? ` · ${cell.alerts_30d} alerts` : ""}
        </span>
      </div>
    </button>
  );
}

function Legend() {
  return (
    <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
      {(["covered", "partial", "none"] as CoverageState[]).map((s) => (
        <span key={s} className="flex items-center gap-1">
          <span className={`inline-flex h-4 w-6 items-center justify-center rounded border text-[10px] ${COVERAGE_CLASS[s]}`} aria-hidden>{COVERAGE_MARK[s]}</span>
          {COVERAGE_LABEL[s]}{s === "partial" ? " (some sub-techniques)" : ""}
        </span>
      ))}
    </div>
  );
}

function Matrix({ platform, onOpen }: { platform: string; onOpen: (id: string) => void }) {
  const [hideCovered, setHideCovered] = useState(false);
  const coverage = useQuery({
    queryKey: ["attack-coverage", platform],
    queryFn: () => apiRequest<Coverage>(`/mitre/coverage${platform ? `?platform=${encodeURIComponent(platform)}` : ""}`),
  });
  if (coverage.isLoading) return <Spinner label="Building the coverage matrix…" />;
  if (coverage.error) return <ErrorState message={errorMessage(coverage.error)} />;
  const data = coverage.data;
  if (!data) return null;
  const partial = data.tactics.flatMap((t) => t.techniques).filter((c) => c.state === "partial");
  const alerts = new Map(data.tactics.flatMap((t) => t.techniques).map((c) => [c.id, c.alerts_30d]));
  const alertTotal = [...alerts.values()].reduce((a, b) => a + b, 0);
  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Tile label="Techniques with detection" value={`${data.techniques_covered} / ${data.techniques_total}`} note={percent(data.techniques_covered, data.techniques_total)} />
        <Tile label="Partially covered" value={new Set(partial.map((c) => c.id)).size} note="Only some sub-techniques" />
        <Tile label="Not covered" value={data.techniques_total - data.techniques_covered} note="See the Gaps tab" />
        <Tile label="Mapped alerts (30 days)" value={alertTotal} note="Counted per technique" />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Legend />
        <label className="flex items-center gap-2 text-xs text-slate-400">
          <input type="checkbox" checked={hideCovered} onChange={(e) => setHideCovered(e.target.checked)} /> Show only techniques without detection
        </label>
      </div>
      <p className="text-xs text-slate-500">{data.note}</p>
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 p-3">
        <div className="flex gap-2" style={{ minWidth: `${data.tactics.length * 10.5}rem` }}>
          {data.tactics.map((tactic) => (
            <div key={tactic.id} className="w-40 shrink-0">
              <div className="mb-2 rounded bg-slate-950 px-2 py-1.5">
                <div className="text-xs font-semibold text-slate-200">{tactic.name}</div>
                <div className="text-[10px] text-slate-500">{tactic.id} · {tactic.covered}/{tactic.total} covered</div>
              </div>
              <div className="space-y-1">
                {tactic.techniques.filter((c) => !hideCovered || c.state === "none").map((c) => <Cell key={c.id} cell={c} onOpen={onOpen} />)}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function Gaps({ platform, tactics, onOpen }: { platform: string; tactics: { shortname: string; name: string }[]; onOpen: (id: string) => void }) {
  const [tactic, setTactic] = useState("");
  const params = new URLSearchParams();
  if (platform) params.set("platform", platform);
  if (tactic) params.set("tactic", tactic);
  const gaps = useQuery({ queryKey: ["attack-gaps", platform, tactic], queryFn: () => apiRequest<CoverageGap[]>(`/mitre/gaps?${params.toString()}`) });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-64">
          <Field label="Tactic">
            <select className={inputClass} value={tactic} onChange={(e) => setTactic(e.target.value)}>
              <option value="">All tactics</option>
              {tactics.map((t) => <option key={t.shortname} value={t.shortname}>{t.name}</option>)}
            </select>
          </Field>
        </div>
        <p className="pb-2 text-xs text-slate-500">Techniques no enabled rule is designed to detect. Not every gap matters: prioritise those relevant to your systems and threats.</p>
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {gaps.isLoading ? <Spinner /> : gaps.error ? <div className="p-4"><ErrorState message={errorMessage(gaps.error)} /></div> : !gaps.data?.length ? (
          <EmptyState title="No gaps for this filter" />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Technique</th><th className="px-4 py-3">Tactic</th><th className="px-4 py-3">Sub-techniques</th><th className="px-4 py-3">Disabled rules</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {gaps.data.map((g) => (
                <tr key={`${g.tactic}-${g.id}`} className="hover:bg-slate-800/50">
                  <td className="px-4 py-2">
                    <button className="text-left text-slate-100 hover:underline" onClick={() => onOpen(g.id)}><span className="font-mono text-xs text-slate-400">{g.id}</span> {g.name}</button>
                  </td>
                  <td className="px-4 py-2 text-slate-400">{g.tactic}</td>
                  <td className="px-4 py-2 text-slate-400">{g.subtechniques}</td>
                  <td className="px-4 py-2 text-slate-400">{g.rules_disabled ? <Badge tone="amber">{g.rules_disabled} disabled</Badge> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {gaps.data && <p className="text-xs text-slate-500">{gaps.data.length} techniques listed.</p>}
    </div>
  );
}

function Search({ platform, onOpen }: { platform: string; onOpen: (id: string) => void }) {
  const [q, setQ] = useState("");
  const [term, setTerm] = useState("");
  const params = new URLSearchParams({ page_size: "50" });
  if (term) params.set("q", term);
  if (platform) params.set("platform", platform);
  const results = useQuery({
    queryKey: ["attack-techniques", term, platform],
    queryFn: () => apiRequest<Page<AttackTechnique>>(`/mitre/techniques?${params.toString()}`),
    enabled: term.length > 0,
  });
  return (
    <div className="space-y-3">
      <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); setTerm(q.trim()); }}>
        <input className={`${inputClass} max-w-md`} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Technique name or ID, e.g. brute force or T1110" aria-label="Search techniques" />
        <Button type="submit">Search</Button>
      </form>
      {!term ? <p className="text-sm text-slate-500">Search the loaded ATT&CK release. Revoked and deprecated techniques are not listed.</p> : results.isLoading ? <Spinner /> : results.error ? <ErrorState message={errorMessage(results.error)} /> : (
        <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
          {!results.data?.items.length ? <EmptyState title="No techniques found" /> : (
            <ul className="divide-y divide-slate-800 text-sm">
              {results.data.items.map((t) => (
                <li key={t.external_id} className="flex flex-wrap items-center gap-2 px-4 py-2">
                  <button className="text-left text-slate-100 hover:underline" onClick={() => onOpen(t.external_id)}>
                    <span className="font-mono text-xs text-slate-400">{t.external_id}</span> {t.name}
                  </button>
                  {t.is_subtechnique && <Badge>sub-technique</Badge>}
                  <span className="ml-auto text-xs text-slate-500">{t.tactics.map((x) => x.replace(/-/g, " ")).join(", ")}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {results.data && results.data.total > results.data.items.length && (
        <p className="text-xs text-slate-500">Showing {results.data.items.length} of {results.data.total}. Narrow the search to see others.</p>
      )}
    </div>
  );
}

type Tab = "matrix" | "gaps" | "search";

export function MitrePage() {
  const [tab, setTab] = useState<Tab>("matrix");
  const [platform, setPlatform] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const status = useQuery({ queryKey: ["attack-status"], queryFn: () => apiRequest<AttackStatus>("/mitre/status") });
  const tactics = useQuery({
    queryKey: ["attack-tactics"],
    queryFn: () => apiRequest<{ shortname: string; name: string }[]>("/mitre/tactics"),
    enabled: status.data?.loaded === true,
  });
  const download = async () => {
    setDownloadError(null);
    try {
      await apiDownload(`/mitre/navigator-layer${platform ? `?platform=${encodeURIComponent(platform)}` : ""}`, "gyangmi-sentinel-attack-layer.json");
    } catch (e) {
      setDownloadError(errorMessage(e));
    }
  };
  const current = status.data?.current;
  return (
    <div>
      <PageHeader
        title="MITRE ATT&CK"
        description="Which adversary techniques your enabled detection rules are designed to detect, and where the gaps are."
        actions={current ? (
          <>
            <select className={`${inputClass} w-44`} value={platform} onChange={(e) => setPlatform(e.target.value)} aria-label="Platform">
              <option value="">All platforms</option>
              {(status.data?.platforms ?? []).map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <Button variant="secondary" className="whitespace-nowrap" onClick={() => void download()}><Download className="h-4 w-4" aria-hidden /> Navigator layer</Button>
          </>
        ) : undefined}
      />
      {status.isLoading ? <Spinner /> : status.error ? <ErrorState message={errorMessage(status.error)} /> : !status.data?.loaded || !current ? (
        status.data && <NotLoaded status={status.data} />
      ) : (
        <div className="space-y-4">
          <p className="text-xs text-slate-500">
            Enterprise ATT&CK v{current.version} · {current.technique_count} techniques and sub-techniques · loaded {formatDateTime(current.created_at)} from {current.source} · SHA-256 <span className="font-mono">{current.stix_sha256.slice(0, 16)}…</span>
            {" "}· ATT&CK® is a registered trademark of The MITRE Corporation; data © MITRE, used under the ATT&CK Terms of Use.
          </p>
          {downloadError && <ErrorState message={downloadError} />}
          <div className="flex gap-1 border-b border-slate-800" role="tablist">
            {([["matrix", "Coverage matrix"], ["gaps", "Gaps"], ["search", "Technique search"]] as [Tab, string][]).map(([id, text]) => (
              <button
                key={id}
                role="tab"
                aria-selected={tab === id}
                onClick={() => setTab(id)}
                className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === id ? "border-sky-400 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"}`}
              >
                {text}
              </button>
            ))}
          </div>
          {tab === "matrix" && <Matrix platform={platform} onOpen={setOpen} />}
          {tab === "gaps" && <Gaps platform={platform} tactics={tactics.data ?? []} onOpen={setOpen} />}
          {tab === "search" && <Search platform={platform} onOpen={setOpen} />}
          <p className="text-xs text-slate-500">
            Map rules to techniques from the <Link className="text-sky-400 hover:text-sky-300" to="/rules">Detection Rules</Link> page. Record techniques found in an investigation on the incident itself.
          </p>
        </div>
      )}
      {open && <TechniqueModal key={open} id={open} onClose={() => setOpen(null)} onOpen={setOpen} />}
    </div>
  );
}

