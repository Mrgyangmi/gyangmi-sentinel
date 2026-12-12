import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { apiRequest } from "../lib/api";
import { errorMessage } from "../lib/format";
import type { CoverageState, IncidentTechnique, TechniqueConfidence } from "../lib/types";
import { Badge, Button, ErrorState, Field, inputClass } from "./ui";

const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;

export function isTechniqueId(value: string): boolean {
  return TECHNIQUE_ID.test(value.trim().toUpperCase());
}

/** The technique's page on attack.mitre.org (sub-techniques use a nested path). */
export function techniqueUrl(id: string): string {
  const [parent, sub] = id.toUpperCase().split(".");
  return `https://attack.mitre.org/techniques/${parent}/${sub ? `${sub}/` : ""}`;
}

/** Split free text ("T1110.001, t1078 T1046") into unique, upper-cased IDs and rejects. */
export function parseTechniqueIds(text: string): { ids: string[]; invalid: string[] } {
  const ids: string[] = [];
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    const value = raw.trim().toUpperCase();
    if (!value) continue;
    if (!TECHNIQUE_ID.test(value)) invalid.push(raw.trim());
    else if (!ids.includes(value)) ids.push(value);
  }
  return { ids: ids.sort(), invalid };
}

/** Coverage is always written out in text, never shown by colour alone. */
export const COVERAGE_LABEL: Record<CoverageState, string> = {
  covered: "Covered",
  partial: "Partial",
  none: "Not covered",
};

export const COVERAGE_MARK: Record<CoverageState, string> = { covered: "✓", partial: "½", none: "–" };

export const COVERAGE_CLASS: Record<CoverageState, string> = {
  covered: "border-sky-500/60 bg-sky-500/20 text-sky-100",
  partial: "border-dashed border-sky-500/50 bg-sky-500/5 text-slate-200",
  none: "border-slate-800 bg-slate-950/60 text-slate-400",
};

export const CONFIDENCE_LABEL: Record<TechniqueConfidence, string> = {
  suspected: "Suspected",
  likely: "Likely",
  confirmed: "Confirmed by an analyst",
};

export const MAPPING_DISCLAIMER =
  "ATT&CK mappings describe what a rule is designed to detect. They are not proof that a technique was used.";

/** A technique ID with a link to MITRE's page for it. */
export function TechniqueBadge({ id, name }: { id: string; name?: string | null }) {
  return (
    <a
      href={techniqueUrl(id)}
      target="_blank"
      rel="noreferrer noopener"
      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800/60 px-1.5 py-0.5 text-xs text-slate-200 hover:border-sky-500"
      title={name ? `${id} ${name} (opens attack.mitre.org)` : `${id} (opens attack.mitre.org)`}
    >
      <span className="font-mono">{id}</span>
      {name && <span className="text-slate-400">{name}</span>}
      <ExternalLink className="h-3 w-3 text-slate-500" aria-hidden />
    </a>
  );
}

export function TechniqueList({ ids }: { ids: string[] }) {
  if (!ids.length) return <span className="text-slate-500">None</span>;
  return <span className="flex flex-wrap gap-1">{ids.map((id) => <TechniqueBadge key={id} id={id} />)}</span>;
}

interface RuleTechnique { id: string; name: string | null }

/** Shows a rule's ATT&CK mapping and, with mitre:write, lets an analyst change it. */
export function RuleAttackSection({ ruleId, canEdit }: { ruleId: string; canEdit: boolean }) {
  const qc = useQueryClient();
  const mapping = useQuery({ queryKey: ["rule-attack", ruleId], queryFn: () => apiRequest<RuleTechnique[]>(`/rules/${ruleId}/attack`) });
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState("");
  const parsed = parseTechniqueIds(text);
  const save = useMutation({
    mutationFn: () => apiRequest<{ attack_techniques: string[] }>(`/rules/${ruleId}/attack`, { method: "PUT", body: { technique_ids: parsed.ids } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["rule-attack", ruleId] });
      void qc.invalidateQueries({ queryKey: ["rules"] });
      void qc.invalidateQueries({ queryKey: ["attack-coverage"] });
      setEditing(false);
    },
  });
  return (
    <section>
      <div className="mb-2 flex items-center justify-between">
        <h3 className="font-medium text-slate-200">MITRE ATT&CK</h3>
        {canEdit && !editing && (
          <Button variant="ghost" onClick={() => { setText((mapping.data ?? []).map((t) => t.id).join(", ")); setEditing(true); }}>Edit mapping</Button>
        )}
      </div>
      {mapping.error ? <ErrorState message={errorMessage(mapping.error)} /> : !editing ? (
        <div className="space-y-2">
          {mapping.data?.length ? (
            <div className="flex flex-wrap gap-1">{mapping.data.map((t) => <TechniqueBadge key={t.id} id={t.id} name={t.name} />)}</div>
          ) : <p className="text-slate-500">Not mapped to any technique.</p>}
          <p className="text-xs text-slate-500">{MAPPING_DISCLAIMER}</p>
        </div>
      ) : (
        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); if (!parsed.invalid.length) save.mutate(); }}>
          <Field label="Technique IDs" hint="Separate with commas, for example T1110.001, T1078. Revoked or deprecated IDs are refused.">
            <input className={`${inputClass} font-mono`} value={text} onChange={(e) => setText(e.target.value)} aria-label="Technique IDs" />
          </Field>
          {parsed.invalid.length > 0 && <p className="text-xs text-red-300">Not a technique ID: {parsed.invalid.join(", ")}</p>}
          {save.error && <ErrorState message={errorMessage(save.error)} />}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setEditing(false)}>Cancel</Button>
            <Button type="submit" loading={save.isPending} disabled={parsed.invalid.length > 0}>Save mapping</Button>
          </div>
        </form>
      )}
    </section>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: TechniqueConfidence }) {
  const tone = confidence === "confirmed" ? "red" : confidence === "likely" ? "amber" : "slate";
  return <Badge tone={tone}>{confidence}</Badge>;
}

interface IncidentLike { id: string; techniques: IncidentTechnique[] }

/** Techniques the investigation found or suspects, recorded by analysts with a confidence. */
export function IncidentTechniquesPanel({ inc, canWrite, onChange }: {
  inc: IncidentLike; canWrite: boolean; onChange: (data: unknown) => void;
}) {
  const [tid, setTid] = useState("");
  const [confidence, setConfidence] = useState<TechniqueConfidence>("suspected");
  const [note, setNote] = useState("");
  const add = useMutation({
    mutationFn: () => apiRequest<unknown>(`/incidents/${inc.id}/attack`, { method: "POST", body: { technique_id: tid.trim(), confidence, note } }),
    onSuccess: (d) => { setTid(""); setNote(""); setConfidence("suspected"); onChange(d); },
  });
  const remove = useMutation({
    mutationFn: (id: string) => apiRequest<unknown>(`/incidents/${inc.id}/attack/${id}`, { method: "DELETE" }),
    onSuccess: onChange,
  });
  return (
    <div className="space-y-3 text-sm">
      {inc.techniques.length === 0 ? <p className="text-slate-500">No techniques recorded.</p> : (
        <ul className="divide-y divide-slate-800">
          {inc.techniques.map((t) => (
            <li key={t.technique_id} className="py-2">
              <div className="flex flex-wrap items-center gap-2">
                <TechniqueBadge id={t.technique_id} name={t.name ?? "not in the loaded ATT&CK version"} />
                <ConfidenceBadge confidence={t.confidence} />
                {canWrite && (
                  <Button variant="ghost" className="ml-auto" onClick={() => remove.mutate(t.technique_id)} loading={remove.isPending && remove.variables === t.technique_id}>
                    Remove
                  </Button>
                )}
              </div>
              <div className="text-xs text-slate-500">Recorded by {t.mapped_by_name ?? "unknown"}{t.note ? ` · ${t.note}` : ""}</div>
            </li>
          ))}
        </ul>
      )}
      {canWrite && (
        <form className="grid grid-cols-1 gap-2 sm:grid-cols-[8rem_12rem_1fr_auto] sm:items-end" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <Field label="Technique ID">
            <input className={`${inputClass} font-mono`} value={tid} onChange={(e) => setTid(e.target.value)} placeholder="T1110.003" required />
          </Field>
          <Field label="Confidence">
            <select className={inputClass} value={confidence} onChange={(e) => setConfidence(e.target.value as TechniqueConfidence)}>
              {(Object.keys(CONFIDENCE_LABEL) as TechniqueConfidence[]).map((c) => <option key={c} value={c}>{CONFIDENCE_LABEL[c]}</option>)}
            </select>
          </Field>
          <Field label="Why (optional)">
            <input className={inputClass} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} />
          </Field>
          <Button type="submit" loading={add.isPending} disabled={!isTechniqueId(tid)}>Record</Button>
        </form>
      )}
      {(add.error || remove.error) && <ErrorState message={errorMessage(add.error ?? remove.error)} />}
      <p className="text-xs text-slate-500">Record a technique only when the evidence in this incident supports it. Choose "confirmed" only after an analyst has verified it.</p>
    </div>
  );
}
