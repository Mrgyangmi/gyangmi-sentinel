import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { CLASSIFICATIONS } from "../components/incidents";
import {
  ACTION_LABELS, ExecutionStatusBadge, ExecutionView, MANUAL_KINDS, defaultParams, needsApproval, statusLabel, stepSummary,
} from "../components/response";
import { Badge, Button, EmptyState, ErrorState, Field, Modal, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { ActionInfo, DetectionRule, Execution, Page, Playbook, Severity, StepAction, StepDef } from "../lib/types";

/** Drop the server-computed field before sending a step back. */
export function stripComputed(step: StepDef): StepDef {
  const copy = { ...step };
  delete copy.requires_approval;
  return copy;
}

const ACTIONS = Object.keys(ACTION_LABELS) as StepAction[];
const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

function StepParams({ step, onChange }: { step: StepDef; onChange: (params: Record<string, unknown>) => void }) {
  const p = step.params;
  const str = (k: string) => (typeof p[k] === "string" ? (p[k] as string) : "");
  const set = (k: string, v: unknown) => onChange({ ...p, [k]: v });
  const text = (k: string, label: string, hint?: string) => (
    <Field label={label} hint={hint}><input className={inputClass} value={str(k)} onChange={(e) => set(k, e.target.value)} /></Field>
  );
  const check = (k: string, label: string, def: boolean) => (
    <label className="flex items-center gap-2 text-sm text-slate-300">
      <input type="checkbox" checked={typeof p[k] === "boolean" ? (p[k] as boolean) : def} onChange={(e) => set(k, e.target.checked)} /> {label}
    </label>
  );
  const placeholders = "Placeholders: {title} {severity} {target} {playbook}";
  switch (step.action) {
    case "notify":
      return (
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-2">{text("message", "Message", placeholders)}</div>
          <Field label="Who">
            <select className={inputClass} value={str("audience") || "triage"} onChange={(e) => set("audience", e.target.value)}>
              <option value="triage">Alert triage (alerts:write)</option>
              <option value="incident">Incident handlers (incidents:write)</option>
              <option value="approvers">Approvers (response:approve)</option>
            </select>
          </Field>
        </div>
      );
    case "add_comment":
      return text("text", "Comment text", placeholders);
    case "assign":
      return text("to", "Assign to", "\"requester\" (the person who starts the run) or a user id");
    case "create_incident":
      return (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Classification">
            <select className={inputClass} value={str("classification") || "other"} onChange={(e) => set("classification", e.target.value)}>
              {CLASSIFICATIONS.map((c) => <option key={c} value={c}>{statusLabel(c)}</option>)}
            </select>
          </Field>
          {text("title", "Title (optional)", "Default: the alert title")}
        </div>
      );
    case "webhook":
      return (
        <div className="space-y-2">
          {text("url", "URL (https, public address)", "A query string is hidden after saving; leave it unchanged to keep it.")}
          {check("include_details", "Include alert or incident details in the payload", false)}
        </div>
      );
    case "manual_task":
      return (
        <div className="space-y-2">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">{text("instructions", "Instructions for the person doing it")}</div>
            <Field label="Kind">
              <select className={inputClass} value={str("kind") || "other"} onChange={(e) => set("kind", e.target.value)}>
                {MANUAL_KINDS.map((k) => <option key={k} value={k}>{statusLabel(k)}</option>)}
              </select>
            </Field>
          </div>
          {check("disruptive", "Disruptive (needs approval before the task is handed out)", true)}
        </div>
      );
  }
}

function PlaybookEditor({ playbook, onClose }: { playbook: Playbook | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(playbook?.name ?? "");
  const [description, setDescription] = useState(playbook?.description ?? "");
  const [trigger, setTrigger] = useState<"manual" | "alert">(playbook?.trigger ?? "manual");
  const [minSeverity, setMinSeverity] = useState<string>(playbook?.trigger_min_severity ?? "high");
  const [ruleId, setRuleId] = useState(playbook?.trigger_rule_id ?? "");
  const [enabled, setEnabled] = useState(playbook?.is_enabled ?? true);
  const [steps, setSteps] = useState<StepDef[]>(
    playbook?.steps.map(stripComputed) ?? [{ action: "add_comment", name: "Record the response", params: defaultParams("add_comment") }],
  );
  const [newAction, setNewAction] = useState<StepAction>("notify");
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => apiRequest<DetectionRule[]>("/rules"), enabled: trigger === "alert" });
  const save = useMutation({
    mutationFn: () => {
      const body = {
        name, description, trigger, is_enabled: enabled,
        trigger_min_severity: trigger === "alert" ? minSeverity || null : null,
        trigger_rule_id: trigger === "alert" && ruleId ? ruleId : null,
        steps: steps.map(stripComputed),
      };
      return playbook
        ? apiRequest<Playbook>(`/response/playbooks/${playbook.id}`, { method: "PATCH", body })
        : apiRequest<Playbook>("/response/playbooks", { method: "POST", body });
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["playbooks"] }); onClose(); },
  });
  const update = (i: number, change: Partial<StepDef>) => setSteps(steps.map((s, j) => (j === i ? { ...s, ...change } : s)));
  const move = (i: number, d: -1 | 1) => {
    const next = [...steps];
    const [moved] = next.splice(i, 1);
    if (moved) next.splice(i + d, 0, moved);
    setSteps(next);
  };
  return (
    <Modal title={playbook ? `Edit playbook (v${playbook.version})` : "New playbook"} onClose={onClose}>
      <form className="max-h-[75vh] space-y-3 overflow-y-auto pr-1" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }}>
        <Field label="Name"><input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} required minLength={3} maxLength={200} /></Field>
        <Field label="Description"><input className={inputClass} value={description} onChange={(e) => setDescription(e.target.value)} maxLength={5000} /></Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Trigger">
            <select className={inputClass} value={trigger} onChange={(e) => setTrigger(e.target.value as "manual" | "alert")}>
              <option value="manual">Manual (an analyst starts it)</option>
              <option value="alert">Automatic on new alerts</option>
            </select>
          </Field>
          {trigger === "alert" && (
            <>
              <Field label="Minimum severity">
                <select className={inputClass} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
                  <option value="">Any</option>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}
                </select>
              </Field>
              <Field label="Only for rule">
                <select className={inputClass} value={ruleId} onChange={(e) => setRuleId(e.target.value)}>
                  <option value="">Any rule</option>{rules.data?.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </Field>
            </>
          )}
        </div>
        {trigger === "alert" && (
          <p className="text-xs text-slate-500">The worker starts this playbook once per matching alert. Steps that need approval still wait for a person.</p>
        )}
        <label className="flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled</label>

        <h3 className="pt-2 font-medium text-slate-200">Steps ({steps.length}/20)</h3>
        <ol className="space-y-3">
          {steps.map((s, i) => (
            <li key={i} className="space-y-2 rounded-md border border-slate-800 bg-slate-950/50 p-3" aria-label={`Step ${i + 1}`}>
              <div className="flex flex-wrap items-end gap-2">
                <span className="pb-2 font-mono text-xs text-slate-500">{i + 1}.</span>
                <Badge>{ACTION_LABELS[s.action]}</Badge>
                <div className="min-w-48 flex-1">
                  <Field label="Step name"><input className={inputClass} value={s.name} onChange={(e) => update(i, { name: e.target.value })} required maxLength={200} /></Field>
                </div>
                <Button type="button" variant="ghost" aria-label="Move up" disabled={i === 0} onClick={() => move(i, -1)}><ArrowUp className="h-4 w-4" /></Button>
                <Button type="button" variant="ghost" aria-label="Move down" disabled={i === steps.length - 1} onClick={() => move(i, 1)}><ArrowDown className="h-4 w-4" /></Button>
                <Button type="button" variant="ghost" aria-label={`Remove step ${i + 1}`} disabled={steps.length === 1} onClick={() => setSteps(steps.filter((_, j) => j !== i))}><Trash2 className="h-4 w-4" /></Button>
              </div>
              <StepParams step={s} onChange={(params) => update(i, { params })} />
              <div className="flex flex-wrap gap-4 text-sm text-slate-300">
                <label className="flex items-center gap-2"><input type="checkbox" checked={!!s.continue_on_error} onChange={(e) => update(i, { continue_on_error: e.target.checked })} /> Continue if this step fails</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={!!s.require_approval} onChange={(e) => update(i, { require_approval: e.target.checked })} /> Always ask for approval</label>
                {needsApproval(s) && <Badge tone="amber">needs approval</Badge>}
              </div>
            </li>
          ))}
        </ol>
        {steps.length < 20 && (
          <div className="flex items-end gap-2">
            <Field label="Add step">
              <select className={inputClass} value={newAction} onChange={(e) => setNewAction(e.target.value as StepAction)}>
                {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABELS[a]}</option>)}
              </select>
            </Field>
            <Button type="button" variant="secondary" onClick={() => setSteps([...steps, { action: newAction, name: ACTION_LABELS[newAction], params: defaultParams(newAction) }])}>
              <Plus className="h-4 w-4" /> Add
            </Button>
          </div>
        )}
        {save.error && <ErrorState message={errorMessage(save.error)} />}
        <div className="flex justify-end gap-2 border-t border-slate-800 pt-3">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>Save playbook</Button>
        </div>
      </form>
    </Modal>
  );
}

function PlaybooksTab() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("response:approve");
  const [editing, setEditing] = useState<Playbook | "new" | null>(null);
  const playbooks = useQuery({ queryKey: ["playbooks"], queryFn: () => apiRequest<Playbook[]>("/response/playbooks") });
  const actions = useQuery({ queryKey: ["response-actions"], queryFn: () => apiRequest<ActionInfo[]>("/response/actions"), staleTime: Infinity });
  const remove = useMutation({
    mutationFn: (id: string) => apiRequest(`/response/playbooks/${id}`, { method: "DELETE" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["playbooks"] }),
  });
  return (
    <div className="space-y-4">
      {canManage && <div className="flex justify-end"><Button onClick={() => setEditing("new")}><Plus className="h-4 w-4" /> New playbook</Button></div>}
      {playbooks.isLoading ? <Spinner /> : playbooks.error ? <ErrorState message={errorMessage(playbooks.error)} /> : !playbooks.data?.length ? (
        <EmptyState title="No playbooks" description={canManage ? "Create a playbook to standardise how your team responds." : "An administrator has not created any playbooks yet."} />
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {playbooks.data.map((p) => (
            <div key={p.id} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
              <div className="flex items-start gap-2">
                <div className="flex-1">
                  <h3 className="font-medium text-slate-100">{p.name}</h3>
                  {p.description && <p className="text-xs text-slate-400">{p.description}</p>}
                  <div className="mt-1 flex flex-wrap gap-1">
                    {p.is_enabled ? <Badge tone="green">enabled</Badge> : <Badge>disabled</Badge>}
                    <Badge tone={p.trigger === "alert" ? "sky" : "slate"}>{p.trigger === "alert" ? `automatic${p.trigger_min_severity ? ` · ${p.trigger_min_severity}+` : ""}` : "manual"}</Badge>
                    <Badge>v{p.version}</Badge>
                  </div>
                </div>
                {canManage && (
                  <>
                    <Button variant="ghost" aria-label={`Edit ${p.name}`} onClick={() => setEditing(p)}><Pencil className="h-4 w-4" /></Button>
                    <Button variant="ghost" aria-label={`Delete ${p.name}`} onClick={() => remove.mutate(p.id)}><Trash2 className="h-4 w-4" /></Button>
                  </>
                )}
              </div>
              <ol className="mt-3 space-y-1 text-xs text-slate-300">
                {p.steps.map((s, i) => (
                  <li key={i} className="flex gap-2">
                    <span className="font-mono text-slate-500">{i + 1}.</span>
                    <span className="flex-1 break-all"><span className="text-slate-100">{s.name}</span> · {stepSummary(s)}</span>
                    {s.requires_approval && <Badge tone="amber">approval</Badge>}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}
      {remove.error && <ErrorState message={errorMessage(remove.error)} />}
      {actions.data && (
        <details className="rounded-lg border border-slate-800 bg-slate-900 p-4 text-sm">
          <summary className="cursor-pointer text-slate-200">Available actions</summary>
          <table className="mt-3 w-full text-left text-xs">
            <thead className="text-slate-500"><tr><th className="py-1">Action</th><th>What it does</th><th>Approval</th><th>Rollback</th></tr></thead>
            <tbody className="divide-y divide-slate-800">
              {actions.data.map((a) => (
                <tr key={a.action}><td className="py-2 pr-3 text-slate-100">{a.label}</td><td className="pr-3 text-slate-400">{a.description}</td><td className="pr-3 text-slate-300">{a.requires_approval}</td><td className="text-slate-300">{a.reversible ? "yes" : "no"}</td></tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
      {editing && <PlaybookEditor playbook={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </div>
  );
}

function RunsTab() {
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ["executions", status, page],
    queryFn: () => apiRequest<Page<Execution>>("/response/executions", { query: { status: status || undefined, page, page_size: 25 } }),
    refetchInterval: 15_000,
  });
  const pages = list.data ? Math.max(1, Math.ceil(list.data.total / list.data.page_size)) : 1;
  return (
    <div className="space-y-3">
      <select className={`${inputClass} max-w-xs`} aria-label="Run status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
        <option value="">Any status</option>
        {["awaiting_approval", "waiting_manual", "running", "completed", "failed", "rejected", "cancelled", "rolled_back"].map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}
      </select>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {list.isLoading ? <Spinner /> : list.error ? <div className="p-4"><ErrorState message={errorMessage(list.error)} /></div> : !list.data?.items.length ? (
          <EmptyState title="No runs" description="Run a playbook from an alert or an incident, or enable an automatic playbook." />
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
              <tr><th className="px-4 py-3">Playbook</th><th className="px-4 py-3">Target</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Started by</th><th className="px-4 py-3">Started</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {list.data.items.map((r) => (
                <tr key={r.id} className="cursor-pointer hover:bg-slate-800/40" onClick={() => setOpen(r.id)}>
                  <td className="px-4 py-3 text-slate-100">{r.playbook_name} <span className="text-xs text-slate-500">v{r.playbook_version}</span></td>
                  <td className="px-4 py-3 text-slate-300">{r.target_label} <span className="text-xs text-slate-500">({r.target_type})</span></td>
                  <td className="px-4 py-3"><ExecutionStatusBadge status={r.status} />{r.waiting_step && <div className="mt-0.5 text-xs text-slate-500">{r.waiting_step}</div>}</td>
                  <td className="px-4 py-3 text-slate-300">{r.mode === "automatic" ? "automatic" : r.requested_by_name}</td>
                  <td className="px-4 py-3 text-xs text-slate-400">{formatDateTime(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {list.data && list.data.total > list.data.page_size && (
        <div className="flex items-center justify-end gap-2 text-sm text-slate-400">
          <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
          Page {page} of {pages}
          <Button variant="ghost" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      )}
      {open && <Modal title="Playbook run" onClose={() => setOpen(null)}><div className="max-h-[75vh] overflow-y-auto pr-1"><ExecutionView id={open} /></div></Modal>}
    </div>
  );
}

export function ResponsePage() {
  const [tab, setTab] = useState<"runs" | "playbooks">("runs");
  const stats = useQuery({ queryKey: ["response-stats"], queryFn: () => apiRequest<{ awaiting_approval: number; waiting_manual: number }>("/response/stats"), refetchInterval: 15_000 });
  return (
    <div>
      <PageHeader title="Response Workflows" description="Playbooks with approval steps, an execution log and rollback of reversible steps." />
      <p className="mb-4 rounded-md border border-slate-800 bg-slate-900 p-3 text-xs text-slate-400">
        Sentinel never isolates hosts, blocks addresses or disables accounts by itself. Disruptive work is a manual task that a person performs in the right tool after another person approves it.
        Webhooks send data outside Sentinel and always need approval. Nobody can approve their own request.
      </p>
      {stats.data && (
        <div className="mb-4 grid max-w-md grid-cols-2 gap-3">
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3"><div className="text-xs text-slate-400">Awaiting approval</div><div className="mt-1 text-2xl font-semibold text-slate-100">{stats.data.awaiting_approval}</div></div>
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-3"><div className="text-xs text-slate-400">Manual tasks open</div><div className="mt-1 text-2xl font-semibold text-slate-100">{stats.data.waiting_manual}</div></div>
        </div>
      )}
      <div className="mb-4 flex gap-1 border-b border-slate-800" role="tablist">
        {(["runs", "playbooks"] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm capitalize ${tab === t ? "border-b-2 border-sky-500 text-slate-100" : "text-slate-400 hover:text-slate-200"}`}>
            {t}
          </button>
        ))}
      </div>
      {tab === "runs" ? <RunsTab /> : <PlaybooksTab />}
    </div>
  );
}
