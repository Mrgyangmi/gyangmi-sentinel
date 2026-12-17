import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Hand, Play, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { Execution, ExecutionDetail, ExecutionStatus, Page, Playbook, StepAction, StepDef, StepRun, StepStatus } from "../lib/types";
import { Badge, Button, ErrorState, Field, Spinner, inputClass } from "./ui";

type Tone = "slate" | "green" | "red" | "amber" | "sky";

const EXECUTION_TONE: Record<ExecutionStatus, Tone> = {
  running: "sky",
  awaiting_approval: "amber",
  waiting_manual: "amber",
  completed: "green",
  failed: "red",
  rejected: "slate",
  cancelled: "slate",
  rolled_back: "slate",
};

const STEP_TONE: Record<StepStatus, Tone> = {
  pending: "slate",
  awaiting_approval: "amber",
  manual_pending: "amber",
  succeeded: "green",
  failed: "red",
  skipped: "slate",
  rejected: "slate",
  rolled_back: "slate",
};

export const FINISHED: ExecutionStatus[] = ["completed", "failed", "rejected", "cancelled", "rolled_back"];

export function statusLabel(status: string): string {
  return status.replace(/_/g, " ");
}

export function ExecutionStatusBadge({ status }: { status: ExecutionStatus }) {
  return <Badge tone={EXECUTION_TONE[status]}>{statusLabel(status)}</Badge>;
}

export function StepStatusBadge({ status }: { status: StepStatus }) {
  return <Badge tone={STEP_TONE[status]}>{statusLabel(status)}</Badge>;
}

export const ACTION_LABELS: Record<StepAction, string> = {
  notify: "Notify people",
  add_comment: "Add a comment",
  assign: "Assign",
  create_incident: "Create incident",
  webhook: "Send webhook",
  manual_task: "Manual task",
};

export const MANUAL_KINDS = ["isolate_host", "block_ip", "disable_account", "reset_credentials", "other"] as const;

/** Parameters a new step of each action starts with. */
export function defaultParams(action: StepAction): Record<string, unknown> {
  switch (action) {
    case "notify": return { message: "{severity} {target}: playbook {playbook} started", audience: "triage" };
    case "add_comment": return { text: "Playbook {playbook} ran for {target}." };
    case "assign": return { to: "requester" };
    case "create_incident": return { classification: "other", title: "" };
    case "webhook": return { url: "https://", include_details: false };
    case "manual_task": return { instructions: "", kind: "other", disruptive: true };
  }
}

/** One-line summary of what a step does, for lists. */
export function stepSummary(step: Pick<StepDef, "action" | "params">): string {
  const p = step.params;
  const text = (key: string) => (typeof p[key] === "string" ? (p[key] as string) : "");
  switch (step.action) {
    case "notify": return `Notify ${text("audience") || "triage"}: ${text("message")}`;
    case "add_comment": return `Comment: ${text("text")}`;
    case "assign": return `Assign to ${text("to") === "requester" || !text("to") ? "the person who started the run" : text("to")}`;
    case "create_incident": return `Create incident (${statusLabel(text("classification") || "other")})`;
    case "webhook": return `POST to ${text("url")}`;
    case "manual_task": return `${p.disruptive === false ? "Task" : "Disruptive task"} (${statusLabel(text("kind") || "other")}): ${text("instructions")}`;
  }
}

/** Whether a step will pause for approval before it runs (mirrors the server rule). */
export function needsApproval(step: StepDef): boolean {
  if (step.require_approval) return true;
  if (step.action === "webhook") return true;
  return step.action === "manual_task" && step.params.disruptive !== false;
}

/** Whether a run can be rolled back: it has finished and has a reversible step that succeeded. */
export function canRollback(e: ExecutionDetail): boolean {
  return ["completed", "failed", "cancelled"].includes(e.status) && e.steps.some((s) => s.reversible && s.status === "succeeded");
}

function DecisionForm({ e, onDone }: { e: ExecutionDetail; onDone: (d: ExecutionDetail) => void }) {
  const [reason, setReason] = useState("");
  const decide = useMutation({
    mutationFn: (verb: "approve" | "reject") =>
      apiRequest<ExecutionDetail>(`/response/executions/${e.id}/${verb}`, { method: "POST", body: { reason } }),
    onSuccess: onDone,
  });
  return (
    <div className="space-y-2 rounded-md border border-amber-800/60 bg-amber-950/20 p-3">
      <p className="text-sm text-amber-200">Approval needed for “{e.waiting_step}”. Approving runs this step; rejecting stops the run.</p>
      <Field label="Decision reason (required)">
        <input className={inputClass} value={reason} onChange={(ev) => setReason(ev.target.value)} minLength={3} />
      </Field>
      <div className="flex gap-2">
        <Button disabled={reason.trim().length < 3} loading={decide.isPending && decide.variables === "approve"} onClick={() => decide.mutate("approve")}>
          <ShieldCheck className="h-4 w-4" /> Approve step
        </Button>
        <Button variant="danger" disabled={reason.trim().length < 3} loading={decide.isPending && decide.variables === "reject"} onClick={() => decide.mutate("reject")}>
          <XCircle className="h-4 w-4" /> Reject
        </Button>
      </div>
      {decide.error && <ErrorState message={errorMessage(decide.error)} />}
    </div>
  );
}

function ManualForm({ e, step, onDone }: { e: ExecutionDetail; step: StepRun; onDone: (d: ExecutionDetail) => void }) {
  const [note, setNote] = useState("");
  const done = useMutation({
    mutationFn: () => apiRequest<ExecutionDetail>(`/response/executions/${e.id}/steps/${step.position}/complete`, { method: "POST", body: { note } }),
    onSuccess: onDone,
  });
  return (
    <div className="space-y-2 rounded-md border border-sky-800/60 bg-sky-950/20 p-3">
      <p className="text-sm text-sky-200">Manual task: a person does this outside Sentinel, then records what was done here.</p>
      <Field label="What was done (required)">
        <input className={inputClass} value={note} onChange={(ev) => setNote(ev.target.value)} minLength={3} placeholder="e.g. Host isolated in the EDR console, ticket #123" />
      </Field>
      <Button disabled={note.trim().length < 3} loading={done.isPending} onClick={() => done.mutate()}>
        <CheckCircle2 className="h-4 w-4" /> Mark task done
      </Button>
      {done.error && <ErrorState message={errorMessage(done.error)} />}
    </div>
  );
}

/** Steps, decisions and actions for one run. */
export function ExecutionView({ id }: { id: string }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [reason, setReason] = useState("");
  const query = useQuery({ queryKey: ["execution", id], queryFn: () => apiRequest<ExecutionDetail>(`/response/executions/${id}`) });
  const refresh = (d: ExecutionDetail) => {
    qc.setQueryData(["execution", id], d);
    void qc.invalidateQueries({ queryKey: ["executions"] });
    void qc.invalidateQueries({ queryKey: ["response-stats"] });
  };
  const act = useMutation({
    mutationFn: (verb: "cancel" | "rollback") =>
      apiRequest<ExecutionDetail>(`/response/executions/${id}/${verb}`, { method: "POST", body: { reason: reason || (verb === "cancel" ? "Cancelled by analyst" : "Rolled back by analyst") } }),
    onSuccess: refresh,
  });
  if (query.isLoading) return <Spinner />;
  if (query.error || !query.data) return <ErrorState message={errorMessage(query.error)} />;
  const e = query.data;
  const canRequest = can("response:request");
  const manual = e.steps.find((s) => s.status === "manual_pending");
  return (
    <div className="space-y-4">
      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
        <dt className="text-slate-500">Status</dt><dd><ExecutionStatusBadge status={e.status} /></dd>
        <dt className="text-slate-500">Playbook</dt><dd className="text-slate-200">{e.playbook_name} (v{e.playbook_version})</dd>
        <dt className="text-slate-500">Target</dt>
        <dd className="text-slate-200">
          {e.target_type === "incident" ? <Link className="text-sky-400 hover:text-sky-300" to={`/incidents/${e.target_id}`}>{e.target_label}</Link> : e.target_label}
          <span className="ml-1 text-xs text-slate-500">({e.target_type})</span>
        </dd>
        <dt className="text-slate-500">Started by</dt><dd className="text-slate-200">{e.mode === "automatic" ? "Automatic trigger" : e.requested_by_name ?? "unknown"} · {formatDateTime(e.created_at)}</dd>
        {e.reason && (<><dt className="text-slate-500">Reason</dt><dd className="text-slate-300">{e.reason}</dd></>)}
      </dl>

      {e.status === "awaiting_approval" && (e.can_approve ? <DecisionForm e={e} onDone={refresh} /> : (
        <p className="rounded-md border border-slate-800 bg-slate-950 p-3 text-sm text-slate-400">
          Waiting for approval of “{e.waiting_step}”. Another person with approval rights must decide; nobody can approve their own request.
        </p>
      ))}
      {e.status === "waiting_manual" && manual && canRequest && <ManualForm e={e} step={manual} onDone={refresh} />}

      <ol className="space-y-2">
        {e.steps.map((s) => (
          <li key={s.id} className="rounded-md border border-slate-800 bg-slate-950/50 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-slate-500">{s.position}.</span>
              <span className="font-medium text-slate-100">{s.name}</span>
              <Badge>{ACTION_LABELS[s.action]}</Badge>
              {s.requires_approval && <Badge tone="amber">approval</Badge>}
              <span className="ml-auto"><StepStatusBadge status={s.status} /></span>
            </div>
            <p className="mt-1 text-xs break-all text-slate-400">{stepSummary(s)}</p>
            {s.decided_by_name && <p className="mt-1 text-xs text-slate-400">Decision by {s.decided_by_name} · {formatDateTime(s.decided_at)}: {s.decision_reason}</p>}
            {s.completed_by_name && <p className="mt-1 text-xs text-slate-400">Done by {s.completed_by_name}{typeof s.output.completion_note === "string" ? `: ${s.output.completion_note}` : ""}</p>}
            {Object.keys(s.output).length > 0 && s.action !== "manual_task" && (
              <pre className="mt-1 overflow-x-auto text-xs text-slate-500">{JSON.stringify(s.output)}</pre>
            )}
            {s.error && <p className="mt-1 text-xs text-rose-300">{s.error}</p>}
          </li>
        ))}
      </ol>

      {canRequest && (!FINISHED.includes(e.status) || canRollback(e)) && (
        <div className="flex flex-wrap items-end gap-2 border-t border-slate-800 pt-3">
          <div className="min-w-56 flex-1">
            <Field label="Note for cancel or rollback (optional)"><input className={inputClass} value={reason} onChange={(ev) => setReason(ev.target.value)} maxLength={2000} /></Field>
          </div>
          {!FINISHED.includes(e.status) && (
            <Button variant="secondary" loading={act.isPending && act.variables === "cancel"} onClick={() => act.mutate("cancel")}>
              <Hand className="h-4 w-4" /> Cancel run
            </Button>
          )}
          {canRollback(e) && (
            <Button variant="secondary" loading={act.isPending && act.variables === "rollback"} onClick={() => act.mutate("rollback")}>
              <RotateCcw className="h-4 w-4" /> Roll back
            </Button>
          )}
        </div>
      )}
      {act.error && <ErrorState message={errorMessage(act.error)} />}
    </div>
  );
}

/** Run a playbook against an alert or incident, and list earlier runs for it. */
export function TargetResponsePanel({ targetType, targetId }: { targetType: "alert" | "incident"; targetId: string }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [playbookId, setPlaybookId] = useState("");
  const [reason, setReason] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const canRun = can("response:request") && can(targetType === "alert" ? "alerts:write" : "incidents:write");
  const runs = useQuery({
    queryKey: ["executions", "target", targetId],
    queryFn: () => apiRequest<Page<Execution>>("/response/executions", { query: { target_id: targetId, page_size: 20 } }),
    enabled: can("response:read"),
  });
  const playbooks = useQuery({ queryKey: ["playbooks"], queryFn: () => apiRequest<Playbook[]>("/response/playbooks"), enabled: canRun });
  const start = useMutation({
    mutationFn: () => apiRequest<ExecutionDetail>("/response/executions", { method: "POST", body: { playbook_id: playbookId, target_type: targetType, target_id: targetId, reason } }),
    onSuccess: (d) => {
      qc.setQueryData(["execution", d.id], d);
      void qc.invalidateQueries({ queryKey: ["executions"] });
      void qc.invalidateQueries({ queryKey: ["response-stats"] });
      setOpen(d.id);
      setReason("");
    },
  });
  if (!can("response:read")) return null;
  const enabled = (playbooks.data ?? []).filter((p) => p.is_enabled);
  return (
    <div className="space-y-3">
      {canRun && (
        <form className="flex flex-wrap items-end gap-2" onSubmit={(ev) => { ev.preventDefault(); start.mutate(); }}>
          <Field label="Playbook">
            <select className={inputClass} value={playbookId} onChange={(ev) => setPlaybookId(ev.target.value)} required>
              <option value="">Choose a playbook…</option>
              {enabled.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </Field>
          <div className="min-w-48 flex-1">
            <Field label="Justification"><input className={inputClass} value={reason} onChange={(ev) => setReason(ev.target.value)} maxLength={2000} /></Field>
          </div>
          <Button type="submit" loading={start.isPending} disabled={!playbookId}><Play className="h-4 w-4" /> Run playbook</Button>
        </form>
      )}
      {canRun && playbooks.data && enabled.length === 0 && (
        <p className="text-xs text-slate-500">No enabled playbooks. An administrator can create one under <Link className="text-sky-400" to="/response">Response Workflows</Link>.</p>
      )}
      {start.error && <ErrorState message={errorMessage(start.error)} />}
      {runs.data && runs.data.items.length > 0 && (
        <ul className="divide-y divide-slate-800 rounded-md border border-slate-800">
          {runs.data.items.map((r) => (
            <li key={r.id}>
              <button className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-slate-800/50" onClick={() => setOpen(open === r.id ? null : r.id)}>
                <span className="text-slate-200">{r.playbook_name}</span>
                <span className="text-xs text-slate-500">{formatDateTime(r.created_at)}</span>
                <span className="ml-auto"><ExecutionStatusBadge status={r.status} /></span>
              </button>
              {open === r.id && <div className="border-t border-slate-800 p-3"><ExecutionView id={r.id} /></div>}
            </li>
          ))}
        </ul>
      )}
      {open && !runs.data?.items.some((r) => r.id === open) && <div className="rounded-md border border-slate-800 p-3"><ExecutionView id={open} /></div>}
      <p className="text-xs text-slate-500">Playbooks only use Sentinel actions, approved webhooks and manual tasks. Sentinel never isolates hosts, blocks addresses or disables accounts itself.</p>
    </div>
  );
}
