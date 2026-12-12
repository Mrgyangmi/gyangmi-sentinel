import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router";
import { Tile, formatBytes } from "../components/panels";
import { Badge, Button, EmptyState, ErrorState, Field, Modal, PageHeader, Spinner, inputClass } from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type {
  AgentPolicy,
  Endpoint,
  EndpointState,
  EndpointSummary,
  EnrollmentToken,
  EnrollmentTokenCreated,
} from "../lib/types";

export const LOG_TYPES = ["linux_auth", "linux_syslog", "json_app", "firewall", "postgresql", "zeek", "suricata"];

const STATE_TONE: Record<EndpointState, "green" | "amber" | "slate"> = { online: "green", offline: "amber", revoked: "slate" };

function StateBadge({ state }: { state: EndpointState }) {
  return <Badge tone={STATE_TONE[state]}>{state}</Badge>;
}

/** "linux_auth /var/log/auth.log" lines ⇄ policy log files. Returns an error message for bad lines. */
export function parseLogFiles(text: string): { files: { log_type: string; path: string }[]; error?: string } {
  const files: { log_type: string; path: string }[] = [];
  for (const [i, raw] of text.split("\n").entries()) {
    const line = raw.trim();
    if (!line) continue;
    const [logType = "", ...rest] = line.split(/\s+/);
    const path = rest.join(" ");
    if (!LOG_TYPES.includes(logType) || !path.startsWith("/")) {
      return { files, error: `Line ${i + 1}: write "<log type> <absolute path>", log type one of ${LOG_TYPES.join(", ")}` };
    }
    files.push({ log_type: logType, path });
  }
  return { files };
}

/** The exact commands an admin runs on the endpoint after creating a token. */
export function enrollCommand(origin: string, token: string): string {
  const allowHttp = origin.startsWith("http://") ? " --allow-http" : "";
  return `sudo ./target/release/gyangmi-agent enroll --server ${origin} --token ${token}${allowHttp}\nsudo ./target/release/gyangmi-agent run`;
}

function percent(used?: number, total?: number): string {
  if (!used || !total) return "—";
  return `${Math.round((used / total) * 100)}%`;
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      variant="secondary"
      type="button"
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => setCopied(true));
      }}
    >
      <Copy className="h-4 w-4" aria-hidden /> {copied ? "Copied" : label}
    </Button>
  );
}

function EndpointDetails({ endpoint, onClose, canWrite }: { endpoint: Endpoint; onClose: () => void; canWrite: boolean }) {
  const qc = useQueryClient();
  const [name, setName] = useState(endpoint.display_name ?? "");
  const [tags, setTags] = useState(endpoint.tags.join(", "));
  const [reason, setReason] = useState("");
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey: ["endpoints"] });
  const save = useMutation({
    mutationFn: () =>
      apiRequest<Endpoint>(`/endpoints/${endpoint.id}`, {
        method: "PATCH",
        body: { display_name: name.trim() || null, tags: tags.split(",").map((t) => t.trim()).filter(Boolean) },
      }),
    onSuccess: refresh,
  });
  const revoke = useMutation({
    mutationFn: () => apiRequest<Endpoint>(`/endpoints/${endpoint.id}/revoke`, { method: "POST", body: { reason } }),
    onSuccess: () => {
      void refresh();
      onClose();
    },
  });
  const m = endpoint.metrics;
  const rows: [string, string][] = [
    ["State", endpoint.state],
    ["Operating system", [endpoint.os_name, endpoint.os_version].filter(Boolean).join(" ") || endpoint.os_family],
    ["Kernel", endpoint.kernel_version ?? "—"],
    ["Architecture", endpoint.architecture ?? "—"],
    ["Agent version", endpoint.agent_version ?? "—"],
    ["IP addresses", endpoint.ip_addresses.join(", ") || "—"],
    ["Connects from", endpoint.last_remote_ip ?? "—"],
    ["Enrolled", formatDateTime(endpoint.enrolled_at)],
    ["Last seen", formatDateTime(endpoint.last_seen_at)],
    ["Booted", formatDateTime(endpoint.boot_time)],
    ["CPU", m.cpu_percent !== undefined ? `${m.cpu_percent}%` : "—"],
    ["Memory used", `${percent(m.memory_used_bytes, m.memory_total_bytes)} of ${formatBytes(m.memory_total_bytes)}`],
    ["Disk used", `${percent(m.disk_used_bytes, m.disk_total_bytes)} of ${formatBytes(m.disk_total_bytes)}`],
    ["Processes", m.process_count?.toLocaleString() ?? "—"],
    ["Load (1 min)", m.load_1m?.toString() ?? "—"],
    ["Events dropped by agent", endpoint.dropped_events.toLocaleString()],
    ["Agent key prefix", endpoint.key_prefix],
  ];
  if (endpoint.revoked_at) rows.push(["Revoked", formatDateTime(endpoint.revoked_at)]);

  return (
    <Modal title={endpoint.display_name || endpoint.hostname} onClose={onClose}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto">
        <dl className="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-1 text-sm">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-slate-500">{k}</dt>
              <dd className="break-words text-slate-200">{v}</dd>
            </div>
          ))}
        </dl>
        <Link className="inline-block text-sm text-sky-400 hover:text-sky-300" to={`/logs?host=${encodeURIComponent(endpoint.hostname)}`}>
          View this endpoint's events in Log Explorer
        </Link>
        {canWrite && endpoint.state !== "revoked" && (
          <form
            className="space-y-3 border-t border-slate-800 pt-4"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate();
            }}
          >
            <Field label="Display name">
              <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} maxLength={255} />
            </Field>
            <Field label="Tags" hint="Comma separated, for example: lab, web">
              <input className={inputClass} value={tags} onChange={(e) => setTags(e.target.value)} />
            </Field>
            {save.isError && <ErrorState message={errorMessage(save.error)} />}
            {save.isSuccess && <p role="status" className="text-sm text-emerald-300">Saved.</p>}
            <Button type="submit" loading={save.isPending}>Save</Button>
          </form>
        )}
        {canWrite && endpoint.state !== "revoked" && (
          <div className="space-y-3 border-t border-slate-800 pt-4">
            <h3 className="text-sm font-medium text-slate-200">Revoke agent</h3>
            <p className="text-xs text-slate-400">
              The agent key stops working immediately and the agent exits. Events already collected stay searchable.
              To monitor this machine again, enroll it with a new token.
            </p>
            <Field label="Reason">
              <input className={inputClass} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />
            </Field>
            {!confirmRevoke ? (
              <Button variant="danger" type="button" disabled={reason.trim().length < 3} onClick={() => setConfirmRevoke(true)}>
                Revoke…
              </Button>
            ) : (
              <div className="flex gap-2">
                <Button variant="danger" type="button" loading={revoke.isPending} onClick={() => revoke.mutate()}>
                  Confirm revoke
                </Button>
                <Button variant="secondary" type="button" onClick={() => setConfirmRevoke(false)}>Cancel</Button>
              </div>
            )}
            {revoke.isError && <ErrorState message={errorMessage(revoke.error)} />}
          </div>
        )}
      </div>
    </Modal>
  );
}

function EndpointList({ canWrite }: { canWrite: boolean }) {
  const [state, setState] = useState("");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<Endpoint | null>(null);
  const summary = useQuery({
    queryKey: ["endpoints", "summary"],
    queryFn: () => apiRequest<EndpointSummary>("/endpoints/summary"),
    staleTime: 0,
    refetchInterval: 30_000,
  });
  const list = useQuery({
    queryKey: ["endpoints", "list", state, q],
    queryFn: () => apiRequest<Endpoint[]>("/endpoints", { query: { state, q } }),
    staleTime: 0,
    refetchInterval: 30_000,
  });
  const s = summary.data;
  return (
    <div className="space-y-4">
      {s && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Tile label="Enrolled endpoints" value={s.total} />
          <Tile label="Online" value={s.online} note="Heartbeat within the offline threshold" />
          <Tile label="Offline" value={s.offline} note="Agent stopped reporting" />
          <Tile label="Revoked" value={s.revoked} />
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <select className={`${inputClass} w-40`} aria-label="State" value={state} onChange={(e) => setState(e.target.value)}>
          <option value="">All states</option>
          <option value="online">Online</option>
          <option value="offline">Offline</option>
          <option value="revoked">Revoked</option>
        </select>
        <input className={`${inputClass} w-64`} aria-label="Search endpoints" placeholder="Hostname, name, IP or tag" value={q}
          onChange={(e) => setQ(e.target.value)} />
      </div>
      {list.isLoading && <Spinner />}
      {list.isError && <ErrorState message={errorMessage(list.error)} onRetry={() => list.refetch()} />}
      {list.data && list.data.length === 0 && (
        <EmptyState
          title="No endpoints yet"
          description={canWrite
            ? "Create an enrollment token in the Enrollment tokens tab, then run the agent on a machine you own or are authorized to monitor."
            : "An administrator enrolls endpoints with the Gyangmi Sentinel agent."}
        />
      )}
      {list.data && list.data.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900 text-xs text-slate-400">
              <tr>
                <th className="px-3 py-2">Endpoint</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2">Operating system</th>
                <th className="px-3 py-2">IP addresses</th>
                <th className="px-3 py-2">Agent</th>
                <th className="px-3 py-2">CPU</th>
                <th className="px-3 py-2">Memory</th>
                <th className="px-3 py-2">Last seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {list.data.map((e) => (
                <tr key={e.id} className="cursor-pointer hover:bg-slate-900/60" onClick={() => setSelected(e)}>
                  <td className="px-3 py-2">
                    <button type="button" className="text-left font-medium text-sky-300 hover:underline" onClick={() => setSelected(e)}>
                      {e.display_name || e.hostname}
                    </button>
                    {e.display_name && <div className="text-xs text-slate-500">{e.hostname}</div>}
                    {e.tags.length > 0 && <div className="mt-0.5 flex gap-1">{e.tags.map((t) => <Badge key={t}>{t}</Badge>)}</div>}
                  </td>
                  <td className="px-3 py-2"><StateBadge state={e.state} /></td>
                  <td className="px-3 py-2 text-slate-300">{[e.os_name, e.os_version].filter(Boolean).join(" ") || e.os_family}</td>
                  <td className="px-3 py-2 font-mono text-xs text-slate-300">{e.ip_addresses.slice(0, 2).join(", ")}{e.ip_addresses.length > 2 ? " …" : ""}</td>
                  <td className="px-3 py-2 text-slate-300">{e.agent_version ?? "—"}</td>
                  <td className="px-3 py-2 text-slate-300">{e.metrics.cpu_percent !== undefined ? `${e.metrics.cpu_percent}%` : "—"}</td>
                  <td className="px-3 py-2 text-slate-300">{percent(e.metrics.memory_used_bytes, e.metrics.memory_total_bytes)}</td>
                  <td className="px-3 py-2 text-slate-400">{formatDateTime(e.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && <EndpointDetails endpoint={selected} canWrite={canWrite} onClose={() => setSelected(null)} />}
    </div>
  );
}

function Tokens() {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [hours, setHours] = useState(24);
  const [uses, setUses] = useState(1);
  const [created, setCreated] = useState<EnrollmentTokenCreated | null>(null);
  // Fresh on every visit: a token's use count changes when an agent enrolls elsewhere.
  const tokens = useQuery({
    queryKey: ["endpoints", "tokens"],
    queryFn: () => apiRequest<EnrollmentToken[]>("/endpoints/enrollment-tokens"),
    staleTime: 0,
    refetchInterval: 30_000,
  });
  const create = useMutation({
    mutationFn: () =>
      apiRequest<EnrollmentTokenCreated>("/endpoints/enrollment-tokens", {
        method: "POST",
        body: { name: name.trim(), expires_in_hours: hours, max_uses: uses },
      }),
    onSuccess: (t) => {
      setCreated(t);
      setOpen(false);
      setName("");
      void qc.invalidateQueries({ queryKey: ["endpoints", "tokens"] });
    },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => apiRequest<void>(`/endpoints/enrollment-tokens/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["endpoints", "tokens"] }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  const command = created ? enrollCommand(window.location.origin, created.token) : "";

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <p className="text-sm text-slate-400">
          A token lets an agent enroll once. It is shown only when created and stored hashed.
        </p>
        <Button onClick={() => setOpen(true)}>Create enrollment token</Button>
      </div>
      {created && (
        <section role="status" aria-label="New enrollment token" className="space-y-3 rounded-lg border border-emerald-800 bg-emerald-950/30 p-4">
          <h2 className="text-sm font-semibold text-emerald-200">Token “{created.name}” created. Copy it now: it will not be shown again.</h2>
          <code className="block break-all rounded bg-slate-950 p-2 font-mono text-sm text-slate-100" data-testid="new-token">{created.token}</code>
          <p className="text-xs text-slate-400">On the endpoint, from the <span className="font-mono">agent</span> folder after <span className="font-mono">cargo build --release</span>:</p>
          <pre className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-xs text-slate-200">{command}</pre>
          {window.location.protocol === "http:" && (
            <p className="text-xs text-amber-300">
              This server is reached over plain http, so the command includes --allow-http. Use https for anything beyond a lab on a trusted network.
            </p>
          )}
          <div className="flex gap-2">
            <CopyButton text={created.token} label="Copy token" />
            <CopyButton text={command} label="Copy commands" />
            <Button variant="ghost" onClick={() => setCreated(null)}>Done</Button>
          </div>
        </section>
      )}
      {tokens.isLoading && <Spinner />}
      {tokens.isError && <ErrorState message={errorMessage(tokens.error)} onRetry={() => tokens.refetch()} />}
      {tokens.data && tokens.data.length === 0 && <EmptyState title="No enrollment tokens" />}
      {tokens.data && tokens.data.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900 text-xs text-slate-400">
              <tr>
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Prefix</th>
                <th className="px-3 py-2">State</th>
                <th className="px-3 py-2">Uses</th>
                <th className="px-3 py-2">Expires</th>
                <th className="px-3 py-2"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {tokens.data.map((t) => (
                <tr key={t.id}>
                  <td className="px-3 py-2 text-slate-200">{t.name}</td>
                  <td className="px-3 py-2 font-mono text-xs text-slate-400">{t.token_prefix}…</td>
                  <td className="px-3 py-2"><Badge tone={t.state === "active" ? "green" : "slate"}>{t.state}</Badge></td>
                  <td className="px-3 py-2 text-slate-300">{t.uses} / {t.max_uses}</td>
                  <td className="px-3 py-2 text-slate-400">{formatDateTime(t.expires_at)}</td>
                  <td className="px-3 py-2 text-right">
                    {t.state === "active" && (
                      <Button variant="ghost" loading={revoke.isPending && revoke.variables === t.id} onClick={() => revoke.mutate(t.id)}>
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open && (
        <Modal title="Create enrollment token" onClose={() => setOpen(false)}>
          <form className="space-y-3" onSubmit={submit}>
            <Field label="Name" hint="What or where it is for, for example: lab web servers">
              <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} />
            </Field>
            <Field label="Valid for (hours)">
              <input className={inputClass} type="number" min={1} max={720} value={hours} onChange={(e) => setHours(Number(e.target.value))} />
            </Field>
            <Field label="Number of endpoints it can enroll">
              <input className={inputClass} type="number" min={1} max={1000} value={uses} onChange={(e) => setUses(Number(e.target.value))} />
            </Field>
            {create.isError && <ErrorState message={errorMessage(create.error)} />}
            <Button type="submit" loading={create.isPending} disabled={!name.trim()}>Create</Button>
          </form>
        </Modal>
      )}
    </div>
  );
}

function PolicyForm({ policy, canWrite }: { policy: AgentPolicy; canWrite: boolean }) {
  const qc = useQueryClient();
  const [heartbeat, setHeartbeat] = useState(policy.heartbeat_seconds);
  const [offline, setOffline] = useState(policy.offline_after_seconds);
  const [fimInterval, setFimInterval] = useState(policy.fim_interval_seconds);
  const [procInterval, setProcInterval] = useState(policy.process_interval_seconds);
  const [logs, setLogs] = useState(policy.log_files.map((f) => `${f.log_type} ${f.path}`).join("\n"));
  const [paths, setPaths] = useState(policy.fim_paths.join("\n"));
  const [localError, setLocalError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (body: object) => apiRequest<AgentPolicy>("/endpoints/policy", { method: "PUT", body }),
    onSuccess: (p) => qc.setQueryData(["endpoints", "policy"], p),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = parseLogFiles(logs);
    if (parsed.error) {
      setLocalError(parsed.error);
      return;
    }
    setLocalError(null);
    save.mutate({
      heartbeat_seconds: heartbeat,
      offline_after_seconds: offline,
      fim_interval_seconds: fimInterval,
      process_interval_seconds: procInterval,
      log_files: parsed.files,
      fim_paths: paths.split("\n").map((p) => p.trim()).filter(Boolean),
    });
  };
  const num = (value: number, set: (n: number) => void, min: number, max: number, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      <input className={inputClass} type="number" min={min} max={max} value={value} disabled={!canWrite}
        onChange={(e) => set(Number(e.target.value))} />
    </Field>
  );
  return (
    <form className="max-w-3xl space-y-4" onSubmit={submit}>
      <p className="text-sm text-slate-400">
        Version {policy.version}, updated {formatDateTime(policy.updated_at)}. Agents pick up changes at their next heartbeat.
        The policy only changes what agents read; agents never run commands from the server.
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        {num(heartbeat, setHeartbeat, 10, 3600, "Heartbeat every (seconds)")}
        {num(offline, setOffline, 60, 86400, "Mark offline after (seconds without heartbeat)")}
        {num(fimInterval, setFimInterval, 30, 86400, "File integrity scan every (seconds)")}
        {num(procInterval, setProcInterval, 0, 86400, "Process snapshot every (seconds)", "0 turns process monitoring off")}
      </div>
      <Field label="Log files" hint={`One per line: <log type> <absolute path>. Log types: ${LOG_TYPES.join(", ")}`}>
        <textarea className={`${inputClass} h-32 font-mono`} value={logs} disabled={!canWrite} onChange={(e) => setLogs(e.target.value)} />
      </Field>
      <Field label="File integrity paths" hint="One absolute file or directory per line. Directories are scanned recursively (symbolic links are not followed).">
        <textarea className={`${inputClass} h-40 font-mono`} value={paths} disabled={!canWrite} onChange={(e) => setPaths(e.target.value)} />
      </Field>
      {localError && <ErrorState message={localError} />}
      {save.isError && <ErrorState message={errorMessage(save.error)} />}
      {save.isSuccess && <p role="status" className="text-sm text-emerald-300">Policy saved as version {save.data.version}.</p>}
      {canWrite && <Button type="submit" loading={save.isPending}>Save policy</Button>}
    </form>
  );
}

function Policy({ canWrite }: { canWrite: boolean }) {
  const policy = useQuery({ queryKey: ["endpoints", "policy"], queryFn: () => apiRequest<AgentPolicy>("/endpoints/policy") });
  if (policy.isLoading) return <Spinner />;
  if (policy.isError) return <ErrorState message={errorMessage(policy.error)} onRetry={() => policy.refetch()} />;
  return policy.data ? <PolicyForm key={policy.data.version} policy={policy.data} canWrite={canWrite} /> : null;
}

type Tab = "endpoints" | "tokens" | "policy";

export function EndpointsPage() {
  const { can } = useAuth();
  const canWrite = can("endpoints:write");
  const [tab, setTab] = useState<Tab>("endpoints");
  const tabs: { id: Tab; label: string }[] = [
    { id: "endpoints", label: "Endpoints" },
    ...(canWrite ? [{ id: "tokens" as Tab, label: "Enrollment tokens" }] : []),
    { id: "policy", label: "Agent policy" },
  ];
  return (
    <div>
      <PageHeader
        title="Endpoint Inventory"
        description="Machines running the Gyangmi Sentinel agent. Enroll only systems you own or are authorized to monitor."
      />
      <div role="tablist" aria-label="Endpoint sections" className="mb-4 flex gap-1 border-b border-slate-800">
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            type="button"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === t.id ? "border-sky-500 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"}`}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "endpoints" && <EndpointList canWrite={canWrite} />}
      {tab === "tokens" && canWrite && <Tokens />}
      {tab === "policy" && <Policy canWrite={canWrite} />}
    </div>
  );
}
