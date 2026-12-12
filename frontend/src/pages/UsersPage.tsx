import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Field,
  Fieldset,
  Modal,
  PageHeader,
  Spinner,
  inputClass,
} from "../components/ui";
import { apiRequest } from "../lib/api";
import { useAuth } from "../lib/auth";
import { errorMessage, formatDateTime } from "../lib/format";
import type { AuditEntry, LoginAttempt, Page, Role, Session, User } from "../lib/types";

const PAGE_SIZE = 20;

function Pager({ page, total, onPage }: { page: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  return (
    <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-sm text-slate-400">
      <span>{total} total</span>
      <div className="flex items-center gap-2">
        <Button variant="ghost" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</Button>
        <span>Page {page} of {pages}</span>
        <Button variant="ghost" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</Button>
      </div>
    </div>
  );
}

function RolePicker({ roles, value, onChange }: { roles: Role[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="space-y-2">
      {roles.map((role) => (
        <label key={role.id} className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={value.includes(role.name)}
            onChange={(e) => onChange(e.target.checked ? [...value, role.name] : value.filter((r) => r !== role.name))}
          />
          <span>
            <span className="font-medium capitalize text-slate-200">{role.name}</span>
            <span className="block text-xs text-slate-500">{role.description}</span>
          </span>
        </label>
      ))}
    </div>
  );
}

function useRoles(enabled: boolean) {
  return useQuery({ queryKey: ["roles"], queryFn: () => apiRequest<Role[]>("/roles"), enabled });
}

function CreateUserModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const roles = useRoles(true);
  const [form, setForm] = useState({ email: "", full_name: "", password: "", roles: ["viewer"] });
  const mutation = useMutation({
    mutationFn: () => apiRequest<User>("/users", { method: "POST", body: form }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    mutation.mutate();
  }

  return (
    <Modal title="Create user" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Full name">
          <input className={inputClass} value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} required />
        </Field>
        <Field label="Email">
          <input className={inputClass} type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required />
        </Field>
        <Field label="Initial password" hint="12+ characters with upper-case, lower-case, digit and symbol. Share it securely.">
          <input className={inputClass} type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password" required />
        </Field>
        <Fieldset legend="Roles">
          {roles.isLoading ? <Spinner /> : <RolePicker roles={roles.data ?? []} value={form.roles} onChange={(r) => setForm({ ...form, roles: r })} />}
        </Fieldset>
        {roles.error && <ErrorState message={errorMessage(roles.error)} />}
        {mutation.error && <ErrorState message={errorMessage(mutation.error)} />}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" loading={mutation.isPending} disabled={form.roles.length === 0}>Create user</Button>
        </div>
      </form>
    </Modal>
  );
}

function EditUserModal({ user, onClose }: { user: User; onClose: () => void }) {
  const qc = useQueryClient();
  const { can, user: me } = useAuth();
  const canWrite = can("users:write");
  const roles = useRoles(can("roles:read"));
  const [fullName, setFullName] = useState(user.full_name);
  const [selected, setSelected] = useState<string[]>(user.roles);
  const sessions = useQuery({
    queryKey: ["sessions", user.id],
    queryFn: () => apiRequest<Session[]>(`/users/${user.id}/sessions`),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["users"] });
    void qc.invalidateQueries({ queryKey: ["sessions", user.id] });
  };
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiRequest<User>(`/users/${user.id}`, { method: "PATCH", body }),
    onSuccess: () => { refresh(); onClose(); },
  });
  const revoke = useMutation({
    mutationFn: () => apiRequest<void>(`/users/${user.id}/sessions`, { method: "DELETE" }),
    onSuccess: refresh,
  });
  const unlock = useMutation({
    mutationFn: () => apiRequest<User>(`/users/${user.id}/unlock`, { method: "POST" }),
    onSuccess: () => { refresh(); onClose(); },
  });
  const activeSessions = (sessions.data ?? []).filter((s) => !s.revoked_at && new Date(s.expires_at) > new Date());
  const isSelf = me?.id === user.id;
  const locked = user.locked_until && new Date(user.locked_until) > new Date();
  const error = save.error ?? revoke.error ?? unlock.error;

  return (
    <Modal title={`Manage ${user.email}`} onClose={onClose}>
      <div className="space-y-5">
        <Field label="Full name">
          <input className={inputClass} value={fullName} onChange={(e) => setFullName(e.target.value)} disabled={!canWrite} />
        </Field>
        {roles.data && (
          <Fieldset legend="Roles">
            <RolePicker roles={roles.data} value={selected} onChange={setSelected} />
          </Fieldset>
        )}
        <div className="rounded-md border border-slate-800 p-3 text-sm">
          <div className="mb-2 font-medium text-slate-300">Sessions</div>
          {sessions.isLoading ? <Spinner /> : <p className="text-slate-400">{activeSessions.length} active session(s)</p>}
          {can("sessions:revoke") && activeSessions.length > 0 && (
            <Button variant="secondary" className="mt-2" loading={revoke.isPending} onClick={() => revoke.mutate()}>
              Revoke all sessions
            </Button>
          )}
        </div>
        {error && <ErrorState message={errorMessage(error)} />}
        {canWrite && (
          <div className="flex flex-wrap justify-between gap-2">
            <div className="flex gap-2">
              {!isSelf && (
                <Button variant={user.is_active ? "danger" : "secondary"} loading={save.isPending} onClick={() => save.mutate({ is_active: !user.is_active })}>
                  {user.is_active ? "Deactivate" : "Reactivate"}
                </Button>
              )}
              {locked && <Button variant="secondary" loading={unlock.isPending} onClick={() => unlock.mutate()}>Unlock</Button>}
            </div>
            <Button loading={save.isPending} disabled={selected.length === 0} onClick={() => save.mutate({ full_name: fullName, roles: selected })}>
              Save changes
            </Button>
          </div>
        )}
      </div>
    </Modal>
  );
}

function UsersTab() {
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [role, setRole] = useState("");
  const [status, setStatus] = useState("");
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);

  const query = useQuery({
    queryKey: ["users", page, search, role, status],
    queryFn: () =>
      apiRequest<Page<User>>("/users", {
        query: { page, page_size: PAGE_SIZE, search, role, is_active: status === "" ? undefined : status === "active" },
      }),
    placeholderData: keepPreviousData,
  });

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="w-full max-w-xs"><input className={inputClass} placeholder="Search name or email" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }} aria-label="Search users" /></div>
        <div className="w-40">
          <select className={inputClass} value={role} onChange={(e) => { setRole(e.target.value); setPage(1); }} aria-label="Filter by role">
          <option value="">All roles</option>
          <option value="admin">Admin</option>
          <option value="analyst">Analyst</option>
          <option value="viewer">Viewer</option>
        </select>
        </div>
        <div className="w-40">
          <select className={inputClass} value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} aria-label="Filter by status">
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="inactive">Inactive</option>
        </select>
        </div>
        {can("users:write") && (
          <Button className="ml-auto" onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" aria-hidden /> New user
          </Button>
        )}
      </div>
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
        {query.isLoading ? (
          <Spinner />
        ) : query.error ? (
          <div className="p-4"><ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} /></div>
        ) : query.data && query.data.items.length === 0 ? (
          <EmptyState title="No users found" description="Try a different search or filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3">User</th>
                  <th className="px-4 py-3">Roles</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">MFA</th>
                  <th className="px-4 py-3">Last login</th>
                  <th className="px-4 py-3"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {query.data?.items.map((u) => {
                  const locked = u.locked_until && new Date(u.locked_until) > new Date();
                  return (
                    <tr key={u.id} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-100">{u.full_name}</div>
                        <div className="text-xs text-slate-500">{u.email}</div>
                      </td>
                      <td className="px-4 py-3"><div className="flex flex-wrap gap-1">{u.roles.map((r) => <Badge key={r} tone="sky">{r}</Badge>)}</div></td>
                      <td className="px-4 py-3">
                        {locked ? <Badge tone="amber">Locked</Badge> : u.is_active ? <Badge tone="green">Active</Badge> : <Badge tone="red">Inactive</Badge>}
                      </td>
                      <td className="px-4 py-3">{u.mfa_enabled ? <Badge tone="green">On</Badge> : <Badge>Off</Badge>}</td>
                      <td className="px-4 py-3 text-slate-400">{formatDateTime(u.last_login_at)}</td>
                      <td className="px-4 py-3 text-right">
                        <Button variant="ghost" onClick={() => setEditing(u)}>Manage</Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {query.data && query.data.total > 0 && <Pager page={page} total={query.data.total} onPage={setPage} />}
      </div>
      {creating && <CreateUserModal onClose={() => setCreating(false)} />}
      {editing && <EditUserModal user={editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function LoginHistoryTab() {
  const [page, setPage] = useState(1);
  const query = useQuery({
    queryKey: ["login-history", page],
    queryFn: () => apiRequest<Page<LoginAttempt>>("/users/login-history", { query: { page, page_size: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  });
  if (query.isLoading) return <Spinner />;
  if (query.error) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  if (!query.data || query.data.items.length === 0) return <EmptyState title="No login attempts recorded yet" />;
  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
            <tr><th className="px-4 py-3">Time</th><th className="px-4 py-3">Email</th><th className="px-4 py-3">Result</th><th className="px-4 py-3">IP address</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {query.data.items.map((a) => (
              <tr key={a.id}>
                <td className="px-4 py-3 text-slate-400">{formatDateTime(a.created_at)}</td>
                <td className="px-4 py-3">{a.email}</td>
                <td className="px-4 py-3">{a.success ? <Badge tone="green">Success</Badge> : <Badge tone="red">{a.failure_reason ?? "Failed"}</Badge>}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-400">{a.ip_address ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} total={query.data.total} onPage={setPage} />
    </div>
  );
}

function AuditTab() {
  const [page, setPage] = useState(1);
  const query = useQuery({
    queryKey: ["audit", page],
    queryFn: () => apiRequest<Page<AuditEntry>>("/audit-logs", { query: { page, page_size: PAGE_SIZE } }),
    placeholderData: keepPreviousData,
  });
  if (query.isLoading) return <Spinner />;
  if (query.error) return <ErrorState message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  if (!query.data || query.data.items.length === 0) return <EmptyState title="No audit entries yet" />;
  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-slate-900">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-950/50 text-xs uppercase text-slate-500">
            <tr><th className="px-4 py-3">Time</th><th className="px-4 py-3">Action</th><th className="px-4 py-3">Target</th><th className="px-4 py-3">Details</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {query.data.items.map((e) => (
              <tr key={e.id}>
                <td className="px-4 py-3 text-slate-400">{formatDateTime(e.created_at)}</td>
                <td className="px-4 py-3 font-mono text-xs">{e.action}</td>
                <td className="px-4 py-3 text-slate-400">{e.target_type}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-500">{Object.keys(e.details).length ? JSON.stringify(e.details) : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} total={query.data.total} onPage={setPage} />
    </div>
  );
}

export function UsersPage() {
  const { can } = useAuth();
  const tabs = [
    { id: "users", label: "Users", show: true },
    { id: "logins", label: "Login history", show: true },
    { id: "audit", label: "Audit log", show: can("audit:read") },
  ].filter((t) => t.show);
  const [tab, setTab] = useState("users");

  return (
    <div>
      <PageHeader title="User Management" description="Accounts, roles, sessions and access audit for your organization." />
      <div className="mb-5 flex gap-1 border-b border-slate-800" role="tablist">
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === t.id ? "border-sky-500 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"}`}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "users" && <UsersTab />}
      {tab === "logins" && <LoginHistoryTab />}
      {tab === "audit" && <AuditTab />}
    </div>
  );
}
