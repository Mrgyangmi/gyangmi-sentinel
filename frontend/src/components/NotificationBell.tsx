import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";
import { apiRequest } from "../lib/api";
import { formatDateTime } from "../lib/format";
import type { AppNotification } from "../lib/types";

export function NotificationBell() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const notes = useQuery({
    queryKey: ["notifications"],
    queryFn: () => apiRequest<{ items: AppNotification[]; unread: number }>("/notifications"),
    refetchInterval: 30_000,
  });
  const read = useMutation({
    mutationFn: (id: string | null) =>
      apiRequest<void>(id ? `/notifications/${id}/read` : "/notifications/read-all", { method: "POST" }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["notifications"] }),
  });
  const unread = notes.data?.unread ?? 0;

  return (
    <div className="relative">
      <button
        className="relative rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
        aria-label={`Notifications (${unread} unread)`}
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <Bell className="h-5 w-5" aria-hidden />
        {unread > 0 && (
          <span className="absolute -top-0.5 -right-0.5 rounded-full bg-rose-600 px-1.5 text-[10px] font-semibold text-white">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>
      {open && (
        <div className="absolute right-0 z-50 mt-2 w-96 rounded-lg border border-slate-800 bg-slate-900 shadow-xl" role="menu">
          <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2 text-sm">
            <span className="font-medium text-slate-200">Notifications</span>
            {unread > 0 && (
              <button className="text-xs text-sky-400 hover:underline" onClick={() => read.mutate(null)}>Mark all read</button>
            )}
          </div>
          <ul className="max-h-96 overflow-y-auto">
            {!notes.data?.items.length && <li className="px-3 py-4 text-sm text-slate-500">Nothing yet.</li>}
            {notes.data?.items.map((n) => (
              <li key={n.id}>
                <button
                  role="menuitem"
                  className={`block w-full px-3 py-2 text-left text-sm hover:bg-slate-800 ${n.read_at ? "text-slate-400" : "text-slate-100"}`}
                  onClick={() => {
                    if (!n.read_at) read.mutate(n.id);
                    setOpen(false);
                    if (n.link) void navigate(n.link);
                  }}
                >
                  <div className="flex items-start gap-2">
                    {!n.read_at && <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-sky-400" aria-label="unread" />}
                    <span>{n.title}</span>
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">{formatDateTime(n.created_at)}</div>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
