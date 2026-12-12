import { LogOut, Menu, ShieldCheck, X } from "lucide-react";
import { Suspense, useState } from "react";
import { NavLink, Outlet } from "react-router";
import { NotificationBell } from "./NotificationBell";
import { Spinner } from "./ui";
import { useAuth } from "../lib/auth";
import { visibleNavItems } from "../lib/navigation";

export function Layout() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const items = visibleNavItems(user?.permissions ?? []);

  const sidebar = (
    <nav aria-label="Main" className="flex h-full flex-col">
      <div className="flex items-center gap-2 px-4 py-5">
        <ShieldCheck className="h-6 w-6 text-sky-400" aria-hidden />
        <span className="font-semibold tracking-tight text-slate-100">Gyangmi Sentinel</span>
      </div>
      <ul className="flex-1 space-y-0.5 overflow-y-auto px-2">
        {items.map((item) => (
          <li key={item.path}>
            <NavLink
              to={item.path}
              onClick={() => setOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-md px-3 py-2 text-sm ${
                  isActive ? "bg-slate-800 text-white" : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                }`
              }
            >
              <item.icon className="h-4 w-4 shrink-0" aria-hidden />
              <span className="flex-1">{item.label}</span>
              {!item.ready && <span className="text-[10px] uppercase text-slate-600">P{item.phase}</span>}
            </NavLink>
          </li>
        ))}
      </ul>
      <div className="border-t border-slate-800 p-4 text-xs text-slate-500">v0.6.0 · Phase 06</div>
    </nav>
  );

  return (
    <div className="flex h-full bg-slate-950 text-slate-200">
      <aside className="hidden w-64 shrink-0 border-r border-slate-800 bg-slate-950 lg:block">{sidebar}</aside>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="relative h-full w-64 border-r border-slate-800 bg-slate-950">{sidebar}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <button className="rounded p-2 text-slate-400 hover:bg-slate-800 lg:hidden" onClick={() => setOpen(!open)} aria-label="Toggle navigation">
            {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
          <div className="ml-auto flex items-center gap-4">
            <NotificationBell />
            <div className="text-right text-sm">
              <div className="font-medium text-slate-200">{user?.full_name}</div>
              <div className="text-xs text-slate-500">
                {user?.email} · {user?.roles.join(", ")}
              </div>
            </div>
            <button onClick={() => void logout()} className="flex items-center gap-1 rounded-md px-2 py-1.5 text-sm text-slate-400 hover:bg-slate-800 hover:text-slate-200">
              <LogOut className="h-4 w-4" aria-hidden /> Sign out
            </button>
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-6">
          <Suspense fallback={<Spinner />}>
            <Outlet />
          </Suspense>
        </main>
      </div>
    </div>
  );
}
