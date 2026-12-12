import { Navigate, Route, Routes } from "react-router";
import type { ReactNode } from "react";
import { Layout } from "./components/Layout";
import { AlertsPage } from "./pages/AlertsPage";
import { EndpointsPage } from "./pages/EndpointsPage";
import { EmptyState, Spinner } from "./components/ui";
import { useAuth } from "./lib/auth";
import { NAV_ITEMS, visibleNavItems } from "./lib/navigation";
import { LogExplorerPage } from "./pages/LogExplorerPage";
import { LoginPage } from "./pages/LoginPage";
import { NetworkPage } from "./pages/NetworkPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlannedPage } from "./pages/PlannedPage";
import { RulesPage } from "./pages/RulesPage";
import { SecurityEventsPage } from "./pages/SecurityEventsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { UsersPage } from "./pages/UsersPage";

const IMPLEMENTED: Record<string, () => ReactNode> = {
  "/overview": () => <OverviewPage />,
  "/events": () => <SecurityEventsPage />,
  "/logs": () => <LogExplorerPage />,
  "/rules": () => <RulesPage />,
  "/alerts": () => <AlertsPage />,
  "/network": () => <NetworkPage />,
  "/endpoints": () => <EndpointsPage />,
  "/users": () => <UsersPage />,
  "/settings": () => <SettingsPage />,
};

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, initializing } = useAuth();
  if (initializing) return <Spinner label="Restoring session…" />;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function Forbidden() {
  return <EmptyState title="Access denied" description="Your role does not include permission to view this page." />;
}

function HomeRedirect() {
  const { user } = useAuth();
  const first = visibleNavItems(user?.permissions ?? []).find((i) => i.ready);
  return <Navigate to={first?.path ?? "/settings"} replace />;
}

export function App() {
  const { can } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth><Layout /></RequireAuth>}>
        <Route index element={<HomeRedirect />} />
        {NAV_ITEMS.map((item) => {
          const render = IMPLEMENTED[item.path];
          const allowed = !item.permission || can(item.permission);
          return (
            <Route
              key={item.path}
              path={item.path}
              element={!allowed ? <Forbidden /> : render ? render() : <PlannedPage item={item} />}
            />
          );
        })}
        <Route path="*" element={<EmptyState title="Page not found" />} />
      </Route>
    </Routes>
  );
}
