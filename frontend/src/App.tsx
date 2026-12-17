import { Navigate, Route, Routes } from "react-router";
import { lazy } from "react";
import type { ReactNode } from "react";
import { Layout } from "./components/Layout";
import { EmptyState, Spinner } from "./components/ui";
import { useAuth } from "./lib/auth";
import { NAV_ITEMS, visibleNavItems } from "./lib/navigation";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlannedPage } from "./pages/PlannedPage";
import { SecurityEventsPage } from "./pages/SecurityEventsPage";
import { SettingsPage } from "./pages/SettingsPage";

// Larger pages load on first visit, which keeps the initial bundle small.
const EndpointsPage = lazy(() => import("./pages/EndpointsPage").then((m) => ({ default: m.EndpointsPage })));
const IncidentDetailPage = lazy(() => import("./pages/IncidentDetailPage").then((m) => ({ default: m.IncidentDetailPage })));
const IncidentsPage = lazy(() => import("./pages/IncidentsPage").then((m) => ({ default: m.IncidentsPage })));
const LogExplorerPage = lazy(() => import("./pages/LogExplorerPage").then((m) => ({ default: m.LogExplorerPage })));
const MitrePage = lazy(() => import("./pages/MitrePage").then((m) => ({ default: m.MitrePage })));
const NetworkPage = lazy(() => import("./pages/NetworkPage").then((m) => ({ default: m.NetworkPage })));
const ReportsPage = lazy(() => import("./pages/ReportsPage").then((m) => ({ default: m.ReportsPage })));
const ResponsePage = lazy(() => import("./pages/ResponsePage").then((m) => ({ default: m.ResponsePage })));
const RulesPage = lazy(() => import("./pages/RulesPage").then((m) => ({ default: m.RulesPage })));
const ThreatIntelPage = lazy(() => import("./pages/ThreatIntelPage").then((m) => ({ default: m.ThreatIntelPage })));
const UsersPage = lazy(() => import("./pages/UsersPage").then((m) => ({ default: m.UsersPage })));
const AlertsPage = lazy(() => import("./pages/AlertsPage").then((m) => ({ default: m.AlertsPage })));

const IMPLEMENTED: Record<string, () => ReactNode> = {
  "/overview": () => <OverviewPage />,
  "/events": () => <SecurityEventsPage />,
  "/logs": () => <LogExplorerPage />,
  "/rules": () => <RulesPage />,
  "/alerts": () => <AlertsPage />,
  "/network": () => <NetworkPage />,
  "/endpoints": () => <EndpointsPage />,
  "/incidents": () => <IncidentsPage />,
  "/threat-intel": () => <ThreatIntelPage />,
  "/mitre": () => <MitrePage />,
  "/response": () => <ResponsePage />,
  "/reports": () => <ReportsPage />,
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
        <Route path="/incidents/:id" element={can("incidents:read") ? <IncidentDetailPage /> : <Forbidden />} />
        <Route path="*" element={<EmptyState title="Page not found" />} />
      </Route>
    </Routes>
  );
}
