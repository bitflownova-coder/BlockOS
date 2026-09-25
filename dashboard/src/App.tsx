// Application shell: routing, auth guard, 403 handling, WebSocket connection (docs/09 sections 1 and 3).
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { useEffect, type ReactNode } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes, useLocation } from "react-router";
import { connectWs } from "./api/ws";
import { AuthProvider, useAuth } from "./auth/AuthContext";
import { Layout } from "./components/Layout";
import { screenAllowed } from "./domain/permissions";
import { Alerts } from "./screens/Alerts";
import { Approvals } from "./screens/Approvals";
import { DeviceEnrolment } from "./screens/DeviceEnrolment";
import { Devices } from "./screens/Devices";
import { AdminUsers } from "./screens/AdminUsers";
import { AuditTimeline } from "./screens/AuditTimeline";
import { Explorer } from "./screens/Explorer";
import { ForensicIntegrityScreen } from "./screens/ForensicIntegrity";
import { InvestigationWorkspace } from "./screens/InvestigationWorkspace";
import { Investigations } from "./screens/Investigations";
import { ReleaseDetail } from "./screens/ReleaseDetail";
import { Reports } from "./screens/Reports";
import { Provenance } from "./screens/Provenance";
import { Login } from "./screens/Login";
import { Publishers } from "./screens/Publishers";
import { SecurityCenter } from "./screens/SecurityCenter";
import { Software } from "./screens/Software";
import { TrustGraph } from "./screens/TrustGraph";
import { Verifications } from "./screens/Verifications";

function Forbidden() {
  return (
    <div className="rounded border bg-white p-6" data-testid="forbidden">
      <h1 className="text-lg font-semibold">403 — You do not have access to this page</h1>
      <Link className="text-blue-700 underline" to="/">
        Back to Security Center
      </Link>
    </div>
  );
}

function Guard({ children }: { children: ReactNode }) {
  const { session } = useAuth();
  const location = useLocation();
  const client = useQueryClient();
  useEffect(
    () => (session ? connectWs(session.token, client, () => undefined) : undefined),
    [session, client],
  );
  if (!session) return <Navigate to="/login" replace />;
  if (!screenAllowed(location.pathname, session.user.role)) return <Forbidden />;
  return <>{children}</>;
}

const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 5_000 } } });

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route
              element={
                <Guard>
                  <Layout />
                </Guard>
              }
            >
              <Route index element={<SecurityCenter />} />
              <Route path="publishers" element={<Publishers />} />
              <Route path="software" element={<Software />} />
              <Route path="software/:id/provenance" element={<Provenance />} />
              <Route path="releases/:releaseKey" element={<ReleaseDetail />} />
              <Route path="approvals" element={<Approvals />} />
              <Route path="trust-graph" element={<TrustGraph />} />
              <Route path="alerts" element={<Alerts />} />
              <Route path="verifications" element={<Verifications />} />
              <Route path="devices" element={<Devices />} />
              <Route path="devices/:id" element={<Devices />} />
              <Route path="devices/enrolment" element={<DeviceEnrolment />} />
              <Route path="investigations" element={<Investigations />} />
              <Route path="investigations/:id" element={<InvestigationWorkspace />} />
              <Route path="forensics/runs/:runId" element={<ForensicIntegrityScreen />} />
              <Route path="audit" element={<AuditTimeline />} />
              <Route path="reports" element={<Reports />} />
              <Route path="explorer" element={<Explorer />} />
              <Route path="explorer/block/:n" element={<Explorer />} />
              <Route path="explorer/tx/:hash" element={<Explorer />} />
              <Route path="admin/users" element={<AdminUsers />} />
              <Route path="*" element={<div>Page not found.</div>} />
            </Route>
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
