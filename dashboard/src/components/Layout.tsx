// Global layout (docs/09 section 1): top bar with chain pill, role-filtered sidebar, chain-offline banner.
import { NavLink, Outlet } from "react-router";
import { useChainStatus } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { SCREENS } from "../domain/permissions";
import { StatusBadge } from "./ui";

export function useChainOffline(): boolean {
  const chain = useChainStatus();
  return chain.data?.status === "OFFLINE";
}

export function Layout() {
  const { session, logout, expiringSoon } = useAuth();
  const chain = useChainStatus();
  const role = session!.user.role;
  const offline = chain.data?.status === "OFFLINE";
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="flex items-center justify-between border-b bg-white px-4 py-2">
        <div className="font-semibold">▣ BlockOS Security Center</div>
        <div className="flex items-center gap-4 text-sm">
          <span data-testid="chain-pill" className="flex items-center gap-2">
            <StatusBadge
              value={chain.data?.status ?? "OFFLINE"}
              label={`Chain ${chain.data?.status ?? "…"}`}
            />
            {chain.data?.latestBlock != null && (
              <span className="text-slate-500">
                #{chain.data.latestBlock} (indexed #{chain.data.indexedBlock ?? "—"})
              </span>
            )}
          </span>
          <span className="text-slate-600">
            {session!.user.displayName} · {role}
          </span>
          <button type="button" className="rounded border px-2 py-1" onClick={logout}>
            Sign out
          </button>
        </div>
      </header>
      {offline && (
        <div
          role="alert"
          data-testid="chain-offline-banner"
          className="bg-red-700 px-4 py-2 text-sm text-white"
        >
          Blockchain unreachable — trust verdicts unavailable (fail closed). Showing cached read models;
          chain-derived values are marked ⚠ stale.
        </div>
      )}
      {chain.data?.indexerHalted && (
        <div
          role="alert"
          data-testid="indexer-halted-banner"
          className="bg-amber-700 px-4 py-2 text-sm text-white"
        >
          ⚠ indexer halted ({chain.data.indexerHalted}) — read models are frozen; verdicts, gatekeeping and
          anchoring still use the chain directly. Recovery: scripts/reset_dev.
        </div>
      )}
      {expiringSoon && (
        <div className="bg-amber-100 px-4 py-1 text-sm text-amber-900">
          Your session expires in under 2 minutes.
        </div>
      )}
      <div className="flex">
        <nav className="min-h-[calc(100vh-44px)] w-52 shrink-0 border-r bg-white p-3 max-lg:w-16">
          <ul className="space-y-1">
            {SCREENS.filter((s) => s.available && s.roles.includes(role)).map((s) => (
              <li key={s.id}>
                <NavLink
                  to={s.path}
                  end={s.path === "/"}
                  className={({ isActive }) =>
                    `block rounded px-2 py-1.5 text-sm ${isActive ? "bg-slate-900 text-white" : "hover:bg-slate-100"}`
                  }
                >
                  {s.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <main className="min-w-0 flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
