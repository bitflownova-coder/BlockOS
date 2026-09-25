// M0 shell only. Screens SCR-01… are implemented from M2 (docs/09, docs/23 T-M2-14/15).
export function App() {
  return (
    <main className="min-h-screen bg-slate-50 p-8 text-slate-900">
      <h1 className="text-2xl font-semibold">▣ BlockOS Security Center</h1>
      <p className="mt-2 text-slate-600" data-testid="shell-status">
        Development shell (M0). Screens arrive in M2.
      </p>
    </main>
  );
}
