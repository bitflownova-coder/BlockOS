// SCR-02 Security Center — M2 skeleton (docs/09 section 5). CTI, devices, alerts and audit integrity are
// populated from M3-M6; until then their tiles say so explicitly instead of showing invented numbers.
import { Link } from "react-router";
import { useSummary } from "../api/hooks";
import { Card, ErrorCard, Skeleton, StatusBadge } from "../components/ui";

function Tile({
  label,
  value,
  to,
  note,
}: {
  label: string;
  value: string | number;
  to?: string;
  note?: string;
}) {
  const body = (
    <div className="rounded-lg border bg-white p-4 shadow-sm">
      <div className="text-xs uppercase text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold">{value}</div>
      {note && <div className="mt-1 text-xs text-slate-400">{note}</div>}
    </div>
  );
  return to ? <Link to={to}>{body}</Link> : body;
}

export function SecurityCenter() {
  const summary = useSummary();
  if (summary.isPending) return <Skeleton rows={6} />;
  if (summary.isError) return <ErrorCard error={summary.error} onRetry={() => void summary.refetch()} />;
  const s = summary.data;
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Security Center</h1>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Tile label="Composite Trust Indicator ⓘ" value={s.cti.value ?? "—"} note="available from M6" />
        <Tile label="Publishers" value={s.counts.publishers} to="/publishers" />
        <Tile label="Pending releases" value={s.counts.pendingReleases} to="/approvals" />
        <Tile label="Approved releases" value={s.counts.approvedReleases} to="/software" />
        <Tile label="Revoked releases" value={s.counts.revokedReleases} to="/software" />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Blockchain">
          <div className="space-y-1 text-sm" data-testid="chain-card">
            <StatusBadge value={s.chain.status} />
            <div>
              Latest block #{s.chain.latestBlock ?? "—"} · indexed #{s.chain.indexedBlock ?? "—"}
            </div>
          </div>
        </Card>
        <Card title="Audit integrity · Devices · Alerts">
          <p className="text-sm text-slate-500">
            Endpoint agents, audit anchoring and alerts arrive in M3–M5.
          </p>
        </Card>
      </div>
    </div>
  );
}
