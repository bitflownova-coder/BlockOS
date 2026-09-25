// SCR-02 Security Center (docs/09 section 5): an at-a-glance operational trust summary. The CTI value comes from the
// API (blockos_core.cti is the single implementation); this screen only displays it. Audit integrity is always its
// own red tile when any batch is TAMPERED, whatever the CTI (docs/09 section 4.2, example 3).
import { Link } from "react-router";
import { PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer } from "recharts";
import { useAuth } from "../auth/AuthContext";
import { useChainStatus, useDevices, useSummary, useVerifications } from "../api/hooks";
import { Card, ErrorCard, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

const CTI_NOTICE =
  'The CTI is a project-defined operational indicator. It summarises selected BlockOS-observable conditions. It is not an objective measurement of overall cybersecurity, and "93" does not mean "93 % secure".';
const BAND_COLOUR: Record<string, string> = { Good: "#16a34a", Attention: "#d97706", "At risk": "#dc2626" };
const COMPONENTS: [string, string][] = [
  ["V", "Verified software"],
  ["A", "Audit integrity"],
  ["C", "No critical alerts"],
  ["U", "No unknown/revoked"],
];

function Tile({
  label,
  value,
  to,
  testId,
}: {
  label: string;
  value: string | number;
  to?: string;
  testId?: string;
}) {
  const body = (
    <div className="h-full rounded-lg border bg-white p-4 shadow-sm" data-testid={testId}>
      <div className="text-xs uppercase text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold">{value}</div>
    </div>
  );
  return to ? <Link to={to}>{body}</Link> : body;
}

export function SecurityCenter() {
  const { session } = useAuth();
  const publisher = session!.user.role === "PUBLISHER";
  const summary = useSummary();
  if (summary.isPending) return <Skeleton rows={6} />;
  if (summary.isError) return <ErrorCard error={summary.error} onRetry={() => void summary.refetch()} />;
  const s = summary.data;
  return (
    <div className="space-y-4">
      <div className="flex items-baseline justify-between">
        <h1 className="text-xl font-semibold">Security Center</h1>
        <span className="text-xs text-slate-500">
          updated {new Date(summary.dataUpdatedAt).toLocaleTimeString()}
        </span>
      </div>
      {publisher ? <PublisherTiles s={s} /> : <TrustOverview s={s} />}
      <div className="grid gap-4 lg:grid-cols-2">
        {!publisher && <AuditIntegrityCard s={s} />}
        <ChainCard />
        {!publisher && <DeviceHealthCard />}
        {!publisher && <HeldInstallersCard count={s.counts.heldInstallers} />}
      </div>
      {!publisher && <LiveFeed s={s} />}
    </div>
  );
}

type Summary = NonNullable<ReturnType<typeof useSummary>["data"]>;

function PublisherTiles({ s }: { s: Summary }) {
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <Tile label="Publishers" value={s.counts.publishers ?? 0} to="/publishers" />
      <Tile label="Pending releases" value={s.counts.pendingReleases ?? 0} to="/approvals" />
      <Tile label="Approved releases" value={s.counts.approvedReleases ?? 0} to="/software" />
      <Tile label="Revoked releases" value={s.counts.revokedReleases ?? 0} to="/software" />
    </div>
  );
}

function TrustOverview({ s }: { s: Summary }) {
  const cti = s.cti;
  const colour = BAND_COLOUR[cti.band ?? ""] ?? "#64748b";
  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <div
          className="col-span-2 rounded-lg border bg-white p-3 shadow-sm lg:col-span-1"
          data-testid="cti-gauge"
        >
          <div className="text-xs uppercase text-slate-500">
            Composite Trust Indicator{" "}
            <span title={CTI_NOTICE} aria-label={CTI_NOTICE} className="cursor-help">
              ⓘ
            </span>
          </div>
          <div className="relative h-28">
            <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart
                innerRadius="70%"
                outerRadius="100%"
                startAngle={90}
                endAngle={-270}
                data={[{ value: cti.value ?? 0, fill: colour }]}
              >
                <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
                <RadialBar dataKey="value" background cornerRadius={6} />
              </RadialBarChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-semibold" data-testid="cti-value">
                {cti.value ?? "—"}
              </span>
              <span className="text-xs font-semibold" style={{ color: colour }} data-testid="cti-band">
                {cti.band ?? ""}
              </span>
            </div>
          </div>
        </div>
        <Tile
          label="Verified software"
          value={s.counts.verifiedSoftware}
          to="/software"
          testId="kpi-verified"
        />
        <Tile label="Unknown software" value={s.counts.unknownSoftware} to="/devices" testId="kpi-unknown" />
        <Tile label="Revoked software" value={s.counts.revokedSoftware} to="/devices" testId="kpi-revoked" />
        <Tile
          label="Critical alerts (open)"
          value={s.counts.openCriticalAlerts}
          to="/alerts?severity=CRITICAL&status=OPEN"
          testId="kpi-critical"
        />
      </div>
      {cti.components && (
        <div
          className="flex flex-wrap gap-4 rounded border bg-white p-2 text-xs"
          data-testid="cti-components"
        >
          {COMPONENTS.map(([k, label]) => {
            const v = cti.components?.[k] ?? 0;
            return (
              <div key={k} className="flex items-center gap-2" title={label}>
                <span className="font-semibold">
                  {k} {v.toFixed(2)}
                </span>
                <span className="inline-block h-2 w-20 rounded bg-slate-200">
                  <span
                    className="block h-2 rounded bg-slate-700"
                    style={{ width: `${Math.round(v * 100)}%` }}
                  />
                </span>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}

function AuditIntegrityCard({ s }: { s: Summary }) {
  const a = s.auditIntegrity;
  const { session } = useAuth();
  const canOpenRun = can.viewForensicRuns(session!.user.role); // SCR-14 is FOR/SEC only (ADR-003)
  const tampered = a.status === "TAMPERED";
  return (
    <div
      className={tampered ? "rounded-lg ring-2 ring-red-600" : ""}
      data-testid="audit-integrity"
      data-status={a.status ?? ""}
    >
      <Card title="Audit integrity" actions={<StatusBadge value={a.status ?? "NOT_CHECKED"} />}>
        <div className="space-y-1 text-sm">
          <div>
            {a.verifiedBatches} verified · {a.tamperedBatches} tampered · {a.failedAnchorBatches ?? 0} failed
            anchor · {a.pendingAnchor} pending anchor
          </div>
          <div className="text-xs text-slate-500">
            last run {localTime(a.lastRunAt)}{" "}
            {a.lastRunId && canOpenRun && (
              <Link className="text-blue-700 underline" to={`/forensics/runs/${a.lastRunId}`}>
                open →
              </Link>
            )}
          </div>
        </div>
      </Card>
    </div>
  );
}

function ChainCard() {
  const chain = useChainStatus();
  const c = chain.data;
  return (
    <Card title="Blockchain" actions={<StatusBadge value={c?.status ?? null} />}>
      <div className="space-y-1 text-sm" data-testid="chain-card">
        <div>
          Latest block #{c?.latestBlock ?? "—"} · indexed #{c?.indexedBlock ?? "—"}
        </div>
        <div>
          Contracts {Object.keys(c?.contracts ?? {}).length}/3 deployed · chainId {c?.chainId ?? "—"}
        </div>
        {c?.relayerBalanceWei && (
          <div>
            Relayer balance {(Number(BigInt(c.relayerBalanceWei) / 10n ** 15n) / 1000).toLocaleString()} ETH
          </div>
        )}
        <div className="text-xs text-slate-500">custody log {c?.custodyDeviceStatus ?? "—"}</div>
      </div>
    </Card>
  );
}

function DeviceHealthCard() {
  const devices = useDevices();
  const items = (devices.data?.items ?? []).filter((d) => !d.isVirtual && d.lifecycleStatus === "ACTIVE");
  return (
    <Card title="Device health">
      <ul className="space-y-1 text-sm" data-testid="device-health">
        {items.length === 0 && <li className="text-slate-500">No active devices.</li>}
        {items.slice(0, 8).map((d) => (
          <li key={d.deviceId} className="flex items-center gap-2">
            <StatusBadge value={d.healthStatus} />
            <Link className="font-mono text-blue-700 underline" to={`/devices/${d.deviceId}`}>
              {d.deviceId}
            </Link>
            <span className="text-xs text-slate-500">{localTime(d.lastHeartbeatAt)}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function HeldInstallersCard({ count }: { count: number }) {
  const held = useVerifications({});
  const rows = (held.data?.items ?? []).filter(
    (v) => v.installerState === "HELD" || v.installerState === "PENDING_CHAIN",
  );
  return (
    <Card title={`Held installers ${count}`}>
      <ul className="space-y-1 text-sm" data-testid="held-installers">
        {rows.length === 0 && <li className="text-slate-500">None held.</li>}
        {rows.slice(0, 5).map((v) => (
          <li key={v.resultId}>
            {v.fileName ?? "installer"} <StatusBadge value={v.verdict} />{" "}
            <span className="font-mono text-xs">{v.deviceId}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function LiveFeed({ s }: { s: Summary }) {
  const verifications = useVerifications({});
  type Item = { at: string; kind: string; text: string; to?: string; severity?: string };
  const items: Item[] = [
    ...s.recentAlerts.map((a) => ({
      at: String(a.lastSeenAt ?? a.firstSeenAt),
      kind: "alert",
      text: `${String(a.rule)} ${String(a.title)}`,
      to: "/alerts",
      severity: String(a.severity),
    })),
    ...(verifications.data?.items ?? []).slice(0, 20).map((v) => ({
      at: v.evaluatedAt ?? "",
      kind: "verification",
      text: `${v.fileName ?? v.releaseKey ?? "file"} ${v.verdict}${v.deviceId ? ` on ${v.deviceId}` : ""}`,
      to: "/verifications",
    })),
    ...s.recentEvents.map((e) => ({
      at: String(e.occurredAt),
      kind: "event",
      text: `${String(e.eventType)} ${String(e.deviceId)} seq ${String(e.seq)}`,
      to: `/audit?deviceId=${String(e.deviceId)}`,
    })),
  ]
    .sort((a, b) => (a.at < b.at ? 1 : -1))
    .slice(0, 50);
  return (
    <Card title="Recent security events and alerts (live)">
      <ul className="space-y-1 text-sm" data-testid="live-feed">
        {items.length === 0 && <li className="text-slate-500">Nothing yet.</li>}
        {items.map((i, n) => (
          <li key={n} className="flex items-center gap-2">
            <span className="w-16 font-mono text-xs text-slate-500">
              {new Date(i.at).toLocaleTimeString()}
            </span>
            <span aria-hidden>{i.kind === "alert" ? "⚠" : i.kind === "verification" ? "✓" : "⚓"}</span>
            {i.to ? (
              <Link className="truncate text-blue-700 hover:underline" to={i.to}>
                {i.text}
              </Link>
            ) : (
              <span className="truncate">{i.text}</span>
            )}
            {i.severity && <StatusBadge value={i.severity} />}
          </li>
        ))}
      </ul>
    </Card>
  );
}
