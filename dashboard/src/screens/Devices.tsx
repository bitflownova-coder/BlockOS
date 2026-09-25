// SCR-09 Devices and Device Health (docs/09 section 5, FR-140). Health is derived by the backend health monitor;
// "last anchored (chain)" is a fresh chain read and shows ⧗ when the chain is unreachable.
import { useState } from "react";
import { Bar, BarChart, Cell, ResponsiveContainer, YAxis } from "recharts";
import { Link, useNavigate, useParams } from "react-router";
import { api, newIdempotencyKey, type Schemas } from "../api/client";
import { useDevice, useDeviceSoftware, useDevices, useHeartbeats } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { ChainActionModal } from "../components/ChainActionModal";
import { useChainOffline } from "../components/Layout";
import { Card, Empty, ErrorCard, HashText, Modal, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

type Device = Schemas["DeviceOut"];
type Heartbeat = Schemas["HeartbeatRecordOut"];

function ago(iso: string | null | undefined): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return localTime(iso);
}

export function Devices() {
  const { id } = useParams();
  const navigate = useNavigate();
  const devices = useDevices();
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Devices</h1>
        <Link className="text-sm text-blue-700 underline" to="/devices/enrolment">
          Enrolment →
        </Link>
      </div>
      {devices.isPending && <Skeleton rows={3} />}
      {devices.isError && <ErrorCard error={devices.error} onRetry={() => void devices.refetch()} />}
      {devices.data && devices.data.items.length === 0 && <Empty>No devices.</Empty>}
      {devices.data && devices.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="devices-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Device</th>
                <th className="p-2">Lifecycle</th>
                <th className="p-2">Health</th>
                <th className="p-2">Last heartbeat</th>
                <th className="p-2">Agent</th>
                <th className="p-2">Epoch</th>
                <th className="p-2">Last seq</th>
                <th className="p-2">Ingested</th>
              </tr>
            </thead>
            <tbody>
              {devices.data.items.map((d: Device) => (
                <tr
                  key={d.deviceId}
                  className={`cursor-pointer border-t hover:bg-slate-50 ${d.deviceId === id ? "bg-blue-50" : ""}`}
                  onClick={() => navigate(`/devices/${encodeURIComponent(d.deviceId)}`)}
                  data-device={d.deviceId}
                >
                  <td className="p-2 font-mono">{d.deviceId}</td>
                  <td className="p-2">
                    <StatusBadge value={d.lifecycleStatus} />
                  </td>
                  <td className="p-2" data-testid="health">
                    <StatusBadge value={d.healthStatus} />
                  </td>
                  <td className="p-2">{ago(d.lastHeartbeatAt)}</td>
                  <td className="p-2">{d.agentVersion ?? "—"}</td>
                  <td className="p-2">{d.epoch}</td>
                  <td className="p-2">{d.lastReportedSeq ?? "—"}</td>
                  <td className="p-2">{d.lastIngestedSeq ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {id && <DeviceDetail id={id} />}
    </div>
  );
}

function DeviceDetail({ id }: { id: string }) {
  const { session } = useAuth();
  const role = session!.user.role;
  const detail = useDevice(id);
  const beats = useHeartbeats(id, can.viewHeartbeats(role));
  const offline = useChainOffline();
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");
  const [reason, setReason] = useState("");
  const [disabling, setDisabling] = useState(false);
  if (detail.isPending) return <Skeleton rows={4} />;
  if (detail.isError) return <ErrorCard error={detail.error} onRetry={() => void detail.refetch()} />;
  const { device, collectors, continuity, epochs } = detail.data;
  return (
    <Card
      title={`Detail: ${device.deviceId}`}
      actions={
        can.disableDevice(role) &&
        device.lifecycleStatus === "ACTIVE" && (
          <button
            type="button"
            className="rounded bg-red-700 px-3 py-1 text-xs text-white disabled:opacity-40"
            disabled={offline}
            title={offline ? "Blockchain offline: chain writes are unavailable" : undefined}
            onClick={() => setConfirming(true)}
          >
            Disable device
          </button>
        )
      }
    >
      <div className="space-y-3 text-sm" data-testid="device-detail">
        <div data-testid="collector-matrix" className="flex flex-wrap items-center gap-2">
          <span className="font-medium">Collectors:</span>
          {Object.keys(collectors).length === 0 && <span className="text-slate-500">no heartbeat yet</span>}
          {Object.entries(collectors).map(([name, status]) => (
            <span key={name} className="inline-flex items-center gap-1" data-collector={name}>
              {name} <StatusBadge value={String(status)} />
            </span>
          ))}
        </div>
        <div data-testid="continuity">
          <span className="font-medium">Continuity:</span> last ingested {continuity.lastIngestedSeq ?? "—"} ·
          last anchored (chain) {continuity.lastAnchoredSeq ?? "⧗"} · gaps:{" "}
          {continuity.gaps.length === 0 ? (
            "none"
          ) : (
            <span className="text-red-700">
              {continuity.gaps
                .map(
                  (g) =>
                    `epoch ${String(g.epoch)} seq ${String(g.fromSeq)}–${String(g.toSeq)} (${String(g.kind)})`,
                )
                .join(", ")}
            </span>
          )}
        </div>
        {can.viewHeartbeats(role) && (
          <HeartbeatStrip items={beats.data?.items ?? []} now={beats.dataUpdatedAt} />
        )}
        <div>
          <span className="font-medium">Epochs:</span>{" "}
          {epochs.length === 0
            ? "none on chain"
            : epochs.map((e) => (
                <span key={e.epoch} className="mr-3">
                  {e.epoch} (enrolled {localTime(e.enrolledAt)}
                  {e.unenrolledAt ? `, unenrolled ${localTime(e.unenrolledAt)}` : ""}, agent{" "}
                  <HashText value={e.agent} />)
                </span>
              ))}
        </div>
        <Inventory id={device.deviceId} />
      </div>
      {confirming && (
        <Modal title={`Disable ${device.deviceId}`} onClose={() => setConfirming(false)}>
          <p className="text-sm">
            Unenrols the device on chain and revokes its agent key. The agent can no longer anchor;
            re-enrolment needs a new key and starts epoch {device.epoch + 1}. Type the device id to confirm.
          </p>
          <input
            name="confirmDeviceId"
            className="mt-3 w-full rounded border px-2 py-1 font-mono"
            placeholder={device.deviceId}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
          <textarea
            name="reason"
            className="mt-2 w-full rounded border p-2 text-sm"
            placeholder="Reason (required)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              className="rounded bg-red-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
              disabled={typed !== device.deviceId || !reason.trim()}
              onClick={() => {
                setConfirming(false);
                setDisabling(true);
              }}
            >
              Continue
            </button>
          </div>
        </Modal>
      )}
      {disabling && (
        <ChainActionModal
          title="Disable device"
          contractCall={`AuditAnchor.unenrollDevice(${device.deviceId})`}
          onSubmit={() =>
            api<Schemas["ChainActionOut"]>(`/devices/${encodeURIComponent(device.deviceId)}/disable`, {
              method: "POST",
              idempotencyKey: newIdempotencyKey(),
              body: { confirmDeviceId: typed, reason },
            })
          }
          onConfirmed={() => void detail.refetch()}
          onClose={() => setDisabling(false)}
        />
      )}
    </Card>
  );
}

/** One cell per minute of the last hour: filled when at least one heartbeat arrived in that minute. */
/** HeartbeatSparkline (Recharts): one bar per minute of the last hour, full when a heartbeat arrived in it. */
function HeartbeatStrip({ items, now }: { items: Heartbeat[]; now: number }) {
  const minutes = new Set(items.map((h) => Math.floor((now - new Date(h.receivedAt).getTime()) / 60_000)));
  const data = Array.from({ length: 60 }, (_, i) => 59 - i).map((m) => ({
    m,
    up: minutes.has(m) ? 1 : 0.08,
  }));
  return (
    <div data-testid="heartbeat-strip">
      <span className="font-medium">Heartbeat (last 1 h):</span>
      <div className="mt-1 h-8" aria-label={`${minutes.size} of 60 minutes with a heartbeat`}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 0, right: 0, bottom: 0, left: 0 }} barCategoryGap={1}>
            <YAxis hide domain={[0, 1]} />
            <Bar dataKey="up" isAnimationActive={false}>
              {data.map((d) => (
                <Cell key={d.m} fill={d.up === 1 ? "#16a34a" : "#e2e8f0"} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

function Inventory({ id }: { id: string }) {
  const [baseline, setBaseline] = useState(false);
  const software = useDeviceSoftware(id, baseline);
  return (
    <div>
      <div className="flex items-center gap-3">
        <span className="font-medium">Software inventory</span>
        <label className="text-xs">
          <input type="checkbox" checked={baseline} onChange={(e) => setBaseline(e.target.checked)} /> include
          baseline
        </label>
      </div>
      {software.isError && <ErrorCard error={software.error} onRetry={() => void software.refetch()} />}
      {software.data && software.data.items.length === 0 && <Empty>No software recorded.</Empty>}
      {software.data && software.data.items.length > 0 && (
        <table className="mt-1 w-full text-xs" data-testid="inventory-table">
          <tbody>
            {software.data.items.map((s) => (
              <tr key={s.softwareKey} className="border-t">
                <td className="p-1">{s.displayName}</td>
                <td className="p-1">{s.displayVersion ?? "—"}</td>
                <td className="p-1">{s.publisherName ?? "—"}</td>
                <td className="p-1">
                  <StatusBadge value={s.trustCategory} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
