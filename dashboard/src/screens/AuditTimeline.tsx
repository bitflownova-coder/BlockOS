// SCR-15 Audit Event Timeline (docs/09 section 5): follow an incident in time order. Filters live in the URL so a
// view can be shared. Each item shows its batch anchor chip; expanding it offers "verify this event" (API-AUDIT-05).
import { useState } from "react";
import { useSearchParams } from "react-router";
import { api, type Schemas } from "../api/client";
import { useAuditBatches, useAuditEvents, type AuditEvent } from "../api/forensics";
import { useDevices } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { useChainOffline } from "../components/Layout";
import { Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

function summary(e: AuditEvent): string {
  const p = e.payload as Record<string, unknown>;
  const pick = [
    "path",
    "fileName",
    "displayName",
    "serviceName",
    "targetUser",
    "subjectUser",
    "verdict",
    "action",
    "driveLetter",
  ];
  const key = pick.find((k) => p[k] != null);
  return key ? `${String(p[key])}` : "";
}

export function AuditTimeline() {
  const [params, setParams] = useSearchParams();
  const devices = useDevices();
  const filters = {
    deviceId: params.get("deviceId") ?? undefined,
    epoch: params.get("epoch") ?? undefined,
    from: params.get("from") ?? undefined,
    to: params.get("to") ?? undefined,
    severity: params.get("severity") ?? undefined,
    eventType: params.get("eventType") ?? undefined,
  };
  const events = useAuditEvents(filters);
  const batches = useAuditBatches({ deviceId: filters.deviceId, epoch: filters.epoch });
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    setParams(next);
  };
  const byBatch = new Map((batches.data?.items ?? []).map((b) => [b.batchId, b]));
  const numbered = new Map(
    (batches.data?.items ?? [])
      .slice()
      .sort((a, b) => a.firstSeq - b.firstSeq)
      .map((b, i) => [b.batchId, i + 1]),
  );
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Audit events</h1>
      <div className="flex flex-wrap items-center gap-2 text-sm" data-testid="timeline-filters">
        <select
          aria-label="Device"
          className="rounded border px-2 py-1"
          value={filters.deviceId ?? ""}
          onChange={(e) => set("deviceId", e.target.value)}
        >
          <option value="">Device…</option>
          {(devices.data?.items ?? []).map((d) => (
            <option key={d.deviceId} value={d.deviceId}>
              {d.deviceId}
            </option>
          ))}
        </select>
        <input
          aria-label="Epoch"
          className="w-20 rounded border px-2 py-1"
          placeholder="Epoch"
          value={filters.epoch ?? ""}
          onChange={(e) => set("epoch", e.target.value)}
        />
        <input
          aria-label="Event type"
          className="rounded border px-2 py-1"
          placeholder="Type"
          value={filters.eventType ?? ""}
          onChange={(e) => set("eventType", e.target.value)}
        />
        <select
          aria-label="Severity"
          className="rounded border px-2 py-1"
          value={filters.severity ?? ""}
          onChange={(e) => set("severity", e.target.value)}
        >
          <option value="">Severity…</option>
          {["INFO", "WARNING", "HIGH", "CRITICAL"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
      </div>
      {!filters.deviceId && <Empty>Select a device to see its audit events.</Empty>}
      {filters.deviceId && events.isPending && <Skeleton rows={6} />}
      {events.isError && <ErrorCard error={events.error} onRetry={() => void events.refetch()} />}
      {events.data && events.data.items.length === 0 && <Empty>No events in range.</Empty>}
      {events.data && events.data.items.length > 0 && (
        <ol className="relative ml-3 border-l border-slate-300" data-testid="timeline">
          {events.data.items.map((e) => (
            <TimelineItem
              key={`${e.epoch}-${e.seq}`}
              e={e}
              batch={e.batchId ? byBatch.get(e.batchId) : undefined}
              batchNo={e.batchId ? numbered.get(e.batchId) : undefined}
            />
          ))}
        </ol>
      )}
    </div>
  );
}

function TimelineItem({
  e,
  batch,
  batchNo,
}: {
  e: AuditEvent;
  batch?: Schemas["AuditBatchOut"];
  batchNo?: number;
}) {
  const { session } = useAuth();
  const offline = useChainOffline();
  const [open, setOpen] = useState(false);
  const [proof, setProof] = useState<{ valid: boolean } | { error: unknown } | null>(null);
  const anchored = batch?.chainConfirmed;
  const verify = async () => {
    try {
      const p = await api<Schemas["ProofOut"]>(`/audit/batches/${e.batchId}/proof/${e.seq}`);
      setProof({ valid: p.valid });
    } catch (error) {
      setProof({ error });
    }
  };
  return (
    <li className="mb-3 ml-4" data-seq={e.seq} data-type={e.eventType}>
      <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full border bg-white" />
      <button
        type="button"
        className="flex w-full flex-wrap items-center gap-2 text-left text-sm"
        onClick={() => setOpen(!open)}
      >
        <span className="font-mono text-xs text-slate-500">{localTime(e.occurredAt)}</span>
        <span className="font-semibold">{e.eventType}</span>
        <span className="truncate text-slate-600">{summary(e)}</span>
        <span className="ml-auto flex items-center gap-2">
          <StatusBadge value={e.severity} />
          <span className="text-xs" data-testid="anchor-chip">
            {anchored ? `⚓ #${batchNo ?? "?"}` : "⧗ open"}
            {offline && batch ? " ⚠" : ""}
          </span>
        </span>
      </button>
      {open && (
        <div className="mt-1 rounded border bg-slate-50 p-2 text-xs">
          <pre className="whitespace-pre-wrap break-all">{JSON.stringify(e.payload, null, 2)}</pre>
          <div>
            seq {e.seq} · event <HashText value={e.eventHash} /> · chain <HashText value={e.chainHash} />
          </div>
          {e.batchId && can.viewProofs(session!.user.role) && (
            <button
              type="button"
              className="mt-1 text-blue-700 underline disabled:opacity-40"
              disabled={offline}
              onClick={() => void verify()}
            >
              verify this event
            </button>
          )}
          {proof && "valid" in proof && (
            <span
              className={`ml-2 font-semibold ${proof.valid ? "text-green-700" : "text-red-700"}`}
              data-testid="verify-result"
            >
              {proof.valid
                ? "✓ verifies against the on-chain root"
                : "✕ does not verify against the on-chain root"}
            </span>
          )}
          {proof && "error" in proof && <ErrorCard error={proof.error} />}
        </div>
      )}
    </li>
  );
}
