// SCR-14 Forensic Integrity View (docs/09 section 5, FR-100): per-batch and per-event integrity of one forensic run.
// Also embedded in SCR-13. Proofs come from API-AUDIT-05 (leaves recomputed from the evidence bytes, ADR-001).
import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router";
import { api, type Schemas } from "../api/client";
import { useRun } from "../api/forensics";
import { Card, Empty, ErrorCard, HashText, Modal, Skeleton, StatusBadge } from "../components/ui";

type Proof = Schemas["ProofOut"];
const LEGEND: [string, string, string][] = [
  ["VERIFIED", "✓", "bg-green-600"],
  ["TAMPERED", "✕", "bg-red-600"],
  ["CHAIN_INVALID", "⚠", "bg-amber-500"],
  ["MISSING", "▢", "bg-slate-300"],
];
const CELL = Object.fromEntries(LEGEND.map(([s, , c]) => [s, c]));

export function ForensicIntegrityScreen() {
  const { runId } = useParams();
  return <RunView runId={runId} />;
}

export function RunView({ runId }: { runId: string | undefined }) {
  const [status, setStatus] = useState("");
  const [eventType, setEventType] = useState("");
  const run = useRun(runId, status);
  const [proof, setProof] = useState<{ batchId: string; seq: number } | null>(null);
  const events = run.data?.events.items ?? [];
  if (!runId) return null;
  if (run.isPending) return <Skeleton rows={5} />;
  if (run.isError) return <ErrorCard error={run.error} onRetry={() => void run.refetch()} />;
  const r = run.data.run;
  return (
    <div className="space-y-3" data-testid="forensic-integrity">
      <Card
        title={`Forensic integrity — run ${r.id.slice(0, 8)}… · ${r.deviceId} epoch ${r.epoch}${
          r.chainBlockNumber != null ? ` · block ${r.chainBlockNumber}` : ""
        }`}
        actions={<StatusBadge value={r.overallStatus ?? "RUNNING"} />}
      >
        {!r.completedAt && <p className="text-sm text-slate-600">Verification in progress…</p>}
        {r.completedAt && run.data.batches.length === 0 && <Empty>No anchored batches in this window.</Empty>}
        <div className="space-y-2">
          {run.data.batches.map((b) => (
            <BatchIntegrityRow key={b.batchId} b={b} />
          ))}
        </div>
      </Card>
      {r.completedAt && run.data.batches.length > 0 && (
        <>
          <SequenceStrip
            events={run.data.events.items}
            onPick={(seq) => document.getElementById(`seq-${seq}`)?.scrollIntoView()}
          />
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <label>
              Status{" "}
              <select
                className="rounded border px-2 py-1"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                aria-label="Event status filter"
              >
                <option value="">All</option>
                {LEGEND.map(([s]) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Type{" "}
              <input
                className="rounded border px-2 py-1"
                value={eventType}
                onChange={(e) => setEventType(e.target.value)}
                placeholder="e.g. FILE_MODIFIED"
              />
            </label>
          </div>
          <EventStatusTable
            items={events}
            typeFilter={eventType}
            onProof={(batchId, seq) => setProof({ batchId, seq })}
          />
        </>
      )}
      {proof && <ProofDialog batchId={proof.batchId} seq={proof.seq} onClose={() => setProof(null)} />}
    </div>
  );
}

function BatchIntegrityRow({ b }: { b: Schemas["ForensicBatchResultOut"] }) {
  const rootsMatch = b.onchainRoot != null && b.onchainRoot === b.computedRoot;
  return (
    <div className="rounded border p-2 text-xs" data-batch={b.batchId} data-status={b.status}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">Batch</span>
        <HashText value={b.batchId} />
        {b.anchorTxHash ? (
          <span>
            ⚓ tx <HashText value={b.anchorTxHash} /> blk {b.anchorBlock}
          </span>
        ) : (
          <span className="text-slate-500">not anchored</span>
        )}
        <span className="ml-auto">
          <StatusBadge value={b.status} />
        </span>
      </div>
      <div className="mt-1 flex flex-wrap gap-4" data-testid="roots">
        <span>
          root on-chain <HashText value={b.onchainRoot ?? "—"} />
        </span>
        <span className={rootsMatch ? "" : "font-semibold text-red-700"}>
          computed <HashText value={b.computedRoot ?? "—"} />
        </span>
        <span>{b.linkageOk ? "link ✓ previousBatchRoot" : "link ✕ previousBatchRoot"}</span>
      </div>
    </div>
  );
}

function SequenceStrip({
  events,
  onPick,
}: {
  events: Schemas["ForensicEventResultOut"][];
  onPick: (seq: number) => void;
}) {
  if (events.length === 0) return null;
  const first = events[0]?.seq;
  const last = events[events.length - 1]?.seq;
  return (
    <div data-testid="sequence-strip">
      <div className="text-xs text-slate-600">
        Sequence strip ({first} — {last})
      </div>
      <div className="mt-1 flex h-5 w-full gap-px overflow-x-auto">
        {events.map((e) => (
          <button
            type="button"
            key={`${e.epoch}-${e.seq}`}
            title={`seq ${e.seq}: ${e.status}`}
            aria-label={`seq ${e.seq} ${e.status}`}
            data-seq={e.seq}
            data-status={e.status}
            className={`min-w-[3px] flex-1 ${CELL[e.status] ?? "bg-slate-300"}`}
            onClick={() => onPick(e.seq)}
          />
        ))}
      </div>
      <div className="mt-1 flex gap-3 text-xs">
        {LEGEND.map(([s, icon, cls]) => (
          <span key={s} className="inline-flex items-center gap-1">
            <span className={`inline-block h-3 w-3 ${cls}`} /> {icon} {s}
          </span>
        ))}
      </div>
    </div>
  );
}

function EventStatusTable({
  items,
  typeFilter,
  onProof,
}: {
  items: Schemas["ForensicEventResultOut"][];
  typeFilter: string;
  onProof: (batchId: string, seq: number) => void;
}) {
  const shown = useMemo(
    () =>
      items.filter(
        (e) => !typeFilter || (e.eventType ?? "").toUpperCase().includes(typeFilter.toUpperCase()),
      ),
    [items, typeFilter],
  );
  return (
    <div className="overflow-x-auto rounded border bg-white">
      <table className="w-full text-xs" data-testid="event-status-table">
        <thead className="bg-slate-50 text-left uppercase text-slate-500">
          <tr>
            <th className="p-1">Seq</th>
            <th className="p-1">Time</th>
            <th className="p-1">Type</th>
            <th className="p-1">Status</th>
            <th className="p-1">Reason</th>
            <th className="p-1">Expected hash</th>
            <th className="p-1">Actual hash</th>
            <th className="p-1">Proof</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((e) => (
            <tr key={`${e.epoch}-${e.seq}`} id={`seq-${e.seq}`} className="border-t" data-seq={e.seq}>
              <td className="p-1 font-mono">{e.seq}</td>
              <td className="p-1">{e.occurredAt ? e.occurredAt.slice(11, 19) : "—"}</td>
              <td className="p-1">{e.eventType ?? "—"}</td>
              <td className="p-1">
                <StatusBadge value={e.status} />
              </td>
              <td className="p-1">{e.reasonCode ?? ""}</td>
              <td className="p-1">{e.expectedHash ? <HashText value={e.expectedHash} /> : ""}</td>
              <td className="p-1">{e.actualHash ? <HashText value={e.actualHash} /> : ""}</td>
              <td className="p-1">
                {e.batchId && e.status !== "MISSING" && (
                  <button
                    type="button"
                    className="text-blue-700 underline"
                    onClick={() => onProof(e.batchId!, e.seq)}
                  >
                    proof
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ProofDialog({ batchId, seq, onClose }: { batchId: string; seq: number; onClose: () => void }) {
  const [state, setState] = useState<{ proof?: Proof; error?: unknown }>({});
  useEffect(() => {
    let live = true;
    api<Proof>(`/audit/batches/${batchId}/proof/${seq}`)
      .then((proof) => live && setState({ proof }))
      .catch((error: unknown) => live && setState({ error }));
    return () => {
      live = false;
    };
  }, [batchId, seq]);
  const p = state.proof;
  return (
    <Modal title={`Merkle proof — seq ${seq}`} onClose={onClose}>
      {state.error !== undefined && <ErrorCard error={state.error} />}
      {!p && state.error === undefined && <Skeleton rows={3} />}
      {p && (
        <div className="space-y-1 text-xs" data-testid="proof-dialog">
          <div>
            leaf <HashText value={p.leaf} />
          </div>
          <ol className="ml-4 list-decimal">
            {p.proof.map((s, i) => (
              <li key={i}>
                sibling ({s.position}) <HashText value={s.hash} />
              </li>
            ))}
          </ol>
          <div>
            computed root <HashText value={p.computedRoot} />
          </div>
          <div>
            on-chain root <HashText value={p.onchainRoot ?? "—"} />
          </div>
          <div
            className={`font-semibold ${p.valid ? "text-green-700" : "text-red-700"}`}
            data-testid="proof-result"
          >
            verifies against on-chain root: {p.valid ? "✓" : "✕"}
          </div>
        </div>
      )}
    </Modal>
  );
}
