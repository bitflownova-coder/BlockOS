// SCR-07 Release Provenance Timeline — skeleton (docs/09 SCR-07; completed in M6, F-M6-06).
// A horizontal lane of release nodes linked by previousReleaseKey, with each release's chain events beneath it.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { api, type Schemas } from "../api/client";
import { Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";

const ICONS: Record<string, string> = {
  REGISTERED: "●",
  APPROVED: "✓",
  REVOKED: "⊘",
  RESIGNED: "↻",
  SIGNER_KEY_REVOKED: "⚠",
};

export function Provenance() {
  const { id = "" } = useParams();
  const [showKeyEvents, setShowKeyEvents] = useState(true);
  const data = useQuery({
    queryKey: ["provenance", id],
    queryFn: () => api<Schemas["ProvenanceOut"]>(`/software/${encodeURIComponent(id)}/provenance`),
  });
  if (data.isPending) return <Skeleton rows={6} />;
  if (data.isError) return <ErrorCard error={data.error} onRetry={() => void data.refetch()} />;
  const { nodes, events } = data.data;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Provenance — {id}</h1>
        <label className="text-sm">
          <input
            type="checkbox"
            className="mr-1"
            checked={showKeyEvents}
            onChange={(e) => setShowKeyEvents(e.target.checked)}
          />
          Show key lifecycle events
        </label>
      </div>
      {nodes.length === 0 ? (
        <Empty>No releases yet.</Empty>
      ) : (
        <div className="flex gap-3 overflow-x-auto pb-2" data-testid="provenance-lane">
          {nodes.map((n, i) => (
            <div
              key={n.releaseKey}
              className="min-w-56 rounded border bg-white p-3 text-sm shadow-sm"
              data-testid={`prov-${n.releaseSequence}`}
            >
              <div className="mb-1 flex items-center justify-between">
                <span className="font-semibold">
                  #{n.releaseSequence} {n.version}
                </span>
                {i < nodes.length - 1 && <span className="text-slate-400">──▶</span>}
              </div>
              <StatusBadge value={n.status} />
              <ul className="mt-2 space-y-1 text-xs">
                {events
                  .filter(
                    (e) =>
                      e.releaseKey === n.releaseKey && (showKeyEvents || e.type !== "SIGNER_KEY_REVOKED"),
                  )
                  .map((e) => (
                    <li key={`${e.txHash}-${e.type}`} data-event={e.type}>
                      <span aria-hidden>{ICONS[e.type]}</span> {e.type.toLowerCase().replaceAll("_", " ")}{" "}
                      {e.detail && <span className="text-slate-500">({e.detail})</span>} · {localTime(e.at)} ·
                      block {e.block} · tx <HashText value={e.txHash} />
                    </li>
                  ))}
              </ul>
            </div>
          ))}
        </div>
      )}
      <p className="text-xs text-slate-500">
        Every entry comes from an indexed chain event.{" "}
        <Link to="/software" className="underline">
          Back to software
        </Link>
      </p>
    </div>
  );
}
