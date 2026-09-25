// SCR-05 Release Approval Queue (docs/09 section 5). Dimensions are a fresh chain read (API-REL-01 withDimensions).
import { useState } from "react";
import { api, newIdempotencyKey, type Schemas } from "../api/client";
import { useApprovalQueue } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { ChainActionModal } from "../components/ChainActionModal";
import { DimensionStrip } from "../components/DimensionStrip";
import { useChainOffline } from "../components/Layout";
import { Empty, ErrorCard, HashText, Skeleton } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

type Pending = { release: Schemas["ReleaseOut"]; kind: "approve" | "revoke"; reason?: string };

/** Mirrors approveRelease's on-chain rules so the button explains itself (docs/09 SCR-05). */
export function approveBlockedReason(r: Schemas["ReleaseOut"], offline: boolean): string | null {
  if (offline || !r.dimensions) return "Requires blockchain";
  if (r.dimensions.currentTrust.publisherStatus !== "ACTIVE") return "Publisher is not ACTIVE";
  if (r.dimensions.currentTrust.keyStatus !== "ACTIVE") return "Signing key is not ACTIVE";
  return null;
}

export function Approvals() {
  const { session } = useAuth();
  const role = session!.user.role;
  const queue = useApprovalQueue();
  const offline = useChainOffline();
  const [pending, setPending] = useState<Pending | null>(null);

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">
        Approvals — pending releases ({queue.data?.items.length ?? "…"})
      </h1>
      {queue.isPending && <Skeleton rows={4} />}
      {queue.isError && <ErrorCard error={queue.error} onRetry={() => void queue.refetch()} />}
      {queue.data && queue.data.items.length === 0 && <Empty>No releases awaiting approval.</Empty>}
      {queue.data?.items.map((r) => {
        const blocked = approveBlockedReason(r, offline);
        return (
          <div
            key={r.releaseKey}
            className="rounded-lg border bg-white p-4 shadow-sm"
            data-testid={`pending-${r.releaseKey}`}
          >
            <div className="mb-2 flex flex-wrap items-baseline gap-3">
              <span className="font-semibold">
                {r.softwareId} {r.version}
              </span>
              <span className="text-xs text-slate-500">
                (#{r.releaseSequence}) registered {localTime(r.registeredAt)} · tx{" "}
                <HashText value={r.registeredTxHash} />
              </span>
            </div>
            <DimensionStrip dimensions={r.dimensions} />
            <div className="mt-2 text-xs text-slate-600">
              fileHash <HashText value={r.fileHash} /> · signer <HashText value={r.signer} address /> ·
              previous <HashText value={r.previousReleaseKey} />
            </div>
            {can.approveRelease(role) ? (
              <div className="mt-3 flex justify-end gap-2">
                <button
                  type="button"
                  className="rounded border border-red-600 px-3 py-1.5 text-sm text-red-700 disabled:opacity-40"
                  disabled={offline}
                  onClick={() => setPending({ release: r, kind: "revoke", reason: "VULNERABLE" })}
                >
                  Revoke
                </button>
                <button
                  type="button"
                  className="rounded bg-green-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
                  disabled={blocked !== null}
                  title={blocked ?? undefined}
                  onClick={() => setPending({ release: r, kind: "approve" })}
                >
                  Approve ✓
                </button>
              </div>
            ) : (
              <p className="mt-3 text-xs text-slate-500">Awaiting security administrator approval.</p>
            )}
          </div>
        );
      })}
      {pending && (
        <ChainActionModal
          title={pending.kind === "approve" ? "Approve release" : "Revoke release"}
          contractCall={
            pending.kind === "approve"
              ? `SoftwareRegistry.approveRelease(${pending.release.releaseKey})`
              : `SoftwareRegistry.revokeRelease(${pending.release.releaseKey}, ${pending.reason})`
          }
          onSubmit={() =>
            api<Schemas["ChainActionOut"]>(`/releases/${pending.release.releaseKey}/${pending.kind}`, {
              method: "POST",
              idempotencyKey: newIdempotencyKey(),
              body: pending.kind === "approve" ? {} : { reason: pending.reason },
            })
          }
          onConfirmed={() => void queue.refetch()}
          onClose={() => setPending(null)}
        />
      )}
    </div>
  );
}
