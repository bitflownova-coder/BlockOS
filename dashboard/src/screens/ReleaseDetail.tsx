// SCR-08 Release Detail (docs/09 section 5): everything about one release, including its fresh verdict dimensions
// (read from the chain by API-REL-02), signer history, installations and lifecycle events. Approve/Revoke (SEC)
// follow the same rules as SCR-05.
import { useState } from "react";
import { Link, useParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, newIdempotencyKey, type Schemas } from "../api/client";
import { useRelease } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { ChainActionModal } from "../components/ChainActionModal";
import { DimensionStrip } from "../components/DimensionStrip";
import { useChainOffline } from "../components/Layout";
import { Card, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";
import { approveBlockedReason } from "./Approvals";

export function ReleaseDetail() {
  const { releaseKey } = useParams();
  const { session } = useAuth();
  const role = session!.user.role;
  const offline = useChainOffline();
  const detail = useRelease(releaseKey ?? null);
  const [pending, setPending] = useState<"approve" | "revoke" | null>(null);
  const softwareId = detail.data?.release.softwareId;
  const provenance = useQuery({
    queryKey: ["provenance", softwareId ?? ""],
    queryFn: () => api<Schemas["ProvenanceOut"]>(`/software/${encodeURIComponent(softwareId!)}/provenance`),
    enabled: !!softwareId,
  });
  if (detail.isPending) return <Skeleton rows={8} />;
  if (detail.isError) return <ErrorCard error={detail.error} onRetry={() => void detail.refetch()} />;
  const d = detail.data;
  const r = d.release;
  const blocked = approveBlockedReason(r, offline);
  const events = (provenance.data?.events ?? []).filter((e) => e.releaseKey === r.releaseKey);
  return (
    <div className="space-y-4" data-testid="release-detail">
      <div className="flex flex-wrap items-center gap-3">
        <Link className="text-sm text-blue-700 underline" to={`/software/${r.softwareId}/provenance`}>
          ← Provenance
        </Link>
        <h1 className="text-xl font-semibold">
          {r.softwareId} {r.version} <span className="text-slate-500">#{r.releaseSequence}</span>
        </h1>
        <StatusBadge value={r.status} />
        <HashText value={r.releaseKey} />
        {can.approveRelease(role) && (
          <span className="ml-auto flex gap-2">
            <button
              type="button"
              className="rounded bg-green-700 px-3 py-1 text-sm text-white disabled:opacity-40"
              disabled={blocked !== null}
              title={blocked ?? undefined}
              onClick={() => setPending("approve")}
            >
              Approve
            </button>
            <button
              type="button"
              className="rounded bg-red-700 px-3 py-1 text-sm text-white disabled:opacity-40"
              disabled={offline || r.status === "REVOKED"}
              onClick={() => setPending("revoke")}
            >
              Revoke
            </button>
          </span>
        )}
      </div>
      <Card title="Verdict dimensions (fresh from the chain)">
        {offline || !d.dimensions ? (
          <p className="text-sm">⧗ UNAVAILABLE — the blockchain is unreachable</p>
        ) : (
          <div className="space-y-1 text-sm" data-testid="dimensions">
            <DimensionStrip dimensions={d.dimensions} />
            {d.chainBlock != null && (
              <div className="text-xs text-slate-500">read at block {d.chainBlock}</div>
            )}
          </div>
        )}
      </Card>
      <Card title="Metadata">
        <table className="w-full text-xs" data-testid="release-metadata">
          <tbody>
            {[
              ["File hash", <HashText key="f" value={r.fileHash} />],
              [
                "Previous release",
                r.previousReleaseKey ? (
                  <Link key="p" className="text-blue-700 underline" to={`/releases/${r.previousReleaseKey}`}>
                    <HashText value={r.previousReleaseKey} />
                  </Link>
                ) : (
                  "— (first release)"
                ),
              ],
              ["Publisher", r.publisherId],
              [
                "Registered",
                <span key="r">
                  {localTime(r.registeredAt)} · block {r.registeredBlock} ·{" "}
                  <Link className="text-blue-700 underline" to={`/explorer/tx/${r.registeredTxHash}`}>
                    tx
                  </Link>
                </span>,
              ],
              ["Approved", r.approvedAt ? `${localTime(r.approvedAt)} by ${r.approvedBy ?? "—"}` : "—"],
              ["Revoked", r.revokedAt ? `${localTime(r.revokedAt)} (${r.revokeReason})` : "—"],
            ].map(([k, v]) => (
              <tr key={String(k)} className="border-t">
                <td className="w-40 p-1 font-medium">{k}</td>
                <td className="p-1">{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title="Signer history">
        <table className="w-full text-xs" data-testid="signer-history">
          <tbody>
            {d.signerHistory.map((s, i) => (
              <tr key={i} className="border-t">
                {Object.entries(s).map(([k, v]) => (
                  <td key={k} className="p-1">
                    <span className="text-slate-500">{k}</span>{" "}
                    {typeof v === "string" && v.startsWith("0x") ? (
                      <HashText value={v} address={v.length === 42} />
                    ) : (
                      String(v ?? "—")
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title={`Installations (${d.installations.length})`}>
        <ul className="space-y-1 text-xs" data-testid="installations">
          {d.installations.length === 0 && <li className="text-slate-500">Not installed on any device.</li>}
          {d.installations.map((i, n) => (
            <li key={n}>
              {Object.entries(i)
                .map(([k, v]) => `${k} ${String(v ?? "—")}`)
                .join(" · ")}
            </li>
          ))}
        </ul>
      </Card>
      <Card title="Lifecycle events">
        <ul className="space-y-1 text-xs" data-testid="lifecycle-events">
          {events.map((e) => (
            <li key={`${e.txHash}-${e.type}`}>
              {e.type} · {localTime(e.at)} · block {e.block} ·{" "}
              <Link className="text-blue-700 underline" to={`/explorer/tx/${e.txHash}`}>
                tx <HashText value={e.txHash} />
              </Link>
            </li>
          ))}
        </ul>
      </Card>
      {pending && (
        <ChainActionModal
          title={pending === "approve" ? "Approve release" : "Revoke release"}
          contractCall={
            pending === "approve"
              ? `SoftwareRegistry.approveRelease(${r.releaseKey})`
              : `SoftwareRegistry.revokeRelease(${r.releaseKey}, VULNERABLE)`
          }
          onSubmit={() =>
            api<Schemas["ChainActionOut"]>(`/releases/${r.releaseKey}/${pending}`, {
              method: "POST",
              idempotencyKey: newIdempotencyKey(),
              body: pending === "approve" ? {} : { reason: "VULNERABLE" },
            })
          }
          onConfirmed={() => void detail.refetch()}
          onClose={() => setPending(null)}
        />
      )}
    </div>
  );
}
