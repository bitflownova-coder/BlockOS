// SCR-04 Software Catalogue (docs/09 section 5). Software is registered only through the publisher CLI.
import { useState } from "react";
import { Link } from "react-router";
import { useSoftwareList, useSoftwareReleases } from "../api/hooks";
import { Card, Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";

function Releases({ id }: { id: string }) {
  const releases = useSoftwareReleases(id);
  if (releases.isPending) return <Skeleton />;
  if (releases.isError) return <ErrorCard error={releases.error} onRetry={() => void releases.refetch()} />;
  return (
    <Card
      title={`Releases of ${id}`}
      actions={
        <Link
          className="text-xs text-blue-700 underline"
          to={`/software/${encodeURIComponent(id)}/provenance`}
        >
          Provenance timeline →
        </Link>
      }
    >
      {releases.data.items.length === 0 ? (
        <Empty>No releases yet.</Empty>
      ) : (
        <table className="w-full text-sm" data-testid="releases-table">
          <thead className="text-left text-xs uppercase text-slate-500">
            <tr>
              <th className="p-1">Seq</th>
              <th>Version</th>
              <th>Status</th>
              <th>Signer</th>
              <th>File hash</th>
              <th>Registered</th>
              <th>Approved</th>
            </tr>
          </thead>
          <tbody>
            {releases.data.items.map((r) => (
              <tr key={r.releaseKey} className="border-t">
                <td className="p-1">#{r.releaseSequence}</td>
                <td>
                  <Link className="text-blue-700 underline" to={`/releases/${r.releaseKey}`}>
                    {r.version}
                  </Link>
                </td>
                <td>
                  <StatusBadge value={r.status} />
                </td>
                <td>
                  <HashText value={r.signer} address />
                </td>
                <td>
                  <HashText value={r.fileHash} />
                </td>
                <td className="text-xs">{localTime(r.registeredAt)}</td>
                <td className="text-xs">{localTime(r.approvedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

export function Software() {
  const list = useSoftwareList();
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Software</h1>
      {list.isPending && <Skeleton />}
      {list.isError && <ErrorCard error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && list.data.items.length === 0 && (
        <Empty>No software registered. Publishers register software with `blockos-publish register`.</Empty>
      )}
      {list.data && list.data.items.length > 0 && (
        <table className="w-full rounded bg-white text-sm shadow-sm">
          <thead className="text-left text-xs uppercase text-slate-500">
            <tr>
              <th className="p-2">Software ID</th>
              <th>Name</th>
              <th>Publisher</th>
              <th>Releases</th>
              <th>Latest approved</th>
              <th>Installs</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((s) => (
              <tr
                key={s.softwareId}
                className="cursor-pointer border-t hover:bg-slate-50"
                onClick={() => setSelected(s.softwareId)}
              >
                <td className="p-2 font-mono">{s.softwareId}</td>
                <td>{s.name}</td>
                <td className="font-mono">{s.publisherId}</td>
                <td>{s.releaseCount}</td>
                <td>{s.latestApproved?.version ?? "—"}</td>
                <td>{s.installCount}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {selected && <Releases id={selected} />}
    </div>
  );
}
