// SCR-19 Reports (docs/09 section 5): the archive of exported evidence reports. "Verify file" hashes a local copy in
// the browser (WebCrypto SHA-256) and compares it with the stored hash.
import { useState } from "react";
import { Link } from "react-router";
import { download, sha256Hex, type Schemas } from "../api/client";
import { useReports } from "../api/forensics";
import { Empty, ErrorCard, HashText, Skeleton } from "../components/ui";
import { localTime } from "../domain/format";

export function Reports() {
  const reports = useReports();
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">Reports</h1>
      {reports.isPending && <Skeleton rows={4} />}
      {reports.isError && <ErrorCard error={reports.error} onRetry={() => void reports.refetch()} />}
      {reports.data && reports.data.items.length === 0 && <Empty>No reports exported yet.</Empty>}
      {reports.data && reports.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="reports-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Case</th>
                <th className="p-2">Version</th>
                <th className="p-2">Generated</th>
                <th className="p-2">HTML SHA-256</th>
                <th className="p-2">JSON SHA-256</th>
                <th className="p-2" />
              </tr>
            </thead>
            <tbody>
              {reports.data.items.map((r) => (
                <ReportRow key={r.id} r={r} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ReportRow({ r }: { r: Schemas["ReportOut"] }) {
  const [error, setError] = useState<unknown>(null);
  const [check, setCheck] = useState<string | null>(null);
  const save = async (format: "html" | "json") => {
    try {
      const file = await download(`/reports/${r.id}/download?format=${format}`);
      const url = URL.createObjectURL(file.blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = file.fileName;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e);
    }
  };
  const verify = async (file: File | undefined) => {
    if (!file) return;
    const hash = await sha256Hex(file);
    const match = hash === r.htmlSha256 || hash === r.jsonSha256;
    setCheck(
      match
        ? `✓ ${file.name} matches the stored hash`
        : `✕ ${file.name} does not match (got ${hash.slice(0, 18)}…)`,
    );
  };
  return (
    <tr className="border-t align-top" data-report={r.id}>
      <td className="p-2 font-mono">
        <Link className="text-blue-700 underline" to={`/investigations/${r.investigationId}`}>
          {r.caseNumber}
        </Link>
      </td>
      <td className="p-2">v{r.version}</td>
      <td className="p-2 text-xs">{localTime(r.generatedAt)}</td>
      <td className="p-2">
        <HashText value={r.htmlSha256} />
      </td>
      <td className="p-2">
        <HashText value={r.jsonSha256} />
      </td>
      <td className="p-2 text-xs">
        <button type="button" className="mr-2 text-blue-700 underline" onClick={() => void save("html")}>
          HTML
        </button>
        <button type="button" className="mr-2 text-blue-700 underline" onClick={() => void save("json")}>
          JSON
        </button>
        <label className="cursor-pointer text-blue-700 underline">
          Verify file
          <input
            type="file"
            className="hidden"
            aria-label={`Verify file for ${r.caseNumber} v${r.version}`}
            onChange={(e) => void verify(e.target.files?.[0])}
          />
        </label>
        {check && (
          <div
            className={check.startsWith("✓") ? "text-green-700" : "text-red-700"}
            data-testid="verify-file-result"
          >
            {check}
          </div>
        )}
        {error !== null && <ErrorCard error={error} />}
      </td>
    </tr>
  );
}
