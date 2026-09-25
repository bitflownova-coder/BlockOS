// SCR-17 Verifications Log (docs/09 section 5): every gatekeeper and API verdict, with a "why" drawer that
// lists checks[] step by step, the three dimensions and the user message.
import { useState } from "react";
import { useVerification, useVerifications } from "../api/hooks";
import { DimensionStrip } from "../components/DimensionStrip";
import { Card, Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";

const VERDICTS = [
  "",
  "TRUSTED",
  "NOT_APPROVED",
  "PUBLISHER_SUSPENDED",
  "UNKNOWN_RELEASE",
  "HASH_MISMATCH",
  "BAD_SIGNATURE",
  "KEY_REVOKED",
  "PUBLISHER_REVOKED",
  "RELEASE_REVOKED",
  "DOWNGRADE",
  "VERIFICATION_UNAVAILABLE",
];

export function Verifications() {
  const [verdict, setVerdict] = useState("");
  const [device, setDevice] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const list = useVerifications({ verdict: verdict || undefined, deviceId: device.trim() || undefined });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Verifications</h1>
        <div className="flex gap-3 text-sm">
          <input
            aria-label="Device filter"
            className="rounded border px-2 py-1"
            placeholder="Device"
            value={device}
            onChange={(e) => setDevice(e.target.value)}
          />
          <select
            aria-label="Verdict filter"
            className="rounded border px-2 py-1"
            value={verdict}
            onChange={(e) => setVerdict(e.target.value)}
          >
            {VERDICTS.map((v) => (
              <option key={v} value={v}>
                {v || "All verdicts"}
              </option>
            ))}
          </select>
        </div>
      </div>
      {list.isPending && <Skeleton rows={5} />}
      {list.isError && <ErrorCard error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && list.data.items.length === 0 && <Empty>No verifications yet.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="verifications-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Time</th>
                <th className="p-2">Source / device</th>
                <th className="p-2">File</th>
                <th className="p-2">Release</th>
                <th className="p-2">Verdict</th>
                <th className="p-2">Dimensions</th>
                <th className="p-2">Installer</th>
                <th className="p-2">Block</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((v) => (
                <tr
                  key={v.resultId}
                  className={`cursor-pointer border-t hover:bg-slate-50 ${selected === v.resultId ? "bg-slate-100" : ""}`}
                  onClick={() => setSelected(v.resultId)}
                  data-testid={`verification-${v.resultId}`}
                >
                  <td className="p-2 text-xs">{localTime(v.evaluatedAt)}</td>
                  <td className="p-2 text-xs">
                    {v.source}
                    <div className="font-semibold">{v.deviceId ?? "—"}</div>
                  </td>
                  <td className="p-2 text-xs">{v.fileName ?? <HashText value={v.fileHash} />}</td>
                  <td className="p-2 text-xs">
                    {v.softwareId ? `${v.softwareId} #${v.releaseSequence ?? "?"}` : "—"}
                  </td>
                  <td className="p-2">
                    <StatusBadge value={v.verdict} />
                  </td>
                  <td className="p-2">
                    <DimensionStrip dimensions={v.dimensions} />
                  </td>
                  <td className="p-2">{v.installerState ? <StatusBadge value={v.installerState} /> : "—"}</td>
                  <td className="p-2 text-xs">{v.chainBlockNumber ?? "⧗"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && <VerificationDrawer id={selected} />}
    </div>
  );
}

function VerificationDrawer({ id }: { id: string }) {
  const v = useVerification(id);
  if (v.isPending) return <Skeleton rows={4} />;
  if (v.isError) return <ErrorCard error={v.error} />;
  const r = v.data;
  return (
    <Card title={`Why ${r.verdict}?`}>
      <div className="space-y-3 text-sm" data-testid="verification-detail">
        <p className="rounded border-l-4 border-slate-400 bg-slate-50 p-2" data-testid="user-message">
          {r.userMessage}
        </p>
        <DimensionStrip dimensions={r.dimensions} />
        <div className="text-xs text-slate-600">
          integrity <StatusBadge value={r.integrity} /> · file <HashText value={r.fileHash} /> · release{" "}
          <HashText value={r.releaseKey} /> · installed #{r.installedSequence} · chain block{" "}
          {r.chainBlockNumber ?? "⧗"} · correlation <HashText value={r.correlationId} />
        </div>
        <ol className="space-y-1" data-testid="checks">
          {r.checks.map((c) => (
            <li key={`${c.step}-${c.name}`} className="flex flex-wrap items-center gap-2 text-xs">
              <span className="w-6 font-mono text-slate-500">{c.step}</span>
              <span className="w-32 font-mono">{c.name}</span>
              <span
                data-status={c.result}
                className={
                  c.result === "PASS"
                    ? "text-green-700"
                    : c.result === "FAIL"
                      ? "font-semibold text-red-700"
                      : "text-slate-500"
                }
              >
                {c.result === "PASS" ? "✓ PASS" : c.result === "FAIL" ? "✕ FAIL" : c.result}
              </span>
              {c.detail && <span className="break-all text-slate-600">{c.detail}</span>}
            </li>
          ))}
        </ol>
      </div>
    </Card>
  );
}
