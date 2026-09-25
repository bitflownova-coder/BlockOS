// SCR-11 Alerts (basic, docs/09 section 5, WF-11): triage list + detail with lifecycle actions.
// SEC and SYS acknowledge; only SEC resolves or marks a false positive (docs/10 section 3).
import { useState } from "react";
import { api, ApiError } from "../api/client";
import { useAlert, useAlerts } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { Card, Empty, ErrorCard, HashText, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

const STATUS = {
  "OPEN+ACK": undefined,
  OPEN: "OPEN",
  ACKNOWLEDGED: "ACKNOWLEDGED",
  RESOLVED: "RESOLVED",
  FALSE_POSITIVE: "FALSE_POSITIVE",
  ALL: undefined,
} as const;
const SEVERITIES = ["", "CRITICAL", "HIGH", "WARNING", "INFO"];

export function Alerts() {
  const { session } = useAuth();
  const role = session!.user.role;
  const [statusKey, setStatusKey] = useState<keyof typeof STATUS>("OPEN+ACK");
  const [severity, setSeverity] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const list = useAlerts({ status: STATUS[statusKey], severity: severity || undefined });
  const items = (list.data?.items ?? []).filter(
    (a) => statusKey !== "OPEN+ACK" || a.status === "OPEN" || a.status === "ACKNOWLEDGED",
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Alerts</h1>
        <div className="flex gap-3 text-sm">
          <label>
            Status{" "}
            <select
              aria-label="Status filter"
              className="rounded border px-2 py-1"
              value={statusKey}
              onChange={(e) => setStatusKey(e.target.value as keyof typeof STATUS)}
            >
              {Object.keys(STATUS).map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
          </label>
          <label>
            Severity{" "}
            <select
              aria-label="Severity filter"
              className="rounded border px-2 py-1"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s || "All"}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>
      {list.isPending && <Skeleton rows={5} />}
      {list.isError && <ErrorCard error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && items.length === 0 && <Empty>No alerts match the filters.</Empty>}
      {items.length > 0 && (
        <ul className="divide-y rounded border bg-white" data-testid="alerts-list">
          {items.map((a) => (
            <li key={a.id}>
              <button
                type="button"
                className={`flex w-full flex-wrap items-center gap-3 p-2 text-left text-sm hover:bg-slate-50 ${selected === a.id ? "bg-slate-100" : ""}`}
                onClick={() => setSelected(a.id)}
                data-testid={`alert-${a.rule}`}
              >
                <StatusBadge value={a.severity} />
                <span className="font-mono text-xs">{a.rule}</span>
                <span className="flex-1">{a.title}</span>
                <span className="text-xs text-slate-500">{a.deviceId}</span>
                <span className="text-xs text-slate-500">×{a.occurrenceCount}</span>
                <StatusBadge value={a.status} />
                <span className="text-xs text-slate-500">{localTime(a.lastSeenAt)}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {selected && <AlertDetail id={selected} role={role} />}
    </div>
  );
}

function AlertDetail({ id, role }: { id: string; role: Parameters<typeof can.resolveAlert>[0] }) {
  const detail = useAlert(id);
  const [text, setText] = useState("");
  const [error, setError] = useState<unknown>(null);
  if (detail.isPending) return <Skeleton rows={3} />;
  if (detail.isError) return <ErrorCard error={detail.error} />;
  const { alert, verification } = detail.data;
  const active = alert.status === "OPEN" || alert.status === "ACKNOWLEDGED";
  const act = async (action: "acknowledge" | "resolve" | "false-positive") => {
    setError(null);
    const body =
      action === "acknowledge" ? {} : action === "resolve" ? { resolution: text } : { reason: text };
    try {
      await api(`/alerts/${id}/${action}`, { method: "POST", body });
      setText("");
      void detail.refetch();
    } catch (e) {
      setError(e instanceof ApiError ? e : String(e));
    }
  };
  return (
    <Card title={`${alert.rule} — ${alert.title}`}>
      <div className="space-y-2 text-sm" data-testid="alert-detail">
        <p>{alert.description}</p>
        <div className="flex flex-wrap gap-3 text-xs text-slate-600">
          <span>
            status <StatusBadge value={alert.status} />
          </span>
          <span>first {localTime(alert.firstSeenAt)}</span>
          <span>last {localTime(alert.lastSeenAt)}</span>
          <span>×{alert.occurrenceCount}</span>
          {alert.errorCode && <span className="font-mono">{alert.errorCode}</span>}
        </div>
        <div className="text-xs">
          {alert.relatedReleaseKey && (
            <span className="mr-3">
              release <HashText value={alert.relatedReleaseKey} />
            </span>
          )}
          {verification && (
            <span>
              verification <HashText value={verification.resultId} /> ({verification.verdict}, file{" "}
              {verification.fileName})
            </span>
          )}
        </div>
        {alert.resolution && <p className="text-xs">Resolution: {alert.resolution}</p>}
        {error !== null && <ErrorCard error={error} />}
        {active && (
          <div className="flex flex-wrap items-center gap-2 pt-2">
            {can.acknowledgeAlert(role) && alert.status === "OPEN" && (
              <button
                type="button"
                className="rounded border px-2 py-1 text-xs"
                onClick={() => void act("acknowledge")}
              >
                Acknowledge
              </button>
            )}
            {can.resolveAlert(role) && (
              <>
                <input
                  name="resolution"
                  className="min-w-48 flex-1 rounded border px-2 py-1 text-xs"
                  placeholder="Resolution or reason (required)"
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                />
                <button
                  type="button"
                  className="rounded bg-green-700 px-2 py-1 text-xs text-white disabled:opacity-40"
                  disabled={!text.trim()}
                  onClick={() => void act("resolve")}
                >
                  Resolve…
                </button>
                <button
                  type="button"
                  className="rounded border px-2 py-1 text-xs disabled:opacity-40"
                  disabled={!text.trim()}
                  onClick={() => void act("false-positive")}
                >
                  False positive…
                </button>
              </>
            )}
          </div>
        )}
      </div>
    </Card>
  );
}
