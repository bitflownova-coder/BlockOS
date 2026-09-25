// SCR-13 Investigation Workspace (docs/09 section 5, docs/07 section 8): the 13-step investigation workflow.
// Rules: scope editable only in DRAFT; "Verify evidence" in DRAFT/IN_PROGRESS; "Conclude" needs a completed run and
// a summary; "Export" in CONCLUDED/EXPORTED; read-only after CONCLUDED except export. Chain offline disables Verify.
import { useState } from "react";
import { Link, useParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { api, ApiError, download, type Schemas } from "../api/client";
import { forensicKeys, useInvestigation, useRun, type InvestigationDetail } from "../api/forensics";
import { useAuth } from "../auth/AuthContext";
import { useChainOffline } from "../components/Layout";
import { Card, Empty, ErrorCard, HashText, Modal, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";
import { RunView } from "./ForensicIntegrity";

type Run = Schemas["ForensicRunOut"];

export function InvestigationWorkspace() {
  const { id } = useParams();
  const detail = useInvestigation(id);
  if (detail.isPending) return <Skeleton rows={8} />;
  if (detail.isError) return <ErrorCard error={detail.error} onRetry={() => void detail.refetch()} />;
  return <Workspace data={detail.data} refetch={() => void detail.refetch()} />;
}

function Workspace({ data, refetch }: { data: InvestigationDetail; refetch: () => void }) {
  const { session } = useAuth();
  const role = session!.user.role;
  const offline = useChainOffline();
  const client = useQueryClient();
  const inv = data.investigation;
  const manage = can.manageInvestigations(role);
  const lastRun: Run | undefined = data.runs[data.runs.length - 1];
  const latest = useRun(lastRun?.id);
  const [spool, setSpool] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [modal, setModal] = useState<"" | "finding" | "conclude" | "scope">("");
  const [busy, setBusy] = useState(false);
  const act = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await client.invalidateQueries({ queryKey: forensicKeys.investigation(inv.id) });
      await client.invalidateQueries({ queryKey: ["reports"] });
      refetch();
    } catch (e) {
      setError(e instanceof ApiError ? e : String(e));
    } finally {
      setBusy(false);
    }
  };
  const open = inv.status === "DRAFT" || inv.status === "IN_PROGRESS";
  const completedRun = data.runs.some((r) => r.completedAt);
  return (
    <div className="space-y-4" data-testid="investigation-workspace">
      <div className="flex flex-wrap items-center gap-3">
        <Link className="text-sm text-blue-700 underline" to="/investigations">
          ← Investigations
        </Link>
        <h1 className="text-xl font-semibold">
          <span className="font-mono">{inv.caseNumber}</span> {inv.title}
        </h1>
        <StatusBadge value={inv.status} />
      </div>
      <div className="text-sm text-slate-700" data-testid="scope">
        Scope: <span className="font-mono">{inv.deviceId}</span> · epoch {inv.epoch ?? "current"} ·{" "}
        {localTime(inv.windowStart)} → {localTime(inv.windowEnd)} {inv.status === "DRAFT" ? "" : "(locked)"}
        {manage && inv.status === "DRAFT" && (
          <button type="button" className="ml-2 text-blue-700 underline" onClick={() => setModal("scope")}>
            Edit scope
          </button>
        )}
      </div>
      {error !== null && <ErrorCard error={error} />}
      <div className="grid gap-4 lg:grid-cols-[minmax(260px,1fr)_2fr]">
        <Card title="Steps">
          <Stepper data={data} run={latest.data} />
          {manage && (
            <div className="mt-3 space-y-2 text-sm">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={spool}
                  onChange={(e) => setSpool(e.target.checked)}
                  disabled={!open}
                />
                include agent spool
              </label>
              <button
                type="button"
                className="w-full rounded bg-blue-700 px-3 py-1.5 text-white disabled:opacity-40"
                disabled={!open || offline || busy}
                title={offline ? "Blockchain offline: anchors cannot be read" : undefined}
                onClick={() =>
                  void act(() =>
                    api(`/investigations/${inv.id}/verify`, {
                      method: "POST",
                      body: { includeSpool: spool },
                    }),
                  )
                }
              >
                Verify evidence ▶
              </button>
              <div className="flex gap-2">
                <button
                  type="button"
                  className="flex-1 rounded border px-3 py-1.5 disabled:opacity-40"
                  disabled={inv.status !== "IN_PROGRESS" || busy}
                  onClick={() => setModal("finding")}
                >
                  + Add finding
                </button>
                <button
                  type="button"
                  className="flex-1 rounded border px-3 py-1.5 disabled:opacity-40"
                  disabled={inv.status !== "IN_PROGRESS" || !completedRun || busy}
                  onClick={() => setModal("conclude")}
                >
                  Conclude…
                </button>
              </div>
              <button
                type="button"
                className="w-full rounded bg-slate-800 px-3 py-1.5 text-white disabled:opacity-40"
                disabled={!(inv.status === "CONCLUDED" || inv.status === "EXPORTED") || busy}
                onClick={() => void act(() => api(`/investigations/${inv.id}/export`, { method: "POST" }))}
              >
                Export evidence report
              </button>
            </div>
          )}
        </Card>
        <div className="space-y-4">
          {lastRun ? (
            <RunView runId={lastRun.id} />
          ) : (
            <Empty>No verification run yet. Verify the evidence to start.</Empty>
          )}
        </div>
      </div>
      <Card title={`Findings (${data.findings.length})`}>
        {data.findings.length === 0 && <p className="text-sm text-slate-500">No findings recorded.</p>}
        <ul className="space-y-2 text-sm" data-testid="findings">
          {data.findings.map((f) => (
            <li key={f.id}>
              <StatusBadge value={f.severity} /> <strong>{f.title}</strong> — {f.body}
              {f.refs.length > 0 && (
                <span className="ml-1 font-mono text-xs text-slate-500">
                  refs: {f.refs.map((r) => `${String(r.type)} ${String(r.id)}`).join(", ")}
                </span>
              )}
            </li>
          ))}
        </ul>
        {inv.conclusionSummary && (
          <p className="mt-2 text-sm">
            <strong>Conclusion:</strong> {inv.conclusionSummary}
          </p>
        )}
      </Card>
      <ReportsCard reports={data.reports} />
      <Card title={`Custody trail (${(data.custodyTrail ?? []).length} actions)`}>
        <table className="w-full text-xs" data-testid="custody-trail">
          <tbody>
            {(data.custodyTrail ?? []).map((c) => (
              <tr key={String(c.seq)} className="border-t">
                <td className="p-1 font-mono">#{String(c.seq)}</td>
                <td className="p-1">{localTime(String(c.occurredAt))}</td>
                <td className="p-1">{String(c.action)}</td>
                <td className="p-1">
                  {String(c.actorUsername)} ({String(c.actorRole)})
                </td>
                <td className="p-1">
                  {c.anchored ? <span>⚓ block {String(c.anchorBlock)}</span> : <span>⧗ pending anchor</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {modal === "finding" && lastRun && (
        <FindingModal
          run={latest.data}
          onClose={() => setModal("")}
          onSubmit={(body) =>
            act(() => api(`/investigations/${inv.id}/findings`, { method: "POST", body })).then(() =>
              setModal(""),
            )
          }
        />
      )}
      {modal === "conclude" && (
        <TextModal
          title="Conclude case"
          label="Summary (required)"
          onClose={() => setModal("")}
          onSubmit={(summary) =>
            act(() => api(`/investigations/${inv.id}/conclude`, { method: "POST", body: { summary } })).then(
              () => setModal(""),
            )
          }
        />
      )}
      {modal === "scope" && (
        <TextModal
          title="Edit scope"
          label="Title"
          initial={inv.title}
          onClose={() => setModal("")}
          onSubmit={(title) =>
            act(() => api(`/investigations/${inv.id}`, { method: "PATCH", body: { title } })).then(() =>
              setModal(""),
            )
          }
        />
      )}
    </div>
  );
}

const STEPS = [
  "Create case",
  "Select device",
  "Time window",
  "Load events/batches",
  "Event hashes",
  "Hash chain",
  "Merkle roots/proofs",
  "Chain anchors",
  "Linked batches",
  "Localise",
  "Findings",
  "Conclude",
  "Export",
];

function Stepper({
  data,
  run,
}: {
  data: InvestigationDetail;
  run: Schemas["ForensicRunDetailOut"] | undefined;
}) {
  const inv = data.investigation;
  const done = run?.run.completedAt;
  const summary = (run?.run.summary ?? {}) as {
    events?: Record<string, number>;
    firstAnomalySeq?: number | null;
  };
  const ev = summary.events ?? {};
  const batches = run?.batches ?? [];
  const tampered = batches.filter((b) => b.status === "TAMPERED").length;
  const linkBroken = batches.some((b) => !b.linkageOk);
  const mark = (ok: boolean, bad: string) => (ok ? "✓" : bad);
  const status: string[] = [
    "✓",
    "✓",
    "✓",
    done ? `✓ ${Object.values(ev).reduce((a, b) => a + b, 0)}/${batches.length}` : "",
    done ? mark(!ev.TAMPERED, `✕ ${ev.TAMPERED ?? 0}`) : "",
    done ? mark(!ev.CHAIN_INVALID && !ev.MISSING, "⚠ break") : "",
    done ? mark(tampered === 0, `✕ ${tampered}`) : "",
    done ? mark(tampered === 0 && !batches.some((b) => b.status === "NOT_ANCHORED"), "✕") : "",
    done ? mark(!linkBroken, "✕") : "",
    done ? (summary.firstAnomalySeq ? `seq ${summary.firstAnomalySeq}` : "✓") : "",
    `${data.findings.length}`,
    inv.status === "CONCLUDED" || inv.status === "EXPORTED" ? "✓" : "",
    inv.status === "EXPORTED" ? "✓" : "",
  ];
  return (
    <ol className="space-y-0.5 text-sm" data-testid="stepper">
      {STEPS.map((s, i) => (
        <li key={s} className="flex justify-between" data-step={i + 1}>
          <span>
            {i + 1} {s}
          </span>
          <span className="font-mono">{status[i]}</span>
        </li>
      ))}
    </ol>
  );
}

function ReportsCard({ reports }: { reports: Schemas["ReportOut"][] }) {
  const [error, setError] = useState<unknown>(null);
  const save = async (id: string, format: "html" | "json") => {
    try {
      const file = await download(`/reports/${id}/download?format=${format}`);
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
  return (
    <Card title="Reports">
      {error !== null && <ErrorCard error={error} />}
      {reports.length === 0 && <p className="text-sm text-slate-500">Not exported yet.</p>}
      <ul className="space-y-2 text-xs" data-testid="reports">
        {reports.map((r) => (
          <li key={r.id} data-version={r.version}>
            <strong>v{r.version}</strong> · {localTime(r.generatedAt)} · HTML{" "}
            <HashText value={r.htmlSha256} /> · JSON <HashText value={r.jsonSha256} /> · custody seq #
            {r.custodySeq}
            <button
              type="button"
              className="ml-2 text-blue-700 underline"
              onClick={() => void save(r.id, "html")}
            >
              HTML
            </button>
            <button
              type="button"
              className="ml-2 text-blue-700 underline"
              onClick={() => void save(r.id, "json")}
            >
              JSON
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function FindingModal({
  run,
  onClose,
  onSubmit,
}: {
  run: Schemas["ForensicRunDetailOut"] | undefined;
  onClose: () => void;
  onSubmit: (body: unknown) => Promise<unknown>;
}) {
  const [severity, setSeverity] = useState("HIGH");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const anomalies = (run?.events.items ?? []).filter((e) => e.status !== "VERIFIED");
  const [refs, setRefs] = useState<string[]>([]);
  return (
    <Modal title="Record finding" onClose={onClose}>
      <div className="space-y-2 text-sm">
        <select
          name="severity"
          className="w-full rounded border px-2 py-1"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          {["INFO", "WARNING", "HIGH", "CRITICAL"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <input
          name="findingTitle"
          className="w-full rounded border px-2 py-1"
          placeholder="Title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <textarea
          name="findingBody"
          className="w-full rounded border px-2 py-1"
          placeholder="Details"
          value={body}
          onChange={(e) => setBody(e.target.value)}
        />
        {anomalies.length > 0 && (
          <fieldset className="text-xs">
            <legend>References (events from the run)</legend>
            {anomalies.slice(0, 20).map((e) => {
              const ref = `${run!.run.deviceId}/${e.epoch}/${e.seq}`;
              return (
                <label key={ref} className="mr-3 inline-flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={refs.includes(ref)}
                    onChange={(ev) =>
                      setRefs(ev.target.checked ? [...refs, ref] : refs.filter((r) => r !== ref))
                    }
                  />
                  seq {e.seq} ({e.status})
                </label>
              );
            })}
          </fieldset>
        )}
        <div className="flex justify-end">
          <button
            type="button"
            className="rounded bg-blue-700 px-3 py-1.5 text-white disabled:opacity-40"
            disabled={!title.trim() || !body.trim()}
            onClick={() =>
              void onSubmit({ severity, title, body, refs: refs.map((id) => ({ type: "event", id })) })
            }
          >
            Save finding
          </button>
        </div>
      </div>
    </Modal>
  );
}

function TextModal({
  title,
  label,
  initial = "",
  onClose,
  onSubmit,
}: {
  title: string;
  label: string;
  initial?: string;
  onClose: () => void;
  onSubmit: (value: string) => Promise<unknown>;
}) {
  const [value, setValue] = useState(initial);
  return (
    <Modal title={title} onClose={onClose}>
      <label className="block text-sm">
        {label}
        <textarea
          name="text"
          className="mt-1 w-full rounded border px-2 py-1"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
      </label>
      <div className="mt-2 flex justify-end">
        <button
          type="button"
          className="rounded bg-blue-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
          disabled={!value.trim()}
          onClick={() => void onSubmit(value.trim())}
        >
          Save
        </button>
      </div>
    </Modal>
  );
}
