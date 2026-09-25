// SCR-12 Investigations (docs/09 section 5, docs/07 section 8): the case list and case creation (API-FOR-01/02).
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, ApiError, type Schemas } from "../api/client";
import { useInvestigations, type Investigation } from "../api/forensics";
import { useDevices } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { Empty, ErrorCard, Modal, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

const FILTERS = ["", "DRAFT", "IN_PROGRESS", "CONCLUDED", "EXPORTED"] as const;
const MAX_WINDOW_DAYS = 31;

function toIso(local: string): string {
  return new Date(local).toISOString().replace(/\.(\d{3})Z$/, ".$1000Z");
}

export function Investigations() {
  const { session } = useAuth();
  const role = session!.user.role;
  const [status, setStatus] = useState("");
  const cases = useInvestigations(status);
  const [params] = useSearchParams();
  const [creating, setCreating] = useState(params.get("new") === "1");
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Investigations</h1>
        <div className="flex items-center gap-3">
          <label className="text-sm">
            Status{" "}
            <select
              className="rounded border px-2 py-1"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              aria-label="Status filter"
            >
              {FILTERS.map((f) => (
                <option key={f} value={f}>
                  {f || "All"}
                </option>
              ))}
            </select>
          </label>
          {can.manageInvestigations(role) && (
            <button
              type="button"
              className="rounded bg-blue-700 px-3 py-1.5 text-sm text-white"
              onClick={() => setCreating(true)}
            >
              New investigation
            </button>
          )}
        </div>
      </div>
      {cases.isPending && <Skeleton rows={4} />}
      {cases.isError && <ErrorCard error={cases.error} onRetry={() => void cases.refetch()} />}
      {cases.data && cases.data.items.length === 0 && <Empty>No investigations yet.</Empty>}
      {cases.data && cases.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="investigations-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Case #</th>
                <th className="p-2">Title</th>
                <th className="p-2">Device</th>
                <th className="p-2">Window</th>
                <th className="p-2">Status</th>
                <th className="p-2">Created</th>
              </tr>
            </thead>
            <tbody>
              {cases.data.items.map((c: Investigation) => (
                <tr key={c.id} className="border-t hover:bg-slate-50" data-case={c.caseNumber}>
                  <td className="p-2 font-mono">
                    <Link className="text-blue-700 underline" to={`/investigations/${c.id}`}>
                      {c.caseNumber}
                    </Link>
                  </td>
                  <td className="p-2">{c.title}</td>
                  <td className="p-2 font-mono">
                    {c.deviceId}
                    {c.epoch ? ` · epoch ${c.epoch}` : ""}
                  </td>
                  <td className="p-2 text-xs">
                    {localTime(c.windowStart)} → {localTime(c.windowEnd)}
                  </td>
                  <td className="p-2">
                    <StatusBadge value={c.status} />
                  </td>
                  <td className="p-2 text-xs">{localTime(c.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && (
        <CreateModal
          onClose={() => setCreating(false)}
          prefill={{
            deviceId: params.get("deviceId") ?? "",
            from: params.get("from") ?? "",
            to: params.get("to") ?? "",
            title: params.get("title") ?? "",
          }}
        />
      )}
    </div>
  );
}

function CreateModal({
  onClose,
  prefill,
}: {
  onClose: () => void;
  prefill: { deviceId: string; from: string; to: string; title: string };
}) {
  const navigate = useNavigate();
  const devices = useDevices();
  const now = new Date();
  const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  const [form, setForm] = useState({
    title: prefill.title,
    description: "",
    deviceId: prefill.deviceId,
    epoch: "",
    start: local(prefill.from ? new Date(prefill.from) : new Date(now.getTime() - 30 * 60000)),
    end: local(prefill.to ? new Date(prefill.to) : new Date(now.getTime() + 5 * 60000)),
  });
  const [error, setError] = useState<unknown>(null);
  const days = (new Date(form.end).getTime() - new Date(form.start).getTime()) / 86400000;
  const windowOk = days > 0 && days <= MAX_WINDOW_DAYS;
  const valid = form.title.trim() && form.deviceId && windowOk;
  const submit = async () => {
    try {
      const created = await api<Schemas["InvestigationOut"]>("/investigations", {
        method: "POST",
        body: {
          title: form.title.trim(),
          description: form.description,
          deviceId: form.deviceId,
          epoch: form.epoch ? Number(form.epoch) : null,
          windowStart: toIso(form.start),
          windowEnd: toIso(form.end),
        },
      });
      navigate(`/investigations/${created.id}`);
    } catch (e) {
      setError(e instanceof ApiError ? e : String(e));
    }
  };
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) =>
    setForm({ ...form, [k]: e.target.value });
  return (
    <Modal title="New investigation" onClose={onClose}>
      <div className="space-y-2 text-sm">
        <input
          name="title"
          className="w-full rounded border px-2 py-1"
          placeholder="Title"
          value={form.title}
          onChange={set("title")}
        />
        <textarea
          name="description"
          className="w-full rounded border px-2 py-1"
          placeholder="Description"
          value={form.description}
          onChange={set("description")}
        />
        <select
          name="deviceId"
          className="w-full rounded border px-2 py-1"
          value={form.deviceId}
          onChange={set("deviceId")}
        >
          <option value="">Device…</option>
          {(devices.data?.items ?? []).map((d) => (
            <option key={d.deviceId} value={d.deviceId}>
              {d.deviceId}
              {d.isVirtual ? " (custody log)" : ""}
            </option>
          ))}
        </select>
        <input
          name="epoch"
          className="w-full rounded border px-2 py-1"
          placeholder="Epoch (optional: all)"
          value={form.epoch}
          onChange={set("epoch")}
        />
        <div className="flex gap-2">
          <label className="flex-1">
            From
            <input
              name="windowStart"
              type="datetime-local"
              className="w-full rounded border px-2 py-1"
              value={form.start}
              onChange={set("start")}
            />
          </label>
          <label className="flex-1">
            To
            <input
              name="windowEnd"
              type="datetime-local"
              className="w-full rounded border px-2 py-1"
              value={form.end}
              onChange={set("end")}
            />
          </label>
        </div>
        {!windowOk && (
          <p className="text-xs text-red-700">
            The window must be positive and at most {MAX_WINDOW_DAYS} days.
          </p>
        )}
        {error !== null && <ErrorCard error={error} />}
        <div className="flex justify-end">
          <button
            type="button"
            className="rounded bg-blue-700 px-3 py-1.5 text-white disabled:opacity-40"
            disabled={!valid}
            onClick={() => void submit()}
          >
            Create
          </button>
        </div>
      </div>
    </Modal>
  );
}
