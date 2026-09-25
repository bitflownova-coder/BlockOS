// SCR-10 Device Enrolment (docs/09 section 5, WF-08). Approval requires the fingerprint shown ON THE ENDPOINT
// to be typed in; the backend re-checks it (BLK-DB-007) before the relayer sends enrollDevice.
import { useState } from "react";
import { api, ApiError, newIdempotencyKey, type Schemas } from "../api/client";
import { useEnrollmentRequests } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { ChainActionModal } from "../components/ChainActionModal";
import { useChainOffline } from "../components/Layout";
import { Empty, ErrorCard, HashText, Modal, Skeleton, StatusBadge } from "../components/ui";
import { localTime } from "../domain/format";
import { can } from "../domain/permissions";

type Request = Schemas["EnrollmentRequestOut"];
const FILTERS = ["PENDING_ENROLMENT", "APPROVED", "REJECTED", "EXPIRED"] as const;

export function DeviceEnrolment() {
  const { session } = useAuth();
  const role = session!.user.role;
  const offline = useChainOffline();
  const [status, setStatus] = useState<string>("PENDING_ENROLMENT");
  const requests = useEnrollmentRequests(status);
  const [confirming, setConfirming] = useState<Request | null>(null);
  const [fingerprint, setFingerprint] = useState("");
  const [approving, setApproving] = useState<{ request: Request; fingerprint: string } | null>(null);
  const [rejecting, setRejecting] = useState<Request | null>(null);
  const [reason, setReason] = useState("");
  const [rejectError, setRejectError] = useState<unknown>(null);

  const reject = async () => {
    if (!rejecting) return;
    try {
      await api(`/devices/enrollment-requests/${rejecting.id}/reject`, { method: "POST", body: { reason } });
      setRejecting(null);
      setReason("");
      void requests.refetch();
    } catch (e) {
      setRejectError(e instanceof ApiError ? e : String(e));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Device enrolment</h1>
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
                {f}
              </option>
            ))}
          </select>
        </label>
      </div>
      {requests.isPending && <Skeleton rows={4} />}
      {requests.isError && <ErrorCard error={requests.error} onRetry={() => void requests.refetch()} />}
      {requests.data && requests.data.items.length === 0 && <Empty>No enrolment requests.</Empty>}
      {requests.data && requests.data.items.length > 0 && (
        <div className="overflow-x-auto rounded border bg-white">
          <table className="w-full text-sm" data-testid="enrolment-table">
            <thead className="bg-slate-50 text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="p-2">Device</th>
                <th className="p-2">Host / OS</th>
                <th className="p-2">Agent</th>
                <th className="p-2">Address</th>
                <th className="p-2">Fingerprint</th>
                <th className="p-2">Requested</th>
                <th className="p-2">Status</th>
                <th className="p-2" />
              </tr>
            </thead>
            <tbody>
              {requests.data.items.map((r) => (
                <tr key={r.id} className="border-t" data-testid={`enrolment-${r.deviceId}`}>
                  <td className="p-2 font-semibold">{r.deviceId}</td>
                  <td className="p-2">
                    {r.hostname}
                    <div className="text-xs text-slate-500">{r.osVersion}</div>
                  </td>
                  <td className="p-2">{r.agentVersion}</td>
                  <td className="p-2">
                    <HashText value={r.agentAddress} address />
                  </td>
                  <td className="p-2 font-mono text-xs">{r.keyFingerprint}</td>
                  <td className="p-2 text-xs">{localTime(r.requestedAt)}</td>
                  <td className="p-2">
                    <StatusBadge value={r.status} />
                  </td>
                  <td className="p-2 text-right">
                    {can.decideEnrolment(role) && r.status === "PENDING_ENROLMENT" && !r.chainActionId && (
                      <span className="flex justify-end gap-2">
                        <button
                          type="button"
                          className="rounded border border-red-600 px-2 py-1 text-xs text-red-700"
                          onClick={() => setRejecting(r)}
                        >
                          Reject
                        </button>
                        <button
                          type="button"
                          className="rounded bg-green-700 px-2 py-1 text-xs text-white disabled:opacity-40"
                          disabled={offline}
                          title={offline ? "Requires blockchain" : undefined}
                          onClick={() => {
                            setFingerprint("");
                            setConfirming(r);
                          }}
                        >
                          Approve
                        </button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {confirming && (
        <Modal title="Confirm device fingerprint" onClose={() => setConfirming(null)}>
          <p className="text-sm">
            Request fingerprint for <b>{confirming.deviceId}</b>:{" "}
            <span className="font-mono">{confirming.keyFingerprint}</span>
          </p>
          <p className="mt-2 text-sm text-slate-600">
            Type the fingerprint printed by <code>blockos-agent enroll</code> on the endpoint. Approve only if
            they match.
          </p>
          <input
            name="confirmFingerprint"
            className="mt-3 w-full rounded border px-2 py-1 font-mono"
            placeholder="XXXX-XXXX-XXXX-XXXX"
            value={fingerprint}
            onChange={(e) => setFingerprint(e.target.value)}
          />
          <div className="mt-4 flex justify-end">
            <button
              type="button"
              className="rounded bg-green-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
              disabled={fingerprint.trim().toUpperCase() !== confirming.keyFingerprint}
              onClick={() => {
                setApproving({ request: confirming, fingerprint: fingerprint.trim().toUpperCase() });
                setConfirming(null);
              }}
            >
              Continue
            </button>
          </div>
        </Modal>
      )}
      {approving && (
        <ChainActionModal
          title="Enrol device"
          contractCall={`AuditAnchor.enrollDevice(${approving.request.deviceId}, ${approving.request.agentAddress})`}
          onSubmit={() =>
            api<Schemas["ChainActionOut"]>(`/devices/enrollment-requests/${approving.request.id}/approve`, {
              method: "POST",
              idempotencyKey: newIdempotencyKey(),
              body: { confirmFingerprint: approving.fingerprint },
            })
          }
          onConfirmed={() => void requests.refetch()}
          onClose={() => setApproving(null)}
        />
      )}
      {rejecting && (
        <Modal title={`Reject ${rejecting.deviceId}`} onClose={() => setRejecting(null)}>
          <textarea
            name="reason"
            className="w-full rounded border p-2 text-sm"
            placeholder="Reason (required)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          {rejectError !== null && <ErrorCard error={rejectError} />}
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              className="rounded bg-red-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
              disabled={!reason.trim()}
              onClick={() => void reject()}
            >
              Reject request
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
