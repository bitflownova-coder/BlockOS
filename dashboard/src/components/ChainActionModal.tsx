// Chain-write confirmation + tracking (docs/09 section 1): shows the contract call, then
// Queued -> Submitted (tx) -> Confirmed (block N, indexed) | Failed (BLK code + decoded error).
// "Confirmed" is shown ONLY when the relayer action is CONFIRMED (docs/08 section 5, docs/24 section 6).
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../api/client";
import { useChainAction } from "../api/hooks";
import { HashText, Modal, StatusBadge } from "./ui";

interface Props {
  title: string;
  contractCall: string;
  onSubmit: () => Promise<{ id: string }>;
  onClose: () => void;
  onConfirmed?: () => void;
}

export function ChainActionModal({ title, contractCall, onSubmit, onClose, onConfirmed }: Props) {
  const [actionId, setActionId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const action = useChainAction(actionId);
  const status = error ? "FAILED" : action.data?.status;
  const done = status === "CONFIRMED" || status === "FAILED";
  const fired = useRef(false);
  useEffect(() => {
    if (status === "CONFIRMED" && !fired.current) {
      fired.current = true; // notify exactly once per action
      onConfirmed?.();
    }
  }, [status, onConfirmed]);

  const submit = async () => {
    setSubmitting(true);
    try {
      const result = await onSubmit();
      setActionId(result.id);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "UNKNOWN", String(e), "", {}));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal title={title} onClose={onClose}>
      <p className="mb-2 text-sm text-slate-600">
        This submits a blockchain transaction through the relayer:
      </p>
      <pre className="mb-4 overflow-x-auto rounded bg-slate-900 p-3 text-xs text-green-200">
        {contractCall}
      </pre>
      {!actionId && !error && (
        <div className="flex justify-end gap-2">
          <button type="button" className="rounded border px-3 py-1.5 text-sm" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-50"
            disabled={submitting}
            onClick={() => void submit()}
          >
            {submitting ? "Submitting…" : "Confirm"}
          </button>
        </div>
      )}
      {(actionId || error) && (
        <div className="space-y-2 text-sm" data-testid="chain-action-progress">
          <div className="flex items-center gap-2">
            <span>Status</span>
            <StatusBadge value={status ?? "QUEUED"} />
          </div>
          {action.data?.txHash && (
            <div>
              tx <HashText value={action.data.txHash} />
            </div>
          )}
          {status === "CONFIRMED" && (
            <div data-testid="chain-action-confirmed">
              Confirmed in block {action.data?.blockNumber} (indexed {action.data?.indexedBlock})
            </div>
          )}
          {status === "FAILED" && (
            <div className="text-red-800" data-testid="chain-action-failed">
              Failed: {error?.code ?? action.data?.errorCode}{" "}
              {String(error?.details?.error ?? action.data?.errorDetail?.error ?? error?.message ?? "")}
            </div>
          )}
          {done && (
            <div className="flex justify-end">
              <button type="button" className="rounded border px-3 py-1.5" onClick={onClose}>
                Close
              </button>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
