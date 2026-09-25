// SCR-03 lifecycle actions (docs/09 SCR-03, docs/10 section 3: SECURITY_ADMINISTRATOR only).
// Every action is a relayer ChainAction shown through ChainActionModal ("Confirmed" only after the 4-part rule).
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, newIdempotencyKey, type Schemas } from "../api/client";
import { ADDRESS_PATTERN } from "../domain/format";
import { ChainActionModal } from "./ChainActionModal";
import { HashText, Modal } from "./ui";

type Detail = Schemas["PublisherDetailOut"];
type Pending = { title: string; call: string; path: string; body: Record<string, unknown> };
const KEY_REASONS = ["COMPROMISED", "LOST", "ROTATED", "OTHER"] as const;

function post(path: string, body: Record<string, unknown>) {
  return api<Schemas["ChainActionOut"]>(path, { method: "POST", body, idempotencyKey: newIdempotencyKey() });
}

function SignedReleases({ keyAddress }: { keyAddress: string }) {
  const key = useQuery({
    queryKey: ["key", keyAddress],
    queryFn: () => api<Schemas["KeyDetailOut"]>(`/keys/${keyAddress}`),
  });
  const signed = key.data?.releasesSigned ?? [];
  return (
    <div
      className="rounded border border-amber-400 bg-amber-50 p-2 text-xs"
      data-testid="compromised-guidance"
    >
      <p className="font-semibold">Key compromised — review every release it signed ({signed.length}):</p>
      <ul className="my-1 list-disc pl-5">
        {signed.map((rk) => (
          <li key={rk}>
            <HashText value={rk} />
          </li>
        ))}
      </ul>
      <p>
        Revoke any release the legitimate publisher did not make instead of re-signing it; re-sign only
        releases confirmed genuine (docs/17 FAIL-10).
      </p>
    </div>
  );
}

export function PublisherActions({
  detail,
  offline,
  onDone,
}: {
  detail: Detail;
  offline: boolean;
  onDone: () => void;
}) {
  const p = detail.publisher;
  const [pending, setPending] = useState<Pending | null>(null);
  const [addKey, setAddKey] = useState(false);
  const [newKey, setNewKey] = useState("");
  const [revokeKey, setRevokeKey] = useState<string | null>(null);
  const [reason, setReason] = useState<(typeof KEY_REASONS)[number]>("COMPROMISED");
  const [replacement, setReplacement] = useState("");
  const [revokePublisher, setRevokePublisher] = useState(false);
  const [confirmId, setConfirmId] = useState("");
  const [note, setNote] = useState("");
  const activeKeys = detail.keys.filter((k) => k.status === "ACTIVE");
  const disabled = offline ? "Requires blockchain" : undefined;
  const button = "rounded border px-2 py-1 text-xs disabled:opacity-40";

  return (
    <>
      <div className="flex flex-wrap gap-2" data-testid="publisher-actions">
        {p.status === "ACTIVE" && (
          <button
            type="button"
            className={button}
            disabled={offline}
            title={disabled}
            onClick={() =>
              setPending({
                title: "Suspend publisher",
                call: `PublisherRegistry.suspendPublisher(${p.publisherId})`,
                path: `/publishers/${p.publisherId}/suspend`,
                body: {},
              })
            }
          >
            Suspend
          </button>
        )}
        {p.status === "SUSPENDED" && (
          <button
            type="button"
            className={button}
            disabled={offline}
            title={disabled}
            onClick={() =>
              setPending({
                title: "Reinstate publisher",
                call: `PublisherRegistry.reinstatePublisher(${p.publisherId})`,
                path: `/publishers/${p.publisherId}/reinstate`,
                body: {},
              })
            }
          >
            Reinstate
          </button>
        )}
        {p.status !== "REVOKED" && (
          <>
            <button
              type="button"
              className={`${button} border-red-600 text-red-700`}
              disabled={offline}
              title={disabled}
              onClick={() => setRevokePublisher(true)}
            >
              Revoke
            </button>
            <button
              type="button"
              className={button}
              disabled={offline}
              title={disabled}
              onClick={() => setAddKey(true)}
            >
              + Key
            </button>
          </>
        )}
      </div>
      {activeKeys.length > 0 && p.status !== "REVOKED" && (
        <div className="mt-2 flex flex-wrap gap-2">
          {activeKeys.map((k) => (
            <button
              key={k.keyAddress}
              type="button"
              className={`${button} border-red-600 text-red-700`}
              disabled={offline}
              title={disabled}
              data-testid={`revoke-key-${k.keyAddress}`}
              onClick={() => {
                setReason("COMPROMISED");
                setReplacement("");
                setRevokeKey(k.keyAddress);
              }}
            >
              Revoke key {k.keyAddress.slice(0, 8)}…
            </button>
          ))}
        </div>
      )}

      {addKey && (
        <Modal title={`Add signing key to ${p.publisherId}`} onClose={() => setAddKey(false)}>
          <input
            name="keyAddress"
            className="w-full rounded border px-2 py-1 font-mono text-sm"
            placeholder="0x…"
            value={newKey}
            onChange={(e) => setNewKey(e.target.value.trim())}
          />
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-40"
              disabled={!ADDRESS_PATTERN.test(newKey)}
              onClick={() => {
                setAddKey(false);
                setPending({
                  title: "Add key",
                  call: `PublisherRegistry.addKey(${p.publisherId}, ${newKey})`,
                  path: `/publishers/${p.publisherId}/keys`,
                  body: { keyAddress: newKey },
                });
              }}
            >
              Continue
            </button>
          </div>
        </Modal>
      )}
      {revokeKey && (
        <Modal title="Revoke signing key" onClose={() => setRevokeKey(null)}>
          <p className="mb-2 font-mono text-xs">{revokeKey}</p>
          <label className="mb-2 block text-sm">
            Reason{" "}
            <select
              name="reason"
              className="rounded border px-2 py-1"
              value={reason}
              onChange={(e) => setReason(e.target.value as (typeof KEY_REASONS)[number])}
            >
              {KEY_REASONS.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
          </label>
          <label className="mb-2 block text-sm">
            Replacement (optional){" "}
            <select
              name="replacement"
              className="rounded border px-2 py-1 font-mono text-xs"
              value={replacement}
              onChange={(e) => setReplacement(e.target.value)}
            >
              <option value="">none</option>
              {activeKeys
                .filter((k) => k.keyAddress !== revokeKey)
                .map((k) => (
                  <option key={k.keyAddress} value={k.keyAddress}>
                    {k.keyAddress}
                  </option>
                ))}
            </select>
          </label>
          {reason === "COMPROMISED" && <SignedReleases keyAddress={revokeKey} />}
          <p className="mt-2 text-xs text-slate-600">
            Strict policy: every release this key signed becomes KEY_REVOKED until it is re-signed and
            re-approved.
          </p>
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              className="rounded bg-red-700 px-3 py-1.5 text-sm text-white"
              onClick={() => {
                const key = revokeKey;
                setRevokeKey(null);
                setPending({
                  title: "Revoke key",
                  call: `PublisherRegistry.revokeKey(${key}, ${reason}, ${replacement || "0x0"})`,
                  path: `/publishers/${p.publisherId}/keys/${key}/revoke`,
                  body: { reason, ...(replacement ? { replacementAddress: replacement } : {}) },
                });
              }}
            >
              Continue
            </button>
          </div>
        </Modal>
      )}
      {revokePublisher && (
        <Modal title={`Revoke ${p.publisherId}`} onClose={() => setRevokePublisher(false)}>
          <p className="rounded border border-red-400 bg-red-50 p-2 text-sm text-red-900">
            Permanent: the publisher and all of its keys are revoked and can never be reinstated.
          </p>
          <input
            name="confirmPublisherId"
            className="mt-3 w-full rounded border px-2 py-1 font-mono text-sm"
            placeholder={`type ${p.publisherId} to confirm`}
            value={confirmId}
            onChange={(e) => setConfirmId(e.target.value)}
          />
          <textarea
            name="note"
            className="mt-2 w-full rounded border p-2 text-sm"
            placeholder="Note (required)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div className="mt-3 flex justify-end">
            <button
              type="button"
              className="rounded bg-red-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
              disabled={confirmId !== p.publisherId || !note.trim()}
              onClick={() => {
                setRevokePublisher(false);
                setPending({
                  title: "Revoke publisher",
                  call: `PublisherRegistry.revokePublisher(${p.publisherId})`,
                  path: `/publishers/${p.publisherId}/revoke`,
                  body: { confirmPublisherId: confirmId, note },
                });
              }}
            >
              Revoke permanently
            </button>
          </div>
        </Modal>
      )}
      {pending && (
        <ChainActionModal
          title={pending.title}
          contractCall={pending.call}
          onSubmit={() => post(pending.path, pending.body)}
          onConfirmed={onDone}
          onClose={() => setPending(null)}
        />
      )}
    </>
  );
}
