// SCR-03 Publishers (docs/09 section 5): list, detail, registration and lifecycle actions (M4).
import { Link } from "react-router";
import { useState } from "react";
import { api, newIdempotencyKey, type Schemas } from "../api/client";
import { usePublisher, usePublisherHistory, usePublishers } from "../api/hooks";
import { useAuth } from "../auth/AuthContext";
import { ChainActionModal } from "../components/ChainActionModal";
import { useChainOffline } from "../components/Layout";
import { PublisherActions } from "../components/PublisherActions";
import { Card, Empty, ErrorCard, HashText, Modal, Skeleton, StatusBadge } from "../components/ui";
import { ADDRESS_PATTERN, HASH_PATTERN, ID_PATTERN, localTime } from "../domain/format";
import { can } from "../domain/permissions";

interface Draft {
  publisherId: string;
  name: string;
  certFingerprint: string;
  initialKey: string;
}

function RegisterForm({ onCancel, onReady }: { onCancel: () => void; onReady: (d: Draft) => void }) {
  const [d, setD] = useState<Draft>({ publisherId: "", name: "", certFingerprint: "", initialKey: "" });
  const errors = {
    publisherId: ID_PATTERN.test(d.publisherId) ? null : "1-31 characters of A-Z a-z 0-9 . _ -",
    name: d.name.length >= 1 && d.name.length <= 64 ? null : "1-64 characters",
    certFingerprint:
      !d.certFingerprint || HASH_PATTERN.test(d.certFingerprint) ? null : "0x + 64 lowercase hex",
    initialKey: ADDRESS_PATTERN.test(d.initialKey) ? null : "0x + 40 hex characters",
  };
  const valid = Object.values(errors).every((e) => e === null);
  const field = (key: keyof Draft, label: string, placeholder: string) => (
    <label className="mb-3 block text-sm">
      {label}
      <input
        name={key}
        className="mt-1 w-full rounded border px-3 py-2 font-mono text-sm"
        placeholder={placeholder}
        value={d[key]}
        onChange={(e) => setD({ ...d, [key]: e.target.value.trim() })}
      />
      {d[key] && errors[key] && <span className="text-xs text-red-700">{errors[key]}</span>}
    </label>
  );
  return (
    <Modal title="Register publisher" onClose={onCancel}>
      {field("publisherId", "Publisher ID", "PUB-001")}
      {field("name", "Name", "NovaSoft Demo Ltd")}
      {field("certFingerprint", "Certificate fingerprint (optional)", "0x…")}
      {field("initialKey", "Initial signing key (address)", "0x…")}
      <div className="flex justify-end gap-2">
        <button type="button" className="rounded border px-3 py-1.5 text-sm" onClick={onCancel}>
          Cancel
        </button>
        <button
          type="button"
          disabled={!valid}
          className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-40"
          onClick={() => onReady(d)}
        >
          Continue
        </button>
      </div>
    </Modal>
  );
}

function Detail({ id, canManage, offline }: { id: string; canManage: boolean; offline: boolean }) {
  const detail = usePublisher(id);
  const history = usePublisherHistory(id);
  if (detail.isPending) return <Skeleton rows={5} />;
  if (detail.isError) return <ErrorCard error={detail.error} onRetry={() => void detail.refetch()} />;
  const p = detail.data;
  return (
    <Card title={`Detail: ${p.publisher.publisherId}`}>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <span className="font-semibold">{p.publisher.name}</span>
        <StatusBadge value={p.publisher.status} />
        <span className="text-xs text-slate-500">
          cert fp <HashText value={p.publisher.certFingerprint} />
        </span>
        {p.chainState === null ? (
          <span className="text-xs text-amber-700">⚠ stale (chain unreachable)</span>
        ) : (
          !p.chainState.matchesReadModel && (
            <span className="text-xs text-amber-700">⚠ read model differs from chain</span>
          )
        )}
      </div>
      {canManage && (
        <div className="mb-3">
          <PublisherActions
            detail={p}
            offline={offline}
            onDone={() => {
              void detail.refetch();
              void history.refetch();
            }}
          />
        </div>
      )}
      <h3 className="mb-1 text-xs font-semibold uppercase text-slate-500">Keys</h3>
      <table className="mb-4 w-full text-sm">
        <tbody>
          {p.keys.map((k) => (
            <tr key={k.keyAddress} className="border-t">
              <td className="py-1">
                <HashText value={k.keyAddress} address />
              </td>
              <td>
                <StatusBadge value={k.status} />
              </td>
              <td className="text-xs">
                {k.status === "REVOKED" ? k.revocationReason : `added ${localTime(k.addedAt)}`}
              </td>
              <td className="text-xs">
                {k.replacementAddress && (
                  <>
                    → replaced by <HashText value={k.replacementAddress} address />
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <h3 className="mb-1 text-xs font-semibold uppercase text-slate-500">History (chain events)</h3>
      {history.data?.items.length ? (
        <ul className="space-y-1 text-xs" data-testid="publisher-history">
          {history.data.items.map((e) => (
            <li key={`${e.txHash}-${e.logIndex}`}>
              {localTime(e.blockTimestamp)} · <strong>{e.eventName}</strong> · block {e.blockNumber} ·{" "}
              <Link className="text-blue-700 underline" to={`/explorer/tx/${e.txHash}`}>
                tx <HashText value={e.txHash} />
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <Empty>No events indexed yet.</Empty>
      )}
    </Card>
  );
}

export function Publishers() {
  const { session } = useAuth();
  const role = session!.user.role;
  const list = usePublishers();
  const offline = useChainOffline();
  const [selected, setSelected] = useState<string | null>(null);
  const [form, setForm] = useState(false);
  const [draft, setDraft] = useState<Draft | null>(null);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">Publishers</h1>
        {can.registerPublisher(role) && (
          <button
            type="button"
            className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-40"
            disabled={offline}
            title={offline ? "Requires blockchain" : undefined}
            onClick={() => setForm(true)}
          >
            + Register publisher
          </button>
        )}
      </div>
      {list.isPending && <Skeleton />}
      {list.isError && <ErrorCard error={list.error} onRetry={() => void list.refetch()} />}
      {list.data && list.data.items.length === 0 && <Empty>No publishers registered yet.</Empty>}
      {list.data && list.data.items.length > 0 && (
        <table className="w-full rounded bg-white text-sm shadow-sm" data-testid="publishers-table">
          <thead className="text-left text-xs uppercase text-slate-500">
            <tr>
              <th className="p-2">ID</th>
              <th>Name</th>
              <th>Status</th>
              <th>Keys</th>
              <th>Software</th>
              <th>Registered</th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((p: Schemas["PublisherOut"]) => (
              <tr
                key={p.publisherId}
                className={`cursor-pointer border-t hover:bg-slate-50 ${selected === p.publisherId ? "bg-slate-100" : ""}`}
                onClick={() => setSelected(p.publisherId)}
              >
                <td className="p-2 font-mono">{p.publisherId}</td>
                <td>{p.name}</td>
                <td>
                  <StatusBadge value={p.status} />
                </td>
                <td>{p.keyCount}</td>
                <td>{p.softwareCount}</td>
                <td className="text-xs">
                  {localTime(p.registeredAt)} · tx <HashText value={p.registeredTxHash} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {selected && <Detail id={selected} canManage={can.registerPublisher(role)} offline={offline} />}
      {form && (
        <RegisterForm
          onCancel={() => setForm(false)}
          onReady={(d) => {
            setForm(false);
            setDraft(d);
          }}
        />
      )}
      {draft && (
        <ChainActionModal
          title="Register publisher"
          contractCall={`PublisherRegistry.registerPublisher(\n  ${draft.publisherId},\n  "${draft.name}",\n  ${draft.certFingerprint || "0x0…0"},\n  ${draft.initialKey}\n)`}
          onSubmit={() =>
            api<Schemas["ChainActionOut"]>("/publishers", {
              method: "POST",
              idempotencyKey: newIdempotencyKey(),
              body: {
                publisherId: draft.publisherId,
                name: draft.name,
                initialKey: draft.initialKey,
                ...(draft.certFingerprint ? { certFingerprint: draft.certFingerprint } : {}),
              },
            })
          }
          onConfirmed={() => {
            void list.refetch();
            setSelected(draft.publisherId);
          }}
          onClose={() => setDraft(null)}
        />
      )}
    </div>
  );
}
